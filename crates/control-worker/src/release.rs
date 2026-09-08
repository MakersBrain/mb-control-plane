//! Durable release-adoption orchestration and provenance verification.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use async_trait::async_trait;
use control_domain::{IntegrationError, release::ApplicationReleaseManifest};
use control_persistence::worker_release::{self, DriverReceipt, ReleasePersistenceError};
use control_persistence::{LeasedOperation, Store};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::deployment_driver::{
    DeploymentDriverConfig, DriverOperationLease, release_driver_request_with_key,
};
use crate::operation_policy::OperationExecutionError;

#[async_trait]
trait ReleaseVerifier: Send + Sync {
    fn validate(&self, manifest: &Value) -> Result<Value, IntegrationError>;

    async fn verify_provenance(&self, manifest: &Value) -> Result<(), IntegrationError>;
}

struct ProcessReleaseVerifier<'a>(&'a crate::config::ReleaseProvenanceInputs);

#[async_trait]
impl ReleaseVerifier for ProcessReleaseVerifier<'_> {
    fn validate(&self, value: &Value) -> Result<Value, IntegrationError> {
        validate_manifest(value)
    }

    async fn verify_provenance(&self, value: &Value) -> Result<(), IntegrationError> {
        let manifest: ApplicationReleaseManifest =
            serde_json::from_value(value.clone()).map_err(|_| IntegrationError::ContractDrift)?;
        verify_release_provenance(&manifest, self.0).await
    }
}

fn validate_manifest(value: &Value) -> Result<Value, IntegrationError> {
    let manifest: ApplicationReleaseManifest =
        serde_json::from_value(value.clone()).map_err(|_| IntegrationError::ContractDrift)?;
    manifest
        .validate()
        .map_err(|_| IntegrationError::ContractDrift)?;
    serde_json::to_value(manifest).map_err(|_| IntegrationError::ContractDrift)
}

/// Process-composition hook that attaches bounded outbound trace headers.
pub type RequestDecorator = fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder;

fn map_persistence(error: ReleasePersistenceError) -> OperationExecutionError {
    match error {
        ReleasePersistenceError::LeaseLost => OperationExecutionError::LeaseLost,
        ReleasePersistenceError::NotFound => IntegrationError::NotFound.into(),
        ReleasePersistenceError::Rejected => IntegrationError::Rejected.into(),
        ReleasePersistenceError::ContractDrift => IntegrationError::ContractDrift.into(),
        ReleasePersistenceError::CheckpointConflict => OperationExecutionError::CheckpointConflict,
        ReleasePersistenceError::UnknownOutcome => IntegrationError::UnknownOutcome.into(),
        ReleasePersistenceError::Persistence(_) => OperationExecutionError::Database,
    }
}

fn map_post_effect(error: ReleasePersistenceError) -> OperationExecutionError {
    match error {
        ReleasePersistenceError::LeaseLost => OperationExecutionError::LeaseLost,
        ReleasePersistenceError::NotFound
        | ReleasePersistenceError::Rejected
        | ReleasePersistenceError::ContractDrift
        | ReleasePersistenceError::CheckpointConflict
        | ReleasePersistenceError::UnknownOutcome
        | ReleasePersistenceError::Persistence(_) => IntegrationError::UnknownOutcome.into(),
    }
}

fn lease(operation: &LeasedOperation) -> DriverOperationLease<'_> {
    DriverOperationLease::new(operation.id, operation.attempt, &operation.leased_by)
}

fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str, IntegrationError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(IntegrationError::ContractDrift)
}

fn receipt<'a>(
    evidence: &'a Value,
    target_key: &'a str,
) -> Result<DriverReceipt<'a>, IntegrationError> {
    DriverReceipt::parse(evidence, target_key).map_err(|_| IntegrationError::ContractDrift)
}

fn manifest_matches_activation(manifest: &Value, evidence: &Value) -> bool {
    let Some(runtimes) = manifest
        .pointer("/odoo_runtime/platforms")
        .and_then(Value::as_array)
    else {
        return false;
    };
    let Some(extensions) = manifest
        .pointer("/extension_bundle/platforms")
        .and_then(Value::as_array)
    else {
        return false;
    };
    let Some(pairs) = manifest
        .get("pair_qualifications")
        .and_then(Value::as_array)
    else {
        return false;
    };
    [
        ("release_id", manifest.get("release_id")),
        (
            "odoo_subject_digest",
            manifest.pointer("/odoo_runtime/subject_digest"),
        ),
        (
            "extension_subject_digest",
            manifest.pointer("/extension_bundle/subject_digest"),
        ),
        (
            "bridge_contract_digest",
            manifest.get("bridge_contract_digest"),
        ),
        ("installed_addon_versions", manifest.get("addons")),
    ]
    .into_iter()
    .all(|(key, expected)| evidence.get(key) == expected)
        && runtimes.iter().any(|runtime| {
            let Some(extension) = extensions
                .iter()
                .find(|candidate| candidate.get("platform") == runtime.get("platform"))
            else {
                return false;
            };
            let Some(pair) = pairs
                .iter()
                .find(|candidate| candidate.get("platform") == runtime.get("platform"))
            else {
                return false;
            };
            evidence.get("odoo_manifest_digest") == runtime.get("manifest_digest")
                && evidence.get("odoo_config_digest") == runtime.get("config_digest")
                && evidence.get("extension_manifest_digest") == extension.get("manifest_digest")
                && evidence.get("extension_config_digest") == extension.get("config_digest")
                && evidence.get("payload_digest") == extension.get("payload_digest")
                && evidence.get("pair_qualification_digest") == pair.get("qualification_digest")
                && pair.get("odoo_manifest_digest") == runtime.get("manifest_digest")
                && pair.get("extension_manifest_digest") == extension.get("manifest_digest")
                && pair.get("payload_digest") == extension.get("payload_digest")
        })
}

fn fleet_evidence_is_complete(evidence: &Value, release_id: &str) -> bool {
    evidence.get("release_id").and_then(Value::as_str) == Some(release_id)
        && evidence
            .get("target_slot")
            .and_then(Value::as_str)
            .is_some_and(|slot| matches!(slot, "blue" | "green"))
        && evidence.get("runtime_key").and_then(Value::as_str) == Some("shared-odoo")
        && evidence
            .get("prepared_tenants")
            .and_then(Value::as_array)
            .is_some_and(|tenants| !tenants.is_empty())
        && evidence
            .get("old_runtime_database_access_revoked")
            .and_then(Value::as_bool)
            == Some(true)
        && evidence
            .get("tenant_recovery_verified")
            .and_then(Value::as_bool)
            == Some(true)
        && evidence
            .get("candidate_smoke_verified")
            .and_then(Value::as_bool)
            == Some(true)
}

/// Executes one release-adoption operation.
///
/// # Errors
///
/// Returns a typed execution error for invalid contracts, lost leases,
/// persistence failure, or uncertain post-effect outcomes.
pub async fn adopt(
    store: &Store,
    operation: &LeasedOperation,
    deployment_driver: &DeploymentDriverConfig,
    provenance: &crate::config::ReleaseProvenanceInputs,
    decorate: RequestDecorator,
) -> Result<(), OperationExecutionError> {
    adopt_with_verifier(
        store,
        operation,
        deployment_driver,
        &ProcessReleaseVerifier(provenance),
        decorate,
    )
    .await
}

async fn adopt_with_verifier(
    store: &Store,
    operation: &LeasedOperation,
    deployment_driver: &DeploymentDriverConfig,
    verifier: &dyn ReleaseVerifier,
    decorate: RequestDecorator,
) -> Result<(), OperationExecutionError> {
    let release_id = string(&operation.payload, "release_id")?;
    match operation.payload.get("phase").and_then(Value::as_str) {
        Some("preflight") => {
            preflight(
                store,
                operation,
                release_id,
                deployment_driver,
                verifier,
                decorate,
            )
            .await
        }
        Some("adopt") => {
            activate(
                store,
                operation,
                release_id,
                deployment_driver,
                verifier,
                decorate,
            )
            .await
        }
        _ => Err(IntegrationError::ContractDrift.into()),
    }
}

async fn preflight(
    store: &Store,
    operation: &LeasedOperation,
    release_id: &str,
    deployment_driver: &DeploymentDriverConfig,
    verifier: &dyn ReleaseVerifier,
    decorate: RequestDecorator,
) -> Result<(), OperationExecutionError> {
    let snapshot = worker_release::preflight_snapshot(store, release_id)
        .await
        .map_err(map_persistence)?;
    let validated = validate_pre_registry(&snapshot, verifier)?;
    let active_registry = worker_release::active_registry_version(store)
        .await
        .map_err(map_persistence)?;
    let (_manifest, upgradeable) =
        verify_post_registry(validated, active_registry, release_id, verifier).await?;
    let targets = worker_release::preflight_targets(store)
        .await
        .map_err(map_persistence)?;
    if targets
        .active_sources
        .iter()
        .any(|source| !upgradeable.iter().any(|candidate| candidate == source))
    {
        return Err(IntegrationError::Rejected.into());
    }
    worker_release::save_preflight_checkpoint(
        store,
        operation,
        release_id,
        &snapshot.manifest_digest,
        &targets.tenants,
    )
    .await
    .map_err(map_persistence)?;
    if targets.tenants.is_empty() {
        let target = format!("initial/{release_id}");
        let response = release_driver_request_with_key(
            lease(operation),
            &format!("release-initial:{release_id}"),
            &json!({"phase":"prepare-initial","release_id":release_id,"manifest_digest":snapshot.manifest_digest}),
            deployment_driver,
            decorate,
        )
        .await?;
        let evidence = response
            .get("evidence")
            .filter(|value| value.is_object())
            .ok_or(IntegrationError::UnknownOutcome)?;
        if evidence.get("release_id").and_then(Value::as_str) != Some(release_id)
            || evidence.get("manifest_digest").and_then(Value::as_str)
                != Some(snapshot.manifest_digest.as_str())
            || evidence.get("provenance_verified").and_then(Value::as_bool) != Some(true)
            || evidence
                .get("runtime_inspection_verified")
                .and_then(Value::as_bool)
                != Some(true)
        {
            return Err(IntegrationError::UnknownOutcome.into());
        }
        let receipt = receipt(evidence, &target)
            .map_err(|_| OperationExecutionError::from(IntegrationError::UnknownOutcome))?;
        if !worker_release::initial_receipt_exists(store, operation, release_id, &receipt)
            .await
            .map_err(map_post_effect)?
        {
            return Err(IntegrationError::UnknownOutcome.into());
        }
    }
    let result =
        worker_release::finish_preflight(store, operation, release_id, &snapshot.status).await;
    if targets.tenants.is_empty() {
        result.map_err(map_post_effect)
    } else {
        result.map_err(map_persistence)
    }
}

#[derive(Debug)]
struct ValidatedPreflight {
    manifest: Value,
    registry: u32,
}

fn validate_pre_registry(
    snapshot: &worker_release::PreflightSnapshot,
    verifier: &dyn ReleaseVerifier,
) -> Result<ValidatedPreflight, OperationExecutionError> {
    let manifest = verifier.validate(&snapshot.manifest)?;
    let computed = format!(
        "sha256:{:x}",
        Sha256::digest(serde_jcs::to_vec(&manifest).map_err(|_| IntegrationError::ContractDrift)?)
    );
    if computed != snapshot.manifest_digest {
        return Err(IntegrationError::ContractDrift.into());
    }
    let registry = manifest
        .get("capability_registry_version")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or(IntegrationError::ContractDrift)?;
    Ok(ValidatedPreflight { manifest, registry })
}

async fn verify_post_registry(
    validated: ValidatedPreflight,
    active_registry: i32,
    release_id: &str,
    verifier: &dyn ReleaseVerifier,
) -> Result<(Value, Vec<String>), OperationExecutionError> {
    let ValidatedPreflight { manifest, registry } = validated;
    if u32::try_from(active_registry).ok() != Some(registry) {
        return Err(IntegrationError::Rejected.into());
    }
    if manifest.get("release_id").and_then(Value::as_str) != Some(release_id) {
        return Err(IntegrationError::ContractDrift.into());
    }
    let upgradeable = manifest
        .get("upgradeable_from")
        .and_then(Value::as_array)
        .filter(|values| values.iter().all(Value::is_string))
        .ok_or(IntegrationError::ContractDrift)?
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    verifier.verify_provenance(&manifest).await?;
    Ok((manifest, upgradeable))
}

async fn activate(
    store: &Store,
    operation: &LeasedOperation,
    release_id: &str,
    deployment_driver: &DeploymentDriverConfig,
    verifier: &dyn ReleaseVerifier,
    decorate: RequestDecorator,
) -> Result<(), OperationExecutionError> {
    let run = worker_release::fleet_run(store, operation.id, release_id)
        .await
        .map_err(map_persistence)?;
    if run.state == "active" {
        return Ok(());
    }
    if !matches!(run.state.as_str(), "preparing" | "activating") {
        return Err(IntegrationError::Rejected.into());
    }
    let manifest = worker_release::release_manifest(store, release_id)
        .await
        .map_err(map_persistence)?;
    let manifest = verifier.validate(&manifest)?;
    let response = release_driver_request_with_key(
        lease(operation),
        &format!("release-fleet:{}", run.id),
        &json!({"phase":"adopt-fleet","fleet_run_id":run.id,"release_id":release_id}),
        deployment_driver,
        decorate,
    )
    .await?;
    let evidence = response
        .get("evidence")
        .filter(|value| value.is_object())
        .ok_or(IntegrationError::UnknownOutcome)?;
    if !fleet_evidence_is_complete(evidence, release_id) {
        return Err(IntegrationError::UnknownOutcome.into());
    }
    if !manifest_matches_activation(&manifest, evidence) {
        return Err(IntegrationError::UnknownOutcome.into());
    }
    let target = format!("fleet/{}", run.id);
    let receipt = receipt(evidence, &target)
        .map_err(|_| OperationExecutionError::from(IntegrationError::UnknownOutcome))?;
    worker_release::activate_fleet(store, operation, release_id, run.id, &manifest, &receipt)
        .await
        .map_err(map_post_effect)
}

async fn verify_release_provenance(
    manifest: &ApplicationReleaseManifest,
    provenance: &crate::config::ReleaseProvenanceInputs,
) -> Result<(), IntegrationError> {
    run_cosign(
        &provenance.cosign_executable,
        &[
            "verify",
            "--certificate-oidc-issuer",
            &provenance.oidc_issuer,
            "--certificate-identity",
            &provenance.identity,
            "--certificate-github-workflow-repository",
            &provenance.repository,
            "--output=json",
            &manifest.extension_bundle.oci_ref,
        ],
    )
    .await?;
    let mut evidence = vec![&manifest.admission_signature];
    for runtime in &manifest.odoo_runtime.platforms {
        evidence.push(&runtime.evidence.sbom);
        evidence.push(&runtime.evidence.vulnerability_report);
    }
    for extension in &manifest.extension_bundle.platforms {
        evidence.push(&extension.signature);
        evidence.push(&extension.sbom);
        evidence.push(&extension.vulnerability_report);
    }
    let mut admission_bundle = None;
    for item in evidence {
        let bytes = fetch_evidence(&provenance.oras_executable, item).await?;
        if std::ptr::eq(item, &manifest.admission_signature) {
            admission_bundle = Some(bytes);
        }
    }
    let root = temporary_verification_root("admission")?;
    let payload = root.join("application-release.json");
    let bundle = root.join("admission.bundle");
    std::fs::write(
        &payload,
        manifest
            .admission_payload()
            .map_err(|_| IntegrationError::ContractDrift)?,
    )
    .map_err(|_| IntegrationError::Unavailable)?;
    std::fs::write(
        &bundle,
        admission_bundle.ok_or(IntegrationError::ContractDrift)?,
    )
    .map_err(|_| IntegrationError::Unavailable)?;
    let verification = run_cosign(
        &provenance.cosign_executable,
        &[
            "verify-blob",
            "--bundle",
            path_text(&bundle)?,
            "--certificate-oidc-issuer",
            &provenance.oidc_issuer,
            "--certificate-identity",
            &provenance.identity,
            "--certificate-github-workflow-repository",
            &provenance.repository,
            path_text(&payload)?,
        ],
    )
    .await;
    let cleanup = std::fs::remove_dir_all(&root);
    verification?;
    cleanup.map_err(|_| IntegrationError::Unavailable)
}

fn path_text(path: &Path) -> Result<&str, IntegrationError> {
    path.to_str().ok_or(IntegrationError::ContractDrift)
}

fn temporary_verification_root(kind: &str) -> Result<PathBuf, IntegrationError> {
    let root = std::env::temp_dir().join(format!("mb-release-{kind}-{}", Uuid::new_v4()));
    std::fs::create_dir(&root).map_err(|_| IntegrationError::Unavailable)?;
    Ok(root)
}

async fn fetch_evidence(
    oras: &str,
    evidence: &control_domain::release::EvidenceObject,
) -> Result<Vec<u8>, IntegrationError> {
    const MAX_EVIDENCE_BYTES: u64 = 128 * 1024 * 1024;
    let root = temporary_verification_root("evidence")?;
    let output = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::process::Command::new(oras)
            .args(["pull", "--output", path_text(&root)?, &evidence.reference])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| IntegrationError::Unavailable)?
    .map_err(|_| IntegrationError::Unavailable)?;
    if !output.status.success() {
        let _ = std::fs::remove_dir_all(&root);
        return Err(IntegrationError::Rejected);
    }
    let files = bounded_regular_files(&root, MAX_EVIDENCE_BYTES)?;
    if files.len() != 1 {
        let _ = std::fs::remove_dir_all(&root);
        return Err(IntegrationError::ContractDrift);
    }
    let bytes = std::fs::read(&files[0]).map_err(|_| IntegrationError::Unavailable)?;
    let observed = format!("sha256:{:x}", Sha256::digest(&bytes));
    let cleanup = std::fs::remove_dir_all(&root);
    if observed != evidence.sha256_digest {
        return Err(IntegrationError::Rejected);
    }
    cleanup.map_err(|_| IntegrationError::Unavailable)?;
    Ok(bytes)
}

fn bounded_regular_files(root: &Path, maximum: u64) -> Result<Vec<PathBuf>, IntegrationError> {
    let mut pending = vec![root.to_owned()];
    let mut files = Vec::new();
    let mut total = 0_u64;
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory).map_err(|_| IntegrationError::Unavailable)? {
            let entry = entry.map_err(|_| IntegrationError::Unavailable)?;
            let metadata = entry
                .path()
                .symlink_metadata()
                .map_err(|_| IntegrationError::Unavailable)?;
            if metadata.file_type().is_symlink() {
                return Err(IntegrationError::ContractDrift);
            }
            if metadata.is_dir() {
                pending.push(entry.path());
            } else if metadata.is_file() {
                total = total
                    .checked_add(metadata.len())
                    .ok_or(IntegrationError::ContractDrift)?;
                if total > maximum {
                    return Err(IntegrationError::ContractDrift);
                }
                files.push(entry.path());
            } else {
                return Err(IntegrationError::ContractDrift);
            }
        }
    }
    Ok(files)
}

async fn run_cosign(executable: &str, arguments: &[&str]) -> Result<Vec<u8>, IntegrationError> {
    let output = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::process::Command::new(executable)
            .args(arguments)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| IntegrationError::Unavailable)?
    .map_err(|_| IntegrationError::Unavailable)?;
    if !output.status.success() {
        return Err(IntegrationError::Rejected);
    }
    Ok(output.stdout)
}

/// Records terminal failure without regressing an activated release.
#[tracing::instrument(
    name = "release.record_terminal_failure",
    skip_all,
    fields(scope.kind = "fleet")
)]
pub async fn failed(
    store: &Store,
    operation: &LeasedOperation,
) -> Result<(), OperationExecutionError> {
    let result = async {
        let release_id = string(&operation.payload, "release_id")?;
        worker_release::record_terminal_failure(store, operation, release_id)
            .await
            .map_err(map_persistence)
    }
    .await;
    if result.is_err() {
        tracing::error!(
            operation=%operation.id,
            error_class="internal",
            "failed to record terminal release failure"
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use uuid::Uuid;

    struct RecordingVerifier {
        provenance_calls: AtomicUsize,
    }

    #[async_trait]
    impl ReleaseVerifier for RecordingVerifier {
        fn validate(&self, manifest: &Value) -> Result<Value, IntegrationError> {
            Ok(manifest.clone())
        }

        async fn verify_provenance(&self, _: &Value) -> Result<(), IntegrationError> {
            self.provenance_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn immutable_snapshot(manifest: Value) -> worker_release::PreflightSnapshot {
        let manifest_digest = format!(
            "sha256:{:x}",
            Sha256::digest(serde_jcs::to_vec(&manifest).expect("canonical manifest"))
        );
        worker_release::PreflightSnapshot {
            manifest,
            manifest_digest,
            status: "preflighting".into(),
        }
    }

    #[test]
    fn receipt_requires_non_nil_identity_and_positive_fence() {
        let evidence = json!({"driver_operation_id":Uuid::nil(),"driver_fence_token":0});
        assert_eq!(
            receipt(&evidence, "fleet/run").map(|value| value.fence_token()),
            Err(IntegrationError::ContractDrift)
        );
    }

    #[test]
    fn process_verifier_rejects_malformed_and_platformless_manifests_before_effects() {
        let provenance = crate::config::ReleaseProvenanceInputs {
            cosign_executable: "must-not-run".into(),
            oidc_issuer: "https://issuer.example".into(),
            identity: "release@example.test".into(),
            repository: "example/repository".into(),
            oras_executable: "must-not-run".into(),
        };
        let verifier = ProcessReleaseVerifier(&provenance);
        assert!(matches!(
            verifier.validate(&json!({})),
            Err(IntegrationError::ContractDrift)
        ));
        assert!(matches!(
            verifier.validate(&json!({
                "release_id":"release",
                "odoo_runtime":{"platforms":[]},
                "extension_bundle":{"platforms":[]}
            })),
            Err(IntegrationError::ContractDrift)
        ));
    }

    #[test]
    fn production_evidence_scan_requires_bounded_regular_files() {
        let root = temporary_verification_root("scan-test").expect("temporary root");
        let nested = root.join("nested");
        fs::create_dir(&nested).expect("nested directory");
        fs::write(nested.join("evidence.json"), b"evidence").expect("evidence file");
        assert_eq!(
            bounded_regular_files(&root, 8)
                .expect("one bounded file")
                .len(),
            1
        );
        assert!(matches!(
            bounded_regular_files(&root, 7),
            Err(IntegrationError::ContractDrift)
        ));
        fs::write(root.join("second.json"), b"x").expect("second file");
        assert_eq!(
            bounded_regular_files(&root, 9)
                .expect("two bounded files")
                .len(),
            2
        );
        fs::remove_dir_all(root).expect("temporary cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn production_evidence_scan_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let root = temporary_verification_root("symlink-test").expect("temporary root");
        let target = root.join("target");
        fs::write(&target, b"evidence").expect("target file");
        symlink(&target, root.join("link")).expect("symlink");
        assert!(matches!(
            bounded_regular_files(&root, 16),
            Err(IntegrationError::ContractDrift)
        ));
        fs::remove_dir_all(root).expect("temporary cleanup");
    }

    #[test]
    fn activation_manifest_binding_rejects_tampering() {
        let manifest = json!({
            "release_id":"release", "odoo_runtime":{"subject_digest":"o","platforms":[{"manifest_digest":"om","config_digest":"oc"}]},
            "extension_bundle":{"subject_digest":"e","platforms":[{"manifest_digest":"em","config_digest":"ec","payload_digest":"p"}]},
            "pair_qualifications":[{"odoo_manifest_digest":"om","extension_manifest_digest":"em","payload_digest":"p","qualification_digest":"q"}],
            "bridge_contract_digest":"b", "addons":{"a":"1"}
        });
        let mut evidence = json!({"release_id":"release","odoo_subject_digest":"o","extension_subject_digest":"e","odoo_manifest_digest":"om","odoo_config_digest":"oc","extension_manifest_digest":"em","extension_config_digest":"ec","payload_digest":"p","pair_qualification_digest":"q","bridge_contract_digest":"b","installed_addon_versions":{"a":"1"}});
        assert!(manifest_matches_activation(&manifest, &evidence));
        evidence["payload_digest"] = json!("tampered");
        assert!(!manifest_matches_activation(&manifest, &evidence));
    }

    #[tokio::test]
    async fn local_manifest_checks_all_precede_provenance_effects() {
        let verifier = RecordingVerifier {
            provenance_calls: AtomicUsize::new(0),
        };
        let invalid = immutable_snapshot(json!({
            "release_id":"different",
            "capability_registry_version":7,
            "upgradeable_from":[]
        }));
        let validated = validate_pre_registry(&invalid, &verifier)
            .expect("local manifest and canonical digest are valid");
        assert_eq!(
            verify_post_registry(validated, 7, "release", &verifier)
                .await
                .expect_err("release identity must be exact")
                .integration(),
            Some(IntegrationError::ContractDrift)
        );
        assert_eq!(verifier.provenance_calls.load(Ordering::SeqCst), 0);

        let valid = immutable_snapshot(json!({
            "release_id":"release",
            "capability_registry_version":7,
            "upgradeable_from":[]
        }));
        let validated = validate_pre_registry(&valid, &verifier)
            .expect("valid local manifest and canonical digest");
        verify_post_registry(validated, 7, "release", &verifier)
            .await
            .expect("valid immutable preflight");
        assert_eq!(verifier.provenance_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn immutable_preflight_multi_faults_preserve_failure_precedence() {
        let verifier = RecordingVerifier {
            provenance_calls: AtomicUsize::new(0),
        };

        let mut digest_first = immutable_snapshot(json!({
            "release_id":"wrong",
            "capability_registry_version":8,
            "upgradeable_from":null
        }));
        digest_first.manifest_digest = format!("sha256:{}", "0".repeat(64));
        assert_eq!(
            validate_pre_registry(&digest_first, &verifier)
                .expect_err("digest mismatch precedes registry and identity faults")
                .integration(),
            Some(IntegrationError::ContractDrift)
        );

        let registry_first = immutable_snapshot(json!({
            "release_id":"wrong",
            "capability_registry_version":8,
            "upgradeable_from":null
        }));
        let validated = validate_pre_registry(&registry_first, &verifier)
            .expect("local manifest and digest are valid");
        assert_eq!(
            verify_post_registry(validated, 7, "release", &verifier)
                .await
                .expect_err("registry mismatch precedes identity and upgradeability faults")
                .integration(),
            Some(IntegrationError::Rejected)
        );

        let identity_first = immutable_snapshot(json!({
            "release_id":"wrong",
            "capability_registry_version":7,
            "upgradeable_from":null
        }));
        let validated = validate_pre_registry(&identity_first, &verifier)
            .expect("local manifest and digest are valid");
        assert_eq!(
            verify_post_registry(validated, 7, "release", &verifier)
                .await
                .expect_err("identity mismatch precedes upgradeability fault")
                .integration(),
            Some(IntegrationError::ContractDrift)
        );
        assert_eq!(verifier.provenance_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn every_post_effect_persistence_failure_has_a_non_retrying_disposition() {
        for error in [
            ReleasePersistenceError::NotFound,
            ReleasePersistenceError::Rejected,
            ReleasePersistenceError::ContractDrift,
            ReleasePersistenceError::CheckpointConflict,
            ReleasePersistenceError::UnknownOutcome,
            ReleasePersistenceError::Persistence(
                control_persistence::PersistenceError::Unavailable,
            ),
        ] {
            assert!(matches!(
                map_post_effect(error),
                OperationExecutionError::Integration(IntegrationError::UnknownOutcome)
            ));
        }
        assert!(matches!(
            map_post_effect(ReleasePersistenceError::LeaseLost),
            OperationExecutionError::LeaseLost
        ));
    }
}
