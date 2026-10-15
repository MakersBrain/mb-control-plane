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
use tokio::io::AsyncReadExt as _;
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
    if targets.readiness_inputs["registry"]["version"].as_i64() != Some(i64::from(active_registry))
    {
        return Err(IntegrationError::Rejected.into());
    }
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
        &targets,
    )
    .await
    .map_err(map_persistence)?;
    let reuse_initial_preparation = targets.tenants.is_empty()
        && worker_release::prepared_initial_receipt_exists(
            store,
            release_id,
            &snapshot.manifest_digest,
        )
        .await
        .map_err(map_persistence)?;
    if targets.tenants.is_empty() && !reuse_initial_preparation {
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
    if run.state == "failed" {
        if !worker_release::preupgrade_abort_eligible(store, operation.id)
            .await
            .map_err(map_persistence)?
        {
            return Err(IntegrationError::Rejected.into());
        }
        // Recovery may restore the previous release, but cannot turn this
        // failed deployment into successful activation evidence.
        release_driver_request_with_key(
            lease(operation),
            &format!("release-fleet:{}", run.id),
            &json!({"phase":"adopt-fleet","fleet_run_id":run.id,"release_id":release_id}),
            deployment_driver,
            decorate,
        )
        .await?;
        return Err(IntegrationError::Rejected.into());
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
    let local = local_release_trust(&manifest.extension_bundle.oci_ref, provenance)?;
    let mut image_arguments = vec!["verify", "--output=json"];
    if let Some(trust) = local {
        image_arguments.extend([
            "--key",
            &trust.public_key,
            "--insecure-ignore-tlog",
            "--allow-http-registry",
        ]);
    } else {
        image_arguments.extend([
            "--certificate-oidc-issuer",
            &provenance.oidc_issuer,
            "--certificate-identity",
            &provenance.identity,
            "--certificate-github-workflow-repository",
            &provenance.repository,
        ]);
    }
    image_arguments.push(&manifest.extension_bundle.oci_ref);
    run_cosign(&provenance.cosign_executable, &image_arguments).await?;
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
        if let Some(trust) = local
            && !item.reference.starts_with(&trust.repository_prefix)
        {
            return Err(IntegrationError::Rejected);
        }
        let bytes = fetch_evidence(&provenance.oras_executable, item, local.is_some()).await?;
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
    let mut arguments = vec!["verify-blob", "--bundle", path_text(&bundle)?];
    if let Some(trust) = local {
        arguments.extend(["--key", &trust.public_key, "--insecure-ignore-tlog"]);
    } else {
        arguments.extend([
            "--certificate-oidc-issuer",
            &provenance.oidc_issuer,
            "--certificate-identity",
            &provenance.identity,
            "--certificate-github-workflow-repository",
            &provenance.repository,
        ]);
    }
    arguments.push(path_text(&payload)?);
    let verification = run_cosign(&provenance.cosign_executable, &arguments).await;
    let cleanup = std::fs::remove_dir_all(&root);
    verification?;
    cleanup.map_err(|_| IntegrationError::Unavailable)?;
    // Admission binds the expected tuple. Independently resolve its immutable
    // OCI chain before the driver accepts classic Docker image stores, whose
    // inspect response does not expose a selected manifest Descriptor.
    for platform in &manifest.odoo_runtime.platforms {
        verify_oci_image_chain(
            &provenance.oras_executable,
            ImageChain {
                reference: &manifest.odoo_runtime.deployment_ref,
                kind: manifest.odoo_runtime.subject_kind,
                platform: &platform.platform,
                manifest_digest: &platform.manifest_digest,
                config_digest: &platform.config_digest,
            },
            local_release_trust(&manifest.odoo_runtime.deployment_ref, provenance)?.is_some(),
        )
        .await?;
    }
    for platform in &manifest.extension_bundle.platforms {
        verify_oci_image_chain(
            &provenance.oras_executable,
            ImageChain {
                reference: &manifest.extension_bundle.oci_ref,
                kind: manifest.extension_bundle.subject_kind,
                platform: &platform.platform,
                manifest_digest: &platform.manifest_digest,
                config_digest: &platform.config_digest,
            },
            local.is_some(),
        )
        .await?;
    }
    Ok(())
}

const MAX_OCI_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

struct ImageChain<'a> {
    reference: &'a str,
    kind: control_domain::release::SubjectKind,
    platform: &'a control_domain::release::Platform,
    manifest_digest: &'a str,
    config_digest: &'a str,
}

async fn verify_oci_image_chain(
    oras: &str,
    chain: ImageChain<'_>,
    plain_http: bool,
) -> Result<(), IntegrationError> {
    let subject = fetch_oci_manifest(oras, chain.reference, plain_http).await?;
    let (repository, subject_digest) = chain
        .reference
        .rsplit_once('@')
        .ok_or(IntegrationError::ContractDrift)?;
    validate_oci_subject(&subject, subject_digest, &chain)?;
    if subject_digest == chain.manifest_digest {
        validate_oci_selected_manifest(&subject, &chain)
    } else {
        let selected_ref = format!("{repository}@{}", chain.manifest_digest);
        let selected = fetch_oci_manifest(oras, &selected_ref, plain_http).await?;
        validate_oci_selected_manifest(&selected, &chain)
    }
}

async fn fetch_oci_manifest(
    oras: &str,
    reference: &str,
    plain_http: bool,
) -> Result<Vec<u8>, IntegrationError> {
    let mut command = tokio::process::Command::new(oras);
    command.args(["manifest", "fetch"]);
    if plain_http {
        command.arg("--plain-http");
    }
    let mut child = command
        .arg(reference)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| IntegrationError::Unavailable)?;
    let stdout = child.stdout.take().ok_or(IntegrationError::Unavailable)?;
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut bytes = Vec::new();
        stdout
            .take((MAX_OCI_MANIFEST_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        if bytes.is_empty() || bytes.len() > MAX_OCI_MANIFEST_BYTES {
            return Err(IntegrationError::Rejected);
        }
        if !child
            .wait()
            .await
            .map_err(|_| IntegrationError::Unavailable)?
            .success()
        {
            return Err(IntegrationError::Rejected);
        }
        Ok(bytes)
    })
    .await
    .map_err(|_| IntegrationError::Unavailable)?
}

fn checked_oci_manifest(bytes: &[u8], expected_digest: &str) -> Result<Value, IntegrationError> {
    if bytes.is_empty()
        || bytes.len() > MAX_OCI_MANIFEST_BYTES
        || format!("sha256:{:x}", Sha256::digest(bytes)) != expected_digest
    {
        return Err(IntegrationError::Rejected);
    }
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| IntegrationError::ContractDrift)?;
    if value.get("schemaVersion").and_then(Value::as_u64) != Some(2) {
        return Err(IntegrationError::ContractDrift);
    }
    Ok(value)
}

fn validate_oci_subject(
    bytes: &[u8],
    subject_digest: &str,
    chain: &ImageChain<'_>,
) -> Result<(), IntegrationError> {
    use control_domain::release::SubjectKind;
    let subject = checked_oci_manifest(bytes, subject_digest)?;
    match chain.kind {
        SubjectKind::ImageManifest => {
            if subject_digest != chain.manifest_digest {
                return Err(IntegrationError::Rejected);
            }
            validate_oci_selected_manifest(bytes, chain)
        }
        SubjectKind::ImageIndex => {
            if !matches!(
                subject.get("mediaType").and_then(Value::as_str),
                Some(
                    "application/vnd.oci.image.index.v1+json"
                        | "application/vnd.docker.distribution.manifest.list.v2+json"
                )
            ) {
                return Err(IntegrationError::ContractDrift);
            }
            let entries = subject
                .get("manifests")
                .and_then(Value::as_array)
                .ok_or(IntegrationError::ContractDrift)?;
            let mut matches = entries.iter().filter(|entry| {
                entry.pointer("/platform/os").and_then(Value::as_str)
                    == Some(chain.platform.os.as_str())
                    && entry
                        .pointer("/platform/architecture")
                        .and_then(Value::as_str)
                        == Some(chain.platform.architecture.as_str())
                    && entry.pointer("/platform/variant").and_then(Value::as_str)
                        == chain.platform.variant.as_deref()
            });
            let selected = matches.next().ok_or(IntegrationError::Rejected)?;
            if matches.next().is_some()
                || selected.get("digest").and_then(Value::as_str) != Some(chain.manifest_digest)
            {
                return Err(IntegrationError::Rejected);
            }
            Ok(())
        }
    }
}

fn validate_oci_selected_manifest(
    bytes: &[u8],
    chain: &ImageChain<'_>,
) -> Result<(), IntegrationError> {
    let selected = checked_oci_manifest(bytes, chain.manifest_digest)?;
    if !matches!(
        selected.get("mediaType").and_then(Value::as_str),
        Some(
            "application/vnd.oci.image.manifest.v1+json"
                | "application/vnd.docker.distribution.manifest.v2+json"
        )
    ) || selected.pointer("/config/digest").and_then(Value::as_str) != Some(chain.config_digest)
    {
        return Err(IntegrationError::Rejected);
    }
    Ok(())
}

fn local_release_trust<'a>(
    reference: &str,
    provenance: &'a crate::config::ReleaseProvenanceInputs,
) -> Result<Option<&'a crate::config::LocalReleaseTrust>, IntegrationError> {
    if let Some(trust) = provenance.local.as_ref()
        && reference.starts_with(&trust.repository_prefix)
    {
        return Ok(Some(trust));
    }
    // A loopback artifact can never fall back to production keyless trust.
    if reference.starts_with("127.")
        || reference.starts_with("localhost:")
        || reference.starts_with("[::1]")
    {
        return Err(IntegrationError::Rejected);
    }
    Ok(None)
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
    plain_http: bool,
) -> Result<Vec<u8>, IntegrationError> {
    const MAX_EVIDENCE_BYTES: u64 = 128 * 1024 * 1024;
    let root = temporary_verification_root("evidence")?;
    let mut command = tokio::process::Command::new(oras);
    command.args(["pull", "--output", path_text(&root)?]);
    if plain_http {
        command.arg("--plain-http");
    }
    let output = tokio::time::timeout(
        Duration::from_secs(120),
        command.arg(&evidence.reference).kill_on_drop(true).output(),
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

    fn oci_digest(bytes: &[u8]) -> String {
        format!("sha256:{:x}", Sha256::digest(bytes))
    }

    #[test]
    fn oci_chain_binds_index_platform_manifest_and_configuration() {
        use control_domain::release::{Platform, SubjectKind};
        let config = format!("sha256:{}", "a".repeat(64));
        let selected = serde_json::to_vec(&json!({"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"digest":config},"layers":[]})).unwrap();
        let selected_digest = oci_digest(&selected);
        let index = json!({"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"digest":selected_digest,"platform":{"os":"linux","architecture":"amd64"}}]});
        let bytes = serde_json::to_vec(&index).unwrap();
        let platform = Platform {
            os: "linux".into(),
            architecture: "amd64".into(),
            variant: None,
        };
        let chain = ImageChain {
            reference: "unused",
            kind: SubjectKind::ImageIndex,
            platform: &platform,
            manifest_digest: &selected_digest,
            config_digest: &config,
        };
        validate_oci_subject(&bytes, &oci_digest(&bytes), &chain).unwrap();
        validate_oci_selected_manifest(&selected, &chain).unwrap();
        let mut corrupted = bytes.clone();
        corrupted.push(b' ');
        assert!(validate_oci_subject(&corrupted, &oci_digest(&bytes), &chain).is_err());
        for changed in [
            json!({"digest":format!("sha256:{}","b".repeat(64)),"platform":{"os":"linux","architecture":"amd64"}}),
            json!({"digest":selected_digest,"platform":{"os":"linux","architecture":"arm64"}}),
        ] {
            let mut incorrect = index.clone();
            incorrect["manifests"][0] = changed;
            let bytes = serde_json::to_vec(&incorrect).unwrap();
            assert!(validate_oci_subject(&bytes, &oci_digest(&bytes), &chain).is_err());
        }
        let wrong_config = ImageChain {
            config_digest: "sha256:wrong",
            ..chain
        };
        assert!(validate_oci_selected_manifest(&selected, &wrong_config).is_err());
    }

    #[test]
    fn oci_chain_accepts_single_manifest_subject_and_rejects_ambiguous_platforms() {
        use control_domain::release::{Platform, SubjectKind};
        let config = format!("sha256:{}", "a".repeat(64));
        let selected = serde_json::to_vec(&json!({"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"digest":config},"layers":[]})).unwrap();
        let selected_digest = oci_digest(&selected);
        let platform = Platform {
            os: "linux".into(),
            architecture: "amd64".into(),
            variant: None,
        };
        let chain = ImageChain {
            reference: "unused",
            kind: SubjectKind::ImageManifest,
            platform: &platform,
            manifest_digest: &selected_digest,
            config_digest: &config,
        };
        validate_oci_subject(&selected, &selected_digest, &chain).unwrap();
        let descriptor =
            json!({"digest":selected_digest,"platform":{"os":"linux","architecture":"amd64"}});
        let index = serde_json::to_vec(&json!({"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[descriptor,descriptor]})).unwrap();
        assert!(
            validate_oci_subject(
                &index,
                &oci_digest(&index),
                &ImageChain {
                    kind: SubjectKind::ImageIndex,
                    ..chain
                }
            )
            .is_err()
        );
        assert!(checked_oci_manifest(&vec![b'x'; MAX_OCI_MANIFEST_BYTES + 1], "ignored").is_err());
    }

    #[tokio::test]
    #[ignore = "requires CONTROL_TEST_OCI_RELEASE_MANIFEST and an oras executable"]
    async fn real_oci_release_resolves_exact_subject_child_and_configuration() {
        let path = std::env::var("CONTROL_TEST_OCI_RELEASE_MANIFEST").unwrap();
        let oras = std::env::var("CONTROL_TEST_ORAS").unwrap_or_else(|_| "oras".into());
        let manifest: ApplicationReleaseManifest =
            serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        for platform in &manifest.odoo_runtime.platforms {
            verify_oci_image_chain(
                &oras,
                ImageChain {
                    reference: &manifest.odoo_runtime.deployment_ref,
                    kind: manifest.odoo_runtime.subject_kind,
                    platform: &platform.platform,
                    manifest_digest: &platform.manifest_digest,
                    config_digest: &platform.config_digest,
                },
                false,
            )
            .await
            .unwrap();
        }
        for platform in &manifest.extension_bundle.platforms {
            verify_oci_image_chain(
                &oras,
                ImageChain {
                    reference: &manifest.extension_bundle.oci_ref,
                    kind: manifest.extension_bundle.subject_kind,
                    platform: &platform.platform,
                    manifest_digest: &platform.manifest_digest,
                    config_digest: &platform.config_digest,
                },
                manifest.extension_bundle.oci_ref.starts_with("127.0.0.1:"),
            )
            .await
            .unwrap();
        }
    }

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
            local: None,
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
    fn development_trust_cannot_cross_workspace_or_fall_back_to_keyless() {
        let mut provenance = crate::config::ReleaseProvenanceInputs {
            cosign_executable: "unused".into(),
            oidc_issuer: "https://issuer.example".into(),
            identity: "release@example.test".into(),
            repository: "example/repository".into(),
            oras_executable: "unused".into(),
            local: None,
        };
        let local_ref = "127.0.0.1:5180/mb-dev1/extension@sha256:abc";
        assert!(local_release_trust(local_ref, &provenance).is_err());
        provenance.local = Some(crate::config::LocalReleaseTrust {
            public_key: "/run/secrets/dev.pub".into(),
            repository_prefix: "127.0.0.1:5180/mb-dev1/".into(),
        });
        assert!(
            local_release_trust(local_ref, &provenance)
                .unwrap()
                .is_some()
        );
        assert!(
            local_release_trust("127.0.0.1:5180/mb-dev10/extension@sha256:abc", &provenance)
                .is_err()
        );
        assert!(
            local_release_trust("127.0.0.1:5181/mb-dev1/extension@sha256:abc", &provenance)
                .is_err()
        );
        assert!(
            local_release_trust("ghcr.io/makersbrain/extension@sha256:abc", &provenance)
                .unwrap()
                .is_none()
        );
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
