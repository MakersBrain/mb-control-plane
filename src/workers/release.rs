use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use async_trait::async_trait;
use control_worker::release::ReleaseVerifier;
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::domain::IntegrationError;
use crate::persistence::{LeasedOperation, Store};
use crate::worker_config::DeploymentDriverConfig;

use super::OperationExecutionError;

pub(crate) fn validate_configuration() -> anyhow::Result<()> {
    for name in [
        "CONTROL_RELEASE_COSIGN_EXECUTABLE",
        "CONTROL_RELEASE_COSIGN_OIDC_ISSUER",
        "CONTROL_RELEASE_COSIGN_IDENTITY",
        "CONTROL_RELEASE_COSIGN_REPOSITORY",
        "CONTROL_RELEASE_ORAS_EXECUTABLE",
        "CONTROL_DEPLOYMENT_DRIVER_URL",
    ] {
        crate::runtime_secret::configuration(name)
            .map_err(anyhow::Error::msg)?
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("{name} is required for release adoption"))?;
    }
    crate::runtime_secret::required("CONTROL_DEPLOYMENT_DRIVER_TOKEN")
        .map_err(anyhow::Error::msg)?;
    Ok(())
}

struct ProcessReleaseVerifier;

#[async_trait]
impl ReleaseVerifier for ProcessReleaseVerifier {
    fn validate(&self, value: &Value) -> Result<Value, IntegrationError> {
        let manifest: crate::release::ApplicationReleaseManifest =
            serde_json::from_value(value.clone()).map_err(|_| IntegrationError::ContractDrift)?;
        manifest
            .validate()
            .map_err(|_| IntegrationError::ContractDrift)?;
        serde_json::to_value(manifest).map_err(|_| IntegrationError::ContractDrift)
    }

    async fn verify_provenance(&self, value: &Value) -> Result<(), IntegrationError> {
        let manifest: crate::release::ApplicationReleaseManifest =
            serde_json::from_value(value.clone()).map_err(|_| IntegrationError::ContractDrift)?;
        verify_release_provenance(&manifest).await
    }
}

pub(crate) async fn adopt(
    store: &Store,
    operation: &LeasedOperation,
    deployment_driver: &DeploymentDriverConfig,
) -> Result<(), OperationExecutionError> {
    control_worker::release::adopt(
        store,
        operation,
        deployment_driver,
        &ProcessReleaseVerifier,
        crate::integrations::deployment_driver::traced,
    )
    .await
}

#[tracing::instrument(
    name = "release.record_terminal_failure",
    skip_all,
    fields(scope.kind = "fleet")
)]
pub(crate) async fn failed(
    store: &Store,
    operation: &LeasedOperation,
) -> Result<(), OperationExecutionError> {
    let result = control_worker::release::failed(store, operation).await;
    if let Err(error) = &result {
        tracing::error!(
            operation=%operation.id,
            error_class=crate::error_reporting::safe_error_class(error),
            "failed to record terminal release failure"
        );
    }
    result
}

async fn verify_release_provenance(
    manifest: &crate::release::ApplicationReleaseManifest,
) -> Result<(), IntegrationError> {
    let executable = required_release_setting("CONTROL_RELEASE_COSIGN_EXECUTABLE")?;
    let issuer = required_release_setting("CONTROL_RELEASE_COSIGN_OIDC_ISSUER")?;
    let identity = required_release_setting("CONTROL_RELEASE_COSIGN_IDENTITY")?;
    let repository = required_release_setting("CONTROL_RELEASE_COSIGN_REPOSITORY")?;
    let oras = required_release_setting("CONTROL_RELEASE_ORAS_EXECUTABLE")?;
    run_cosign(
        &executable,
        &[
            "verify",
            "--certificate-oidc-issuer",
            &issuer,
            "--certificate-identity",
            &identity,
            "--certificate-github-workflow-repository",
            &repository,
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
        let bytes = fetch_evidence(&oras, item).await?;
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
        &executable,
        &[
            "verify-blob",
            "--bundle",
            path_text(&bundle)?,
            "--certificate-oidc-issuer",
            &issuer,
            "--certificate-identity",
            &identity,
            "--certificate-github-workflow-repository",
            &repository,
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
    evidence: &crate::release::EvidenceObject,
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

fn required_release_setting(name: &'static str) -> Result<String, IntegrationError> {
    crate::runtime_secret::required_configuration(name).map_err(|_| IntegrationError::ContractDrift)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_verifier_rejects_malformed_and_platformless_manifests_before_effects() {
        assert!(matches!(
            ProcessReleaseVerifier.validate(&serde_json::json!({})),
            Err(IntegrationError::ContractDrift)
        ));
        assert!(matches!(
            ProcessReleaseVerifier.validate(&serde_json::json!({
                "release_id":"release",
                "odoo_runtime":{"platforms":[]},
                "extension_bundle":{"platforms":[]}
            })),
            Err(IntegrationError::ContractDrift)
        ));
    }
}
