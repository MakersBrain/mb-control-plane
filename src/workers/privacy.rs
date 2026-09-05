//! Root composition adapters for worker-owned privacy orchestration.

use std::sync::Arc;
use std::time::Duration;

use control_worker::privacy::PrivacyArtifacts;
use control_worker::privacy_client::PrivacyProcessorClient;
use uuid::Uuid;

use crate::domain::IntegrationError;
use crate::outbound_http::TraceRequestBuilderExt as _;
use crate::persistence::{LeasedOperation, Store, TenantStore};
use crate::privacy_crypto;
use crate::worker_config::PrivacyDriverConfig;

struct RootPrivacyArtifacts;

impl PrivacyArtifacts for RootPrivacyArtifacts {
    fn maximum_export_bytes(&self) -> usize {
        privacy_crypto::MAX_EXPORT_BYTES
    }

    fn export_key_id(&self) -> Result<String, IntegrationError> {
        privacy_crypto::export_key_id()
    }

    fn encrypt_export(
        &self,
        export_id: Uuid,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), IntegrationError> {
        privacy_crypto::encrypt_export(export_id, plaintext)
    }

    fn store_export(&self, export_id: Uuid, ciphertext: &[u8]) -> Result<String, IntegrationError> {
        privacy_crypto::store_export_artifact(export_id, ciphertext)
    }

    fn delete_export(
        &self,
        artifact: &control_persistence::worker_privacy::ExportArtifact,
    ) -> Result<(), IntegrationError> {
        privacy_crypto::delete_export_artifact(artifact.id, &artifact.storage_ref)
    }

    fn lookup_key_id(&self) -> Result<String, IntegrationError> {
        privacy_crypto::lookup_key_id()
    }

    fn encrypt_lookup(
        &self,
        tombstone_id: Uuid,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), IntegrationError> {
        privacy_crypto::encrypt(tombstone_id, plaintext)
    }
}

pub(crate) async fn cleanup_export_artifacts(
    store: &Store,
    lease_owner: &str,
) -> Result<u64, IntegrationError> {
    control_worker::privacy::cleanup_export_artifacts(store, lease_owner, &RootPrivacyArtifacts)
        .await
}

pub(crate) async fn retention(
    store: &Store,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    control_worker::privacy::retention(store, operation).await
}

pub(crate) async fn data_subject_request(
    store: &Store,
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
    driver: &PrivacyDriverConfig,
) -> Result<(), IntegrationError> {
    let client = PrivacyProcessorClient::from_sensitive_parts(
        driver.client().clone(),
        driver.url().clone(),
        driver.authorization().clone(),
        Duration::from_secs(300),
        Arc::new(|request| request.with_current_trace_context()),
    )
    .map_err(|_| IntegrationError::ContractDrift)?;
    control_worker::privacy::data_subject_request(
        store,
        tenant_store,
        operation,
        &client,
        &RootPrivacyArtifacts,
    )
    .await
}
