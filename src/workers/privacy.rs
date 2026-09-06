//! Root composition adapters for worker-owned privacy orchestration.

use std::sync::Arc;
use std::time::Duration;

use control_worker::privacy::PrivacyArtifacts;
use control_worker::privacy_client::PrivacyProcessorClient;
use uuid::Uuid;

use crate::outbound_http::TraceRequestBuilderExt as _;
use crate::privacy_crypto;
use crate::worker_config::PrivacyDriverConfig;
use control_domain::IntegrationError;
use control_persistence::{LeasedOperation, Store, TenantStore};

struct RootPrivacyArtifacts<'a>(&'a privacy_crypto::PrivacyCrypto);

impl PrivacyArtifacts for RootPrivacyArtifacts<'_> {
    fn maximum_export_bytes(&self) -> usize {
        privacy_crypto::MAX_EXPORT_BYTES
    }

    fn export_key_id(&self) -> Result<String, IntegrationError> {
        self.0.export_key_id().map(str::to_owned)
    }

    fn encrypt_export(
        &self,
        export_id: Uuid,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), IntegrationError> {
        self.0.encrypt_export(export_id, plaintext)
    }

    fn store_export(&self, export_id: Uuid, ciphertext: &[u8]) -> Result<String, IntegrationError> {
        self.0.store_export(export_id, ciphertext)
    }

    fn delete_export(
        &self,
        artifact: &control_persistence::worker_privacy::ExportArtifact,
    ) -> Result<(), IntegrationError> {
        self.0.delete_export(artifact.id, &artifact.storage_ref)
    }

    fn lookup_key_id(&self) -> Result<String, IntegrationError> {
        Ok(self.0.lookup_key_id().to_owned())
    }

    fn encrypt_lookup(
        &self,
        tombstone_id: Uuid,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), IntegrationError> {
        self.0.encrypt_lookup(tombstone_id, plaintext)
    }
}

pub(crate) async fn cleanup_export_artifacts(
    store: &Store,
    lease_owner: &str,
    crypto: &privacy_crypto::PrivacyCrypto,
) -> Result<u64, IntegrationError> {
    control_worker::privacy::cleanup_export_artifacts(
        store,
        lease_owner,
        &RootPrivacyArtifacts(crypto),
    )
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
    crypto: &privacy_crypto::PrivacyCrypto,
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
        &RootPrivacyArtifacts(crypto),
    )
    .await
}
