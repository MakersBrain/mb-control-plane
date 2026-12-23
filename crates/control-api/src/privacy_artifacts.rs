//! Production privacy-export artifact adapter.

use uuid::Uuid;

use crate::platform::{PrivacyExportArtifactError, PrivacyExportArtifacts};

/// Bridges the shared privacy-crypto artifact store to the API port.
#[derive(Clone, Copy, Debug, Default)]
pub struct FilePrivacyExportArtifacts;

impl PrivacyExportArtifacts for FilePrivacyExportArtifacts {
    fn read(
        &self,
        export_id: Uuid,
        storage_ref: &str,
    ) -> Result<Vec<u8>, PrivacyExportArtifactError> {
        control_persistence::privacy_crypto::read_export_artifact(export_id, storage_ref)
            .map_err(map_error)
    }

    fn decrypt(
        &self,
        export_id: Uuid,
        key_id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, PrivacyExportArtifactError> {
        control_persistence::privacy_crypto::decrypt_export_with_key_id(
            export_id, key_id, nonce, ciphertext,
        )
        .map_err(|_| PrivacyExportArtifactError::Authentication)
    }

    fn delete(&self, export_id: Uuid, storage_ref: &str) -> Result<(), PrivacyExportArtifactError> {
        control_persistence::privacy_crypto::delete_export_artifact(export_id, storage_ref)
            .map_err(map_error)
    }
}

fn map_error(error: control_domain::IntegrationError) -> PrivacyExportArtifactError {
    match error {
        control_domain::IntegrationError::ContractDrift => PrivacyExportArtifactError::Contract,
        _ => PrivacyExportArtifactError::Unavailable,
    }
}
