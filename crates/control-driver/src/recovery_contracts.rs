//! Stable recovery-manifest and storage-reference contracts for the driver.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Current on-disk and object-storage recovery format identifier.
pub const RECOVERY_FORMAT_V2: &str = "mb-workshop-recovery-v2";

/// Validated object-storage and age-encryption configuration for recovery.
#[derive(Clone)]
pub struct S3BackupConfig {
    /// Writer bucket name.
    pub bucket: String,
    /// S3-compatible endpoint.
    pub endpoint: String,
    /// S3 region identifier.
    pub region: String,
    /// Writer access key.
    pub writer_access_key_id: String,
    /// Writer secret key.
    pub writer_secret_access_key: String,
    /// Reader access key.
    pub reader_access_key_id: String,
    /// Reader secret key.
    pub reader_secret_access_key: String,
    /// Age recipient used for backup encryption.
    pub age_recipient: String,
    /// Mounted age identity file.
    pub age_identity_file: String,
    /// Encryption-key identity recorded in manifests.
    pub encryption_key_id: String,
    /// Retention window in days.
    pub retention_days: i32,
}

/// Versioned recovery manifest persisted for a workshop.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryManifest {
    /// Manifest format identifier.
    pub format: String,
    /// Recovery operation identity.
    pub recovery_id: Uuid,
    /// Owning workshop identity.
    pub workshop_id: Uuid,
    /// Physical database reference.
    pub database_ref: String,
    /// Recovery kind.
    pub kind: String,
    /// Source release identity.
    pub source_release: String,
    /// Odoo runtime version.
    pub odoo_version: String,
    /// Optional Paperless runtime version.
    pub paperless_version: Option<String>,
    /// Optional Paperless database reference.
    pub paperless_database_ref: Option<String>,
    /// Creation timestamp in Unix seconds.
    pub created_at_unix: i64,
    /// Optional expiration timestamp in Unix seconds.
    pub expires_at_unix: Option<i64>,
    /// Optional encryption descriptor.
    pub encryption: Option<String>,
    /// Optional encryption-key identity.
    pub encryption_key_id: Option<String>,
    /// Components included by this recovery.
    pub component_scope: Vec<String>,
    /// Materialized component metadata.
    pub components: Vec<RecoveryComponent>,
}

/// One file or object included in a recovery manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryComponent {
    /// Stable component name.
    pub name: String,
    /// Relative component path.
    pub path: String,
    /// Component size in bytes.
    pub size_bytes: i64,
    /// Ciphertext SHA-256 digest.
    pub sha256: String,
    /// Optional plaintext SHA-256 digest.
    pub plaintext_sha256: Option<String>,
}

/// Durable storage identity returned after a recovery is stored.
#[derive(Debug)]
pub struct StoredRecovery {
    /// Object-storage reference.
    pub storage_ref: String,
    /// Components included by the stored recovery.
    pub component_scope: Vec<String>,
    /// Storage format identifier.
    pub format_version: String,
}
