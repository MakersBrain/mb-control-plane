//! Shared privacy encryption, bounded artifacts, and neutral worker ports.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use base64::Engine;
use rand::RngCore;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use uuid::Uuid;

use control_domain::IntegrationError;
use control_runtime_secrets::SecretString;

/// Filesystem and cryptographic capability used by privacy workflows.
pub trait PrivacyArtifacts: Sync {
    /// Maximum permitted export plaintext size.
    fn maximum_export_bytes(&self) -> usize;
    /// Returns the active export key identifier.
    fn export_key_id(&self) -> Result<String, IntegrationError>;
    /// Encrypts an export using its identifier as AEAD context.
    fn encrypt_export(
        &self,
        export_id: Uuid,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), IntegrationError>;
    /// Atomically stores encrypted export bytes and returns their reference.
    fn store_export(&self, export_id: Uuid, ciphertext: &[u8]) -> Result<String, IntegrationError>;
    /// Idempotently deletes one exact export artifact.
    fn delete_export(&self, export_id: Uuid, storage_ref: &str) -> Result<(), IntegrationError>;
    /// Returns the active erasure-lookup key identifier.
    fn lookup_key_id(&self) -> Result<String, IntegrationError>;
    /// Encrypts a subject lookup using its tombstone as AEAD context.
    fn encrypt_lookup(
        &self,
        tombstone_id: Uuid,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), IntegrationError>;
}

/// Decrypted, validated subject identity used for one restored erasure effect.
pub struct ErasureSubject {
    /// Control-plane user identifier.
    pub control_user_id: Uuid,
    /// Identity-provider subject.
    pub rauthy_subject: String,
}

/// Cryptographic capability required to recover one erased subject.
pub trait ErasureSubjectDecryptor: Sync {
    /// Decrypts and validates the subject bound to one durable replay row.
    fn decrypt_subject(
        &self,
        tombstone_id: Uuid,
        key_id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<ErasureSubject, IntegrationError>;
}

/// Validated privacy cryptography inputs consumed during process composition.
pub struct PrivacyCryptoInputs {
    /// Current lookup-key identifier.
    pub lookup_key_id: String,
    /// Current lookup encryption key.
    pub lookup_key: SecretString,
    /// Current export-key identifier, when exports are published.
    pub export_key_id: Option<String>,
    /// Current export encryption key.
    pub export_key: Option<SecretString>,
    /// Absolute export artifact root.
    pub export_root: Option<PathBuf>,
    /// Optional absolute retained decryption key-ring file.
    pub retained_export_keys_file: Option<PathBuf>,
}

const NONCE_BYTES: usize = 12;
/// Maximum plaintext size accepted for one privacy export.
pub const MAX_EXPORT_BYTES: usize = 128 * 1024 * 1024;

/// Startup-constructed privacy cryptography and artifact capability.
pub struct PrivacyCrypto {
    lookup_key_id: String,
    lookup_key: LessSafeKey,
    export: Option<ExportCrypto>,
}

struct ExportCrypto {
    key_id: String,
    key: LessSafeKey,
    root: PathBuf,
    #[allow(dead_code)]
    retained: std::collections::BTreeMap<String, LessSafeKey>,
}

impl PrivacyCrypto {
    /// Constructs and validates the configured keys and artifact root.
    pub fn from_inputs(inputs: PrivacyCryptoInputs) -> Result<Self, IntegrationError> {
        let lookup_key_id = validate_key_id(inputs.lookup_key_id)?;
        let lookup_key = decode_key(&inputs.lookup_key.expose_for_construction())?;
        let export = match (inputs.export_key_id, inputs.export_key, inputs.export_root) {
            (Some(key_id), Some(key), Some(root)) => {
                let key_id = validate_key_id(key_id)?;
                fs::create_dir_all(&root).map_err(|_| IntegrationError::Unauthorized)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
                        .map_err(|_| IntegrationError::Unauthorized)?;
                }
                let root = fs::canonicalize(root).map_err(|_| IntegrationError::Unauthorized)?;
                let retained = inputs
                    .retained_export_keys_file
                    .map(|path| load_retained_keys(&path, &key_id))
                    .transpose()?
                    .unwrap_or_default();
                Some(ExportCrypto {
                    key_id,
                    key: decode_key(&key.expose_for_construction())?,
                    root,
                    retained,
                })
            }
            (None, None, None) => None,
            _ => return Err(IntegrationError::ContractDrift),
        };
        Ok(Self {
            lookup_key_id,
            lookup_key,
            export,
        })
    }

    pub(crate) fn lookup_key_id(&self) -> &str {
        &self.lookup_key_id
    }
    pub(crate) fn export_key_id(&self) -> Result<&str, IntegrationError> {
        self.export
            .as_ref()
            .map(|value| value.key_id.as_str())
            .ok_or(IntegrationError::ContractDrift)
    }
    pub(crate) fn encrypt_lookup(
        &self,
        id: Uuid,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), IntegrationError> {
        encrypt_with_key(&self.lookup_key, id, plaintext, 4096)
    }
    pub(crate) fn decrypt_lookup(
        &self,
        id: Uuid,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, IntegrationError> {
        decrypt_with_key_ref(&self.lookup_key, id, nonce, ciphertext)
    }
    pub(crate) fn encrypt_export(
        &self,
        id: Uuid,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), IntegrationError> {
        let export = self
            .export
            .as_ref()
            .ok_or(IntegrationError::ContractDrift)?;
        encrypt_with_key(&export.key, id, plaintext, MAX_EXPORT_BYTES)
    }
    #[allow(dead_code)]
    pub(crate) fn decrypt_export(
        &self,
        id: Uuid,
        key_id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, IntegrationError> {
        let export = self
            .export
            .as_ref()
            .ok_or(IntegrationError::ContractDrift)?;
        let key = if key_id == export.key_id {
            &export.key
        } else {
            export
                .retained
                .get(key_id)
                .ok_or(IntegrationError::Unauthorized)?
        };
        decrypt_with_key_ref(key, id, nonce, ciphertext)
    }
    fn artifact_path(
        &self,
        export_id: Uuid,
        storage_ref: &str,
    ) -> Result<PathBuf, IntegrationError> {
        let export = self
            .export
            .as_ref()
            .ok_or(IntegrationError::ContractDrift)?;
        if storage_ref != format!("file:{}", artifact_name(export_id)) {
            return Err(IntegrationError::ContractDrift);
        }
        Ok(export.root.join(artifact_name(export_id)))
    }
    pub(crate) fn store_export(
        &self,
        id: Uuid,
        ciphertext: &[u8],
    ) -> Result<String, IntegrationError> {
        let export = self
            .export
            .as_ref()
            .ok_or(IntegrationError::ContractDrift)?;
        store_artifact(&export.root, id, ciphertext)
    }
    pub(crate) fn delete_export(
        &self,
        id: Uuid,
        storage_ref: &str,
    ) -> Result<(), IntegrationError> {
        match fs::remove_file(self.artifact_path(id, storage_ref)?) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(IntegrationError::Unavailable),
        }
    }
}

impl PrivacyArtifacts for PrivacyCrypto {
    fn maximum_export_bytes(&self) -> usize {
        MAX_EXPORT_BYTES
    }

    fn export_key_id(&self) -> Result<String, IntegrationError> {
        PrivacyCrypto::export_key_id(self).map(str::to_owned)
    }

    fn encrypt_export(
        &self,
        export_id: Uuid,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), IntegrationError> {
        PrivacyCrypto::encrypt_export(self, export_id, plaintext)
    }

    fn store_export(&self, export_id: Uuid, ciphertext: &[u8]) -> Result<String, IntegrationError> {
        PrivacyCrypto::store_export(self, export_id, ciphertext)
    }

    fn delete_export(&self, export_id: Uuid, storage_ref: &str) -> Result<(), IntegrationError> {
        PrivacyCrypto::delete_export(self, export_id, storage_ref)
    }

    fn lookup_key_id(&self) -> Result<String, IntegrationError> {
        Ok(PrivacyCrypto::lookup_key_id(self).to_owned())
    }

    fn encrypt_lookup(
        &self,
        tombstone_id: Uuid,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), IntegrationError> {
        PrivacyCrypto::encrypt_lookup(self, tombstone_id, plaintext)
    }
}

impl ErasureSubjectDecryptor for PrivacyCrypto {
    fn decrypt_subject(
        &self,
        tombstone_id: Uuid,
        key_id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<ErasureSubject, IntegrationError> {
        if key_id != self.lookup_key_id() {
            return Err(IntegrationError::Unauthorized);
        }
        let plaintext = self.decrypt_lookup(tombstone_id, nonce, ciphertext)?;
        let lookup: serde_json::Value =
            serde_json::from_slice(&plaintext).map_err(|_| IntegrationError::ContractDrift)?;
        Ok(ErasureSubject {
            control_user_id: lookup
                .get("control_user_id")
                .and_then(serde_json::Value::as_str)
                .and_then(|value| Uuid::parse_str(value).ok())
                .ok_or(IntegrationError::ContractDrift)?,
            rauthy_subject: lookup
                .get("rauthy_subject")
                .and_then(serde_json::Value::as_str)
                .filter(|value| !value.is_empty() && value.len() <= 255)
                .ok_or(IntegrationError::ContractDrift)?
                .to_owned(),
        })
    }
}

fn load_retained_keys(
    path: &PathBuf,
    current: &str,
) -> Result<std::collections::BTreeMap<String, LessSafeKey>, IntegrationError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| IntegrationError::Unauthorized)?;
    if !metadata.file_type().is_file() || metadata.len() > 64 * 1024 {
        return Err(IntegrationError::ContractDrift);
    }
    let values: std::collections::BTreeMap<String, String> =
        serde_json::from_slice(&fs::read(path).map_err(|_| IntegrationError::Unauthorized)?)
            .map_err(|_| IntegrationError::ContractDrift)?;
    if values.is_empty() || values.len() > 16 || values.contains_key(current) {
        return Err(IntegrationError::ContractDrift);
    }
    values
        .into_iter()
        .map(|(id, key)| Ok((validate_key_id(id)?, decode_key(&key)?)))
        .collect()
}

fn encrypt_with_key(
    key: &LessSafeKey,
    context: Uuid,
    plaintext: &[u8],
    maximum: usize,
) -> Result<(Vec<u8>, Vec<u8>), IntegrationError> {
    if plaintext.is_empty() || plaintext.len() > maximum {
        return Err(IntegrationError::TooLarge);
    }
    let mut nonce_bytes = [0_u8; NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let mut ciphertext = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(context.as_bytes()),
        &mut ciphertext,
    )
    .map_err(|_| IntegrationError::Unavailable)?;
    Ok((nonce_bytes.to_vec(), ciphertext))
}

fn decrypt_with_key_ref(
    key: &LessSafeKey,
    context: Uuid,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, IntegrationError> {
    let nonce: [u8; NONCE_BYTES] = nonce
        .try_into()
        .map_err(|_| IntegrationError::ContractDrift)?;
    let mut plaintext = ciphertext.to_vec();
    let value = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(context.as_bytes()),
            &mut plaintext,
        )
        .map_err(|_| IntegrationError::Unauthorized)?;
    Ok(value.to_vec())
}

fn store_artifact(
    root: &PathBuf,
    export: Uuid,
    ciphertext: &[u8],
) -> Result<String, IntegrationError> {
    if !(17..=MAX_EXPORT_BYTES + 16).contains(&ciphertext.len()) {
        return Err(IntegrationError::TooLarge);
    }
    let final_path = root.join(artifact_name(export));
    let temporary = root.join(format!(".{export}.{}.tmp", Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let result = (|| -> std::io::Result<()> {
        let mut file = options.open(&temporary)?;
        file.write_all(ciphertext)?;
        file.sync_all()?;
        fs::rename(&temporary, &final_path)?;
        OpenOptions::new().read(true).open(root)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
        return Err(IntegrationError::Unavailable);
    }
    Ok(format!("file:{}", artifact_name(export)))
}

fn decode_key(encoded: &str) -> Result<LessSafeKey, IntegrationError> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|_| IntegrationError::ContractDrift)?;
    if decoded.len() != 32 {
        return Err(IntegrationError::ContractDrift);
    }
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &decoded).map_err(|_| IntegrationError::ContractDrift)?,
    ))
}

fn key(environment: &str) -> Result<LessSafeKey, IntegrationError> {
    let encoded = control_runtime_secrets::required(environment)
        .map_err(|_| IntegrationError::Unauthorized)?;
    decode_key(&encoded)
}

fn validate_key_id(value: String) -> Result<String, IntegrationError> {
    if !(1..=100).contains(&value.len())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(IntegrationError::ContractDrift);
    }
    Ok(value)
}

fn configured_key_id(environment: &str) -> Result<String, IntegrationError> {
    validate_key_id(
        control_runtime_secrets::required_configuration(environment)
            .map_err(|_| IntegrationError::Unauthorized)?,
    )
}

fn retained_export_keys() -> Result<std::collections::BTreeMap<String, String>, IntegrationError> {
    let path = control_runtime_secrets::required_configuration(
        "CONTROL_PRIVACY_EXPORT_DECRYPTION_KEYS_FILE",
    )
    .map_err(|_| IntegrationError::Unauthorized)?;
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return Err(IntegrationError::ContractDrift);
    }
    let metadata = fs::symlink_metadata(&path).map_err(|_| IntegrationError::Unauthorized)?;
    if !metadata.file_type().is_file() || metadata.len() > 64 * 1024 {
        return Err(IntegrationError::ContractDrift);
    }
    let bytes = fs::read(path).map_err(|_| IntegrationError::Unauthorized)?;
    let values: std::collections::BTreeMap<String, String> =
        serde_json::from_slice(&bytes).map_err(|_| IntegrationError::ContractDrift)?;
    if values.is_empty() || values.len() > 16 {
        return Err(IntegrationError::ContractDrift);
    }
    if values.contains_key(&export_key_id()?) {
        return Err(IntegrationError::ContractDrift);
    }
    for configured in values.keys() {
        validate_key_id(configured.clone())?;
    }
    for encoded in values.values() {
        let _ = decode_key(encoded)?;
    }
    Ok(values)
}

fn retained_export_key(key_id: &str) -> Result<LessSafeKey, IntegrationError> {
    let values = retained_export_keys()?;
    decode_key(values.get(key_id).ok_or(IntegrationError::Unauthorized)?)
}

#[allow(dead_code)]
pub(crate) fn validate_configuration() -> Result<(), IntegrationError> {
    let _ = lookup_key_id()?;
    let _ = key("CONTROL_PRIVACY_LOOKUP_KEY")?;
    Ok(())
}

/// Validates process-wide export encryption and artifact configuration.
pub fn validate_export_configuration() -> Result<(), IntegrationError> {
    let _ = export_key_id()?;
    let _ = key("CONTROL_PRIVACY_EXPORT_KEY")?;
    let _ = export_root()?;
    if control_runtime_secrets::configuration("CONTROL_PRIVACY_EXPORT_DECRYPTION_KEYS_FILE")
        .map_err(|_| IntegrationError::Unauthorized)?
        .is_some()
    {
        let _ = retained_export_keys()?;
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn lookup_key_id() -> Result<String, IntegrationError> {
    configured_key_id("CONTROL_PRIVACY_LOOKUP_KEY_ID")
}

/// Resolves and validates the process-wide active export key identifier.
pub fn export_key_id() -> Result<String, IntegrationError> {
    configured_key_id("CONTROL_PRIVACY_EXPORT_KEY_ID")
}

#[allow(dead_code)]
pub(crate) fn encrypt(
    tombstone: Uuid,
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), IntegrationError> {
    encrypt_with("CONTROL_PRIVACY_LOOKUP_KEY", tombstone, plaintext, 4096)
}

#[allow(dead_code)]
pub(crate) fn encrypt_export(
    export: Uuid,
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), IntegrationError> {
    encrypt_with(
        "CONTROL_PRIVACY_EXPORT_KEY",
        export,
        plaintext,
        MAX_EXPORT_BYTES,
    )
}

fn export_root() -> Result<PathBuf, IntegrationError> {
    let configured = control_runtime_secrets::required_configuration("CONTROL_PRIVACY_EXPORT_ROOT")
        .map_err(|_| IntegrationError::Unauthorized)?;
    let path = PathBuf::from(configured);
    if !path.is_absolute() {
        return Err(IntegrationError::ContractDrift);
    }
    fs::create_dir_all(&path).map_err(|_| IntegrationError::Unauthorized)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .map_err(|_| IntegrationError::Unauthorized)?;
    }
    fs::canonicalize(path).map_err(|_| IntegrationError::Unauthorized)
}

fn artifact_name(export: Uuid) -> String {
    format!("{export}.aead")
}

fn artifact_path(export: Uuid, storage_ref: &str) -> Result<PathBuf, IntegrationError> {
    if storage_ref != format!("file:{}", artifact_name(export)) {
        return Err(IntegrationError::ContractDrift);
    }
    Ok(export_root()?.join(artifact_name(export)))
}

#[allow(dead_code)]
pub(crate) fn store_export_artifact(
    export: Uuid,
    ciphertext: &[u8],
) -> Result<String, IntegrationError> {
    if !(17..=MAX_EXPORT_BYTES + 16).contains(&ciphertext.len()) {
        return Err(IntegrationError::TooLarge);
    }
    let root = export_root()?;
    let final_path = root.join(artifact_name(export));
    let temporary = root.join(format!(".{export}.{}.tmp", Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let result = (|| -> std::io::Result<()> {
        let mut file = options.open(&temporary)?;
        file.write_all(ciphertext)?;
        file.sync_all()?;
        fs::rename(&temporary, &final_path)?;
        OpenOptions::new().read(true).open(&root)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
        return Err(IntegrationError::Unavailable);
    }
    Ok(format!("file:{}", artifact_name(export)))
}

/// Reads one exact bounded encrypted export artifact.
pub fn read_export_artifact(export: Uuid, storage_ref: &str) -> Result<Vec<u8>, IntegrationError> {
    let path = artifact_path(export, storage_ref)?;
    let metadata = fs::symlink_metadata(&path).map_err(|_| IntegrationError::NotFound)?;
    let length = usize::try_from(metadata.len()).map_err(|_| IntegrationError::TooLarge)?;
    if !metadata.file_type().is_file() || !(17..=MAX_EXPORT_BYTES + 16).contains(&length) {
        return Err(IntegrationError::ContractDrift);
    }
    let resolved = fs::canonicalize(&path).map_err(|_| IntegrationError::NotFound)?;
    let root = export_root()?;
    if resolved.parent() != Some(root.as_path()) {
        return Err(IntegrationError::ContractDrift);
    }
    let mut value = Vec::with_capacity(length);
    OpenOptions::new()
        .read(true)
        .open(resolved)
        .and_then(|file| {
            file.take((MAX_EXPORT_BYTES + 17) as u64)
                .read_to_end(&mut value)
        })
        .map_err(|_| IntegrationError::Unavailable)?;
    if value.len() != length {
        return Err(IntegrationError::ContractDrift);
    }
    Ok(value)
}

/// Idempotently deletes one exact encrypted export artifact.
pub fn delete_export_artifact(export: Uuid, storage_ref: &str) -> Result<(), IntegrationError> {
    let path = artifact_path(export, storage_ref)?;
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(IntegrationError::Unavailable),
    }
}

#[allow(dead_code)]
fn encrypt_with(
    environment: &str,
    context: Uuid,
    plaintext: &[u8],
    maximum: usize,
) -> Result<(Vec<u8>, Vec<u8>), IntegrationError> {
    if plaintext.is_empty() || plaintext.len() > maximum {
        return Err(IntegrationError::TooLarge);
    }
    let mut nonce_bytes = [0_u8; NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let mut ciphertext = plaintext.to_vec();
    key(environment)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(context.as_bytes()),
            &mut ciphertext,
        )
        .map_err(|_| IntegrationError::Unavailable)?;
    Ok((nonce_bytes.to_vec(), ciphertext))
}

#[allow(dead_code)]
pub(crate) fn decrypt(
    tombstone: Uuid,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, IntegrationError> {
    decrypt_with("CONTROL_PRIVACY_LOOKUP_KEY", tombstone, nonce, ciphertext)
}

#[cfg(test)]
fn decrypt_export(
    export: Uuid,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, IntegrationError> {
    decrypt_export_with_key_id(export, &export_key_id()?, nonce, ciphertext)
}

/// Decrypts an export with its active or explicitly retained key identifier.
pub fn decrypt_export_with_key_id(
    export: Uuid,
    key_id: &str,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, IntegrationError> {
    let current = export_key_id()?;
    let key = if key_id == current {
        key("CONTROL_PRIVACY_EXPORT_KEY")?
    } else {
        retained_export_key(key_id)?
    };
    decrypt_with_key(key, export, nonce, ciphertext)
}

#[allow(dead_code)]
fn decrypt_with(
    environment: &str,
    context: Uuid,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, IntegrationError> {
    decrypt_with_key(key(environment)?, context, nonce, ciphertext)
}

fn decrypt_with_key(
    key: LessSafeKey,
    context: Uuid,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, IntegrationError> {
    let nonce: [u8; NONCE_BYTES] = nonce
        .try_into()
        .map_err(|_| IntegrationError::ContractDrift)?;
    let mut plaintext = ciphertext.to_vec();
    let value = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(context.as_bytes()),
            &mut plaintext,
        )
        .map_err(|_| IntegrationError::Unauthorized)?;
    Ok(value.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use control_driver_os::test_fixture::ProcessEnvironment;

    struct TestSecrets {
        root: PathBuf,
        environment: ProcessEnvironment,
    }

    impl TestSecrets {
        fn new(entries: &[(&'static str, String)]) -> Self {
            let root = std::env::temp_dir().join(format!("mb-mounted-secrets-{}", Uuid::new_v4()));
            fs::create_dir(&root).unwrap();
            let environment = ProcessEnvironment::lock();
            environment.set("MAKERSBRAIN_TEST_SECRET_ROOT", &root);
            let fixture = Self { root, environment };
            for (name, value) in entries {
                fixture.replace(name, value);
            }
            fixture
        }

        fn replace(&self, name: &'static str, value: &str) {
            let leaf = name.to_ascii_lowercase();
            fs::write(self.root.join(&leaf), value).unwrap();
            self.environment.set(name, format!("@/run/secrets/{leaf}"));
        }

        fn set_configuration(&self, name: &'static str, value: impl AsRef<std::ffi::OsStr>) {
            self.environment.set(name, value);
        }
    }

    impl Drop for TestSecrets {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn startup_crypto_directly_satisfies_the_worker_artifact_capability() {
        fn assert_capability<T: PrivacyArtifacts>() {}
        assert_capability::<PrivacyCrypto>();

        let root = std::env::temp_dir().join(format!("mb-direct-artifacts-{}", Uuid::new_v4()));
        let crypto = PrivacyCrypto::from_inputs(PrivacyCryptoInputs {
            lookup_key_id: "lookup-key-1".into(),
            lookup_key: control_runtime_secrets::SecretString::new(
                base64::engine::general_purpose::STANDARD.encode([7_u8; 32]),
            ),
            export_key_id: Some("export-key-1".into()),
            export_key: Some(control_runtime_secrets::SecretString::new(
                base64::engine::general_purpose::STANDARD.encode([9_u8; 32]),
            )),
            export_root: Some(root.clone()),
            retained_export_keys_file: None,
        })
        .unwrap();
        let artifacts: &dyn PrivacyArtifacts = &crypto;
        assert_eq!(artifacts.maximum_export_bytes(), 128 * 1024 * 1024);
        assert_eq!(artifacts.lookup_key_id().unwrap(), "lookup-key-1");
        assert_eq!(artifacts.export_key_id().unwrap(), "export-key-1");
        let tombstone = Uuid::new_v4();
        let control_user_id = Uuid::new_v4();
        let plaintext = serde_json::to_vec(&serde_json::json!({
            "control_user_id":control_user_id,
            "rauthy_subject":"subject-1"
        }))
        .unwrap();
        let (nonce, ciphertext) = artifacts.encrypt_lookup(tombstone, &plaintext).unwrap();
        assert_eq!(
            crypto
                .decrypt_lookup(tombstone, &nonce, &ciphertext)
                .unwrap(),
            plaintext
        );
        let mut replay = control_persistence::lifecycle::ErasureReplay {
            replay_id: Uuid::new_v4(),
            tombstone_id: tombstone,
            required_locations: vec!["odoo".into()],
            completed_locations: Vec::new(),
            subject_key: Uuid::new_v4(),
            key_id: "lookup-key-1".into(),
            nonce,
            ciphertext,
        };
        let subject = ErasureSubjectDecryptor::decrypt_subject(
            &crypto,
            replay.tombstone_id,
            &replay.key_id,
            &replay.nonce,
            &replay.ciphertext,
        )
        .unwrap();
        assert_eq!(subject.control_user_id, control_user_id);
        assert_eq!(subject.rauthy_subject, "subject-1");
        replay.key_id = "retired-key".into();
        assert!(matches!(
            ErasureSubjectDecryptor::decrypt_subject(
                &crypto,
                replay.tombstone_id,
                &replay.key_id,
                &replay.nonce,
                &replay.ciphertext,
            ),
            Err(IntegrationError::Unauthorized)
        ));
        let (nonce, ciphertext) = artifacts.encrypt_lookup(tombstone, b"{}").unwrap();
        replay.key_id = "lookup-key-1".into();
        replay.nonce = nonce;
        replay.ciphertext = ciphertext;
        assert!(matches!(
            ErasureSubjectDecryptor::decrypt_subject(
                &crypto,
                replay.tombstone_id,
                &replay.key_id,
                &replay.nonce,
                &replay.ciphertext,
            ),
            Err(IntegrationError::ContractDrift)
        ));

        let export = Uuid::new_v4();
        let (_, ciphertext) = artifacts.encrypt_export(export, b"private export").unwrap();
        let storage_ref = artifacts.store_export(export, &ciphertext).unwrap();
        assert!(root.join(format!("{export}.aead")).is_file());
        artifacts.delete_export(export, &storage_ref).unwrap();
        assert!(!root.join(format!("{export}.aead")).exists());
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn encrypted_lookup_is_bound_to_its_tombstone() {
        let _secrets = TestSecrets::new(&[(
            "CONTROL_PRIVACY_LOOKUP_KEY",
            base64::engine::general_purpose::STANDARD.encode([7_u8; 32]),
        )]);
        let tombstone = Uuid::new_v4();
        let (nonce, ciphertext) = encrypt(tombstone, br#"{"rauthy_subject":"subject-1"}"#).unwrap();
        assert_ne!(ciphertext, br#"{"rauthy_subject":"subject-1"}"#);
        assert_eq!(
            decrypt(tombstone, &nonce, &ciphertext).unwrap(),
            br#"{"rauthy_subject":"subject-1"}"#
        );
        assert!(decrypt(Uuid::new_v4(), &nonce, &ciphertext).is_err());
    }

    #[test]
    fn export_ciphertext_uses_its_own_key_and_context() {
        let secrets = TestSecrets::new(&[
            (
                "CONTROL_PRIVACY_EXPORT_KEY",
                base64::engine::general_purpose::STANDARD.encode([9_u8; 32]),
            ),
            (
                "CONTROL_PRIVACY_LOOKUP_KEY",
                base64::engine::general_purpose::STANDARD.encode([7_u8; 32]),
            ),
        ]);
        secrets.set_configuration("CONTROL_PRIVACY_EXPORT_KEY_ID", "current-export-key");
        let export = Uuid::new_v4();
        let (nonce, ciphertext) = encrypt_export(export, br#"{"subject":"example"}"#).unwrap();
        assert_eq!(
            decrypt_export(export, &nonce, &ciphertext).unwrap(),
            br#"{"subject":"example"}"#
        );
        assert!(decrypt_export(Uuid::new_v4(), &nonce, &ciphertext).is_err());
        assert!(decrypt(export, &nonce, &ciphertext).is_err());
    }

    #[test]
    fn export_artifacts_are_private_exactly_scoped_and_deletable() {
        let root = std::env::temp_dir().join(format!("mb-export-test-{}", Uuid::new_v4()));
        let secrets = TestSecrets::new(&[(
            "CONTROL_PRIVACY_EXPORT_KEY",
            base64::engine::general_purpose::STANDARD.encode([9_u8; 32]),
        )]);
        secrets.set_configuration("CONTROL_PRIVACY_EXPORT_ROOT", &root);
        secrets.set_configuration("CONTROL_PRIVACY_EXPORT_KEY_ID", "current-export-key");
        let export = Uuid::new_v4();
        let plaintext = br#"{"processor":"paperless","document":"content"}"#;
        let (nonce, ciphertext) = encrypt_export(export, plaintext).unwrap();
        let storage_ref = store_export_artifact(export, &ciphertext).unwrap();
        assert_eq!(storage_ref, format!("file:{export}.aead"));
        assert_eq!(
            decrypt_export(
                export,
                &nonce,
                &read_export_artifact(export, &storage_ref).unwrap()
            )
            .unwrap(),
            plaintext
        );
        assert!(read_export_artifact(export, "file:../escape.aead").is_err());
        assert!(read_export_artifact(Uuid::new_v4(), &storage_ref).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&root).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(root.join(format!("{export}.aead")))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        delete_export_artifact(export, &storage_ref).unwrap();
        assert!(!root.join(format!("{export}.aead")).exists());
        fs::remove_dir(&root).unwrap();
    }

    #[test]
    fn planned_rotation_can_decrypt_a_bounded_retained_export_key() {
        let key_file = std::env::temp_dir().join(format!("mb-export-keys-{}.json", Uuid::new_v4()));
        let old_key = base64::engine::general_purpose::STANDARD.encode([4_u8; 32]);
        let secrets = TestSecrets::new(&[("CONTROL_PRIVACY_EXPORT_KEY", old_key.clone())]);
        secrets.set_configuration("CONTROL_PRIVACY_EXPORT_KEY_ID", "old-export-key");
        let export = Uuid::new_v4();
        let (nonce, ciphertext) = encrypt_export(export, b"planned rotation").unwrap();
        fs::write(
            &key_file,
            serde_json::to_vec(&serde_json::json!({"old-export-key":old_key})).unwrap(),
        )
        .unwrap();
        secrets.replace(
            "CONTROL_PRIVACY_EXPORT_KEY",
            &base64::engine::general_purpose::STANDARD.encode([5_u8; 32]),
        );
        secrets.set_configuration("CONTROL_PRIVACY_EXPORT_KEY_ID", "new-export-key");
        secrets.set_configuration("CONTROL_PRIVACY_EXPORT_DECRYPTION_KEYS_FILE", &key_file);
        assert_eq!(
            decrypt_export_with_key_id(export, "old-export-key", &nonce, &ciphertext).unwrap(),
            b"planned rotation"
        );
        assert!(decrypt_export_with_key_id(export, "unknown-key", &nonce, &ciphertext).is_err());
        fs::remove_file(key_file).unwrap();
    }

    #[test]
    fn retained_export_ring_cannot_duplicate_the_active_key() {
        let environment = ProcessEnvironment::lock();
        let key_file = std::env::temp_dir().join(format!("mb-export-keys-{}.json", Uuid::new_v4()));
        let current_key = base64::engine::general_purpose::STANDARD.encode([6_u8; 32]);
        fs::write(
            &key_file,
            serde_json::to_vec(&serde_json::json!({"current-export-key":current_key})).unwrap(),
        )
        .unwrap();
        environment.set("CONTROL_PRIVACY_EXPORT_KEY_ID", "current-export-key");
        environment.set("CONTROL_PRIVACY_EXPORT_DECRYPTION_KEYS_FILE", &key_file);
        assert!(matches!(
            retained_export_keys(),
            Err(IntegrationError::ContractDrift)
        ));
        fs::remove_file(key_file).unwrap();
    }
}
