//! Driver application construction and listener ownership.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use control_domain::IntegrationError;
use control_domain::runtime_secrets::SecretString;
use rand::distr::{Alphanumeric, SampleString};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

/// Bounded HTTP error projected by driver application handlers.
#[derive(Debug)]
pub struct DriverError(pub StatusCode, pub String);

/// Extracts a required UUID field from a driver request payload.
///
/// # Errors
///
/// Returns a bounded driver error when the field is absent or invalid.
pub fn payload_uuid(payload: &Value, key: &str) -> Result<Uuid, DriverError> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| DriverError::bad(format!("{key} is required")))?
        .parse()
        .map_err(|_| DriverError::bad(format!("{key} is invalid")))
}

/// Extracts and validates a hostname field from a JSON payload.
///
/// # Errors
///
/// Returns a bounded driver error when the field is absent or invalid.
pub fn validated_hostname<'a>(
    payload: &'a serde_json::Value,
    key: &str,
) -> Result<&'a str, DriverError> {
    let value = payload
        .get(key)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| DriverError::bad(format!("{key} is required")))?;
    if !validate_hostname(value) {
        return Err(DriverError::bad(format!("{key} is invalid")));
    }
    Ok(value)
}

/// Builds a read-only secret mount payload.
///
/// An absolute `source` is a host directory and is bind-mounted; otherwise it
/// names a volume whose subpath is mounted.
///
/// # Errors
///
/// Returns a bounded driver error when the relative secret path is invalid.
pub fn secret_mount_payload(
    source: &str,
    relative: &Path,
    target: &str,
) -> Result<serde_json::Value, DriverError> {
    let relative = validate_secret_relative_path(relative)
        .map_err(|error| DriverError::internal(error.to_string()))?;
    Ok(if Path::new(source).is_absolute() {
        json!({
            "Type":"bind",
            "Source":Path::new(source).join(relative),
            "Target":target,
            "ReadOnly":true
        })
    } else {
        json!({
            "Type":"volume",
            "Source":source,
            "Target":target,
            "ReadOnly":true,
            "VolumeOptions":{"Subpath":relative}
        })
    })
}

/// Builds the optional read-only PostgreSQL CA bind mount.
///
/// # Errors
///
/// Returns a bounded driver error when the configured source is not absolute.
pub fn postgres_ca_mount(source: Option<&Path>) -> Result<Option<serde_json::Value>, DriverError> {
    let Some(source) = source else {
        return Ok(None);
    };
    if !source.is_absolute() {
        return Err(DriverError::internal(
            "PostgreSQL CA source must be an absolute host path",
        ));
    }
    Ok(Some(json!({
        "Type":"bind",
        "Source":source,
        "Target":"/run/mb-postgres-ca/postgres-ca.crt",
        "ReadOnly":true
    })))
}

/// Derives the bounded on-disk path for a carrier secret.
///
/// # Errors
///
/// Returns a bounded driver error when the payload does not contain a UUID
/// secret identifier.
pub fn carrier_secret_path(
    secret_root: &Path,
    workshop: Uuid,
    payload: &serde_json::Value,
) -> Result<(Uuid, PathBuf), DriverError> {
    let id = payload
        .get("secret_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or_else(|| DriverError::bad("secret_id must be a UUID"))?;
    Ok((
        id,
        secret_root
            .join("docker")
            .join(workshop.to_string())
            .join("carrier")
            .join(id.to_string()),
    ))
}

/// Deletes a carrier secret idempotently from the driver secret tree.
pub fn delete_carrier_secret(
    secret_root: &Path,
    workshop: Uuid,
    payload: &serde_json::Value,
) -> Result<serde_json::Value, DriverError> {
    if payload
        .as_object()
        .is_none_or(|value| value.len() != 1 || !value.contains_key("secret_id"))
    {
        return Err(DriverError::bad(
            "carrier secret deletion payload is invalid",
        ));
    }
    let (id, path) = carrier_secret_path(secret_root, workshop, payload)?;
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(DriverError::internal(error)),
    }
    Ok(serde_json::json!({
        "secret_ref": format!("docker/{workshop}/carrier/{id}"),
        "deleted": true
    }))
}

/// Validates and stores a carrier credential payload in the driver's secret tree.
pub fn write_carrier_secret(
    secret_root: &Path,
    workshop: Uuid,
    payload: &Value,
    service_uid: u32,
) -> Result<Value, DriverError> {
    let object = payload
        .as_object()
        .filter(|value| {
            value.len() == 3
                && value.contains_key("secret_id")
                && value.contains_key("provider")
                && value.contains_key("credentials")
        })
        .ok_or_else(|| DriverError::bad("carrier secret payload is invalid"))?;
    let provider = object
        .get("provider")
        .and_then(Value::as_str)
        .ok_or_else(|| DriverError::bad("carrier provider is invalid"))?;
    let credentials = object
        .get("credentials")
        .and_then(Value::as_object)
        .ok_or_else(|| DriverError::bad("carrier credentials are invalid"))?;
    let valid_value = |key: &str, minimum: usize, maximum: usize| {
        credentials
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|secret| {
                (minimum..=maximum).contains(&secret.len())
                    && !secret
                        .chars()
                        .any(|character| matches!(character, '\r' | '\n' | '\0'))
            })
    };
    let valid = match provider {
        "boxtal" => {
            credentials.len() == 3
                && valid_value("access_key", 8, 256)
                && valid_value("secret_key", 24, 512)
                && valid_value("webhook_secret", 24, 512)
        }
        "sendcloud" => {
            matches!(credentials.len(), 2 | 3)
                && valid_value("public_key", 8, 256)
                && valid_value("private_key", 16, 512)
                && (credentials.len() == 2 || valid_value("webhook_signature_key", 16, 512))
        }
        _ => false,
    };
    if !valid {
        return Err(DriverError::bad("carrier credentials are invalid"));
    }
    let (id, path) = carrier_secret_path(secret_root, workshop, payload)?;
    let parent = path
        .parent()
        .ok_or_else(|| DriverError::bad("carrier secret path is invalid"))?;
    secure_directory(parent).map_err(DriverError::internal)?;
    share_with_control(parent, service_uid).map_err(DriverError::internal)?;
    let serialized = serde_json::to_string(credentials).map_err(DriverError::internal)?;
    write_secret(&path, &serialized).map_err(DriverError::internal)?;
    share_with_control(&path, service_uid).map_err(DriverError::internal)?;
    Ok(json!({
        "secret_ref": format!("docker/{workshop}/carrier/{id}"),
        "stored": true
    }))
}

/// User the control API and the workers run as (`USER` in the Dockerfile).
pub const CONTROL_SERVICE_UID: u32 = 10_001;

/// Makes the control services the owner of one workshop credential, or of a
/// directory leading to one.
///
/// The secret root also holds the database administrator password. Ownership
/// is therefore given path by path: the Internet-facing API must never join
/// the root group that can read the whole tree.
pub fn share_with_control(path: &Path, service_uid: u32) -> std::io::Result<()> {
    std::os::unix::fs::chown(path, Some(service_uid), None)
}

/// Creates a private directory with the driver's standard mode.
pub fn secure_directory(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o750))
}

/// Normalizes the mounted tenant-secret tree to the driver’s expected modes.
///
/// With a `service_uid`, the Odoo bridge and carrier credentials are also
/// handed to the control services; everything else keeps its owner.
pub fn normalize_secret_permissions(root: &Path, service_uid: Option<u32>) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let share = |path: &Path| {
        service_uid.map_or(Ok(()), |service_uid| share_with_control(path, service_uid))
    };
    let tenants = root.join("docker");
    std::fs::create_dir_all(&tenants)?;
    std::fs::set_permissions(&tenants, std::fs::Permissions::from_mode(0o750))?;
    share(&tenants)?;
    for tenant in std::fs::read_dir(&tenants)? {
        let tenant = tenant?;
        let file_type = tenant.file_type()?;
        if !file_type.is_dir()
            || tenant
                .file_name()
                .to_str()
                .and_then(|name| Uuid::parse_str(name).ok())
                .is_none()
        {
            return Err(std::io::Error::other(
                "tenant secret root contains an unexpected entry",
            ));
        }
        std::fs::set_permissions(tenant.path(), std::fs::Permissions::from_mode(0o750))?;
        share(&tenant.path())?;
        for secret in std::fs::read_dir(tenant.path())? {
            let secret = secret?;
            let file_type = secret.file_type()?;
            if file_type.is_dir() && secret.file_name() == "paperless-runtime" {
                std::fs::set_permissions(secret.path(), std::fs::Permissions::from_mode(0o750))?;
                for runtime_secret in std::fs::read_dir(secret.path())? {
                    let runtime_secret = runtime_secret?;
                    if !runtime_secret.file_type()?.is_file() {
                        return Err(std::io::Error::other(
                            "Paperless secret directory contains a non-file entry",
                        ));
                    }
                    std::fs::set_permissions(
                        runtime_secret.path(),
                        std::fs::Permissions::from_mode(0o640),
                    )?;
                }
            } else if file_type.is_dir() && secret.file_name() == "carrier" {
                std::fs::set_permissions(secret.path(), std::fs::Permissions::from_mode(0o750))?;
                share(&secret.path())?;
                for carrier_secret in std::fs::read_dir(secret.path())? {
                    let carrier_secret = carrier_secret?;
                    if !carrier_secret.file_type()?.is_file()
                        || Uuid::parse_str(&carrier_secret.file_name().to_string_lossy()).is_err()
                    {
                        return Err(std::io::Error::other(
                            "carrier secret directory contains an unexpected entry",
                        ));
                    }
                    std::fs::set_permissions(
                        carrier_secret.path(),
                        std::fs::Permissions::from_mode(0o640),
                    )?;
                    share(&carrier_secret.path())?;
                }
            } else if file_type.is_file() {
                std::fs::set_permissions(secret.path(), std::fs::Permissions::from_mode(0o640))?;
                if secret.file_name() == "odoo" {
                    share(&secret.path())?;
                }
            } else {
                return Err(std::io::Error::other(
                    "tenant secret directory contains a non-file entry",
                ));
            }
        }
    }
    Ok(())
}

/// Atomically writes one bounded, private, single-line secret value.
pub fn write_secret(path: &Path, value: &str) -> std::io::Result<()> {
    if value.is_empty()
        || value.len() > 65_536
        || value.bytes().any(|byte| matches!(byte, b'\r' | b'\n'))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "secret must be a bounded non-empty single line",
        ));
    }
    replace_private_file(path, value)
}

/// Atomically replaces one bounded private file (mode 0640), such as runtime
/// configuration regenerated at every start.
pub fn replace_private_file(path: &Path, value: &str) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if value.is_empty() || value.len() > 65_536 || value.contains('\0') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "private file content must be bounded non-empty text",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("private file path has no parent"))?;
    let temporary = parent.join(format!(".secret-{}.tmp", Uuid::new_v4()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o640);
    let result = (|| {
        let mut file = options.open(&temporary)?;
        std::io::Write::write_all(&mut file, value.as_bytes())?;
        file.sync_all()?;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o640))?;
        std::fs::rename(&temporary, path)?;
        std::fs::File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    result
}

/// Removes all validated per-job secret directories from a disposable root.
pub fn clear_stale_job_secrets(root: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let valid = name
            .to_str()
            .is_some_and(|value| value.len() == 32 && Uuid::parse_str(value).is_ok());
        if !valid || !entry.file_type()?.is_dir() {
            return Err(std::io::Error::other(
                "job-secret root contains an unexpected entry",
            ));
        }
        std::fs::remove_dir_all(entry.path())?;
    }
    Ok(())
}

/// Validates retained per-job secret directories without deleting them.
pub fn validate_retained_job_secrets(root: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let valid = name
            .to_str()
            .is_some_and(|value| value.len() == 32 && Uuid::parse_str(value).is_ok());
        if !valid || !entry.file_type()?.is_dir() {
            return Err(std::io::Error::other(
                "job-secret root contains an unexpected entry",
            ));
        }
    }
    Ok(())
}

/// Atomically creates protected runtime configuration without overwriting a
/// populated file with different bytes.
pub fn write_protected_configuration(path: &Path, value: &str) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if value.is_empty() || value.len() > 65_536 || value.contains('\0') || !value.ends_with('\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "configuration must be bounded UTF-8 text",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("configuration path has no parent"))?;
    if path.exists() {
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            return Err(std::io::Error::other(
                "configuration target is not a regular file",
            ));
        }
        if std::fs::read_to_string(path)? == value {
            return Ok(());
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "populated runtime configuration cannot be overwritten",
        ));
    }
    let temporary = parent.join(format!(".odoo-config-{}.tmp", Uuid::new_v4()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(&temporary)?;
        std::io::Write::write_all(&mut file, value.as_bytes())?;
        file.sync_all()?;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o640))?;
        std::fs::rename(&temporary, path)?;
        std::fs::File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

/// Reads and validates a tenant bridge credential, generating one only when
/// the scoped credential file does not yet exist.
pub fn tenant_bridge_secret(path: &Path) -> std::io::Result<(String, bool)> {
    if path.exists() {
        let value = std::fs::read_to_string(path)?.trim().to_owned();
        if (48..=128).contains(&value.len())
            && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            return Ok((value, false));
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "tenant bridge credential has an invalid format",
        ));
    }
    let value = Alphanumeric.sample_string(&mut rand::rng(), 64);
    write_secret(path, &value)?;
    Ok((value, true))
}

/// Reads a bounded secret file, generating and atomically persisting a value
/// when the file is absent.
pub fn secret_value(path: &Path, length: usize) -> std::io::Result<String> {
    if path.exists() {
        return std::fs::read_to_string(path).map(|value| value.trim().to_owned());
    }
    let value = Alphanumeric.sample_string(&mut rand::rng(), length);
    write_secret(path, &value)?;
    Ok(value)
}

/// Prepares the driver's private startup directories and one-shot secret
/// files before any runtime application state is retained.
pub fn prepare_startup_files(
    config: &mut crate::config::DriverStartupConfig,
) -> std::io::Result<()> {
    std::fs::create_dir_all(&config.secret_root)?;
    normalize_secret_permissions(&config.secret_root, Some(CONTROL_SERVICE_UID))?;
    let bridge_token = config
        .odoo_bridge_token
        .take()
        .ok_or_else(|| std::io::Error::other("driver Odoo bridge token was already consumed"))?;
    write_secret(&config.odoo_bridge_token_path, &bridge_token)?;
    let odoo_postgres_password = config.odoo_postgres_password.take().ok_or_else(|| {
        std::io::Error::other("driver Odoo PostgreSQL password was already consumed")
    })?;
    write_secret(&config.odoo_postgres_password_path, &odoo_postgres_password)?;
    let postgres_admin_password = config.postgres_admin_password.take().ok_or_else(|| {
        std::io::Error::other("driver PostgreSQL admin password was already consumed")
    })?;
    write_secret(
        &config.postgres_admin_password_path,
        &postgres_admin_password,
    )?;

    std::fs::create_dir_all(&config.odoo_client_secret_root)?;
    normalize_secret_permissions(&config.odoo_client_secret_root, None)?;
    std::os::unix::fs::chown(
        &config.odoo_client_secret_root,
        Some(config.odoo_uid),
        Some(config.odoo_gid),
    )?;
    std::fs::create_dir_all(&config.paperless_client_secret_root)?;
    normalize_secret_permissions(&config.paperless_client_secret_root, None)?;
    secure_directory(&config.job_secret_root)?;
    clear_stale_job_secrets(&config.job_secret_root)?;
    secure_directory(
        config
            .job_secret_root
            .parent()
            .ok_or_else(|| std::io::Error::other("job-secret root has no parent"))?
            .join("runtime")
            .as_path(),
    )?;
    std::fs::create_dir_all(&config.route_root)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config.route_root, std::fs::Permissions::from_mode(0o750))?;
    }
    std::fs::create_dir_all(&config.backup_root)
}

impl DriverError {
    /// Creates a client-side bad-request error.
    pub fn bad(message: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, message.into())
    }

    /// Projects an internal adapter failure without exposing its details.
    #[track_caller]
    pub fn internal<E: std::fmt::Display>(_error: E) -> Self {
        let location = std::panic::Location::caller();
        tracing::error!(
            error_class = "deployment_backend",
            source_type = std::any::type_name::<E>(),
            source_file = location.file(),
            source_line = location.line(),
            "Docker deployment operation failed"
        );
        Self(
            StatusCode::SERVICE_UNAVAILABLE,
            "deployment backend unavailable".into(),
        )
    }

    /// Projects an integration failure into the stable driver wire contract.
    pub fn integration(error: IntegrationError) -> Self {
        let error_class = error.failure_class();
        let (status, message) = match error {
            IntegrationError::TooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "processor export exceeds the secure export limit",
            ),
            IntegrationError::NotFound => {
                (StatusCode::NOT_FOUND, "processor subject was not found")
            }
            IntegrationError::Rejected | IntegrationError::ContractDrift => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "processor export contract was rejected",
            ),
            IntegrationError::Unauthorized => {
                (StatusCode::UNAUTHORIZED, "processor authorization failed")
            }
            _ => (
                StatusCode::SERVICE_UNAVAILABLE,
                "processor export is unavailable",
            ),
        };
        if status.is_server_error() {
            tracing::error!(error_class, "privacy processor export failed");
        }
        Self(status, message.into())
    }

    /// Returns the bounded diagnostic class for this response.
    #[must_use]
    pub fn safe_class(&self) -> &'static str {
        match self.0 {
            StatusCode::BAD_REQUEST => "invalid_request",
            StatusCode::UNAUTHORIZED => "unauthorized",
            StatusCode::NOT_FOUND => "not_found",
            StatusCode::CONFLICT => "conflict",
            StatusCode::UNPROCESSABLE_ENTITY => "contract_rejected",
            StatusCode::PAYLOAD_TOO_LARGE => "payload_too_large",
            status if status.is_server_error() => "deployment_backend_failure",
            _ => "deployment_driver_failure",
        }
    }
}

impl IntoResponse for DriverError {
    fn into_response(self) -> Response {
        (self.0, axum::Json(json!({"error": self.1}))).into_response()
    }
}

/// SHA-256 digest of a bearer credential.
pub fn bearer_digest(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}

/// Compares an HTTP Bearer value with a retained credential digest.
#[must_use]
pub fn bearer_matches(value: &str, expected: &[u8; 32]) -> bool {
    let Some(token) = value.strip_prefix("Bearer ") else {
        return false;
    };
    let actual = bearer_digest(token.as_bytes());
    actual
        .iter()
        .zip(expected)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}

/// TCP address the driver listens on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverListen(pub SocketAddr);

/// Bounded failure while resolving the driver's listener from process configuration.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DriverListenConfigurationError {
    /// The required listener setting was absent or empty.
    #[error("driver listener configuration is missing")]
    Missing,
    /// The TCP listener setting was not a socket address.
    #[error("driver listener configuration is invalid")]
    InvalidAddress,
}

impl DriverListen {
    /// Reads `DRIVER_LISTEN`.
    ///
    /// # Errors
    ///
    /// Returns a bounded configuration error when it is absent or malformed.
    pub fn from_environment() -> Result<Self, DriverListenConfigurationError> {
        let value = control_domain::runtime_secrets::required_configuration("DRIVER_LISTEN")
            .map_err(|_| DriverListenConfigurationError::Missing)?;
        value
            .parse()
            .map(Self)
            .map_err(|_| DriverListenConfigurationError::InvalidAddress)
    }

    /// Binds the configured listener.
    ///
    /// # Errors
    ///
    /// Returns the operating-system bind error.
    pub async fn bind(self) -> Result<TcpListener, std::io::Error> {
        TcpListener::bind(self.0).await
    }
}

/// Authenticated HTTP capabilities retained by the driver after startup.
#[derive(Clone)]
pub struct DriverTransport {
    /// Bounded Docker Engine client.
    pub runtime: DriverRuntimeClient,
    /// Authenticated Rauthy administration client.
    pub rauthy: reqwest::Client,
}

/// Shared keyed resource locks used to serialize driver effects.
#[derive(Clone, Default)]
pub struct ResourceLockRegistry {
    locks: Arc<std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>>,
}

impl ResourceLockRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the stable lock for a bounded resource key.
    pub fn lock(&self, key: String) -> Result<Arc<Mutex<()>>, ResourceLockError> {
        let mut locks = self.locks.lock().map_err(|_| ResourceLockError::Poisoned)?;
        Ok(locks
            .entry(key)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone())
    }
}

/// Failure while accessing the driver resource-lock registry.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ResourceLockError {
    /// The registry mutex was poisoned by a failed holder.
    #[error("driver resource lock registry is poisoned")]
    Poisoned,
}

/// Validates and canonicalizes the driver's tenant DNS suffix.
pub fn validate_tenant_domain(value: &str) -> Result<String, TenantDomainError> {
    let value = value.trim().to_ascii_lowercase();
    if value.len() > 253
        || (!value.contains('.') && value != "localhost")
        || value.contains("..")
        || value.starts_with('.')
        || value.ends_with('.')
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
        })
    {
        return Err(TenantDomainError::Invalid);
    }
    Ok(value)
}

/// Invalid tenant-domain configuration.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum TenantDomainError {
    /// The value is not a bounded lower-case DNS suffix or localhost.
    #[error("driver tenant domain is invalid")]
    Invalid,
}

/// Validates an exact SHA-256 digest-pinned image reference.
pub fn validate_digest_pinned_image(value: &str) -> Result<String, DigestImageError> {
    let valid = value
        .rsplit_once("@sha256:")
        .is_some_and(|(repository, digest)| {
            !repository.trim().is_empty()
                && digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        });
    valid
        .then(|| value.to_owned())
        .ok_or(DigestImageError::Invalid)
}

/// Invalid image reference for a non-development driver environment.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum DigestImageError {
    /// The image is missing an exact lower-case SHA-256 digest.
    #[error("driver image must be digest pinned")]
    Invalid,
}

/// Validates a bounded filename for a scoped runtime job secret.
#[must_use]
pub fn valid_job_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        })
        && name != "."
        && name != ".."
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..")
}

/// Validates and renders a relative secret-mount scope.
pub fn validate_secret_relative_path(relative: &Path) -> Result<String, SecretPathError> {
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(SecretPathError::Invalid);
    }
    relative
        .to_str()
        .map(str::to_owned)
        .ok_or(SecretPathError::Utf8)
}

/// Invalid relative secret-mount scope.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum SecretPathError {
    /// The path is empty or contains a non-normal component.
    #[error("secret mount scope is invalid")]
    Invalid,
    /// The path cannot be represented as UTF-8.
    #[error("secret mount scope must be UTF-8")]
    Utf8,
}

/// Validates a workshop-scoped recovery storage reference.
pub fn validate_storage_ref(
    storage_ref: &str,
    workshop: &uuid::Uuid,
) -> Result<PathBuf, StorageRefError> {
    let components = storage_ref.split('/').collect::<Vec<_>>();
    if components.len() != 3
        || components[0] != "docker-backup"
        || components[1] != workshop.to_string()
        || components[2].parse::<uuid::Uuid>().is_err()
    {
        return Err(StorageRefError::Invalid);
    }
    Ok(components.iter().collect())
}

/// Validates the bounded hostname grammar used by driver route projections.
#[must_use]
pub fn validate_hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && !value.starts_with('.')
        && !value.ends_with('.')
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
        })
}

/// Renders the canonical compact tenant resource key.
#[must_use]
pub fn tenant_key(workshop: uuid::Uuid) -> String {
    workshop.simple().to_string()
}

/// Validates the closed resource-key grammar used by runtime backends.
#[must_use]
pub fn valid_resource_key(value: &str) -> bool {
    value.len() <= 180
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'/' | b'-' | b'_')
        })
}

/// Validates a bounded relative recovery-component path.
#[must_use]
pub fn safe_component_path(value: &str) -> bool {
    let path = Path::new(value);
    !path.is_absolute()
        && !path.as_os_str().is_empty()
        && path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_) | Component::CurDir))
}

/// Validates an exact lower-case, unprefixed SHA-256 hexadecimal digest.
#[must_use]
pub fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Validates deterministic runtime names used by container and unit records.
#[must_use]
pub fn valid_runtime_name(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

/// Validates a workshop-scoped S3 recovery reference and returns its key and ID.
pub fn validate_s3_storage_ref(
    storage_ref: &str,
    expected_bucket: &str,
    workshop: uuid::Uuid,
) -> Result<(String, uuid::Uuid), S3StorageRefError> {
    let prefix = storage_ref
        .strip_prefix(&format!("s3://{expected_bucket}/"))
        .ok_or(S3StorageRefError::Bucket)?;
    let parts = prefix.split('/').collect::<Vec<_>>();
    if parts.len() != 4
        || parts[0] != "workshops"
        || parts[1] != workshop.to_string()
        || parts[2] != "recovery"
    {
        return Err(S3StorageRefError::Prefix);
    }
    let recovery = parts[3]
        .parse()
        .map_err(|_| S3StorageRefError::RecoveryId)?;
    Ok((prefix.to_owned(), recovery))
}

/// Returns the runtime-secret directory adjacent to the validated job root.
#[must_use]
pub fn runtime_secret_root(job_secret_root: &Path) -> Option<PathBuf> {
    job_secret_root
        .parent()
        .map(|parent| parent.join("runtime"))
}

/// Invalid workshop-scoped recovery storage reference.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum StorageRefError {
    /// The reference does not match the canonical bounded grammar.
    #[error("storage reference is invalid")]
    Invalid,
}

/// Failure while validating a workshop-scoped S3 recovery reference.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum S3StorageRefError {
    /// The URI bucket did not match the expected bucket.
    #[error("S3 recovery bucket is invalid")]
    Bucket,
    /// The key prefix did not match the workshop recovery contract.
    #[error("S3 recovery prefix is invalid")]
    Prefix,
    /// The recovery identifier was not a UUID.
    #[error("S3 recovery ID is invalid")]
    RecoveryId,
}

/// Bounded Docker Engine client used by driver effects.
#[derive(Clone)]
pub struct DriverRuntimeClient {
    /// Underlying HTTP client.
    pub client: reqwest::Client,
}

impl DriverRuntimeClient {
    /// Builds a Docker Engine endpoint for the pinned API version: 1.45
    /// (Docker 26.0) is the first with volume subpath mounts, and Debian 13
    /// ships Docker 26.1.
    #[must_use]
    pub fn endpoint(&self, path: &str) -> String {
        format!("http://localhost/v1.45{path}")
    }
}

/// Privacy-safe failure while constructing driver HTTP capabilities.
#[derive(Debug, Error)]
pub enum DriverTransportError {
    /// The runtime HTTP client could not be constructed.
    #[error("driver runtime transport could not be constructed")]
    Runtime(#[source] reqwest::Error),
    /// The Rauthy authorization header could not be represented as HTTP data.
    #[error("driver Rauthy transport could not be constructed")]
    RauthyHeader(#[source] reqwest::header::InvalidHeaderValue),
    /// The Rauthy HTTP client could not be constructed.
    #[error("driver Rauthy transport could not be constructed")]
    Rauthy(#[source] reqwest::Error),
}

impl DriverTransport {
    /// Constructs both driver clients and consumes the Rauthy credential.
    pub fn construct(
        runtime_socket: Option<&Path>,
        rauthy_admin_key: SecretString,
    ) -> Result<Self, DriverTransportError> {
        let mut runtime_builder = control_domain::http_client::internal_service_builder(
            "mb-control-container-driver/runtime",
        )
        .timeout(Duration::from_secs(180));
        if let Some(socket) = runtime_socket {
            runtime_builder = runtime_builder.unix_socket(socket);
        }
        let runtime = runtime_builder
            .build()
            .map_err(DriverTransportError::Runtime)?;

        let key = rauthy_admin_key.expose_for_construction();
        let mut authorization = reqwest::header::HeaderValue::from_str(&format!("API-Key {key}"))
            .map_err(DriverTransportError::RauthyHeader)?;
        authorization.set_sensitive(true);
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::AUTHORIZATION, authorization);
        let rauthy = control_domain::http_client::internal_service_builder(
            "mb-control-container-driver/rauthy",
        )
        .default_headers(headers)
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(DriverTransportError::Rauthy)?;

        Ok(Self {
            runtime: DriverRuntimeClient { client: runtime },
            rauthy,
        })
    }
}

/// Validates a deterministic runtime container or volume name.
///
/// # Errors
///
/// Returns a bounded driver error for any other value.
pub fn validate_name(value: &str) -> Result<(), DriverError> {
    if valid_runtime_name(value) {
        Ok(())
    } else {
        Err(DriverError::internal("runtime name is invalid"))
    }
}

/// Serves the driver router until the process receives a shutdown signal.
///
/// # Errors
///
/// Returns the HTTP server's I/O error.
pub async fn serve_driver(listener: TcpListener, router: Router) -> Result<(), std::io::Error> {
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = control_domain::process_runtime::shutdown_signal().await;
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_matching_is_exact_and_digest_only() {
        let digest = bearer_digest(b"driver-secret");
        assert!(bearer_matches("Bearer driver-secret", &digest));
        assert!(!bearer_matches("bearer driver-secret", &digest));
        assert!(!bearer_matches("Bearer driver-secret ", &digest));
        assert!(!bearer_matches("Bearer other-secret", &digest));
        assert_eq!(digest.len(), 32);
    }

    #[test]
    fn resource_lock_registry_reuses_keys_and_separates_resources() {
        let registry = ResourceLockRegistry::new();
        let first = registry.lock("workshop/a".to_owned()).expect("lock");
        let repeat = registry.lock("workshop/a".to_owned()).expect("lock");
        let other = registry.lock("workshop/b".to_owned()).expect("lock");
        assert!(Arc::ptr_eq(&first, &repeat));
        assert!(!Arc::ptr_eq(&first, &other));
    }

    #[test]
    fn tenant_domain_validation_is_canonical_and_fail_closed() {
        assert_eq!(
            validate_tenant_domain(" Tenant.Example "),
            Ok("tenant.example".to_owned())
        );
        assert_eq!(
            validate_tenant_domain("localhost"),
            Ok("localhost".to_owned())
        );
        assert_eq!(
            validate_tenant_domain("tenant..example"),
            Err(TenantDomainError::Invalid)
        );
        assert_eq!(
            validate_tenant_domain("tenant_example"),
            Err(TenantDomainError::Invalid)
        );
    }

    #[test]
    fn digest_pinned_image_validation_rejects_unpinned_and_uppercase_values() {
        let digest = "a".repeat(64);
        assert_eq!(
            validate_digest_pinned_image(&format!("registry.example/app@sha256:{digest}")),
            Ok(format!("registry.example/app@sha256:{digest}"))
        );
        assert_eq!(
            validate_digest_pinned_image("registry.example/app:latest"),
            Err(DigestImageError::Invalid)
        );
        assert_eq!(
            validate_digest_pinned_image(&format!(
                "registry.example/app@sha256:{}",
                "A".repeat(64)
            )),
            Err(DigestImageError::Invalid)
        );
    }

    #[test]
    fn job_secret_name_validation_rejects_path_like_values() {
        assert!(valid_job_secret_name("pgpass"));
        assert!(valid_job_secret_name("odoo.conf"));
        assert!(!valid_job_secret_name("../pgpass"));
        assert!(!valid_job_secret_name(".hidden"));
        assert!(!valid_job_secret_name("UPPER"));
    }

    #[test]
    fn secret_relative_path_validation_rejects_traversal() {
        assert_eq!(
            validate_secret_relative_path(Path::new("jobs/pgpass")),
            Ok("jobs/pgpass".to_owned())
        );
        assert_eq!(
            validate_secret_relative_path(Path::new("../pgpass")),
            Err(SecretPathError::Invalid)
        );
        assert_eq!(
            validate_secret_relative_path(Path::new("")),
            Err(SecretPathError::Invalid)
        );
    }

    #[test]
    fn storage_reference_validation_binds_the_workshop_identity() {
        let workshop = uuid::Uuid::new_v4();
        let generation = uuid::Uuid::new_v4();
        let valid = format!("docker-backup/{workshop}/{generation}");
        assert_eq!(
            validate_storage_ref(&valid, &workshop).expect("storage ref"),
            PathBuf::from(&valid)
        );
        assert_eq!(
            validate_storage_ref(&valid, &uuid::Uuid::new_v4()),
            Err(StorageRefError::Invalid)
        );
        assert_eq!(
            validate_storage_ref("docker-backup/not-a-workshop/not-a-generation", &workshop),
            Err(StorageRefError::Invalid)
        );
    }

    #[test]
    fn hostname_validation_rejects_injection_and_unbounded_values() {
        assert!(validate_hostname("atelier.dev1.makersbrain.net"));
        assert!(!validate_hostname("atelier; return 200"));
        assert!(!validate_hostname(".hidden.example"));
        assert!(!validate_hostname(&"a".repeat(254)));
    }

    #[test]
    fn tenant_key_is_compact_and_stable() {
        let first = uuid::Uuid::new_v4();
        let second = uuid::Uuid::new_v4();
        assert_eq!(tenant_key(first).len(), 32);
        assert_ne!(tenant_key(first), tenant_key(second));
        assert!(!tenant_key(first).contains('-'));
    }

    #[test]
    fn resource_key_validation_is_closed_and_bounded() {
        assert!(valid_resource_key("workshop/odoo_blue"));
        assert!(!valid_resource_key("Workshop/odoo"));
        assert!(!valid_resource_key("workshop/../host"));
        assert!(!valid_resource_key(&"a".repeat(181)));
    }

    #[test]
    fn recovery_component_paths_are_relative_and_injection_safe() {
        assert!(safe_component_path("paperless/media.tar.zst.enc"));
        assert!(safe_component_path("./odoo-filestore"));
        assert!(!safe_component_path("../secrets"));
        assert!(!safe_component_path("/etc/passwd"));
        assert!(!safe_component_path("odoo/file name.enc"));
        assert!(!safe_component_path("odoo/file;touch-pwned.enc"));
    }

    #[test]
    fn sha256_hex_validation_is_exact_and_lowercase() {
        assert!(valid_sha256_hex(&"a".repeat(64)));
        assert!(!valid_sha256_hex(&"A".repeat(64)));
        assert!(!valid_sha256_hex(&"a".repeat(63)));
        assert!(!valid_sha256_hex(&format!("{}g", "a".repeat(63))));
    }

    #[test]
    fn runtime_name_validation_is_bounded_and_closed() {
        assert!(valid_runtime_name("mb-odoo_green"));
        assert!(!valid_runtime_name(""));
        assert!(!valid_runtime_name("MB-odoo"));
        assert!(!valid_runtime_name(&"a".repeat(129)));
    }

    #[test]
    fn s3_storage_references_bind_bucket_workshop_and_recovery_id() {
        let workshop = uuid::Uuid::new_v4();
        let recovery = uuid::Uuid::new_v4();
        let reference = format!("s3://bucket/workshops/{workshop}/recovery/{recovery}");
        assert_eq!(
            validate_s3_storage_ref(&reference, "bucket", workshop).unwrap(),
            (
                format!("workshops/{workshop}/recovery/{recovery}"),
                recovery
            )
        );
        assert_eq!(
            validate_s3_storage_ref(&reference, "other", workshop),
            Err(S3StorageRefError::Bucket)
        );
    }

    #[test]
    fn runtime_secret_root_is_adjacent_to_the_job_root() {
        assert_eq!(
            runtime_secret_root(Path::new("/run/mb-backup-secrets/jobs")),
            Some(PathBuf::from("/run/mb-backup-secrets/runtime"))
        );
        assert_eq!(
            runtime_secret_root(Path::new("jobs")),
            Some(PathBuf::from("runtime"))
        );
    }
}
