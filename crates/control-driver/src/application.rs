//! Driver application construction and listener ownership.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use control_domain::IntegrationError;
use control_runtime_secrets::SecretString;
use rand::distr::{Alphanumeric, SampleString};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::runtime::RuntimeBackendKind;
use crate::task_supervision::{
    DrainError, DriverTaskSupervisorHandle, DriverTaskSupervisorLifecycle,
};

/// Bounded HTTP error projected by driver application handlers.
#[derive(Debug)]
pub struct DriverError(pub StatusCode, pub String);

impl From<crate::runtime::RuntimeError> for DriverError {
    fn from(error: crate::runtime::RuntimeError) -> Self {
        Self::internal(error.to_string())
    }
}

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

/// Digest-bound route-projection admission contract.
#[derive(Clone)]
pub struct RouteProjectionContract {
    /// Positive route generation number.
    pub generation: i64,
    /// SHA-256 digest of the canonical projection payload.
    pub digest: String,
    /// Route disposition (`present` or `absent`).
    pub disposition: String,
}

/// Parses and verifies an optional digest-bound route projection contract.
pub fn parse_route_projection_contract(
    payload: &Value,
) -> Result<Option<RouteProjectionContract>, DriverError> {
    let generation = payload.get("route_generation");
    let digest = payload.get("route_projection_digest");
    if generation.is_none() && digest.is_none() {
        return Ok(None);
    }
    let generation = generation
        .and_then(Value::as_i64)
        .filter(|value| *value > 0)
        .ok_or_else(|| DriverError::bad("route projection generation is invalid"))?;
    let digest = digest
        .and_then(Value::as_str)
        .filter(|value| {
            value.len() == 71
                && value.starts_with("sha256:")
                && value[7..]
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        .ok_or_else(|| DriverError::bad("route projection digest is invalid"))?;
    let disposition = match payload.get("route_disposition") {
        None => "present",
        Some(Value::String(value)) if matches!(value.as_str(), "present" | "absent") => value,
        _ => return Err(DriverError::bad("route projection disposition is invalid")),
    };
    let mut projection = payload.clone();
    let object = projection
        .as_object_mut()
        .ok_or_else(|| DriverError::bad("route projection must be an object"))?;
    object.remove("route_generation");
    object.remove("route_projection_digest");
    object.remove("route_disposition");
    let canonical = serde_jcs::to_vec(&projection)
        .map_err(|_| DriverError::bad("route projection is not canonicalizable"))?;
    let computed = format!("sha256:{:x}", Sha256::digest(canonical));
    if computed != digest {
        return Err(DriverError(
            StatusCode::CONFLICT,
            "route projection digest does not match its payload".into(),
        ));
    }
    Ok(Some(RouteProjectionContract {
        generation,
        digest: digest.to_owned(),
        disposition: disposition.to_owned(),
    }))
}

/// Validates bounded custom-hostname entries and returns canonical pairs.
pub fn parse_custom_hostname_pairs(payload: &Value) -> Result<Vec<(String, bool)>, DriverError> {
    let Some(values) = payload.get("custom_hostnames") else {
        return Ok(Vec::new());
    };
    let values = values
        .as_array()
        .filter(|values| values.len() <= 20)
        .ok_or_else(|| DriverError::bad("custom_hostnames must be a bounded array"))?;
    let mut result = Vec::with_capacity(values.len());
    let mut canonical_seen = false;
    let mut unique = std::collections::HashSet::new();
    for value in values {
        let object = value
            .as_object()
            .filter(|object| {
                object.len() == 2
                    && object.contains_key("hostname")
                    && object.contains_key("canonical")
            })
            .ok_or_else(|| DriverError::bad("custom hostname route is invalid"))?;
        let hostname = validated_hostname(value, "hostname")?.to_owned();
        let canonical = object
            .get("canonical")
            .and_then(Value::as_bool)
            .ok_or_else(|| DriverError::bad("custom hostname canonical flag is invalid"))?;
        if !unique.insert(hostname.clone()) || (canonical && canonical_seen) {
            return Err(DriverError::bad("custom hostname routes conflict"));
        }
        canonical_seen |= canonical;
        result.push((hostname, canonical));
    }
    Ok(result)
}

/// Release-operation lease carried by authenticated driver request headers.
#[derive(Clone)]
pub struct ControlOperationLease {
    /// Durable operation identifier.
    pub id: Uuid,
    /// Monotonic operation attempt.
    pub attempt: i32,
    /// Lease owner identity.
    pub owner: String,
}

/// Parses a required release-operation lease from request headers.
pub fn release_control_operation(
    headers: &HeaderMap,
) -> Result<ControlOperationLease, DriverError> {
    let value = |name: &'static str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty() && value.len() <= 200)
            .ok_or_else(|| DriverError::bad("release operation lease headers are required"))
    };
    let id = Uuid::parse_str(value("x-control-operation-id")?)
        .map_err(|_| DriverError::bad("release operation id is invalid"))?;
    let attempt = value("x-control-operation-attempt")?
        .parse::<i32>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| DriverError::bad("release operation attempt is invalid"))?;
    Ok(ControlOperationLease {
        id,
        attempt,
        owner: value("x-control-operation-lease-owner")?.to_owned(),
    })
}

/// Parses an optional release-operation lease from request headers.
pub fn optional_control_operation(
    headers: &HeaderMap,
) -> Result<Option<ControlOperationLease>, DriverError> {
    let attempt = headers.get("x-control-operation-attempt");
    let owner = headers.get("x-control-operation-lease-owner");
    if attempt.is_none() && owner.is_none() {
        return Ok(None);
    }
    if attempt.is_none() || owner.is_none() {
        return Err(DriverError::bad(
            "operation attempt and lease owner headers must be supplied together",
        ));
    }
    release_control_operation(headers).map(Some)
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

/// Builds a read-only Docker or Quadlet secret mount payload.
///
/// # Errors
///
/// Returns a bounded driver error when the relative secret path is invalid.
pub fn secret_mount_payload(
    backend: RuntimeBackendKind,
    source: &str,
    relative: &Path,
    target: &str,
) -> Result<serde_json::Value, DriverError> {
    let relative = validate_secret_relative_path(relative)
        .map_err(|error| DriverError::internal(error.to_string()))?;
    Ok(match backend {
        RuntimeBackendKind::Docker => json!({
            "Type":"volume",
            "Source":source,
            "Target":target,
            "ReadOnly":true,
            "VolumeOptions":{"Subpath":relative}
        }),
        RuntimeBackendKind::Quadlet => json!({
            "Type":"bind",
            "Source":Path::new(source).join(relative),
            "Target":target,
            "ReadOnly":true
        }),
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
    let serialized = serde_json::to_string(credentials).map_err(DriverError::internal)?;
    write_secret(&path, &serialized).map_err(DriverError::internal)?;
    Ok(json!({
        "secret_ref": format!("docker/{workshop}/carrier/{id}"),
        "stored": true
    }))
}

/// Projects a release-admission outcome into its stable driver response.
#[must_use]
pub fn release_admission_error(outcome: &str) -> DriverError {
    match outcome {
        "busy" => DriverError(
            StatusCode::SERVICE_UNAVAILABLE,
            "shared release resource is busy".into(),
        ),
        "route_busy" => DriverError(
            StatusCode::SERVICE_UNAVAILABLE,
            "a workshop route executor is busy".into(),
        ),
        "route_uninitialized" => DriverError(
            StatusCode::SERVICE_UNAVAILABLE,
            "a workshop route is not initialized".into(),
        ),
        "fleet_not_empty" => DriverError(
            StatusCode::CONFLICT,
            "initial release preparation requires an empty fleet".into(),
        ),
        "quarantined" | "route_quarantined" => DriverError(
            StatusCode::SERVICE_UNAVAILABLE,
            "release or workshop route state requires reconciliation".into(),
        ),
        "upstream_lease_lost" => DriverError(
            StatusCode::SERVICE_UNAVAILABLE,
            "release worker lease is no longer current".into(),
        ),
        "digest_conflict" => DriverError(
            StatusCode::CONFLICT,
            "release target or idempotency key was reused with different payload".into(),
        ),
        "failed" => DriverError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "release driver operation previously failed".into(),
        ),
        "invalid_fleet" => DriverError::bad("release fleet snapshot is not admissible"),
        _ => DriverError::bad("release lease admission was invalid"),
    }
}

/// Stable wire error code for inconclusive fleet reconciliation.
pub const FLEET_RECONCILIATION_INCONCLUSIVE_CODE: &str = "release_reconciliation_inconclusive";
/// Stable wire message for inconclusive fleet reconciliation.
pub const FLEET_RECONCILIATION_INCONCLUSIVE_MESSAGE: &str =
    "fleet release forward observation was inconclusive";

/// Creates the recovery-owned response for an inconclusive fleet observation.
#[must_use]
pub fn fleet_reconciliation_inconclusive() -> DriverError {
    DriverError(
        StatusCode::SERVICE_UNAVAILABLE,
        FLEET_RECONCILIATION_INCONCLUSIVE_MESSAGE.into(),
    )
}

/// Creates a private directory with the driver's standard mode.
pub fn secure_directory(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o750))
}

/// Normalizes the mounted tenant-secret tree to the driver’s expected modes.
pub fn normalize_secret_permissions(root: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let tenants = root.join("docker");
    std::fs::create_dir_all(&tenants)?;
    std::fs::set_permissions(&tenants, std::fs::Permissions::from_mode(0o750))?;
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
                }
            } else if file_type.is_file() {
                std::fs::set_permissions(secret.path(), std::fs::Permissions::from_mode(0o640))?;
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
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if value.is_empty()
        || value.len() > 65_536
        || value.bytes().any(|byte| matches!(byte, b'\r' | b'\n'))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "secret must be a bounded non-empty single line",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("secret path has no parent"))?;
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
    normalize_secret_permissions(&config.secret_root)?;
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

    let expected_odoo_client_root = match config.backend {
        crate::runtime::RuntimeBackendKind::Docker => PathBuf::from("/run/mb-odoo-client-secrets"),
        crate::runtime::RuntimeBackendKind::Quadlet => {
            Path::new(&config.runtime_secret_source).join("runtime/odoo-clients")
        }
    };
    if config.odoo_client_secret_root != expected_odoo_client_root {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "DRIVER_ODOO_CLIENT_SECRET_ROOT must use the isolated Odoo client mount",
        ));
    }
    std::fs::create_dir_all(&config.odoo_client_secret_root)?;
    normalize_secret_permissions(&config.odoo_client_secret_root)?;
    if config.backend == crate::runtime::RuntimeBackendKind::Docker {
        std::os::unix::fs::chown(
            &config.odoo_client_secret_root,
            Some(config.odoo_uid),
            Some(config.odoo_gid),
        )?;
    }

    let expected_paperless_client_root = match config.backend {
        crate::runtime::RuntimeBackendKind::Docker => {
            PathBuf::from("/run/mb-paperless-client-secrets")
        }
        crate::runtime::RuntimeBackendKind::Quadlet => {
            Path::new(&config.runtime_secret_source).join("runtime/paperless-clients")
        }
    };
    if config.paperless_client_secret_root != expected_paperless_client_root {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "DRIVER_PAPERLESS_CLIENT_SECRET_ROOT must use the isolated Paperless client mount",
        ));
    }
    std::fs::create_dir_all(&config.paperless_client_secret_root)?;
    normalize_secret_permissions(&config.paperless_client_secret_root)?;

    let expected_job_root = match config.backend {
        crate::runtime::RuntimeBackendKind::Docker => PathBuf::from("/run/mb-backup-secrets/jobs"),
        crate::runtime::RuntimeBackendKind::Quadlet => {
            Path::new(&config.runtime_secret_source).join("jobs")
        }
    };
    if config.job_secret_root != expected_job_root {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "DRIVER_JOB_SECRET_ROOT must use the scoped runtime job-secret directory",
        ));
    }
    secure_directory(&config.job_secret_root)?;
    if config.backend == crate::runtime::RuntimeBackendKind::Docker {
        clear_stale_job_secrets(&config.job_secret_root)?;
    } else {
        validate_retained_job_secrets(&config.job_secret_root)?;
    }
    secure_directory(
        config
            .job_secret_root
            .parent()
            .ok_or_else(|| std::io::Error::other("validated job-secret root has no parent"))?
            .join("runtime")
            .as_path(),
    )?;
    std::fs::create_dir_all(&config.route_root)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config.route_root, std::fs::Permissions::from_mode(0o750))?;
    }
    crate::host_guard::SharedOdooHostGuard::prepare(&config.route_root)?;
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
        let mut body = json!({"error": self.1});
        if self.0 == StatusCode::SERVICE_UNAVAILABLE
            && body.get("error").and_then(serde_json::Value::as_str)
                == Some(FLEET_RECONCILIATION_INCONCLUSIVE_MESSAGE)
        {
            body["error_code"] = json!(FLEET_RECONCILIATION_INCONCLUSIVE_CODE);
        }
        (self.0, axum::Json(body)).into_response()
    }
}

impl From<crate::route_projection::RouteProjectionError> for DriverError {
    fn from(error: crate::route_projection::RouteProjectionError) -> Self {
        Self::internal(error)
    }
}

impl From<crate::executor_quiescence::ExecutorObservationError> for DriverError {
    fn from(error: crate::executor_quiescence::ExecutorObservationError) -> Self {
        Self::internal(error)
    }
}

impl From<crate::route_generation_fs::GenerationIdentityError> for DriverError {
    fn from(error: crate::route_generation_fs::GenerationIdentityError) -> Self {
        Self::internal(error)
    }
}

/// Hashes a bearer credential for secret-free long-lived driver state.
#[must_use]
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

/// Process-selected listener transport preserving both driver-server modes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriverListen {
    /// Explicit TCP address used by `control-docker-driver`.
    Tcp(SocketAddr),
    /// Systemd-activated Unix socket used by `control-container-driver`.
    SystemdUnix(PathBuf),
}

/// Bounded failure while resolving the driver's listener from process configuration.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DriverListenConfigurationError {
    /// The required listener setting was absent or empty.
    #[error("driver listener configuration is missing")]
    Missing,
    /// The TCP listener setting was not a socket address.
    #[error("driver listener configuration is invalid")]
    InvalidAddress,
    /// The systemd runtime directory is required for the Quadlet backend.
    #[error("driver systemd runtime directory is missing")]
    MissingRuntimeDirectory,
    /// The inherited Unix socket is not below the configured runtime directory.
    #[error("driver Unix socket must be an absolute path below the systemd runtime directory")]
    InvalidUnixSocket,
}

impl DriverListen {
    /// Resolves and validates the listener settings for a selected backend.
    ///
    /// This keeps backend-specific process configuration at the driver boundary;
    /// callers receive only the typed listener transport and cannot bypass the
    /// Quadlet path containment check.
    ///
    /// # Errors
    ///
    /// Returns a bounded configuration error when the required setting is
    /// absent, malformed, or outside the configured systemd runtime directory.
    pub fn from_environment(
        backend: RuntimeBackendKind,
        systemd_runtime_dir: Option<&std::path::Path>,
    ) -> Result<Self, DriverListenConfigurationError> {
        let value = control_runtime_secrets::required_configuration(match backend {
            RuntimeBackendKind::Docker => "DRIVER_LISTEN",
            RuntimeBackendKind::Quadlet => "DRIVER_UNIX_SOCKET",
        })
        .map_err(|_| DriverListenConfigurationError::Missing)?;
        Self::from_value(backend, Some(value.as_str()), systemd_runtime_dir)
    }

    fn from_value(
        backend: RuntimeBackendKind,
        value: Option<&str>,
        systemd_runtime_dir: Option<&std::path::Path>,
    ) -> Result<Self, DriverListenConfigurationError> {
        let value = value.ok_or(DriverListenConfigurationError::Missing)?;
        match backend {
            RuntimeBackendKind::Docker => value
                .parse()
                .map(Self::Tcp)
                .map_err(|_| DriverListenConfigurationError::InvalidAddress),
            RuntimeBackendKind::Quadlet => {
                let runtime_dir = systemd_runtime_dir
                    .ok_or(DriverListenConfigurationError::MissingRuntimeDirectory)?;
                let socket = PathBuf::from(value);
                if !socket.is_absolute() || !socket.starts_with(runtime_dir) {
                    return Err(DriverListenConfigurationError::InvalidUnixSocket);
                }
                Ok(Self::SystemdUnix(socket))
            }
        }
    }

    /// Binds the configured listener, including systemd socket activation.
    ///
    /// Keeping listener acquisition here ensures binary composition cannot
    /// bypass the driver's transport contract or duplicate descriptor logic.
    ///
    /// # Errors
    ///
    /// Returns the operating-system bind or socket-adoption error.
    pub async fn bind(self) -> Result<DriverListener, std::io::Error> {
        match self {
            Self::Tcp(address) => TcpListener::bind(address).await.map(DriverListener::Tcp),
            Self::SystemdUnix(path) => {
                let listener = control_driver_os::adopt_systemd_unix_listener(&path)
                    .map_err(std::io::Error::other)?;
                UnixListener::from_std(listener).map(DriverListener::Unix)
            }
        }
    }
}

/// Owned asynchronous listener; inherited raw descriptors never cross this boundary.
pub enum DriverListener {
    /// Bound development TCP listener.
    Tcp(TcpListener),
    /// Safely adopted systemd Unix listener.
    Unix(UnixListener),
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

/// Projects startup readiness and task admission into an HTTP status.
#[must_use]
pub fn readiness_status(startup_ready: bool, accepting_tasks: bool) -> axum::http::StatusCode {
    if startup_ready && accepting_tasks {
        axum::http::StatusCode::OK
    } else {
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    }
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
    /// Builds a Docker Engine endpoint for the pinned API version.
    #[must_use]
    pub fn endpoint(&self, path: &str) -> String {
        format!("http://localhost/v1.47{path}")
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
        let mut runtime_builder =
            control_http_client::internal_service_builder("mb-control-container-driver/runtime")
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
        let rauthy =
            control_http_client::internal_service_builder("mb-control-container-driver/rauthy")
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

/// HTTP router and lifecycle owner composed by a driver binary.
pub struct DriverServerApplication<L> {
    router: Router,
    lifecycle: L,
}

/// Failure while serving the driver or draining its admitted tasks.
#[derive(Debug, Error)]
pub enum DriverServerError {
    /// The HTTP server terminated with an I/O error.
    #[error("driver HTTP server failed")]
    Http(#[source] std::io::Error),
    /// An admitted task failed while the driver was draining.
    #[error("driver task drain failed")]
    Drain(DrainError),
    /// The operating-system shutdown signal could not be received.
    #[error("driver shutdown signal failed")]
    Shutdown,
}

/// Generic lifecycle owner that keeps application state alive while tasks drain.
#[derive(Clone)]
pub struct DriverLifecycle {
    supervisor: Arc<DriverTaskSupervisorLifecycle>,
    _state: Arc<dyn Send + Sync>,
}

/// Startup admission capability backed by the driver task supervisor.
#[derive(Clone)]
pub struct DriverAdmission {
    supervisor: DriverTaskSupervisorHandle,
}

impl DriverAdmission {
    /// Creates an admission capability from the supervisor handle.
    #[must_use]
    pub fn new(supervisor: DriverTaskSupervisorHandle) -> Self {
        Self { supervisor }
    }

    /// Returns whether startup currently accepts new work.
    #[must_use]
    pub fn is_accepting(&self) -> bool {
        self.supervisor.is_accepting()
    }
}

impl DriverLifecycle {
    /// Creates a lifecycle owner for the supplied state and supervisor.
    #[must_use]
    pub fn new<S: Send + Sync + 'static>(
        supervisor: DriverTaskSupervisorLifecycle,
        state: Arc<S>,
    ) -> Self {
        Self {
            supervisor: Arc::new(supervisor),
            _state: state,
        }
    }

    /// Starts graceful draining and rejects new admitted work.
    pub fn begin_draining(&self) {
        self.supervisor.begin_draining();
    }

    /// Returns whether new work is currently admitted.
    #[must_use]
    pub fn is_accepting(&self) -> bool {
        self.supervisor.is_accepting()
    }

    /// Drains all owned tasks and reports any bounded task failures.
    pub async fn shutdown(&self) -> Result<(), DrainError> {
        self.supervisor.drain().await.map(|_| ())
    }
}

impl<L> DriverServerApplication<L> {
    /// Creates a server application from its router and lifecycle owner.
    #[must_use]
    pub fn new(router: Router, lifecycle: L) -> Self {
        Self { router, lifecycle }
    }

    /// Separates the router from the lifecycle while preserving ownership.
    pub fn into_parts(self) -> (Router, L) {
        (self.router, self.lifecycle)
    }
}

/// Serves a composed driver router and drains admitted work on shutdown.
pub async fn serve_driver(
    listener: DriverListener,
    router: Router,
    lifecycle: DriverLifecycle,
) -> Result<(), DriverServerError> {
    let (cancel, cancelled) = tokio::sync::oneshot::channel();
    let signal_lifecycle = lifecycle.clone();
    let outcome = match listener {
        DriverListener::Tcp(listener) => {
            let server = axum::serve(listener, router).with_graceful_shutdown(async move {
                let _ = cancelled.await;
            });
            control_process_runtime::supervise_shutdown(
                control_process_runtime::shutdown_signal(),
                async move { server.await },
                move || {
                    signal_lifecycle.begin_draining();
                    let _ = cancel.send(());
                },
            )
            .await
        }
        DriverListener::Unix(listener) => {
            let server = axum::serve(listener, router).with_graceful_shutdown(async move {
                let _ = cancelled.await;
            });
            control_process_runtime::supervise_shutdown(
                control_process_runtime::shutdown_signal(),
                async move { server.await },
                move || {
                    signal_lifecycle.begin_draining();
                    let _ = cancel.send(());
                },
            )
            .await
        }
    };
    lifecycle.begin_draining();
    let drain = lifecycle.shutdown().await;
    if let Err(error) = outcome.service {
        return Err(DriverServerError::Http(error));
    }
    if let Err(error) = drain {
        return Err(DriverServerError::Drain(error));
    }
    if outcome.signal_failed() {
        return Err(DriverServerError::Shutdown);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_configuration_rejects_missing_or_malformed_values() {
        assert_eq!(
            DriverListen::from_value(RuntimeBackendKind::Docker, None, None),
            Err(DriverListenConfigurationError::Missing)
        );
        assert_eq!(
            DriverListen::from_value(RuntimeBackendKind::Docker, Some("not-an-address"), None),
            Err(DriverListenConfigurationError::InvalidAddress)
        );
    }

    #[test]
    fn quadlet_listener_configuration_is_contained_by_runtime_directory() {
        let runtime = std::path::Path::new("/run/mb-driver");
        assert_eq!(
            DriverListen::from_value(
                RuntimeBackendKind::Quadlet,
                Some("/run/mb-driver/driver.sock"),
                Some(runtime)
            ),
            Ok(DriverListen::SystemdUnix(std::path::PathBuf::from(
                "/run/mb-driver/driver.sock"
            )))
        );
        assert_eq!(
            DriverListen::from_value(
                RuntimeBackendKind::Quadlet,
                Some("/run/other/driver.sock"),
                Some(runtime)
            ),
            Err(DriverListenConfigurationError::InvalidUnixSocket)
        );
    }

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
    fn readiness_requires_both_startup_and_admission() {
        assert_eq!(readiness_status(true, true), axum::http::StatusCode::OK);
        assert_eq!(
            readiness_status(false, true),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            readiness_status(true, false),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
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

    #[tokio::test]
    async fn uncertain_release_response_keeps_worker_reconciliation_owned() {
        let response = fleet_reconciliation_inconclusive().into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error_code"], "release_reconciliation_inconclusive");
    }
}
