//! Process startup configuration for the deployment driver.

use std::path::{Path, PathBuf};

use control_runtime_secrets::SecretResolutionError;
use thiserror::Error;

use crate::application::DriverListen;
use crate::application::{validate_digest_pinned_image, validate_tenant_domain};
use crate::recovery_contracts::S3BackupConfig;
use crate::runtime::RuntimeBackendKind;

/// Bounded failure while loading driver process configuration.
#[derive(Debug, Error)]
pub enum DriverConfigError {
    /// A required setting was not provided.
    #[error("{0} is required")]
    Missing(&'static str),
    /// A setting violated its startup contract.
    #[error("{name} is invalid: {reason}")]
    Invalid {
        /// Setting that failed validation.
        name: &'static str,
        /// Bounded validation explanation.
        reason: String,
    },
    /// A setting could not be parsed as its required type.
    #[error("{name} could not be parsed: {reason}")]
    Parse {
        /// Setting that failed parsing.
        name: &'static str,
        /// Bounded parse explanation.
        reason: String,
    },
}

/// Validated driver startup values consumed by the driver application.
///
/// These values are process-bootstrap inputs. `build_application` consumes
/// the one-shot secret fields before retaining runtime state.
#[derive(Clone)]
pub struct DriverStartupConfig {
    /// Selected listener.
    pub listen: DriverListen,
    /// Digest of the ordinary driver bearer credential.
    pub token_digest: [u8; 32],
    /// Digest of the privacy-export bearer credential.
    pub privacy_token_digest: [u8; 32],
    /// Selected runtime backend.
    pub backend: RuntimeBackendKind,
    /// Optional Docker runtime socket.
    pub runtime_socket: Option<PathBuf>,
    /// Quadlet unit root.
    pub quadlet_root: Option<PathBuf>,
    /// Systemd runtime directory.
    pub systemd_runtime_dir: Option<PathBuf>,
    /// Image-grant root.
    pub image_grant_root: Option<PathBuf>,
    /// Whether raw Podman migration is allowed.
    pub allow_raw_podman_migration: bool,
    /// Driver database URL consumed during startup.
    pub database_url: Option<String>,
    /// PostgreSQL administrator URL, scrubbed before retention.
    pub postgres_admin_url: String,
    /// PostgreSQL administrator username.
    pub postgres_admin_user: String,
    /// PostgreSQL administrator password consumed during startup.
    pub postgres_admin_password: Option<String>,
    /// Path for the PostgreSQL administrator password file.
    pub postgres_admin_password_path: PathBuf,
    /// PostgreSQL host.
    pub postgres_host: String,
    /// PostgreSQL port.
    pub postgres_port: u16,
    /// Optional PostgreSQL CA source.
    pub postgres_ca_source: Option<PathBuf>,
    /// Odoo PostgreSQL password consumed during startup.
    pub odoo_postgres_password: Option<String>,
    /// Path for the Odoo PostgreSQL password file.
    pub odoo_postgres_password_path: PathBuf,
    /// Odoo bridge token consumed during startup.
    pub odoo_bridge_token: Option<String>,
    /// Path for the Odoo bridge token file.
    pub odoo_bridge_token_path: PathBuf,
    /// Extension-helper image.
    pub extension_helper_image: String,
    /// PostgreSQL image.
    pub postgres_image: String,
    /// Optional Paperless image.
    pub paperless_image: Option<String>,
    /// Workspace resource namespace.
    pub workspace_namespace: String,
    /// Runtime network name.
    pub docker_network: String,
    /// Odoo volume name.
    pub odoo_volume: String,
    /// Odoo UID.
    pub odoo_uid: u32,
    /// Odoo GID.
    pub odoo_gid: u32,
    /// Backup volume name.
    pub backup_volume: String,
    /// Odoo data root.
    pub odoo_data_root: PathBuf,
    /// Backup root.
    pub backup_root: PathBuf,
    /// Optional backup-agent image.
    pub backup_agent_image: Option<String>,
    /// Optional S3 backup configuration.
    pub s3_backup: Option<S3BackupConfig>,
    /// Redis address.
    pub redis_address: String,
    /// Redis administrator address.
    pub redis_admin_address: String,
    /// Driver secret root.
    pub secret_root: PathBuf,
    /// Odoo client secret root.
    pub odoo_client_secret_root: PathBuf,
    /// Paperless client secret root.
    pub paperless_client_secret_root: PathBuf,
    /// Runtime secret source.
    pub runtime_secret_source: String,
    /// Recovery secret source.
    pub recovery_secret_source: String,
    /// Per-job secret root.
    pub job_secret_root: PathBuf,
    /// Generated route root.
    pub route_root: PathBuf,
    /// Validated tenant domain.
    pub tenant_domain: String,
    /// Gateway container name.
    pub gateway_container: String,
    /// Odoo base URL.
    pub odoo_base_url: String,
    /// Control internal URL.
    pub control_internal_url: String,
    /// Rauthy administrator URL.
    pub rauthy_admin_url: String,
    /// Rauthy administrator key consumed during startup.
    pub rauthy_admin_key: Option<String>,
    /// OIDC issuer URL.
    pub oidc_issuer: String,
    /// Public URL scheme.
    pub public_scheme: String,
    /// Optional public port.
    pub public_port: Option<u16>,
}

/// Removes the administrator password before retaining a PostgreSQL URL in
/// long-lived driver state.
pub fn scrub_postgres_admin_url(value: &str) -> Result<String, DriverConfigError> {
    let mut url = url::Url::parse(value).map_err(|error| DriverConfigError::Invalid {
        name: "DRIVER_POSTGRES_ADMIN_URL",
        reason: format!("must be a valid PostgreSQL URL: {error}"),
    })?;
    url.set_password(None)
        .map_err(|_| DriverConfigError::Invalid {
            name: "DRIVER_POSTGRES_ADMIN_URL",
            reason: "password could not be removed safely".into(),
        })?;
    Ok(url.to_string())
}

impl DriverStartupConfig {
    /// Loads and validates the complete driver process environment.
    pub fn from_environment() -> Result<Self, DriverConfigError> {
        let environment = required("DRIVER_ENVIRONMENT")?;
        let backend = RuntimeBackendKind::parse(&required("DRIVER_BACKEND")?)
            .map_err(|_| invalid("DRIVER_BACKEND", "must be docker or quadlet"))?;
        if backend == RuntimeBackendKind::Docker && environment != "development" {
            return Err(invalid(
                "DRIVER_ENVIRONMENT",
                "the Docker socket driver is development-only; staging and production must use the infrastructure driver",
            ));
        }
        if !matches!(
            environment.as_str(),
            "development" | "staging" | "production"
        ) {
            return Err(invalid(
                "DRIVER_ENVIRONMENT",
                "must be development, staging, or production",
            ));
        }
        let runtime_socket = optional("DRIVER_RUNTIME_SOCKET")?.map(PathBuf::from);
        if backend == RuntimeBackendKind::Docker
            && runtime_socket
                .as_ref()
                .is_none_or(|path| !path.is_absolute())
        {
            return Err(invalid(
                "DRIVER_RUNTIME_SOCKET",
                "must be an absolute Unix-socket path for Docker",
            ));
        }
        if backend == RuntimeBackendKind::Quadlet && runtime_socket.is_some() {
            return Err(invalid(
                "DRIVER_RUNTIME_SOCKET",
                "is forbidden for the Quadlet backend",
            ));
        }
        let quadlet_root = optional("DRIVER_QUADLET_ROOT")?.map(PathBuf::from);
        let systemd_runtime_dir = optional("DRIVER_SYSTEMD_RUNTIME_DIR")?.map(PathBuf::from);
        let image_grant_root = optional("DRIVER_IMAGE_GRANT_ROOT")?.map(PathBuf::from);
        let allow_raw_podman_migration = optional("DRIVER_ALLOW_RAW_PODMAN_MIGRATION")?
            .as_deref()
            .map(str::parse::<bool>)
            .transpose()
            .map_err(|error| parse_error("DRIVER_ALLOW_RAW_PODMAN_MIGRATION", error))?
            .unwrap_or(false);
        if allow_raw_podman_migration && environment != "staging" {
            return Err(invalid(
                "DRIVER_ALLOW_RAW_PODMAN_MIGRATION",
                "is allowed only in staging",
            ));
        }
        if backend == RuntimeBackendKind::Quadlet
            && [
                quadlet_root.as_ref(),
                systemd_runtime_dir.as_ref(),
                image_grant_root.as_ref(),
            ]
            .into_iter()
            .any(|path| path.is_none_or(|path| !path.is_absolute()))
        {
            return Err(invalid(
                "DRIVER_QUADLET_ROOT",
                "Quadlet roots must be absolute",
            ));
        }
        let public_scheme = required("DRIVER_PUBLIC_SCHEME")?;
        if !matches!(public_scheme.as_str(), "http" | "https") {
            return Err(invalid("DRIVER_PUBLIC_SCHEME", "must be http or https"));
        }
        let public_port = optional("DRIVER_PUBLIC_PORT")?
            .map(|value| parse_value("DRIVER_PUBLIC_PORT", value))
            .transpose()?;
        let postgres_admin_url = required_secret("DRIVER_POSTGRES_ADMIN_URL")?;
        let parsed_admin_url = url::Url::parse(&postgres_admin_url)
            .map_err(|error| parse_error("DRIVER_POSTGRES_ADMIN_URL", error))?;
        let postgres_admin_user = parsed_admin_url.username().to_owned();
        let postgres_admin_password = parsed_admin_url
            .password()
            .ok_or_else(|| invalid("DRIVER_POSTGRES_ADMIN_URL", "must contain a password"))?
            .to_owned();
        if postgres_admin_user.is_empty() {
            return Err(invalid(
                "DRIVER_POSTGRES_ADMIN_URL",
                "must contain a username",
            ));
        }
        let backup_agent_image = optional("DRIVER_BACKUP_AGENT_IMAGE")?;
        let s3_backup = parse_s3(backup_agent_image.as_deref())?;
        let token = required_secret("DRIVER_TOKEN")?;
        let privacy_token = required_secret("DRIVER_PRIVACY_TOKEN")?;
        if token == privacy_token {
            return Err(invalid(
                "DRIVER_PRIVACY_TOKEN",
                "must differ from DRIVER_TOKEN",
            ));
        }
        let token_digest = crate::application::bearer_digest(token.as_bytes());
        let privacy_token_digest = crate::application::bearer_digest(privacy_token.as_bytes());
        let runtime_secret_source = required("DRIVER_RUNTIME_SECRET_SOURCE")?;
        let recovery_secret_source = required("DRIVER_RECOVERY_SECRET_SOURCE")?;
        if backend == RuntimeBackendKind::Quadlet
            && !Path::new(&runtime_secret_source).is_absolute()
        {
            return Err(invalid(
                "DRIVER_RUNTIME_SECRET_SOURCE",
                "must be an absolute host path for Podman",
            ));
        }
        if backend == RuntimeBackendKind::Quadlet
            && !Path::new(&recovery_secret_source).is_absolute()
        {
            return Err(invalid(
                "DRIVER_RECOVERY_SECRET_SOURCE",
                "must be an absolute host path for Podman",
            ));
        }
        if recovery_secret_source == runtime_secret_source {
            return Err(invalid(
                "DRIVER_RECOVERY_SECRET_SOURCE",
                "must differ from DRIVER_RUNTIME_SECRET_SOURCE",
            ));
        }
        let postgres_ca_source = optional("DRIVER_POSTGRES_CA_SOURCE")?.map(PathBuf::from);
        if environment != "development"
            && postgres_ca_source.as_deref()
                != Some(
                    Path::new(&runtime_secret_source)
                        .join("postgres-ca.crt")
                        .as_path(),
                )
        {
            return Err(invalid(
                "DRIVER_POSTGRES_CA_SOURCE",
                "must be the scoped runtime PostgreSQL CA outside development",
            ));
        }
        let workspace_namespace = required("DRIVER_WORKSPACE_NAMESPACE")?;
        if backend == RuntimeBackendKind::Docker
            && !matches!(
                workspace_namespace.as_str(),
                "mb-control" | "mb-dev1" | "mb-dev2" | "mb-dev3" | "mb-dev4"
            )
        {
            return Err(invalid(
                "DRIVER_WORKSPACE_NAMESPACE",
                "is not an allowed Docker namespace",
            ));
        }
        if !workspace_namespace
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(invalid(
                "DRIVER_WORKSPACE_NAMESPACE",
                "contains unsafe characters",
            ));
        }
        let listen = DriverListen::from_environment(backend, systemd_runtime_dir.as_deref())
            .map_err(|error| invalid("DRIVER_LISTEN", error.to_string()))?;
        let secret_root: PathBuf = required("DRIVER_SECRET_ROOT")?.into();
        let image = required("DRIVER_EXTENSION_HELPER_IMAGE")?;
        let extension_helper_image = if environment == "development" {
            image
        } else {
            validate_digest_pinned_image(&image).map_err(|_| {
                invalid(
                    "DRIVER_EXTENSION_HELPER_IMAGE",
                    "must be an exact sha256 digest-pinned image reference",
                )
            })?
        };
        let paperless_image = optional("DRIVER_PAPERLESS_IMAGE")?
            .map(|image| {
                if environment == "development" {
                    Ok(image)
                } else {
                    validate_digest_pinned_image(&image).map_err(|_| {
                        invalid(
                            "DRIVER_PAPERLESS_IMAGE",
                            "must be an exact sha256 digest-pinned image reference",
                        )
                    })
                }
            })
            .transpose()?;
        Ok(Self {
            listen,
            token_digest,
            privacy_token_digest,
            backend,
            runtime_socket,
            quadlet_root,
            systemd_runtime_dir,
            image_grant_root,
            allow_raw_podman_migration,
            database_url: Some(required_secret("DRIVER_DATABASE_URL")?),
            postgres_admin_url,
            postgres_admin_user,
            postgres_admin_password: Some(postgres_admin_password),
            postgres_admin_password_path: secret_root.join("postgres-admin-password"),
            postgres_host: required("DRIVER_POSTGRES_HOST")?,
            postgres_port: parse_required("DRIVER_POSTGRES_PORT")?,
            postgres_ca_source,
            odoo_postgres_password: Some(required_secret("DRIVER_ODOO_POSTGRES_PASSWORD")?),
            odoo_postgres_password_path: secret_root.join("odoo-postgres-password"),
            odoo_bridge_token: Some(required_secret("DRIVER_ODOO_BRIDGE_TOKEN")?),
            odoo_bridge_token_path: secret_root.join("odoo-bridge-token"),
            extension_helper_image,
            postgres_image: required("DRIVER_POSTGRES_IMAGE")?,
            paperless_image,
            workspace_namespace,
            docker_network: required("DRIVER_RUNTIME_NETWORK")?,
            odoo_volume: required("DRIVER_ODOO_VOLUME")?,
            odoo_uid: parse_required("DRIVER_ODOO_UID")?,
            odoo_gid: parse_required("DRIVER_ODOO_GID")?,
            backup_volume: required("DRIVER_BACKUP_VOLUME")?,
            odoo_data_root: required("DRIVER_ODOO_DATA_ROOT")?.into(),
            backup_root: required("DRIVER_BACKUP_ROOT")?.into(),
            backup_agent_image,
            s3_backup,
            redis_address: required("DRIVER_REDIS_ADDRESS")?,
            redis_admin_address: required("DRIVER_REDIS_ADMIN_ADDRESS")?,
            secret_root,
            odoo_client_secret_root: required("DRIVER_ODOO_CLIENT_SECRET_ROOT")?.into(),
            paperless_client_secret_root: required("DRIVER_PAPERLESS_CLIENT_SECRET_ROOT")?.into(),
            runtime_secret_source,
            recovery_secret_source,
            job_secret_root: required("DRIVER_JOB_SECRET_ROOT")?.into(),
            route_root: required("DRIVER_ROUTE_ROOT")?.into(),
            tenant_domain: validate_tenant_domain(&required("DRIVER_TENANT_DOMAIN")?).map_err(
                |_| {
                    invalid(
                        "DRIVER_TENANT_DOMAIN",
                        "must be a lower-case DNS suffix or localhost",
                    )
                },
            )?,
            gateway_container: required("DRIVER_GATEWAY_CONTAINER")?,
            odoo_base_url: absolute_http("DRIVER_ODOO_BASE_URL")?,
            control_internal_url: absolute_http("DRIVER_CONTROL_INTERNAL_URL")?,
            rauthy_admin_url: absolute_http("DRIVER_RAUTHY_ADMIN_URL")?,
            rauthy_admin_key: Some(required_secret("DRIVER_RAUTHY_ADMIN_KEY")?),
            oidc_issuer: absolute_http("DRIVER_OIDC_ISSUER")?,
            public_scheme,
            public_port,
        })
    }

    /// Builds a public origin for a tenant hostname.
    pub fn public_origin(&self, hostname: &str) -> String {
        match self.public_port {
            Some(port) => format!("{}://{hostname}:{port}", self.public_scheme),
            None => format!("{}://{hostname}", self.public_scheme),
        }
    }
    /// Builds a namespaced runtime resource name.
    pub fn docker_resource(&self, suffix: impl AsRef<str>) -> String {
        format!("{}-{}", self.workspace_namespace, suffix.as_ref())
    }
}

fn invalid(name: &'static str, reason: impl Into<String>) -> DriverConfigError {
    DriverConfigError::Invalid {
        name,
        reason: reason.into(),
    }
}
fn parse_error(name: &'static str, error: impl std::fmt::Display) -> DriverConfigError {
    DriverConfigError::Parse {
        name,
        reason: error.to_string(),
    }
}
fn parse_value<T: std::str::FromStr>(
    name: &'static str,
    value: String,
) -> Result<T, DriverConfigError>
where
    T::Err: std::fmt::Display,
{
    value.parse().map_err(|error| parse_error(name, error))
}
fn parse_required<T: std::str::FromStr>(name: &'static str) -> Result<T, DriverConfigError>
where
    T::Err: std::fmt::Display,
{
    parse_value(name, required(name)?)
}
fn required(name: &'static str) -> Result<String, DriverConfigError> {
    control_runtime_secrets::required_configuration(name).map_err(|error| match error {
        SecretResolutionError::Required { .. } => DriverConfigError::Missing(name),
        error => invalid(name, error.to_string()),
    })
}
fn required_secret(name: &'static str) -> Result<String, DriverConfigError> {
    control_runtime_secrets::required(name).map_err(|error| match error {
        SecretResolutionError::Required { .. } => DriverConfigError::Missing(name),
        error => invalid(name, error.to_string()),
    })
}
fn optional(name: &'static str) -> Result<Option<String>, DriverConfigError> {
    control_runtime_secrets::configuration(name)
        .map(|value| value.filter(|value| !value.trim().is_empty()))
        .map_err(|error| invalid(name, error.to_string()))
}
fn secret_optional(name: &'static str) -> Result<Option<String>, DriverConfigError> {
    control_runtime_secrets::environment(name)
        .map(|value| value.filter(|value| !value.trim().is_empty()))
        .map_err(|error| invalid(name, error.to_string()))
}
fn absolute_http(name: &'static str) -> Result<String, DriverConfigError> {
    control_http_client::absolute_http_url(required(name)?)
        .map_err(|_| invalid(name, "must be an absolute HTTP(S) URL"))
}

fn parse_s3(backup_agent_image: Option<&str>) -> Result<Option<S3BackupConfig>, DriverConfigError> {
    let values = [
        optional("BACKUP_S3_BUCKET")?,
        optional("BACKUP_S3_ENDPOINT")?,
        optional("BACKUP_S3_REGION")?,
        secret_optional("BACKUP_S3_ACCESS_KEY_ID")?,
        secret_optional("BACKUP_S3_SECRET_ACCESS_KEY")?,
        secret_optional("RESTORE_S3_ACCESS_KEY_ID")?,
        secret_optional("RESTORE_S3_SECRET_ACCESS_KEY")?,
        secret_optional("BACKUP_AGE_RECIPIENT")?,
        optional("BACKUP_AGE_IDENTITY_FILE")?,
        optional("BACKUP_ENCRYPTION_KEY_ID")?,
        optional("BACKUP_RETENTION_DAYS")?,
    ];
    if values[0].is_none() {
        return Ok(None);
    }
    let [
        Some(bucket),
        Some(endpoint),
        Some(region),
        Some(writer_access_key_id),
        Some(writer_secret_access_key),
        Some(reader_access_key_id),
        Some(reader_secret_access_key),
        Some(age_recipient),
        Some(age_identity_file),
        Some(encryption_key_id),
        Some(retention_days),
    ] = values
    else {
        return Err(invalid(
            "BACKUP_S3_BUCKET",
            "all S3 backup, restore, and age settings must be configured together",
        ));
    };
    if backup_agent_image.is_none() {
        return Err(invalid(
            "DRIVER_BACKUP_AGENT_IMAGE",
            "is required when S3 backup is configured",
        ));
    }
    let retention_days: i32 = parse_value("BACKUP_RETENTION_DAYS", retention_days)?;
    if retention_days <= 0 {
        return Err(invalid(
            "BACKUP_RETENTION_DAYS",
            "must be a positive integer",
        ));
    }
    if !age_recipient.starts_with("age1") {
        return Err(invalid(
            "BACKUP_AGE_RECIPIENT",
            "must be an age X25519 recipient",
        ));
    }
    if !age_identity_file.starts_with("/run/mb-recovery-secrets/") {
        return Err(invalid(
            "BACKUP_AGE_IDENTITY_FILE",
            "must use the isolated recovery-secret mount",
        ));
    }
    Ok(Some(S3BackupConfig {
        bucket,
        endpoint: control_http_client::absolute_http_url(endpoint)
            .map_err(|_| invalid("BACKUP_S3_ENDPOINT", "must be an absolute HTTP(S) URL"))?,
        region,
        writer_access_key_id,
        writer_secret_access_key,
        reader_access_key_id,
        reader_secret_access_key,
        age_recipient,
        age_identity_file,
        encryption_key_id,
        retention_days,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_admin_password_is_removed_before_retention() {
        let scrubbed = scrub_postgres_admin_url("postgresql://admin:secret@postgres/control")
            .expect("valid administrator URL");
        assert_eq!(scrubbed, "postgresql://admin@postgres/control");
        assert!(scrub_postgres_admin_url("not-a-url").is_err());
    }
}
