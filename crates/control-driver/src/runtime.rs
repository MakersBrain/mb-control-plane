//! Runtime backend selection and bounded Docker Engine protocol client.

use std::path::{Component, Path, PathBuf};

use async_trait::async_trait;
use serde_json::Value;
use thiserror::Error;

const MAXIMUM_DOCKER_RESPONSE: usize = 1024 * 1024;

/// Supported container-runtime implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeBackendKind {
    /// Docker Engine API through an explicitly configured Unix socket.
    Docker,
    /// Rootless Podman managed through immutable Quadlet units.
    Quadlet,
}

impl RuntimeBackendKind {
    /// Parses the stable deployment value.
    ///
    /// # Errors
    ///
    /// Rejects values other than `docker` and `quadlet`.
    pub fn parse(value: &str) -> Result<Self, RuntimeError> {
        match value {
            "docker" => Ok(Self::Docker),
            "quadlet" => Ok(Self::Quadlet),
            _ => Err(RuntimeError::InvalidBackend),
        }
    }

    /// Resolves the backend-specific startup configuration without depending
    /// on the compatibility root's process configuration type.
    ///
    /// # Errors
    ///
    /// Returns an error when Quadlet is selected without one of its required
    /// filesystem roots.
    pub fn resolve(
        self,
        quadlet_root: Option<PathBuf>,
        systemd_runtime_dir: Option<PathBuf>,
        image_grant_root: Option<PathBuf>,
        allow_raw_podman_migration: bool,
    ) -> Result<RuntimeBackendConfig, RuntimeBackendConfigError> {
        match self {
            Self::Docker => Ok(RuntimeBackendConfig::Docker),
            Self::Quadlet => Ok(RuntimeBackendConfig::Quadlet(QuadletRuntimeConfig {
                root: required_path(quadlet_root, "DRIVER_QUADLET_ROOT")?,
                runtime_dir: required_path(systemd_runtime_dir, "DRIVER_SYSTEMD_RUNTIME_DIR")?,
                grant_root: required_path(image_grant_root, "DRIVER_IMAGE_GRANT_ROOT")?,
                allow_raw_podman_migration,
            })),
        }
    }
}

fn required_path(
    value: Option<PathBuf>,
    name: &'static str,
) -> Result<PathBuf, RuntimeBackendConfigError> {
    value.ok_or(RuntimeBackendConfigError::MissingPath(name))
}

/// Backend configuration resolved at the driver application boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeBackendConfig {
    /// Docker Engine transport is selected.
    Docker,
    /// Quadlet transport and its bounded filesystem roots are selected.
    Quadlet(QuadletRuntimeConfig),
}

/// Validated Quadlet filesystem roots and migration policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuadletRuntimeConfig {
    /// Root containing generated Quadlet units.
    pub root: PathBuf,
    /// Systemd runtime directory used for transient state.
    pub runtime_dir: PathBuf,
    /// Root containing admitted image grants.
    pub grant_root: PathBuf,
    /// Whether raw Podman migration is explicitly permitted.
    pub allow_raw_podman_migration: bool,
}

/// Failure while resolving backend-specific startup configuration.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RuntimeBackendConfigError {
    /// A required filesystem path was not configured.
    #[error("{0} is required")]
    MissingPath(&'static str),
}

/// A bounded Docker Engine request independent of HTTP implementation details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerRequest<'a> {
    /// Fixed HTTP method.
    pub method: DockerMethod,
    /// Validated API path beginning with `/v1.47/`.
    pub path: &'a str,
    /// Optional bounded JSON body.
    pub body: Option<&'a [u8]>,
}

/// Docker methods required by the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DockerMethod {
    /// Read-only observation.
    Get,
    /// Create or mutate a runtime object.
    Post,
    /// Delete a named runtime object.
    Delete,
}

/// HTTP-over-Unix transport constructed by binary composition.
#[async_trait]
pub trait DockerTransport: Send + Sync {
    /// Sends one already validated local Docker Engine request.
    async fn send(&self, request: DockerRequest<'_>) -> Result<Vec<u8>, RuntimeError>;
}

/// Validated Docker Engine client with response and request bounds.
pub struct DockerClient<T> {
    transport: T,
}

impl<T> DockerClient<T> {
    /// Constructs a client around an authenticated local Unix transport.
    #[must_use]
    pub const fn new(transport: T) -> Self {
        Self { transport }
    }
}

impl<T: DockerTransport> DockerClient<T> {
    /// Sends a bounded API-v1.47 request.
    ///
    /// # Errors
    ///
    /// Rejects non-versioned paths, oversized bodies/responses, and transport failures.
    pub async fn request(&self, request: DockerRequest<'_>) -> Result<Vec<u8>, RuntimeError> {
        if !request.path.starts_with("/v1.47/")
            || request.path.contains("..")
            || request
                .body
                .is_some_and(|body| body.len() > MAXIMUM_DOCKER_RESPONSE)
        {
            return Err(RuntimeError::InvalidRequest);
        }
        let response = self.transport.send(request).await?;
        if response.len() > MAXIMUM_DOCKER_RESPONSE {
            return Err(RuntimeError::ResponseTooLarge);
        }
        Ok(response)
    }
}

/// Bounded runtime failure without response bodies or credentials.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RuntimeError {
    /// Backend selector did not name a supported runtime.
    #[error("runtime backend is invalid")]
    InvalidBackend,
    /// Request path or body violated the bounded protocol contract.
    #[error("Docker Engine request is invalid")]
    InvalidRequest,
    /// Local Unix transport could not complete the request.
    #[error("Docker Engine transport failed")]
    Transport,
    /// Response exceeded the fixed one-megabyte limit.
    #[error("Docker Engine response exceeded its bound")]
    ResponseTooLarge,
    /// Runtime command output did not contain an unambiguous state or identity.
    #[error("runtime command output is invalid")]
    InvalidOutput,
    /// Runtime input violated the closed backend schema.
    #[error("runtime input is invalid")]
    InvalidInput,
}

/// Parses the bounded systemd state used for transient runtime jobs.
///
/// # Errors
///
/// Returns [`RuntimeError::InvalidOutput`] when the output does not identify a
/// known terminal or active state.
pub fn parse_job_active(output: &str) -> Result<bool, RuntimeError> {
    let load = output
        .lines()
        .find_map(|line| line.strip_prefix("LoadState="));
    let active = output
        .lines()
        .find_map(|line| line.strip_prefix("ActiveState="));
    if load == Some("not-found") || matches!(active, Some("inactive" | "failed")) {
        Ok(false)
    } else if matches!(
        active,
        Some("active" | "activating" | "reloading" | "deactivating")
    ) {
        Ok(true)
    } else {
        Err(RuntimeError::InvalidOutput)
    }
}

/// Extracts the deterministic container name from a generated Quadlet unit.
///
/// # Errors
///
/// Returns [`RuntimeError::InvalidOutput`] when `ContainerName=` is absent.
pub fn unit_container_name(source: &str) -> Result<&str, RuntimeError> {
    source
        .lines()
        .find_map(|line| line.strip_prefix("ContainerName="))
        .ok_or(RuntimeError::InvalidOutput)
}

/// Appends systemd-escaped environment assignments to a Quadlet source.
pub fn append_environment(source: &mut String, environment: &[(String, String)]) {
    for (key, value) in environment {
        source.push_str(&format!(
            "Environment={}={}\n",
            systemd_escape(key),
            systemd_escape(value)
        ));
    }
}

fn systemd_escape(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Validates a deterministic runtime name.
pub fn validate_name(value: &str) -> Result<(), RuntimeError> {
    if crate::application::valid_runtime_name(value) {
        Ok(())
    } else {
        Err(RuntimeError::InvalidInput)
    }
}

/// Validates a lower-case SHA-256 digest, with an optional `sha256:` prefix.
pub fn validate_digest(value: &str) -> Result<(), RuntimeError> {
    let value = value.strip_prefix("sha256:").unwrap_or(value);
    if crate::application::valid_sha256_hex(value) {
        Ok(())
    } else {
        Err(RuntimeError::InvalidInput)
    }
}

/// Validates the closed environment schema for persistent runtime units.
pub fn validate_environment(environment: &[(String, String)]) -> Result<(), RuntimeError> {
    const ALLOWED: &[&str] = &[
        "HOST",
        "PORT",
        "USER",
        "ODOO_RC",
        "PYTHONPATH",
        "MB_CONTROL_API_URL",
        "MB_CONTROL_BRIDGE_TOKEN_FILE",
        "MB_ODOO_CLIENT_TOKEN_ROOT",
        "MB_CARRIER_CONTROL_TOKEN_ROOT",
        "PGSSLMODE",
        "PGSSLROOTCERT",
        "PAPERLESS_REDIS_FILE",
        "PAPERLESS_REDIS_PREFIX",
        "PAPERLESS_DBENGINE",
        "PAPERLESS_DBHOST",
        "PAPERLESS_DBPORT",
        "PAPERLESS_DBNAME",
        "PAPERLESS_DBUSER",
        "PAPERLESS_DBPASS_FILE",
        "PAPERLESS_SECRET_KEY_FILE",
        "PAPERLESS_URL",
        "PAPERLESS_TIME_ZONE",
        "PAPERLESS_OCR_LANGUAGE",
        "PAPERLESS_APPS",
        "PAPERLESS_SOCIALACCOUNT_PROVIDERS_FILE",
        "PAPERLESS_DISABLE_REGULAR_LOGIN",
        "PAPERLESS_REDIRECT_LOGIN_TO_SSO",
        "PAPERLESS_SOCIAL_AUTO_SIGNUP",
        "PAPERLESS_ADMIN_USER",
        "PAPERLESS_ADMIN_PASSWORD_FILE",
        "PAPERLESS_POST_CONSUME_SCRIPT",
        "PAPERLESS_WEBHOOK_SECRET_FILE",
        "MAKERSBRAIN_WORKSHOP_ID",
        "MAKERSBRAIN_CONTROL_URL",
        "PAPERLESS_DB_OPTIONS",
    ];
    if environment.iter().all(|(key, value)| {
        ALLOWED.contains(&key.as_str())
            && value.len() <= 4096
            && !value
                .chars()
                .any(|character| matches!(character, '\n' | '\r' | '\0'))
    }) {
        Ok(())
    } else {
        Err(RuntimeError::InvalidInput)
    }
}

/// Validates one environment assignment for a transient runtime job.
pub fn validate_job_environment(key: &str, value: &str) -> Result<(), RuntimeError> {
    const ALLOWED: &[&str] = &[
        "AGE_IDENTITY",
        "ARCHIVE_KEY",
        "AWS_DEFAULT_REGION",
        "BACKUP_PREFIX",
        "COMPLETE_KEY",
        "MANIFEST_KEY",
        "MB_BREAK_GLASS_PASSWORD_FILE",
        "MB_CONTROL_BRIDGE_TOKEN_FILE",
        "MB_ODOO_DATABASE",
        "ODOO_DATABASE",
        "ODOO_GID",
        "ODOO_RC",
        "ODOO_TEMPORARY",
        "ODOO_UID",
        "PAPERLESS_DATABASE",
        "PAPERLESS_OWNER",
        "PAPERLESS_TEMPORARY",
        "PAPERLESS_UID",
        "PGHOST",
        "PGAPPNAME",
        "PGPASSFILE",
        "PGPORT",
        "PGSSLROOTCERT",
        "PGSSLMODE",
        "PGUSER",
        "PORT",
        "PYTHONPATH",
        "S3_BUCKET",
        "S3_ENDPOINT",
        "S3_PREFIX",
        "USER",
    ];
    if ALLOWED.contains(&key)
        && value.len() <= 16 * 1024
        && !value
            .chars()
            .any(|character| matches!(character, '\n' | '\r' | '\0'))
    {
        Ok(())
    } else {
        Err(RuntimeError::InvalidInput)
    }
}

/// Validates one transient runtime label against its closed schema.
pub fn validate_runtime_label(key: &str, value: &Value) -> Result<(), RuntimeError> {
    const ALLOWED: &[&str] = &[
        "mb.database",
        "mb.driver-fence",
        "mb.driver-operation",
        "mb.fleet-run",
        "mb.payload",
        "mb.release-adoption",
        "mb.workshop",
    ];
    let value = value.as_str().ok_or(RuntimeError::InvalidInput)?;
    if !ALLOWED.contains(&key)
        || value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(())
}

/// Validates a bounded command-line value.
pub fn validate_cli_value(value: &str) -> Result<(), RuntimeError> {
    if value.len() <= 256 * 1024 && !value.contains('\0') {
        Ok(())
    } else {
        Err(RuntimeError::InvalidInput)
    }
}

/// Validates either a deterministic runtime name or the special `none` network.
pub fn validate_name_or_none(value: &str) -> Result<(), RuntimeError> {
    if value == "none" {
        Ok(())
    } else {
        validate_name(value)
    }
}

/// Validates a Podman volume mapping and its optional flags.
pub fn validate_volume_value(value: &str) -> Result<(), RuntimeError> {
    validate_cli_value(value)?;
    let mut parts = value.split(':');
    let source = parts.next().ok_or(RuntimeError::InvalidInput)?;
    let target = parts.next().ok_or(RuntimeError::InvalidInput)?;
    if source.starts_with('/') {
        validate_absolute_directory(Path::new(source))?;
    } else {
        validate_name(source)?;
    }
    validate_absolute_directory(Path::new(target))?;
    if parts.any(|flags| !matches!(flags, "ro" | "rw" | "z" | "Z")) {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(())
}

/// Validates an absolute path that contains no parent traversal components.
pub fn validate_absolute_directory(path: &Path) -> Result<(), RuntimeError> {
    if path.is_absolute()
        && path.components().all(|component| {
            matches!(
                component,
                Component::RootDir | Component::Normal(_) | Component::CurDir
            )
        })
    {
        Ok(())
    } else {
        Err(RuntimeError::InvalidInput)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_resolution_keeps_docker_free_of_quadlet_roots() {
        assert_eq!(
            RuntimeBackendKind::Docker
                .resolve(None, None, None, false)
                .unwrap(),
            RuntimeBackendConfig::Docker
        );
    }

    #[test]
    fn quadlet_resolution_requires_each_root_and_preserves_policy() {
        assert_eq!(
            RuntimeBackendKind::Quadlet
                .resolve(None, None, None, true)
                .unwrap_err(),
            RuntimeBackendConfigError::MissingPath("DRIVER_QUADLET_ROOT")
        );
        assert_eq!(
            RuntimeBackendKind::Quadlet
                .resolve(Some("/quadlet".into()), None, None, true)
                .unwrap_err(),
            RuntimeBackendConfigError::MissingPath("DRIVER_SYSTEMD_RUNTIME_DIR")
        );
        assert_eq!(
            RuntimeBackendKind::Quadlet
                .resolve(Some("/quadlet".into()), Some("/runtime".into()), None, true)
                .unwrap_err(),
            RuntimeBackendConfigError::MissingPath("DRIVER_IMAGE_GRANT_ROOT")
        );
        assert_eq!(
            RuntimeBackendKind::Quadlet
                .resolve(
                    Some("/quadlet".into()),
                    Some("/runtime".into()),
                    Some("/grants".into()),
                    true,
                )
                .unwrap(),
            RuntimeBackendConfig::Quadlet(QuadletRuntimeConfig {
                root: "/quadlet".into(),
                runtime_dir: "/runtime".into(),
                grant_root: "/grants".into(),
                allow_raw_podman_migration: true,
            })
        );
    }

    struct Transport(Vec<u8>);
    #[async_trait]
    impl DockerTransport for Transport {
        async fn send(&self, _: DockerRequest<'_>) -> Result<Vec<u8>, RuntimeError> {
            Ok(self.0.clone())
        }
    }
    #[tokio::test]
    async fn client_rejects_unversioned_and_unbounded_protocol_data() {
        let client = DockerClient::new(Transport(Vec::new()));
        let invalid = client
            .request(DockerRequest {
                method: DockerMethod::Get,
                path: "/containers/json",
                body: None,
            })
            .await;
        assert_eq!(invalid, Err(RuntimeError::InvalidRequest));
        let client = DockerClient::new(Transport(vec![0; MAXIMUM_DOCKER_RESPONSE + 1]));
        let oversized = client
            .request(DockerRequest {
                method: DockerMethod::Get,
                path: "/v1.47/containers/json",
                body: None,
            })
            .await;
        assert_eq!(oversized, Err(RuntimeError::ResponseTooLarge));
    }

    #[test]
    fn transient_job_state_is_fail_closed() {
        assert!(parse_job_active("LoadState=loaded\nActiveState=active\n").unwrap());
        assert!(!parse_job_active("LoadState=loaded\nActiveState=failed\n").unwrap());
        assert!(!parse_job_active("LoadState=not-found\nActiveState=inactive\n").unwrap());
        assert_eq!(
            parse_job_active("LoadState=loaded\nActiveState=unknown\n"),
            Err(RuntimeError::InvalidOutput)
        );
        assert_eq!(
            unit_container_name("[Container]\nContainerName=mb-paperless-a\n").unwrap(),
            "mb-paperless-a"
        );
        assert_eq!(
            unit_container_name("[Container]\n"),
            Err(RuntimeError::InvalidOutput)
        );
    }

    #[test]
    fn environment_rendering_quotes_systemd_values() {
        let mut source = String::new();
        append_environment(&mut source, &[("HOST".into(), "a\\b\"c".into())]);
        assert_eq!(source, "Environment=\"HOST\"=\"a\\\\b\\\"c\"\n");
    }
}
