//! Runtime backend selection and bounded Docker Engine protocol client.

use std::path::PathBuf;

use async_trait::async_trait;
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
