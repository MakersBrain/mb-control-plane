//! Runtime backend selection and bounded Docker Engine protocol client.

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
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
