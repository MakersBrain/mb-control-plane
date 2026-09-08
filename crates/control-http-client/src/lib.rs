//! Shared bounded HTTP transport policy for control-plane applications.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use thiserror::Error;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
static EXTRACTION_BROKER_CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();

fn bounded_builder(user_agent: &'static str) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(user_agent)
}

/// Starts a client builder for an external HTTP API.
pub fn external_api_builder(user_agent: &'static str) -> reqwest::ClientBuilder {
    bounded_builder(user_agent)
}

/// Starts a client builder for an internal credential-bearing service.
pub fn internal_service_builder(user_agent: &'static str) -> reqwest::ClientBuilder {
    bounded_builder(user_agent).no_proxy()
}

/// Failure while constructing a deployment-driver transport.
#[derive(Debug, Error)]
pub enum DeploymentDriverClientError {
    /// The configured Unix socket path is not absolute.
    #[error("deployment-driver Unix socket must be absolute")]
    InvalidSocket,
    /// Reqwest rejected the transport configuration.
    #[error("deployment-driver HTTP transport could not be constructed")]
    Client(#[source] reqwest::Error),
}

/// Constructs the bounded deployment-driver transport, optionally over a Unix socket.
pub fn deployment_driver_client(
    timeout: Duration,
    socket: Option<&Path>,
) -> Result<reqwest::Client, DeploymentDriverClientError> {
    let mut builder =
        internal_service_builder("mb-control-plane/deployment-driver").timeout(timeout);
    if let Some(socket) = socket {
        if !socket.is_absolute() {
            return Err(DeploymentDriverClientError::InvalidSocket);
        }
        builder = builder.unix_socket(socket);
    }
    builder.build().map_err(DeploymentDriverClientError::Client)
}

/// Constructs the bounded DNS-provider client used by API domain verification.
pub fn dns_client() -> Result<reqwest::Client, reqwest::Error> {
    external_api_builder("mb-control-api-dns")
        .timeout(Duration::from_secs(10))
        .build()
}

/// Returns the process-scoped extraction-broker transport pool.
pub fn extraction_broker_service_client() -> Result<reqwest::Client, String> {
    EXTRACTION_BROKER_CLIENT
        .get_or_init(|| {
            internal_service_builder("mb-extraction-client")
                .build()
                .map_err(|error| error.to_string())
        })
        .as_ref()
        .cloned()
        .map_err(Clone::clone)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_and_internal_profiles_build_with_bounded_defaults() {
        external_api_builder("test-external")
            .build()
            .expect("external transport profile");
        internal_service_builder("test-internal")
            .build()
            .expect("internal transport profile");
    }

    #[test]
    fn deployment_driver_rejects_relative_socket_paths() {
        assert!(matches!(
            deployment_driver_client(Duration::from_secs(1), Some(Path::new("relative.sock"))),
            Err(DeploymentDriverClientError::InvalidSocket)
        ));
    }
}
