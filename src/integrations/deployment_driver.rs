//! Transport construction for deployment-driver integrations.
//!
//! Authentication and lease identity remain request-local. This module owns
//! only the validated transport and tracing behavior shared by application
//! adapters.

use std::path::Path;
use std::time::Duration;

use crate::outbound_http::TraceRequestBuilderExt as _;

/// Concrete deployment-driver transport construction failure.
#[derive(Debug, thiserror::Error)]
pub enum DeploymentDriverTransportError {
    /// The configured Unix socket is not absolute.
    #[error("CONTROL_DEPLOYMENT_DRIVER_SOCKET must be absolute")]
    InvalidSocket,
    /// Reading the process configuration failed.
    #[error("could not read deployment-driver configuration: {0}")]
    Configuration(String),
    /// Constructing the reusable HTTP client failed.
    #[error("could not construct deployment-driver HTTP transport")]
    Client(#[source] reqwest::Error),
}

pub fn client(
    timeout: Duration,
    socket: Option<&Path>,
) -> Result<reqwest::Client, DeploymentDriverTransportError> {
    control_http_client::deployment_driver_client(timeout, socket).map_err(|error| match error {
        control_http_client::DeploymentDriverClientError::InvalidSocket => {
            DeploymentDriverTransportError::InvalidSocket
        }
        control_http_client::DeploymentDriverClientError::Client(error) => {
            DeploymentDriverTransportError::Client(error)
        }
    })
}

pub fn configured_socket() -> Result<Option<std::path::PathBuf>, DeploymentDriverTransportError> {
    let socket = control_runtime_secrets::configuration("CONTROL_DEPLOYMENT_DRIVER_SOCKET")
        .map_err(|error| DeploymentDriverTransportError::Configuration(error.to_string()))?
        .filter(|value| !value.trim().is_empty())
        .map(std::path::PathBuf::from);
    if socket.as_ref().is_some_and(|path| !path.is_absolute()) {
        return Err(DeploymentDriverTransportError::InvalidSocket);
    }
    Ok(socket)
}

/// Adds request-local trace context to an authenticated deployment-driver call.
///
/// The client can use a Unix socket, but the request still crosses the durable
/// control-plane/driver boundary and is safe to correlate. Docker Engine API
/// requests use a different client and deliberately do not receive this header.
pub fn traced(request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    request.with_current_trace_context()
}
