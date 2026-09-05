//! Transport construction for deployment-driver integrations.
//!
//! Authentication and lease identity remain request-local. This module owns
//! only the validated transport and tracing behavior shared by application
//! adapters.

use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use uuid::Uuid;

use crate::domain::IntegrationError;
use crate::outbound_http::TraceRequestBuilderExt as _;
use crate::persistence::LeasedOperation;
use crate::worker_config::DeploymentDriverConfig;

pub(crate) use control_worker::deployment_driver::TenantDriverAction;

#[cfg(test)]
#[cfg_attr(
    not(test),
    allow(
        unused_imports,
        reason = "compatibility re-export is consumed by root test and migration callsites"
    )
)]
pub(crate) use control_worker::driver_response::classify_driver_response;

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
    let mut builder =
        crate::outbound_http::internal_service_builder("mb-control-plane/deployment-driver")
            .timeout(timeout);
    if let Some(socket) = socket {
        if !socket.is_absolute() {
            return Err(DeploymentDriverTransportError::InvalidSocket);
        }
        builder = builder.unix_socket(socket);
    }
    builder
        .build()
        .map_err(DeploymentDriverTransportError::Client)
}

pub fn configured_socket() -> Result<Option<std::path::PathBuf>, DeploymentDriverTransportError> {
    let socket = crate::runtime_secret::configuration("CONTROL_DEPLOYMENT_DRIVER_SOCKET")
        .map_err(DeploymentDriverTransportError::Configuration)?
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

pub(crate) async fn driver_request(
    operation: &LeasedOperation,
    workshop: Uuid,
    action: TenantDriverAction,
    payload: &Value,
    deployment_driver: &DeploymentDriverConfig,
) -> Result<Value, IntegrationError> {
    control_worker::deployment_driver::driver_request(
        lease(operation),
        workshop,
        action,
        payload,
        deployment_driver,
        traced,
    )
    .await
}

pub(crate) async fn driver_request_with_key(
    operation: &LeasedOperation,
    workshop: Uuid,
    action: TenantDriverAction,
    idempotency_key: &str,
    payload: &Value,
    deployment_driver: &DeploymentDriverConfig,
) -> Result<Value, IntegrationError> {
    control_worker::deployment_driver::driver_request_with_key(
        lease(operation),
        workshop,
        action,
        idempotency_key,
        payload,
        deployment_driver,
        traced,
    )
    .await
}

pub(crate) async fn enter_route_maintenance(
    operation: &LeasedOperation,
    workshop: Uuid,
    idempotency_key: &str,
    payload: &Value,
    deployment_driver: &DeploymentDriverConfig,
) -> Result<Value, IntegrationError> {
    control_worker::deployment_driver::enter_route_maintenance(
        lease(operation),
        workshop,
        idempotency_key,
        payload,
        deployment_driver,
        traced,
    )
    .await
}

pub(crate) async fn exit_route_maintenance(
    operation: &LeasedOperation,
    workshop: Uuid,
    idempotency_key: &str,
    payload: &Value,
    deployment_driver: &DeploymentDriverConfig,
) -> Result<Value, IntegrationError> {
    control_worker::deployment_driver::exit_route_maintenance(
        lease(operation),
        workshop,
        idempotency_key,
        payload,
        deployment_driver,
        traced,
    )
    .await
}

pub(crate) async fn project_route(
    operation: &LeasedOperation,
    workshop: Uuid,
    idempotency_key: &str,
    projection: &control_persistence::route_projection::CommittedRouteProjection,
    deployment_driver: &DeploymentDriverConfig,
) -> Result<Value, IntegrationError> {
    control_worker::deployment_driver::project_route(
        lease(operation),
        workshop,
        idempotency_key,
        projection,
        deployment_driver,
        traced,
    )
    .await
}

pub(crate) async fn release_driver_request_with_key(
    operation: &LeasedOperation,
    idempotency_key: &str,
    payload: &Value,
    deployment_driver: &DeploymentDriverConfig,
) -> Result<Value, IntegrationError> {
    control_worker::deployment_driver::release_driver_request_with_key(
        lease(operation),
        idempotency_key,
        payload,
        deployment_driver,
        traced,
    )
    .await
}

fn lease(
    operation: &LeasedOperation,
) -> control_worker::deployment_driver::DriverOperationLease<'_> {
    control_worker::deployment_driver::DriverOperationLease::new(
        operation.id,
        operation.attempt,
        &operation.leased_by,
    )
}
