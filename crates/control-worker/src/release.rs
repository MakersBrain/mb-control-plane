//! Release adoption: ask the driver to upgrade every workshop to the release
//! image, then record whether it activated or rolled back.

use control_domain::IntegrationError;
use control_persistence::worker_release::{self, ReleasePersistenceError};
use control_persistence::{LeasedOperation, Store};
use serde_json::{Value, json};

use crate::deployment_driver::{
    DeploymentDriverConfig, DriverOperationLease, release_driver_request,
};
use crate::operation_policy::OperationExecutionError;

/// Process-composition hook that attaches bounded outbound trace headers.
pub type RequestDecorator = fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder;

fn map_persistence(error: ReleasePersistenceError) -> OperationExecutionError {
    match error {
        ReleasePersistenceError::LeaseLost => OperationExecutionError::LeaseLost,
        ReleasePersistenceError::NotFound => IntegrationError::NotFound.into(),
        ReleasePersistenceError::Rejected => IntegrationError::Rejected.into(),
        ReleasePersistenceError::Persistence(_) => OperationExecutionError::Database,
    }
}

fn release_id(operation: &LeasedOperation) -> Result<&str, IntegrationError> {
    operation
        .payload
        .get("release_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(IntegrationError::ContractDrift)
}

/// Whether a driver refusal may be retried with the same idempotency key.
/// Everything else is terminal: the driver has rolled back, or it left the
/// workshops in maintenance for an operator, and retrying would hide that.
fn retryable(error: IntegrationError) -> bool {
    matches!(
        error,
        IntegrationError::UnknownOutcome | IntegrationError::RateLimited { .. }
    )
}

/// Executes one release-adoption operation.
///
/// # Errors
///
/// Returns a typed execution error for invalid contracts, lost leases,
/// persistence failure, or a driver refusal.
#[tracing::instrument(name = "release.adopt", skip_all, fields(operation = %operation.id))]
pub async fn adopt(
    store: &Store,
    operation: &LeasedOperation,
    deployment_driver: &DeploymentDriverConfig,
    decorate: RequestDecorator,
) -> Result<(), OperationExecutionError> {
    let release_id = release_id(operation)?;
    let release = worker_release::adopted_release(store, release_id)
        .await
        .map_err(map_persistence)?;
    match release.status.as_str() {
        "active" => return Ok(()),
        "upgrading" => {}
        _ => return Err(IntegrationError::Rejected.into()),
    }
    let reply = release_driver_request(
        DriverOperationLease::new(operation.id, operation.attempt, &operation.leased_by),
        &format!("release:{}", operation.id),
        &json!({"release_id":release.id,"odoo_image":release.odoo_image}),
        deployment_driver,
        decorate,
    )
    .await;
    match reply {
        Ok(_) => worker_release::activate(store, operation, release_id)
            .await
            .map_err(map_persistence),
        Err(refusal) if retryable(refusal.error) => Err(refusal.error.into()),
        Err(refusal) => {
            let reason = refusal
                .message
                .unwrap_or_else(|| "the deployment driver refused the release".into());
            tracing::error!(release_id, reason = %reason, "release adoption failed");
            worker_release::fail(store, operation, release_id, &reason)
                .await
                .map_err(map_persistence)?;
            Err(IntegrationError::Rejected.into())
        }
    }
}

/// Records a terminal adoption failure the runner observed.
///
/// # Errors
///
/// Returns a typed execution error when the failure cannot be recorded.
pub async fn failed(
    store: &Store,
    operation: &LeasedOperation,
) -> Result<(), OperationExecutionError> {
    let release_id = release_id(operation)?;
    worker_release::fail(
        store,
        operation,
        release_id,
        "release adoption stopped before the driver confirmed it",
    )
    .await
    .map_err(map_persistence)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ambiguous_or_throttled_refusals_retry() {
        assert!(retryable(IntegrationError::UnknownOutcome));
        assert!(retryable(IntegrationError::RateLimited {
            retry_after_seconds: None
        }));
        for error in [
            IntegrationError::Rejected,
            IntegrationError::Unavailable,
            IntegrationError::NotFound,
            IntegrationError::ContractDrift,
        ] {
            assert!(!retryable(error), "{error:?}");
        }
    }
}
