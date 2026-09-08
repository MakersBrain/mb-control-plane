//! Authenticated operation-detail application workflow.

use control_persistence::PersistenceError;
use control_persistence::api_authentication::CurrentIdentityStore;
use control_persistence::api_operations::{
    OperationDetailRow, OperationPersistence, OperationRetryPermission, OperationWorkflowError,
    RetryOperationCommand, RetryOperationDisposition,
};
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;

use crate::authentication::Principal;
use crate::contracts::{OperationResponse, OperationRetryResponse};
use crate::timestamp::{TimestampError, format_api_timestamp};

/// Least-capability state for authenticated operation-detail reads.
#[derive(Clone)]
pub struct OperationState {
    persistence: OperationPersistence,
    identities: CurrentIdentityStore,
}

impl OperationState {
    /// Constructs operation-detail application state.
    #[must_use]
    pub fn new(persistence: OperationPersistence, identities: CurrentIdentityStore) -> Self {
        Self {
            persistence,
            identities,
        }
    }
}

/// Bounded operation-detail application failure.
#[derive(Debug, Error)]
pub enum OperationError {
    /// The operation is absent or not visible to the authenticated principal.
    #[error("operation was not found")]
    NotFound,
    /// The current workshop role cannot retry this operation kind.
    #[error("operation retry is forbidden")]
    Forbidden,
    /// The operation is not currently retryable.
    #[error("only dead-letter operations can be retried")]
    Conflict,
    /// Durable data violates the operation visibility contract.
    #[error("operation persistence contract drift")]
    ContractDrift,
    /// An API timestamp cannot be represented.
    #[error(transparent)]
    Timestamp(#[from] TimestampError),
    /// Persistence failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// Replayable command admission or completion failed.
    #[error(transparent)]
    Command(#[from] control_persistence::api_commands::CommandError),
}

/// Exact HTTP response selected by the operation-retry workflow.
pub struct OperationRetryOutcome {
    /// Stored or newly selected status.
    pub status: u16,
    /// Canonical retry or in-progress response body.
    pub body: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetryInProgressResponse {
    command_id: Uuid,
    in_progress: bool,
}

/// Reads one operation after preserving existence-before-bootstrap precedence
/// and revalidating current durable visibility.
pub async fn operation(
    state: &OperationState,
    principal: &Principal,
    operation_id: Uuid,
    bootstrap_eligible: bool,
) -> Result<OperationResponse, OperationError> {
    let scope = state
        .persistence
        .scope(operation_id)
        .await
        .map_err(workflow_error)?;
    let operator_observed = if scope.workshop_id.is_some() {
        !state
            .identities
            .platform_roles(principal.user_id, bootstrap_eligible)
            .await?
            .is_empty()
    } else {
        false
    };
    let row = state
        .persistence
        .operation(operation_id, principal.user_id, operator_observed)
        .await
        .map_err(workflow_error)?;
    project_operation(row)
}

/// Retries one dead-letter operation after exact scope discovery, platform
/// bootstrap, and locked durable authority revalidation.
pub async fn retry_operation(
    state: &OperationState,
    principal: &Principal,
    operation_id: Uuid,
    bootstrap_eligible: bool,
    idempotency_key: &str,
    correlation_id: Uuid,
) -> Result<OperationRetryOutcome, OperationError> {
    let scope = state
        .persistence
        .scope(operation_id)
        .await
        .map_err(workflow_error)?;
    let operator_observed = !state
        .identities
        .platform_roles(principal.user_id, bootstrap_eligible)
        .await?
        .is_empty();
    let permission = retry_permission(&scope.kind);
    let outcome = state
        .persistence
        .retry_operation(RetryOperationCommand {
            operation_id,
            observed_kind: &scope.kind,
            observed_workshop_id: scope.workshop_id,
            principal_id: principal.user_id,
            operator_observed,
            permission,
            idempotency_key,
            correlation_id,
        })
        .await
        .map_err(workflow_error)?;
    if outcome.status != 202 {
        return Err(OperationError::ContractDrift);
    }
    let body = match outcome.disposition {
        RetryOperationDisposition::Completed | RetryOperationDisposition::Replay => {
            let exact = outcome.body.as_object().is_some_and(|body| {
                body.len() == 2 && body.contains_key("id") && body.contains_key("state")
            });
            if !exact {
                return Err(OperationError::ContractDrift);
            }
            let response: OperationRetryResponse =
                serde_json::from_value(outcome.body).map_err(|_| OperationError::ContractDrift)?;
            if response.id != operation_id || response.state != "pending" {
                return Err(OperationError::ContractDrift);
            }
            serde_json::to_value(response).map_err(|_| OperationError::ContractDrift)?
        }
        RetryOperationDisposition::InProgress => {
            let response: RetryInProgressResponse =
                serde_json::from_value(outcome.body).map_err(|_| OperationError::ContractDrift)?;
            if !response.in_progress {
                return Err(OperationError::ContractDrift);
            }
            json!({"command_id": response.command_id, "in_progress": true})
        }
    };
    Ok(OperationRetryOutcome {
        status: outcome.status,
        body,
    })
}

fn retry_permission(kind: &str) -> OperationRetryPermission {
    if kind == "tenant.lifecycle" {
        OperationRetryPermission::ManageDatabase
    } else {
        OperationRetryPermission::ManageMembers
    }
}

fn project_operation(row: OperationDetailRow) -> Result<OperationResponse, OperationError> {
    Ok(OperationResponse {
        id: row.id,
        kind: row.kind,
        state: row.state,
        workshop_id: row.workshop_id,
        attempt: row.attempt,
        max_attempts: row.max_attempts,
        failure_class: row.failure_class,
        created_at: format_api_timestamp(row.created_at)?,
        finished_at: row.finished_at.map(format_api_timestamp).transpose()?,
        progress_percent: row.progress_percent,
        progress_phase: row.progress_phase,
        progress_message: row.progress_message,
        progress_updated_at: row
            .progress_updated_at
            .map(format_api_timestamp)
            .transpose()?,
    })
}

fn workflow_error(error: OperationWorkflowError) -> OperationError {
    match error {
        OperationWorkflowError::NotFound => OperationError::NotFound,
        OperationWorkflowError::Forbidden => OperationError::Forbidden,
        OperationWorkflowError::Conflict => OperationError::Conflict,
        OperationWorkflowError::ContractDrift => OperationError::ContractDrift,
        OperationWorkflowError::Persistence(error) => OperationError::Persistence(error),
        OperationWorkflowError::Command(error) => OperationError::Command(error),
    }
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;

    use super::*;

    fn row(created_at: OffsetDateTime) -> OperationDetailRow {
        OperationDetailRow {
            id: Uuid::nil(),
            kind: "tenant.lifecycle".into(),
            state: "in_flight".into(),
            workshop_id: Some(Uuid::max()),
            attempt: 2,
            max_attempts: 9,
            failure_class: Some("bounded_failure".into()),
            created_at,
            finished_at: Some(OffsetDateTime::UNIX_EPOCH),
            progress_percent: 73,
            progress_phase: Some("restore".into()),
            progress_message: Some("bounded progress".into()),
            progress_updated_at: Some(OffsetDateTime::UNIX_EPOCH),
            requested_by: None,
        }
    }

    #[test]
    fn projection_preserves_exact_operation_fields_and_timestamps() {
        let response =
            project_operation(row(OffsetDateTime::UNIX_EPOCH)).expect("project operation detail");
        assert_eq!(response.id, Uuid::nil());
        assert_eq!(response.kind, "tenant.lifecycle");
        assert_eq!(response.state, "in_flight");
        assert_eq!(response.workshop_id, Some(Uuid::max()));
        assert_eq!((response.attempt, response.max_attempts), (2, 9));
        assert_eq!(response.failure_class.as_deref(), Some("bounded_failure"));
        assert_eq!(response.created_at, "1970-01-01T00:00:00Z");
        assert_eq!(
            response.finished_at.as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        assert_eq!(response.progress_percent, 73);
        assert_eq!(response.progress_phase.as_deref(), Some("restore"));
        assert_eq!(
            response.progress_message.as_deref(),
            Some("bounded progress")
        );
        assert_eq!(
            response.progress_updated_at.as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
    }

    #[test]
    fn projection_rejects_an_unrepresentable_timestamp() {
        let extreme = time::Date::MIN.midnight().assume_utc();
        assert!(matches!(
            project_operation(row(extreme)),
            Err(OperationError::Timestamp(_))
        ));
    }

    #[test]
    fn retry_permission_preserves_the_operation_kind_policy() {
        assert_eq!(
            retry_permission("tenant.lifecycle"),
            OperationRetryPermission::ManageDatabase
        );
        assert_eq!(
            retry_permission("module.enable"),
            OperationRetryPermission::ManageMembers
        );
        assert_eq!(
            retry_permission("privacy.retention"),
            OperationRetryPermission::ManageMembers
        );
    }
}
