//! Authenticated operation-detail application workflow.

use control_persistence::PersistenceError;
use control_persistence::api_authentication::CurrentIdentityStore;
use control_persistence::api_operations::{
    OperationDetailRow, OperationPersistence, OperationWorkflowError,
};
use thiserror::Error;
use uuid::Uuid;

use crate::authentication::Principal;
use crate::contracts::OperationResponse;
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
    /// Durable data violates the operation visibility contract.
    #[error("operation persistence contract drift")]
    ContractDrift,
    /// An API timestamp cannot be represented.
    #[error(transparent)]
    Timestamp(#[from] TimestampError),
    /// Persistence failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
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
        OperationWorkflowError::ContractDrift => OperationError::ContractDrift,
        OperationWorkflowError::Persistence(error) => OperationError::Persistence(error),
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
}
