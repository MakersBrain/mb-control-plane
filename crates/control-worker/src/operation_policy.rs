//! Closed durable-operation execution errors and dispatcher policy.

use control_domain::IntegrationError;
use control_persistence::{CheckpointSaveError, OperationOutcome, OperationStoreError};

/// A bounded failure returned by a durable-operation handler.
#[derive(Debug, thiserror::Error)]
pub enum OperationExecutionError {
    /// An external integration failed with a policy-bearing domain error.
    #[error(transparent)]
    Integration(#[from] IntegrationError),
    /// Persistence infrastructure could not complete an operation.
    #[error("durable operation database request failed")]
    Database,
    /// Immutable checkpoint content conflicted with an earlier write.
    #[error("durable operation checkpoint conflicts with the saved checkpoint")]
    CheckpointConflict,
    /// The executing worker no longer owns the exact live lease.
    #[error("durable operation lease was lost")]
    LeaseLost,
}

impl From<OperationStoreError> for OperationExecutionError {
    fn from(error: OperationStoreError) -> Self {
        match error {
            OperationStoreError::Database(_) => Self::Database,
            OperationStoreError::LeaseLost => Self::LeaseLost,
        }
    }
}

impl From<CheckpointSaveError> for OperationExecutionError {
    fn from(error: CheckpointSaveError) -> Self {
        match error {
            CheckpointSaveError::Database(_) => Self::Database,
            CheckpointSaveError::LeaseLost => Self::LeaseLost,
            CheckpointSaveError::Conflict => Self::CheckpointConflict,
        }
    }
}

impl OperationExecutionError {
    /// Returns the integration failure carried by this error, when applicable.
    #[must_use]
    pub fn integration(&self) -> Option<IntegrationError> {
        match self {
            Self::Integration(error) => Some(*error),
            Self::Database | Self::CheckpointConflict | Self::LeaseLost => None,
        }
    }
}

/// The only actions the worker dispatcher may take after handler execution.
pub enum OperationDisposition {
    /// Finalize or reschedule while the exact lease remains authoritative.
    Finish(OperationOutcome),
    /// Cancel without finalization because lease authority was lost.
    LeaseLost,
    /// Stop the worker after best-effort unregistration, without finalization.
    Database,
}

/// Maps one handler result to its explicit dispatcher policy.
#[must_use]
#[deny(clippy::wildcard_enum_match_arm)]
pub fn operation_disposition(result: Result<(), OperationExecutionError>) -> OperationDisposition {
    match result {
        Ok(()) => OperationDisposition::Finish(OperationOutcome::Succeeded),
        Err(OperationExecutionError::Integration(IntegrationError::UnknownOutcome)) => {
            OperationDisposition::Finish(OperationOutcome::Unknown)
        }
        Err(OperationExecutionError::Integration(error)) if error.retryable() => {
            OperationDisposition::Finish(OperationOutcome::Retry(error))
        }
        Err(OperationExecutionError::Integration(error)) => {
            OperationDisposition::Finish(OperationOutcome::Failed(error))
        }
        Err(OperationExecutionError::CheckpointConflict) => {
            OperationDisposition::Finish(OperationOutcome::CheckpointConflict)
        }
        Err(OperationExecutionError::LeaseLost) => OperationDisposition::LeaseLost,
        Err(OperationExecutionError::Database) => OperationDisposition::Database,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_execution_error_has_an_explicit_dispatcher_policy() {
        assert!(matches!(
            operation_disposition(Ok(())),
            OperationDisposition::Finish(OperationOutcome::Succeeded)
        ));
        assert!(matches!(
            operation_disposition(Err(OperationExecutionError::Integration(
                IntegrationError::UnknownOutcome
            ))),
            OperationDisposition::Finish(OperationOutcome::Unknown)
        ));

        for error in [
            IntegrationError::Unavailable,
            IntegrationError::RateLimited {
                retry_after_seconds: Some(17),
            },
        ] {
            assert!(matches!(
                operation_disposition(Err(OperationExecutionError::Integration(error))),
                OperationDisposition::Finish(OperationOutcome::Retry(actual)) if actual == error
            ));
        }

        for error in [
            IntegrationError::Unauthorized,
            IntegrationError::NotFound,
            IntegrationError::Rejected,
            IntegrationError::ContractDrift,
            IntegrationError::TooLarge,
        ] {
            assert!(matches!(
                operation_disposition(Err(OperationExecutionError::Integration(error))),
                OperationDisposition::Finish(OperationOutcome::Failed(actual)) if actual == error
            ));
        }

        assert!(matches!(
            operation_disposition(Err(OperationExecutionError::CheckpointConflict)),
            OperationDisposition::Finish(OperationOutcome::CheckpointConflict)
        ));
        assert!(matches!(
            operation_disposition(Err(OperationExecutionError::LeaseLost)),
            OperationDisposition::LeaseLost
        ));
        assert!(matches!(
            operation_disposition(Err(OperationExecutionError::Database)),
            OperationDisposition::Database
        ));
    }
}
