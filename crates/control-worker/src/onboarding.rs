//! Webshop-onboarding reconciliation application workflow.

use control_domain::IntegrationError;
use control_persistence::onboarding::OnboardingFailureError;
use control_persistence::service_instances::{self, ServiceEndpoint};
use control_persistence::{LeasedOperation, PersistenceError, Store};
use control_runtime_secrets::SecretString;
use serde_json::Value;
use std::future::Future;
use uuid::Uuid;

use crate::service_secret::resolve_service_secret_value;

/// Provider-neutral onboarding readiness observation.
pub struct OnboardingObservation {
    /// Whether the workshop is ready to launch.
    pub launch_ready: bool,
    /// Provider readiness details persisted for operators.
    pub readiness: Value,
    /// Provider issues persisted for operators.
    pub issues: Value,
}

/// Outbound provider capability required by onboarding reconciliation.
pub trait OnboardingReadinessProbe: Sync {
    /// Observes readiness for one workshop service endpoint.
    fn observe<'a>(
        &'a self,
        workshop_id: Uuid,
        endpoint: &'a ServiceEndpoint,
        resolved_secret: SecretString,
    ) -> impl Future<Output = Result<OnboardingObservation, IntegrationError>> + Send + 'a;
}

/// Reconciles the current onboarding row against its provider observation.
pub async fn run(
    store: &Store,
    operation: &LeasedOperation,
    probe: &impl OnboardingReadinessProbe,
) -> Result<(), IntegrationError> {
    let workshop_id = operation
        .workshop_id
        .ok_or(IntegrationError::ContractDrift)?;
    if !control_persistence::onboarding::is_current(store, operation)
        .await
        .map_err(map_persistence_error)?
    {
        return Err(IntegrationError::ContractDrift);
    }
    let endpoint = service_instances::find(store, workshop_id, "odoo")
        .await
        .map_err(map_persistence_error)?
        .ok_or(IntegrationError::NotFound)?;
    let resolved_secret = resolve_service_secret_value(&endpoint.secret_reference)?;
    let observation = probe
        .observe(workshop_id, &endpoint, resolved_secret)
        .await?;
    if !control_persistence::onboarding::record_observation(
        store,
        operation,
        &observation.readiness,
        &observation.issues,
        observation.launch_ready,
    )
    .await
    .map_err(map_persistence_error)?
    {
        return Err(IntegrationError::ContractDrift);
    }
    Ok(())
}

/// Records the bounded terminal state for a failed onboarding attempt.
pub async fn failed(store: &Store, operation: &LeasedOperation) -> Result<(), IntegrationError> {
    control_persistence::onboarding::record_failure(store, operation)
        .await
        .map_err(map_failure_error)
}

fn map_persistence_error(error: PersistenceError) -> IntegrationError {
    match error {
        PersistenceError::AmbiguousCommit => IntegrationError::UnknownOutcome,
        PersistenceError::Unavailable
        | PersistenceError::Constraint
        | PersistenceError::Authorization
        | PersistenceError::Serialization
        | PersistenceError::NotFound => IntegrationError::Unavailable,
    }
}

fn map_failure_error(error: OnboardingFailureError) -> IntegrationError {
    match error {
        OnboardingFailureError::LeaseLost => IntegrationError::UnknownOutcome,
        OnboardingFailureError::RecordMismatch => IntegrationError::ContractDrift,
        OnboardingFailureError::Persistence(error) => map_persistence_error(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambiguous_commit_and_lost_lease_require_reconciliation() {
        assert_eq!(
            map_persistence_error(PersistenceError::AmbiguousCommit),
            IntegrationError::UnknownOutcome
        );
        assert_eq!(
            map_failure_error(OnboardingFailureError::LeaseLost),
            IntegrationError::UnknownOutcome
        );
    }

    #[test]
    fn record_mismatch_is_contract_drift() {
        assert_eq!(
            map_failure_error(OnboardingFailureError::RecordMismatch),
            IntegrationError::ContractDrift
        );
    }
}
