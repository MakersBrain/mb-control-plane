//! Webshop-onboarding reconciliation application workflow.

use control_domain::IntegrationError;
use control_persistence::onboarding::OnboardingFailureError;
use control_persistence::service_instances;
use control_persistence::{LeasedOperation, PersistenceError, Store};
use serde_json::Value;
use std::time::Duration;

use crate::service_secret::resolve_service_secret_value;
use control_odoo_client::{OdooClient, WebshopStatusCommand, WebshopStatusObservation};

struct OnboardingObservation {
    launch_ready: bool,
    readiness: Value,
    issues: Value,
}

/// Reconciles the current onboarding row against its provider observation.
pub async fn run(store: &Store, operation: &LeasedOperation) -> Result<(), IntegrationError> {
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
    let resolved_secret =
        resolve_service_secret_value(&endpoint.secret_reference)?.expose_for_construction();
    let client = OdooClient::new(
        &endpoint.base_url,
        &resolved_secret,
        endpoint.database_reference.as_deref(),
        Duration::from_secs(20),
    )
    .map_err(|_| IntegrationError::ContractDrift)?;
    drop(resolved_secret);
    let observed = client
        .webshop_status(&WebshopStatusCommand { workshop_id })
        .await?;
    drop(client);
    let observation = onboarding_observation(observed)?;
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

fn onboarding_observation(
    observed: WebshopStatusObservation,
) -> Result<OnboardingObservation, IntegrationError> {
    Ok(OnboardingObservation {
        launch_ready: observed.readiness.launch_ready,
        readiness: serde_json::to_value(observed.readiness)
            .map_err(|_| IntegrationError::ContractDrift)?,
        issues: serde_json::to_value(observed.issues)
            .map_err(|_| IntegrationError::ContractDrift)?,
    })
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
    use control_odoo_client::{WebshopOdooIssue, WebshopReadiness};
    use serde_json::json;
    use uuid::Uuid;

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

    #[test]
    fn odoo_readiness_is_projected_without_losing_launch_or_issue_evidence() {
        let observation = onboarding_observation(WebshopStatusObservation {
            workshop_id: Uuid::nil(),
            website_id: 7,
            readiness: WebshopReadiness {
                catalog: true,
                online_payment: false,
                fulfilment: true,
                sender: true,
                domain: true,
                returns: false,
                product_count: 12,
                payment_count: 0,
                fulfilment_count: 1,
                launch_ready: false,
            },
            issues: vec![WebshopOdooIssue {
                kind: "payment".into(),
                state: "action_required".into(),
                count: 1,
                action_path: Some("/odoo/action-42".into()),
            }],
        })
        .expect("serializable provider observation");

        assert!(!observation.launch_ready);
        assert_eq!(observation.readiness["product_count"], 12);
        assert_eq!(
            observation.issues,
            json!([{
                "kind":"payment",
                "state":"action_required",
                "count":1,
                "action_path":"/odoo/action-42"
            }])
        );
    }
}
