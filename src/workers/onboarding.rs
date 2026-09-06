use std::time::Duration;

use control_runtime_secrets::SecretString;
use control_worker::onboarding::{OnboardingObservation, OnboardingReadinessProbe};

use crate::integrations::odoo::{OdooClient, WebshopStatusCommand};
use control_domain::IntegrationError;
use control_persistence::{LeasedOperation, Store, service_instances::ServiceEndpoint};

struct OdooReadinessProbe;

impl OnboardingReadinessProbe for OdooReadinessProbe {
    async fn observe<'a>(
        &'a self,
        workshop_id: uuid::Uuid,
        endpoint: &'a ServiceEndpoint,
        resolved_secret: SecretString,
    ) -> Result<OnboardingObservation, IntegrationError> {
        let resolved_secret = resolved_secret.expose_for_construction();
        let observed = OdooClient::new(
            &endpoint.base_url,
            &resolved_secret,
            endpoint.database_reference.as_deref(),
            Duration::from_secs(20),
        )
        .map_err(|_| IntegrationError::ContractDrift)?
        .webshop_status(&WebshopStatusCommand { workshop_id })
        .await?;
        Ok(OnboardingObservation {
            launch_ready: observed.readiness.launch_ready,
            readiness: serde_json::to_value(observed.readiness)
                .map_err(|_| IntegrationError::ContractDrift)?,
            issues: serde_json::to_value(observed.issues)
                .map_err(|_| IntegrationError::ContractDrift)?,
        })
    }
}

pub(crate) async fn run(
    store: &Store,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    control_worker::onboarding::run(store, operation, &OdooReadinessProbe).await
}

pub(crate) async fn failed(
    store: &Store,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    control_worker::onboarding::failed(store, operation).await
}
