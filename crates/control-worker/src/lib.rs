//! Durable-operation worker application boundary for the control plane.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

use control_domain::IntegrationError;
use serde_json::Value;
use uuid::Uuid;

/// Supervised periodic backup-scheduler runtime.
pub mod backup_scheduler;
/// Provider-neutral invoice and classified-document domain models.
pub mod capture;
/// Secret-consuming worker startup configuration.
pub mod config;
/// Authenticated deployment-driver request capability.
pub mod deployment_driver;
/// Webshop custom-domain reconciliation application workflow.
pub mod domains;
/// Pure classification of deployment-driver protocol responses.
pub mod driver_response;
/// Durable email-delivery application workflow.
pub mod email_delivery;
/// Webshop email-domain reconciliation application workflow.
pub mod email_domains;
/// Durable extraction orchestration and effect-order policy.
pub mod extraction;
mod invitation_signing;
/// Durable lifecycle command and route-maintenance authority policy.
pub mod lifecycle;
/// Membership and entitlement application orchestration.
pub mod membership;
/// Module activation, restriction, and tenant convergence orchestration.
pub mod module_convergence;
/// Webshop-onboarding reconciliation application workflow.
pub mod onboarding;
/// Durable-operation execution errors and dispatcher policy.
pub mod operation_policy;
mod outbound_http;
/// Durable privacy-worker orchestration and effect ordering.
pub mod privacy;
/// Authenticated privacy-processor transport.
pub mod privacy_client;
/// Queue-owned worker capability policy.
pub mod queue_policy;
/// Worker-owned Rauthy identity administration capability.
pub mod rauthy;
/// Durable release-adoption orchestration.
pub mod release;
/// Committed route-projection application and evidence validation.
pub mod routes;
/// Supervised durable-operation worker runtime.
pub mod runner;
/// Concrete package-owned worker composition and process runtime.
pub mod runtime;
/// Queue-minimal runtime clients and immutable worker configuration.
pub mod runtime_config;
/// Worker-owned service-secret resolution and bounded error classification.
pub mod service_secret;

/// Parses one UUID field from a durable-operation payload.
///
/// # Errors
///
/// Returns [`IntegrationError::ContractDrift`] when the field is absent, is not
/// a string, or does not contain a UUID.
pub fn payload_uuid(payload: &Value, key: &str) -> Result<Uuid, IntegrationError> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or(IntegrationError::ContractDrift)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn payload_uuid_rejects_missing_or_non_uuid_fields() {
        assert_eq!(
            payload_uuid(&json!({"database_id":"not-a-uuid"}), "database_id"),
            Err(IntegrationError::ContractDrift)
        );
    }
}
