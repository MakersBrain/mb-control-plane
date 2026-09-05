use crate::domain::IntegrationError;
use crate::runtime_secret::{SecretReferenceError, SecretReferenceResolver};

pub(crate) use control_worker::operation_policy::OperationExecutionError;

pub(crate) fn resolve_service_secret(reference: &str) -> Result<String, IntegrationError> {
    SecretReferenceResolver
        .resolve(reference)
        .map_err(|error| match error {
            SecretReferenceError::InvalidReference => IntegrationError::ContractDrift,
            SecretReferenceError::Unavailable => IntegrationError::Unauthorized,
        })
}

pub(crate) mod domains;
pub(crate) mod email;
pub(crate) mod email_domains;
pub(crate) mod extraction;
pub(crate) mod lifecycle;
pub(crate) mod onboarding;
pub(crate) mod privacy;
pub(crate) mod release;
pub(crate) mod routes;
