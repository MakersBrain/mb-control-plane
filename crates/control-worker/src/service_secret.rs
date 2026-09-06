//! Resolution of service-secret references at worker effect boundaries.

use control_domain::IntegrationError;
use control_runtime_secrets::{SecretReferenceError, SecretReferenceResolver, SecretString};

/// Startup-constructed capability for resolving durable service-secret references.
#[derive(Clone, Copy, Debug, Default)]
pub struct WorkerSecretResolver {
    resolver: SecretReferenceResolver,
}

impl WorkerSecretResolver {
    /// Constructs the worker's typed secret-resolution capability.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            resolver: SecretReferenceResolver,
        }
    }

    /// Resolves a durable reference for immediate authenticated-client construction.
    ///
    /// # Errors
    ///
    /// Returns only bounded integration failure classes; secret material and paths
    /// are never included in the error.
    pub fn resolve(&self, reference: &str) -> Result<String, IntegrationError> {
        self.resolver
            .resolve(reference)
            .map(SecretString::new)
            .map(SecretString::expose_for_construction)
            .map_err(classify)
    }
}

/// Resolves one persisted service-secret reference for immediate client construction.
///
/// The returned value is intended to be consumed by the authenticated client
/// constructor at the call site; worker state must not retain or log it.
///
/// # Errors
///
/// Invalid reference grammar is classified as contract drift. An unavailable
/// configured secret is classified as unauthorized, preserving the existing
/// worker retry policy without exposing filesystem or secret detail.
pub fn resolve_service_secret(reference: &str) -> Result<String, IntegrationError> {
    WorkerSecretResolver::new().resolve(reference)
}

/// Resolves one durable service reference into a redacted, consuming value.
///
/// # Errors
///
/// Returns a bounded integration failure without exposing paths or secret
/// material.
pub fn resolve_service_secret_value(reference: &str) -> Result<SecretString, IntegrationError> {
    SecretReferenceResolver
        .resolve(reference)
        .map(SecretString::new)
        .map_err(classify)
}

fn classify(error: SecretReferenceError) -> IntegrationError {
    match error {
        SecretReferenceError::InvalidReference => IntegrationError::ContractDrift,
        SecretReferenceError::Unavailable => IntegrationError::Unauthorized,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_reference_is_contract_drift() {
        assert_eq!(
            resolve_service_secret("docker/../odoo"),
            Err(IntegrationError::ContractDrift)
        );
    }

    #[test]
    fn unavailable_reference_is_unauthorized_without_secret_detail() {
        const SENTINEL: &str = "docker/missing/sentinel-private-secret-path";
        let error = resolve_service_secret(SENTINEL).unwrap_err();
        assert_eq!(error, IntegrationError::Unauthorized);
        assert_eq!(error.to_string(), "provider authentication failed");
        assert!(!format!("{error:?}").contains(SENTINEL));
    }
}
