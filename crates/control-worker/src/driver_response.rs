//! Deployment-driver response classification policy.

use control_domain::IntegrationError;
use serde_json::Value;

/// Classifies a non-successful deployment-driver response into the worker's
/// bounded integration error vocabulary.
#[must_use]
pub fn classify_driver_response(
    _action: &str,
    status: impl Into<u16>,
    _body: &Value,
) -> IntegrationError {
    classify_status(status.into())
}

fn classify_status(status: u16) -> IntegrationError {
    match status {
        400 | 409 | 422 => IntegrationError::Rejected,
        401 | 403 => IntegrationError::Unauthorized,
        404 => IntegrationError::NotFound,
        429 => IntegrationError::RateLimited {
            retry_after_seconds: None,
        },
        500..=599 => IntegrationError::Unavailable,
        _ => IntegrationError::ContractDrift,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn expected_status_class(status: u16) -> IntegrationError {
        match status {
            400 | 409 | 422 => IntegrationError::Rejected,
            401 | 403 => IntegrationError::Unauthorized,
            404 => IntegrationError::NotFound,
            429 => IntegrationError::RateLimited {
                retry_after_seconds: None,
            },
            500..=599 => IntegrationError::Unavailable,
            _ => IntegrationError::ContractDrift,
        }
    }

    #[test]
    fn every_http_status_uses_the_closed_mapping_table() {
        let body = json!({"error_code":"different"});
        for status in 100..=999 {
            assert_eq!(
                classify_driver_response("provision", status, &body),
                expected_status_class(status),
                "unexpected classification for HTTP {status}"
            );
        }
    }
}
