//! Deployment-driver response classification policy.

use control_domain::IntegrationError;
use serde_json::Value;

const RELEASE_ACTION: &str = "release";
const RECONCILIATION_INCONCLUSIVE: &str = "release_reconciliation_inconclusive";

/// Classifies a non-successful deployment-driver response into the worker's
/// bounded integration error vocabulary.
///
/// `status` accepts any status representation convertible to its numeric HTTP
/// code, allowing transport adapters to retain their native status type while
/// this policy remains independent of an HTTP client implementation.
#[must_use]
pub fn classify_driver_response(
    action: &str,
    status: impl Into<u16>,
    body: &Value,
) -> IntegrationError {
    let status = status.into();
    if action == RELEASE_ACTION
        && status == 503
        && body.get("error_code").and_then(Value::as_str) == Some(RECONCILIATION_INCONCLUSIVE)
    {
        IntegrationError::UnknownOutcome
    } else {
        classify_status(status)
    }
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

    #[test]
    fn exact_release_reconciliation_response_is_an_unknown_outcome() {
        assert_eq!(
            classify_driver_response(
                RELEASE_ACTION,
                503_u16,
                &json!({"error_code":RECONCILIATION_INCONCLUSIVE}),
            ),
            IntegrationError::UnknownOutcome
        );
    }

    #[test]
    fn reconciliation_override_requires_exact_action_status_field_and_value() {
        let exact_body = json!({"error_code":RECONCILIATION_INCONCLUSIVE});
        for (action, status, body) in [
            ("provision", 503, exact_body.clone()),
            (RELEASE_ACTION, 500, exact_body),
            (RELEASE_ACTION, 503, json!({})),
            (RELEASE_ACTION, 503, json!({"error_code":null})),
            (RELEASE_ACTION, 503, json!({"error_code":503})),
            (
                RELEASE_ACTION,
                503,
                json!({"error_code":"release_reconciliation_inconclusive_v2"}),
            ),
        ] {
            assert_eq!(
                classify_driver_response(action, status, &body),
                expected_status_class(status)
            );
        }
    }
}
