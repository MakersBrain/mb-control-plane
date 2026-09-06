//! Stable HTTP projection for bounded API failures.
//!
//! Application adapters classify failures before this boundary. The projector
//! accepts only static public messages and bounded error-class identifiers, so
//! response bodies and structured logs cannot contain database, credential, or
//! payload details.

use axum::Json;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

const MAX_ERROR_CLASSES: usize = 8;

/// Structurally bounded internal diagnostic classes.
#[derive(Debug)]
pub struct BoundedInternalError {
    error_classes: Vec<&'static str>,
    error_chain_truncated: bool,
}

impl BoundedInternalError {
    /// Retains at most eight recognized safe classes and records truncation.
    #[must_use]
    pub fn new(classes: impl IntoIterator<Item = &'static str>, truncated: bool) -> Self {
        let mut source = classes.into_iter();
        let mut error_classes = source
            .by_ref()
            .take(MAX_ERROR_CLASSES)
            .map(recognized_error_class)
            .collect::<Vec<_>>();
        if error_classes.is_empty() {
            error_classes.push("internal");
        }
        Self {
            error_classes,
            error_chain_truncated: truncated || source.next().is_some(),
        }
    }
}

fn recognized_error_class(class: &'static str) -> &'static str {
    match class {
        "internal"
        | "database"
        | "http_transport"
        | "json_contract"
        | "io"
        | "url_contract"
        | "unauthorized"
        | "not_found"
        | "rejected"
        | "rate_limited"
        | "upstream_unavailable"
        | "unknown_outcome"
        | "contract_drift"
        | "document_too_large" => class,
        _ => "internal",
    }
}

/// HTTP-visible API failure classes.
#[derive(Debug)]
pub enum ApiErrorKind {
    /// A bearer credential is absent or invalid.
    Unauthenticated,
    /// The authenticated principal lacks current authority.
    Forbidden,
    /// The requested object is absent or deliberately concealed.
    NotFound,
    /// Current durable state conflicts with the request.
    Conflict(&'static str),
    /// Request data is invalid.
    Validation(&'static str),
    /// A mandatory request precondition is absent.
    Precondition(&'static str),
    /// A supplied optimistic-concurrency precondition is stale.
    PreconditionFailed(&'static str),
    /// Production personal-data processing is not approved.
    PrivacyGate(&'static str),
    /// The addressed object existed but is no longer available.
    Gone(&'static str),
    /// An internal failure represented only by bounded class identifiers.
    Internal(BoundedInternalError),
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'a str>,
}

/// Converts a bounded failure class into the stable HTTP response contract.
#[must_use]
pub fn into_response(error: ApiErrorKind) -> Response {
    let (status, code, message) = match error {
        ApiErrorKind::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated", None),
        ApiErrorKind::Forbidden => (StatusCode::FORBIDDEN, "forbidden", None),
        ApiErrorKind::NotFound => (StatusCode::NOT_FOUND, "not_found", None),
        ApiErrorKind::Conflict(message) => (StatusCode::CONFLICT, "conflict", Some(message)),
        ApiErrorKind::Validation(message) => {
            (StatusCode::BAD_REQUEST, "validation_failed", Some(message))
        }
        ApiErrorKind::Precondition(message) => (
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            Some(message),
        ),
        ApiErrorKind::PreconditionFailed(message) => (
            StatusCode::PRECONDITION_FAILED,
            "precondition_failed",
            Some(message),
        ),
        ApiErrorKind::PrivacyGate(message) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "privacy_production_gate",
            Some(message),
        ),
        ApiErrorKind::Gone(message) => (StatusCode::GONE, "gone", Some(message)),
        ApiErrorKind::Internal(error) => {
            tracing::error!(
                error_classes = ?error.error_classes,
                error_chain_truncated = error.error_chain_truncated,
                "request failed"
            );
            (StatusCode::INTERNAL_SERVER_ERROR, "internal", None)
        }
    };
    let mut response = (
        status,
        Json(ErrorBody {
            error: code,
            message,
        }),
    )
        .into_response();
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            axum::http::HeaderValue::from_static("Bearer"),
        );
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    response
}

#[cfg(test)]
mod tests {
    use axum::http::{StatusCode, header};

    use super::{ApiErrorKind, BoundedInternalError, into_response};

    #[test]
    fn unauthenticated_response_preserves_security_headers() {
        let response = into_response(ApiErrorKind::Unauthenticated);
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
    }

    #[test]
    fn internal_response_is_bounded() {
        let response = into_response(ApiErrorKind::Internal(BoundedInternalError::new(
            ["database"],
            false,
        )));
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn internal_classes_are_recognized_and_bounded() {
        let error = BoundedInternalError::new(
            [
                "secret-one",
                "database",
                "internal",
                "io",
                "not_found",
                "rejected",
                "rate_limited",
                "unknown_outcome",
                "url_contract",
            ],
            false,
        );
        assert_eq!(error.error_classes.len(), 8);
        assert_eq!(error.error_classes[0], "internal");
        assert!(error.error_chain_truncated);
    }
}
