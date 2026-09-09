use axum::response::{IntoResponse, Response};

#[derive(Debug)]
pub enum ApiError {
    Unauthenticated,
    Forbidden,
    NotFound,
    Conflict(&'static str),
    Validation(&'static str),
    Precondition(&'static str),
    PreconditionFailed(&'static str),
    PrivacyGate(&'static str),
    Gone(&'static str),
    Internal(anyhow::Error),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let kind = match self {
            Self::Unauthenticated => control_api::error::ApiErrorKind::Unauthenticated,
            Self::Forbidden => control_api::error::ApiErrorKind::Forbidden,
            Self::NotFound => control_api::error::ApiErrorKind::NotFound,
            Self::Conflict(message) => control_api::error::ApiErrorKind::Conflict(message),
            Self::Validation(message) => control_api::error::ApiErrorKind::Validation(message),
            Self::Precondition(message) => control_api::error::ApiErrorKind::Precondition(message),
            Self::PreconditionFailed(message) => {
                control_api::error::ApiErrorKind::PreconditionFailed(message)
            }
            Self::PrivacyGate(message) => control_api::error::ApiErrorKind::PrivacyGate(message),
            Self::Gone(message) => control_api::error::ApiErrorKind::Gone(message),
            Self::Internal(error) => {
                let (error_classes, error_chain_truncated) =
                    crate::error_reporting::safe_anyhow_chain(&error);
                control_api::error::ApiErrorKind::Internal(
                    control_api::error::BoundedInternalError::new(
                        error_classes,
                        error_chain_truncated,
                    ),
                )
            }
        };
        control_api::error::into_response(kind)
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        match error {
            sqlx::Error::RowNotFound => Self::NotFound,
            error => Self::Internal(error.into()),
        }
    }
}

impl From<control_persistence::PersistenceError> for ApiError {
    fn from(error: control_persistence::PersistenceError) -> Self {
        match error {
            control_persistence::PersistenceError::NotFound => Self::NotFound,
            error => Self::Internal(error.into()),
        }
    }
}

impl From<control_api::command::IdempotencyKeyError> for ApiError {
    fn from(error: control_api::command::IdempotencyKeyError) -> Self {
        match error {
            control_api::command::IdempotencyKeyError::Missing => {
                Self::Precondition("Idempotency-Key is required")
            }
            control_api::command::IdempotencyKeyError::Invalid => {
                Self::Validation("Idempotency-Key contains invalid characters")
            }
        }
    }
}

impl From<control_api::authentication::AuthenticationError> for ApiError {
    fn from(error: control_api::authentication::AuthenticationError) -> Self {
        match error {
            control_api::authentication::AuthenticationError::Unauthenticated => {
                Self::Unauthenticated
            }
            error => Self::Internal(anyhow::Error::new(error)),
        }
    }
}

impl From<control_api::internal::TenantBridgeAuthorizationError> for ApiError {
    fn from(error: control_api::internal::TenantBridgeAuthorizationError) -> Self {
        match error {
            control_api::internal::TenantBridgeAuthorizationError::Unauthenticated => {
                Self::Unauthenticated
            }
            control_api::internal::TenantBridgeAuthorizationError::Persistence(error) => {
                error.into()
            }
        }
    }
}

impl From<control_api::authentication::WorkshopMembershipError> for ApiError {
    fn from(error: control_api::authentication::WorkshopMembershipError) -> Self {
        match error {
            control_api::authentication::WorkshopMembershipError::NotFound => Self::NotFound,
            error @ (control_api::authentication::WorkshopMembershipError::ContractDrift
            | control_api::authentication::WorkshopMembershipError::Persistence(_)) => {
                Self::Internal(anyhow::Error::new(error))
            }
        }
    }
}

impl From<control_api::platform::PrivacyProductionGateError> for ApiError {
    fn from(error: control_api::platform::PrivacyProductionGateError) -> Self {
        match error {
            control_api::platform::PrivacyProductionGateError::Blocked(message) => {
                Self::PrivacyGate(message)
            }
            control_api::platform::PrivacyProductionGateError::Persistence(error) => {
                Self::Internal(anyhow::Error::new(error))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tracing::field::{Field, Visit};
    use tracing::{Event, Subscriber};
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt as _;

    use super::*;
    use axum::http::StatusCode;

    #[derive(Clone, Default)]
    struct RecordedEvents(Arc<Mutex<Vec<String>>>);

    struct EventVisitor<'a>(&'a mut String);

    impl Visit for EventVisitor<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, "{}={value:?};", field.name());
        }
    }

    impl<S: Subscriber> Layer<S> for RecordedEvents {
        fn on_event(&self, event: &Event<'_>, _context: tracing_subscriber::layer::Context<'_, S>) {
            let mut rendered = String::new();
            event.record(&mut EventVisitor(&mut rendered));
            self.0.lock().expect("recorded event lock").push(rendered);
        }
    }

    #[test]
    fn internal_error_logs_use_bounded_classes_without_sensitive_messages() {
        let _subscriber_guard = crate::test_tracing::subscriber_guard();
        const TOKEN: &str = "Bearer log-redaction-token";
        const EMAIL: &str = "subject@example.test";
        const PAYLOAD: &str = "{\"document\":\"private invoice\"}";
        const SECRET_PATH: &str = "/run/secrets/control-api-token";
        let canary = format!("{TOKEN} {EMAIL} {PAYLOAD} {SECRET_PATH}");
        let recorded = RecordedEvents::default();
        let subscriber = tracing_subscriber::registry().with(recorded.clone());

        tracing::subscriber::with_default(subscriber, || {
            crate::test_tracing::refresh_interest_cache();
            let response = ApiError::Internal(anyhow::anyhow!(canary)).into_response();
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        });

        let rendered = recorded.0.lock().expect("recorded event lock").join("\n");
        assert!(rendered.contains("error_classes"));
        for sensitive in [TOKEN, EMAIL, PAYLOAD, SECRET_PATH] {
            assert!(
                !rendered.contains(sensitive),
                "captured log leaked {sensitive}"
            );
        }
    }

    #[test]
    fn tenant_bridge_errors_preserve_unauthenticated_and_internal_taxonomy() {
        let unauthenticated =
            ApiError::from(control_api::internal::TenantBridgeAuthorizationError::Unauthenticated)
                .into_response();
        assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
        let persistence = ApiError::from(
            control_api::internal::TenantBridgeAuthorizationError::Persistence(
                control_persistence::PersistenceError::Unavailable,
            ),
        )
        .into_response();
        assert_eq!(persistence.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn workshop_membership_errors_preserve_concealment_and_internal_taxonomy() {
        let missing =
            ApiError::from(control_api::authentication::WorkshopMembershipError::NotFound)
                .into_response();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);

        let drift =
            ApiError::from(control_api::authentication::WorkshopMembershipError::ContractDrift)
                .into_response();
        assert_eq!(drift.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let persistence = ApiError::from(
            control_api::authentication::WorkshopMembershipError::Persistence(
                control_persistence::PersistenceError::NotFound,
            ),
        )
        .into_response();
        assert_eq!(persistence.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn privacy_gate_errors_preserve_exact_service_unavailable_and_internal_taxonomy() {
        let blocked = ApiError::from(
            control_api::platform::PrivacyProductionGateError::Blocked(
                "personal-data processing is blocked until controller, retention, processing-register and DPIA approvals are recorded",
            ),
        )
        .into_response();
        assert_eq!(blocked.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(blocked.into_body(), 1024)
            .await
            .expect("bounded privacy gate response body");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).expect("privacy gate JSON"),
            serde_json::json!({
                "error":"privacy_production_gate",
                "message":"personal-data processing is blocked until controller, retention, processing-register and DPIA approvals are recorded"
            })
        );

        let missing_singleton = ApiError::from(
            control_api::platform::PrivacyProductionGateError::Persistence(
                control_persistence::PersistenceError::NotFound,
            ),
        )
        .into_response();
        assert_eq!(
            missing_singleton.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
