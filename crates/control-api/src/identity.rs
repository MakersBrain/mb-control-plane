//! Current-identity and verified identity-link application routes.

use std::sync::Arc;

use async_trait::async_trait;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::authentication::{Principal, VerifiedToken};
use crate::contracts::{IdentityLinkResponse, MeResponse};
use crate::error::{ApiErrorKind, BoundedInternalError};
use crate::router::{PublicRouteSpec, RouteAccess};
use control_persistence::PersistenceError;
use control_persistence::api_authentication::{
    IdentityLinkCommand, IdentityLinkOutcome as DurableIdentityLinkOutcome, IdentityLinkStore,
    IdentityLinkWorkflowError,
};
use control_persistence::api_commands::CommandError;

const ME_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/me",
    method: "get",
    handler: "me",
    access: RouteAccess::Authenticated,
};

const LINK_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/identity/link",
    method: "post",
    handler: "identity::link_identity",
    access: RouteAccess::VerifiedBearer,
};

const DEFAULT_IDENTITY_LINK_KEY: &str = "identity-link";

/// Bounded failure returned by the current-identity projection.
#[derive(Debug)]
pub enum CurrentIdentityError {
    /// The durable identity projection is absent.
    NotFound,
    /// Persistence failed without exposing sensitive diagnostics.
    Internal(BoundedInternalError),
}

impl axum::response::IntoResponse for CurrentIdentityError {
    fn into_response(self) -> Response {
        match self {
            Self::NotFound => crate::error::into_response(ApiErrorKind::NotFound),
            Self::Internal(error) => crate::error::into_response(ApiErrorKind::Internal(error)),
        }
    }
}

/// Least-capability role projection required by the current-identity route.
#[async_trait]
pub trait CurrentIdentityCapability: Send + Sync {
    /// Returns the principal's current durable platform roles.
    async fn platform_roles(
        &self,
        principal: &Principal,
    ) -> Result<Vec<String>, CurrentIdentityError>;
}

/// Builds the authenticated current-identity route.
pub fn me_router<S>(identity: Arc<dyn CurrentIdentityCapability>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(ME_ROUTE.path, get(me))
        .layer(Extension(identity))
}

/// Returns authoritative route and authorization metadata for `/v1/me`.
#[must_use]
pub const fn me_route_spec() -> PublicRouteSpec {
    ME_ROUTE
}

/// Least-capability application state for verified identity linking.
#[derive(Clone)]
pub struct IdentityLinkState {
    persistence: IdentityLinkStore,
    allow_self_signup: bool,
}

impl IdentityLinkState {
    /// Constructs identity-link state from its named persistence capability.
    #[must_use]
    pub fn new(persistence: IdentityLinkStore, allow_self_signup: bool) -> Self {
        Self {
            persistence,
            allow_self_signup,
        }
    }
}

/// Exact HTTP response selected by the identity-link application workflow.
#[derive(Debug)]
pub struct IdentityLinkHttpOutcome {
    /// Validated HTTP status.
    pub status: StatusCode,
    /// Canonical completed or in-progress body.
    pub body: Value,
}

/// Bounded identity-link application failure.
#[derive(Debug, thiserror::Error)]
pub enum IdentityLinkError {
    /// A present idempotency key is malformed or outside the stable bounds.
    #[error("identity-link idempotency precondition failed")]
    Precondition,
    /// The verified claims cannot resolve to an enabled local identity.
    #[error("identity is not eligible for linking")]
    Unauthenticated,
    /// The key was reused for different verified claims.
    #[error("identity-link command conflicts with a prior request")]
    Conflict,
    /// Durable replay data violates the closed wire contract.
    #[error("identity-link durable contract drift")]
    ContractDrift,
    /// Persistence failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

impl IntoResponse for IdentityLinkError {
    fn into_response(self) -> Response {
        match self {
            Self::Precondition => crate::error::into_response(ApiErrorKind::Precondition(
                "Idempotency-Key is required",
            )),
            Self::Unauthenticated => crate::error::into_response(ApiErrorKind::Unauthenticated),
            Self::Conflict => crate::error::into_response(ApiErrorKind::Conflict(
                "Idempotency-Key was already used for another request",
            )),
            Self::ContractDrift => crate::error::into_response(ApiErrorKind::Internal(
                BoundedInternalError::new(["contract_drift"], false),
            )),
            Self::Persistence(error) => crate::error::into_response(ApiErrorKind::Internal(
                BoundedInternalError::new([persistence_error_class(error)], false),
            )),
        }
    }
}

/// Builds the package-owned verified identity-link route.
pub fn link_router<S>(state: Arc<IdentityLinkState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(LINK_ROUTE.path, post(link_identity))
        .layer(Extension(state))
}

/// Returns authoritative route and authorization metadata for identity linking.
#[must_use]
pub const fn link_route_spec() -> PublicRouteSpec {
    LINK_ROUTE
}

/// Links exact verified claims after validating the optional HTTP command key.
pub async fn link_verified_identity(
    state: &IdentityLinkState,
    verified: &VerifiedToken,
    raw_idempotency_key: Option<&str>,
    correlation_id: Uuid,
) -> Result<IdentityLinkHttpOutcome, IdentityLinkError> {
    let idempotency_key = match raw_idempotency_key {
        None => DEFAULT_IDENTITY_LINK_KEY,
        Some(value) => validate_present_idempotency_key(value)?,
    };
    let outcome = state
        .persistence
        .link_identity(IdentityLinkCommand {
            issuer: &verified.issuer,
            subject: &verified.subject,
            email: &verified.email,
            idempotency_key,
            allow_self_signup: state.allow_self_signup,
            correlation_id,
        })
        .await
        .map_err(identity_link_workflow_error)?;
    project_identity_link_outcome(outcome)
}

async fn link_identity(
    Extension(state): Extension<Arc<IdentityLinkState>>,
    headers: HeaderMap,
    Extension(verified): Extension<VerifiedToken>,
) -> Result<(StatusCode, Json<Value>), IdentityLinkError> {
    let raw_key = if headers.contains_key("idempotency-key") {
        Some(
            headers
                .get("idempotency-key")
                .and_then(|value| value.to_str().ok())
                .ok_or(IdentityLinkError::Precondition)?,
        )
    } else {
        None
    };
    let outcome = link_verified_identity(&state, &verified, raw_key, Uuid::new_v4()).await?;
    Ok((outcome.status, Json(outcome.body)))
}

fn validate_present_idempotency_key(value: &str) -> Result<&str, IdentityLinkError> {
    let value = value.trim();
    ((1..=255).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
        }))
    .then_some(value)
    .ok_or(IdentityLinkError::Precondition)
}

fn project_identity_link_outcome(
    outcome: DurableIdentityLinkOutcome,
) -> Result<IdentityLinkHttpOutcome, IdentityLinkError> {
    match outcome {
        DurableIdentityLinkOutcome::Completed { status, body, .. } => {
            if !body.as_object().is_some_and(|body| {
                body.len() == 2 && body.contains_key("user_id") && body.contains_key("linked")
            }) {
                return Err(IdentityLinkError::ContractDrift);
            }
            let response: IdentityLinkResponse =
                serde_json::from_value(body).map_err(|_| IdentityLinkError::ContractDrift)?;
            let status =
                StatusCode::from_u16(status).map_err(|_| IdentityLinkError::ContractDrift)?;
            if !matches!(
                (status, response.linked),
                (StatusCode::OK, false) | (StatusCode::CREATED, true)
            ) {
                return Err(IdentityLinkError::ContractDrift);
            }
            Ok(IdentityLinkHttpOutcome {
                status,
                body: serde_json::to_value(response)
                    .map_err(|_| IdentityLinkError::ContractDrift)?,
            })
        }
        DurableIdentityLinkOutcome::InProgress {
            command_id,
            operation_id,
        } => {
            if operation_id.is_some() {
                return Err(IdentityLinkError::ContractDrift);
            }
            Ok(IdentityLinkHttpOutcome {
                status: StatusCode::ACCEPTED,
                body: json!({
                    "command_id": command_id,
                    "operation_id": null,
                    "in_progress": true,
                }),
            })
        }
    }
}

fn identity_link_workflow_error(error: IdentityLinkWorkflowError) -> IdentityLinkError {
    match error {
        IdentityLinkWorkflowError::Unauthenticated => IdentityLinkError::Unauthenticated,
        IdentityLinkWorkflowError::ContractDrift => IdentityLinkError::ContractDrift,
        IdentityLinkWorkflowError::Persistence(error) => IdentityLinkError::Persistence(error),
        IdentityLinkWorkflowError::Command(CommandError::PayloadMismatch) => {
            IdentityLinkError::Conflict
        }
        IdentityLinkWorkflowError::Command(CommandError::InvalidIdempotencyKey) => {
            IdentityLinkError::Precondition
        }
        IdentityLinkWorkflowError::Command(CommandError::Canonicalization) => {
            IdentityLinkError::ContractDrift
        }
        IdentityLinkWorkflowError::Command(CommandError::Persistence(error)) => {
            IdentityLinkError::Persistence(error)
        }
    }
}

fn persistence_error_class(error: PersistenceError) -> &'static str {
    match error {
        PersistenceError::Authorization => "unauthorized",
        PersistenceError::NotFound => "not_found",
        PersistenceError::Unavailable
        | PersistenceError::Constraint
        | PersistenceError::Serialization
        | PersistenceError::AmbiguousCommit => "database",
    }
}

async fn me(
    Extension(identity): Extension<Arc<dyn CurrentIdentityCapability>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<MeResponse>, CurrentIdentityError> {
    let roles = identity.platform_roles(&principal).await?;
    Ok(Json(MeResponse {
        id: principal.user_id,
        email: principal.email,
        subject: principal.subject,
        is_operator: !roles.is_empty(),
        platform_roles: roles,
        recent_strong_authentication: principal.recent_strong_authentication,
    }))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use serde_json::{Value, json};
    use tower::ServiceExt as _;
    use uuid::Uuid;

    use super::*;

    struct FakeIdentity {
        roles: Vec<String>,
    }

    #[async_trait]
    impl CurrentIdentityCapability for FakeIdentity {
        async fn platform_roles(
            &self,
            _principal: &Principal,
        ) -> Result<Vec<String>, CurrentIdentityError> {
            Ok(self.roles.clone())
        }
    }

    #[tokio::test]
    async fn route_owns_exact_current_identity_projection_and_metadata() {
        let user_id = Uuid::new_v4();
        let principal = Principal {
            user_id,
            issuer: "https://identity.example.test".into(),
            subject: "subject-42".into(),
            email: "member@example.test".into(),
            recent_strong_authentication: true,
        };
        let mut request = Request::builder()
            .uri(ME_ROUTE.path)
            .body(Body::empty())
            .expect("current identity request");
        request.extensions_mut().insert(principal);
        let response = me_router::<()>(Arc::new(FakeIdentity {
            roles: vec!["release_operator".into()],
        }))
        .oneshot(request)
        .await
        .expect("current identity response");

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("current identity response body");
        let payload: Value = serde_json::from_slice(&body).expect("current identity JSON");
        assert_eq!(
            payload,
            json!({
                "id": user_id,
                "email": "member@example.test",
                "subject": "subject-42",
                "is_operator": true,
                "platform_roles": ["release_operator"],
                "recent_strong_authentication": true
            })
        );
        assert_eq!(
            me_route_spec(),
            PublicRouteSpec {
                path: "/v1/me",
                method: "get",
                handler: "me",
                access: RouteAccess::Authenticated,
            }
        );
    }

    #[test]
    fn identity_link_route_owns_verified_bearer_metadata() {
        assert_eq!(
            link_route_spec(),
            PublicRouteSpec {
                path: "/v1/identity/link",
                method: "post",
                handler: "identity::link_identity",
                access: RouteAccess::VerifiedBearer,
            }
        );
    }

    #[test]
    fn present_identity_link_key_is_trimmed_and_strictly_validated() {
        assert_eq!(
            validate_present_idempotency_key(" link/key ").unwrap(),
            "link/key"
        );
        assert!(validate_present_idempotency_key("").is_err());
        assert!(validate_present_idempotency_key("contains a space").is_err());
        assert!(validate_present_idempotency_key(&"x".repeat(256)).is_err());
    }

    #[test]
    fn identity_link_in_progress_projection_is_exact_and_operation_free() {
        let command_id = Uuid::new_v4();
        let outcome = project_identity_link_outcome(DurableIdentityLinkOutcome::InProgress {
            command_id,
            operation_id: None,
        })
        .unwrap();
        assert_eq!(outcome.status, StatusCode::ACCEPTED);
        assert_eq!(
            outcome.body,
            json!({
                "command_id": command_id,
                "operation_id": null,
                "in_progress": true,
            })
        );
        assert!(matches!(
            project_identity_link_outcome(DurableIdentityLinkOutcome::InProgress {
                command_id,
                operation_id: Some(Uuid::new_v4()),
            }),
            Err(IdentityLinkError::ContractDrift)
        ));
    }

    #[test]
    fn identity_link_completed_projection_rejects_fallback_shapes_and_statuses() {
        for (status, body) in [
            (200, json!({"replayed": true})),
            (201, json!({"user_id": Uuid::new_v4(), "linked": false})),
            (202, json!({"user_id": Uuid::new_v4(), "linked": true})),
        ] {
            assert!(matches!(
                project_identity_link_outcome(DurableIdentityLinkOutcome::Completed {
                    status,
                    body,
                }),
                Err(IdentityLinkError::ContractDrift)
            ));
        }
    }
}
