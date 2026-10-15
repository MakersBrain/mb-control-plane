//! Authenticated operation-detail application workflow.

use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use control_persistence::PersistenceError;
use control_persistence::api_authentication::CurrentIdentityStore;
use control_persistence::api_operations::{
    OperationDetailRow, OperationPersistence, OperationRetryPermission, OperationWorkflowError,
    RetryOperationCommand, RetryOperationDisposition,
};
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;

use crate::authentication::Principal;
use crate::contracts::{OperationResponse, OperationRetryResponse};
use crate::error::{ApiErrorKind, BoundedInternalError};
use crate::router::{PublicRouteSpec, RouteAccess};
use crate::timestamp::{TimestampError, format_api_timestamp};

const OPERATION_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/operations/{id}",
    method: "get",
    handler: "operations::operation",
    access: RouteAccess::Authenticated,
};

const RETRY_OPERATION_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/operations/{id}/retry",
    method: "post",
    handler: "operations::retry_operation",
    access: RouteAccess::Authenticated,
};

/// Least-capability state for authenticated operation-detail reads.
#[derive(Clone)]
pub struct OperationState {
    persistence: OperationPersistence,
    identities: CurrentIdentityStore,
    bootstrap_operator_emails: HashSet<String>,
}

impl OperationState {
    /// Constructs operation-detail application state.
    #[must_use]
    pub fn new(
        persistence: OperationPersistence,
        identities: CurrentIdentityStore,
        bootstrap_operator_emails: HashSet<String>,
    ) -> Self {
        Self {
            persistence,
            identities,
            bootstrap_operator_emails,
        }
    }
}

/// Builds the package-owned authenticated operation routes.
pub fn router<S>(state: Arc<OperationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(OPERATION_ROUTE.path, get(operation_handler))
        .route(RETRY_OPERATION_ROUTE.path, post(retry_operation_handler))
        .layer(Extension(state))
}

/// Returns authoritative route and authorization metadata for operation routes.
#[must_use]
pub const fn route_specs() -> [PublicRouteSpec; 2] {
    [OPERATION_ROUTE, RETRY_OPERATION_ROUTE]
}

/// Bounded operation-detail application failure.
#[derive(Debug, Error)]
pub enum OperationError {
    /// The retry request omitted or malformed its required HTTP idempotency key.
    #[error("operation retry idempotency precondition failed")]
    Precondition,
    /// The operation is absent or not visible to the authenticated principal.
    #[error("operation was not found")]
    NotFound,
    /// The current workshop role cannot retry this operation kind.
    #[error("operation retry is forbidden")]
    Forbidden,
    /// The operation is not currently retryable.
    #[error("only dead-letter operations can be retried")]
    Conflict,
    /// Durable data violates the operation visibility contract.
    #[error("operation persistence contract drift")]
    ContractDrift,
    /// An API timestamp cannot be represented.
    #[error(transparent)]
    Timestamp(#[from] TimestampError),
    /// Persistence failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// Replayable command admission or completion failed.
    #[error(transparent)]
    Command(#[from] control_persistence::api_commands::CommandError),
}

impl IntoResponse for OperationError {
    fn into_response(self) -> Response {
        let kind = match self {
            Self::Precondition => ApiErrorKind::Precondition("Idempotency-Key is required"),
            Self::NotFound => ApiErrorKind::NotFound,
            Self::Forbidden => ApiErrorKind::Forbidden,
            Self::Conflict => ApiErrorKind::Conflict("only dead-letter operations can be retried"),
            Self::ContractDrift => internal_error("contract_drift"),
            Self::Timestamp(_) => internal_error("timestamp"),
            Self::Persistence(PersistenceError::NotFound) => ApiErrorKind::NotFound,
            Self::Persistence(error) => internal_error(persistence_error_class(error)),
            Self::Command(
                control_persistence::api_commands::CommandError::InvalidIdempotencyKey,
            ) => ApiErrorKind::Validation("Idempotency-Key contains invalid characters"),
            Self::Command(control_persistence::api_commands::CommandError::PayloadMismatch) => {
                ApiErrorKind::Conflict("Idempotency-Key was already used for another request")
            }
            Self::Command(control_persistence::api_commands::CommandError::Canonicalization) => {
                internal_error("canonicalization")
            }
            Self::Command(control_persistence::api_commands::CommandError::Persistence(error)) => {
                match error {
                    PersistenceError::NotFound => ApiErrorKind::NotFound,
                    error => internal_error(persistence_error_class(error)),
                }
            }
        };
        crate::error::into_response(kind)
    }
}

fn internal_error(class: &'static str) -> ApiErrorKind {
    ApiErrorKind::Internal(BoundedInternalError::new([class], false))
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

/// Exact HTTP response selected by the operation-retry workflow.
pub struct OperationRetryOutcome {
    /// Stored or newly selected status.
    pub status: u16,
    /// Canonical retry or in-progress response body.
    pub body: Value,
}

async fn operation_handler(
    Extension(state): Extension<Arc<OperationState>>,
    Extension(principal): Extension<Principal>,
    Path(operation_id): Path<Uuid>,
) -> Result<Json<OperationResponse>, OperationError> {
    let bootstrap_eligible = state.bootstrap_operator_emails.contains(&principal.email);
    operation(&state, &principal, operation_id, bootstrap_eligible)
        .await
        .map(Json)
}

async fn retry_operation_handler(
    Extension(state): Extension<Arc<OperationState>>,
    headers: HeaderMap,
    Extension(principal): Extension<Principal>,
    Path(operation_id): Path<Uuid>,
) -> Result<(StatusCode, Json<Value>), OperationError> {
    let idempotency_key = http_idempotency_key(&headers)?;
    let bootstrap_eligible = state.bootstrap_operator_emails.contains(&principal.email);
    let outcome = retry_operation(
        &state,
        &principal,
        operation_id,
        bootstrap_eligible,
        idempotency_key,
        Uuid::new_v4(),
    )
    .await?;
    let status = StatusCode::from_u16(outcome.status).map_err(|_| OperationError::ContractDrift)?;
    Ok((status, Json(outcome.body)))
}

fn http_idempotency_key(headers: &HeaderMap) -> Result<&str, OperationError> {
    headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| {
            (1..=255).contains(&value.len())
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
                })
        })
        .ok_or(OperationError::Precondition)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetryInProgressResponse {
    command_id: Uuid,
    in_progress: bool,
}

/// Reads one operation after preserving existence-before-bootstrap precedence
/// and revalidating current durable visibility.
pub async fn operation(
    state: &OperationState,
    principal: &Principal,
    operation_id: Uuid,
    bootstrap_eligible: bool,
) -> Result<OperationResponse, OperationError> {
    let scope = state
        .persistence
        .scope(operation_id)
        .await
        .map_err(workflow_error)?;
    let operator_observed = if scope.workshop_id.is_some() || scope.kind == "odoo.release.adopt" {
        !state
            .identities
            .platform_roles(principal.user_id, bootstrap_eligible)
            .await?
            .is_empty()
    } else {
        false
    };
    let row = state
        .persistence
        .operation(operation_id, principal.user_id, operator_observed)
        .await
        .map_err(workflow_error)?;
    project_operation(row)
}

/// Retries one dead-letter operation after exact scope discovery, platform
/// bootstrap, and locked durable authority revalidation.
pub async fn retry_operation(
    state: &OperationState,
    principal: &Principal,
    operation_id: Uuid,
    bootstrap_eligible: bool,
    idempotency_key: &str,
    correlation_id: Uuid,
) -> Result<OperationRetryOutcome, OperationError> {
    let scope = state
        .persistence
        .scope(operation_id)
        .await
        .map_err(workflow_error)?;
    let operator_observed = !state
        .identities
        .platform_roles(principal.user_id, bootstrap_eligible)
        .await?
        .is_empty();
    let permission = retry_permission(&scope.kind);
    let outcome = state
        .persistence
        .retry_operation(RetryOperationCommand {
            operation_id,
            observed_kind: &scope.kind,
            observed_workshop_id: scope.workshop_id,
            principal_id: principal.user_id,
            operator_observed,
            permission,
            idempotency_key,
            correlation_id,
        })
        .await
        .map_err(workflow_error)?;
    if outcome.status != 202 {
        return Err(OperationError::ContractDrift);
    }
    let body = match outcome.disposition {
        RetryOperationDisposition::Completed | RetryOperationDisposition::Replay => {
            validated_retry_response(outcome.body, operation_id, &scope.kind, scope.workshop_id)?
        }
        RetryOperationDisposition::InProgress => {
            let response: RetryInProgressResponse =
                serde_json::from_value(outcome.body).map_err(|_| OperationError::ContractDrift)?;
            if !response.in_progress {
                return Err(OperationError::ContractDrift);
            }
            json!({"command_id": response.command_id, "in_progress": true})
        }
    };
    Ok(OperationRetryOutcome {
        status: outcome.status,
        body,
    })
}

fn validated_retry_response(
    body: Value,
    operation_id: Uuid,
    kind: &str,
    workshop_id: Option<Uuid>,
) -> Result<Value, OperationError> {
    if !body.as_object().is_some_and(|body| {
        body.len() == 2 && body.contains_key("id") && body.contains_key("state")
    }) {
        return Err(OperationError::ContractDrift);
    }
    let response: OperationRetryResponse =
        serde_json::from_value(body).map_err(|_| OperationError::ContractDrift)?;
    let recovery = response.state == "awaiting_reconciliation"
        && kind == "odoo.release.adopt"
        && workshop_id.is_none();
    if response.id != operation_id || (response.state != "pending" && !recovery) {
        return Err(OperationError::ContractDrift);
    }
    serde_json::to_value(response).map_err(|_| OperationError::ContractDrift)
}

fn retry_permission(kind: &str) -> OperationRetryPermission {
    if kind == "tenant.lifecycle" {
        OperationRetryPermission::ManageDatabase
    } else {
        OperationRetryPermission::ManageMembers
    }
}

fn project_operation(row: OperationDetailRow) -> Result<OperationResponse, OperationError> {
    Ok(OperationResponse {
        id: row.id,
        kind: row.kind,
        state: row.state,
        workshop_id: row.workshop_id,
        attempt: row.attempt,
        max_attempts: row.max_attempts,
        failure_class: row.failure_class,
        created_at: format_api_timestamp(row.created_at)?,
        finished_at: row.finished_at.map(format_api_timestamp).transpose()?,
        progress_percent: row.progress_percent,
        progress_phase: row.progress_phase,
        progress_message: row.progress_message,
        progress_updated_at: row
            .progress_updated_at
            .map(format_api_timestamp)
            .transpose()?,
    })
}

fn workflow_error(error: OperationWorkflowError) -> OperationError {
    match error {
        OperationWorkflowError::NotFound => OperationError::NotFound,
        OperationWorkflowError::Forbidden => OperationError::Forbidden,
        OperationWorkflowError::Conflict => OperationError::Conflict,
        OperationWorkflowError::ContractDrift => OperationError::ContractDrift,
        OperationWorkflowError::Persistence(error) => OperationError::Persistence(error),
        OperationWorkflowError::Command(error) => OperationError::Command(error),
    }
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;

    use super::*;

    fn row(created_at: OffsetDateTime) -> OperationDetailRow {
        OperationDetailRow {
            id: Uuid::nil(),
            kind: "tenant.lifecycle".into(),
            state: "in_flight".into(),
            workshop_id: Some(Uuid::max()),
            attempt: 2,
            max_attempts: 9,
            failure_class: Some("bounded_failure".into()),
            created_at,
            finished_at: Some(OffsetDateTime::UNIX_EPOCH),
            progress_percent: 73,
            progress_phase: Some("restore".into()),
            progress_message: Some("bounded progress".into()),
            progress_updated_at: Some(OffsetDateTime::UNIX_EPOCH),
            requested_by: None,
        }
    }

    #[test]
    fn projection_preserves_exact_operation_fields_and_timestamps() {
        let response =
            project_operation(row(OffsetDateTime::UNIX_EPOCH)).expect("project operation detail");
        assert_eq!(response.id, Uuid::nil());
        assert_eq!(response.kind, "tenant.lifecycle");
        assert_eq!(response.state, "in_flight");
        assert_eq!(response.workshop_id, Some(Uuid::max()));
        assert_eq!((response.attempt, response.max_attempts), (2, 9));
        assert_eq!(response.failure_class.as_deref(), Some("bounded_failure"));
        assert_eq!(response.created_at, "1970-01-01T00:00:00Z");
        assert_eq!(
            response.finished_at.as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        assert_eq!(response.progress_percent, 73);
        assert_eq!(response.progress_phase.as_deref(), Some("restore"));
        assert_eq!(
            response.progress_message.as_deref(),
            Some("bounded progress")
        );
        assert_eq!(
            response.progress_updated_at.as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
    }

    #[test]
    fn retry_response_accepts_exact_fleet_recovery_for_completion_and_replay() {
        let id = Uuid::new_v4();
        for state in ["pending", "awaiting_reconciliation"] {
            let body = json!({"id":id,"state":state});
            assert_eq!(
                validated_retry_response(body.clone(), id, "odoo.release.adopt", None).unwrap(),
                body
            );
        }
        let recovery = json!({"id":id,"state":"awaiting_reconciliation"});
        for (kind, workshop) in [
            ("tenant.provision", Some(Uuid::new_v4())),
            ("odoo.release.adopt", Some(Uuid::new_v4())),
            ("odoo.release.preflight", None),
        ] {
            assert!(matches!(
                validated_retry_response(recovery.clone(), id, kind, workshop),
                Err(OperationError::ContractDrift)
            ));
        }
        for body in [
            json!({"id":Uuid::new_v4(),"state":"awaiting_reconciliation"}),
            json!({"id":id,"state":"succeeded"}),
            json!({"id":id,"state":"awaiting_reconciliation","extra":true}),
        ] {
            assert!(matches!(
                validated_retry_response(body, id, "odoo.release.adopt", None),
                Err(OperationError::ContractDrift)
            ));
        }
    }

    #[test]
    fn route_metadata_preserves_paths_handlers_and_authenticated_access() {
        let [detail, retry] = route_specs();
        assert_eq!(
            (detail.path, detail.method, detail.handler, detail.access),
            (
                "/v1/operations/{id}",
                "get",
                "operations::operation",
                RouteAccess::Authenticated,
            )
        );
        assert_eq!(
            (retry.path, retry.method, retry.handler, retry.access),
            (
                "/v1/operations/{id}/retry",
                "post",
                "operations::retry_operation",
                RouteAccess::Authenticated,
            )
        );
    }

    #[test]
    fn retry_http_key_validation_preserves_precondition_precedence() {
        let mut headers = HeaderMap::new();
        assert!(matches!(
            http_idempotency_key(&headers),
            Err(OperationError::Precondition)
        ));
        headers.insert("idempotency-key", " invalid key ".parse().unwrap());
        assert!(matches!(
            http_idempotency_key(&headers),
            Err(OperationError::Precondition)
        ));
        headers.insert("idempotency-key", " valid:key-1 ".parse().unwrap());
        assert_eq!(http_idempotency_key(&headers).unwrap(), "valid:key-1");
    }

    #[test]
    fn operation_errors_preserve_wire_status_taxonomy() {
        for (error, expected) in [
            (
                OperationError::Precondition,
                StatusCode::PRECONDITION_REQUIRED,
            ),
            (OperationError::NotFound, StatusCode::NOT_FOUND),
            (OperationError::Forbidden, StatusCode::FORBIDDEN),
            (OperationError::Conflict, StatusCode::CONFLICT),
            (
                OperationError::Command(
                    control_persistence::api_commands::CommandError::InvalidIdempotencyKey,
                ),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            assert_eq!(error.into_response().status(), expected);
        }
    }

    #[test]
    fn projection_rejects_an_unrepresentable_timestamp() {
        let extreme = time::Date::MIN.midnight().assume_utc();
        assert!(matches!(
            project_operation(row(extreme)),
            Err(OperationError::Timestamp(_))
        ));
    }

    #[test]
    fn retry_permission_preserves_the_operation_kind_policy() {
        assert_eq!(
            retry_permission("tenant.lifecycle"),
            OperationRetryPermission::ManageDatabase
        );
        assert_eq!(
            retry_permission("module.enable"),
            OperationRetryPermission::ManageMembers
        );
        assert_eq!(
            retry_permission("privacy.retention"),
            OperationRetryPermission::ManageMembers
        );
    }
}
