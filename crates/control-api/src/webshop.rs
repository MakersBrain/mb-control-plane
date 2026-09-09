//! Webshop dashboard contracts and deterministic application projection.

use std::sync::Arc;

use axum::extract::Path;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use control_domain::{WorkshopPermission, WorkshopRole};
use control_persistence::api_commands::CommandError;
use control_persistence::api_webshop::{
    WebshopDashboardSnapshot, WebshopMutationInput, WebshopMutationOutcome, WebshopPersistence,
    WebshopWorkflowError,
};
#[cfg(test)]
use control_persistence::api_webshop::completion_is_ready;
use control_persistence::{PersistenceError, W3cTraceContext};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::authentication::PlatformPermission;
use crate::error::{ApiErrorKind, BoundedInternalError};
use crate::router::{PublicRouteSpec, RouteAccess};
use crate::timestamp::{TimestampError, format_api_timestamp};

const PLATFORM_GET_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/platform/workshops/{id}/webshop",
    method: "get",
    handler: "webshop::platform_get",
    access: RouteAccess::Platform(PlatformPermission::ViewPlatform),
};
const GET_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/webshop",
    method: "get",
    handler: "webshop::get",
    access: RouteAccess::Workshop(WorkshopPermission::ViewWorkshop),
};
const REFRESH_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/webshop/onboarding/refresh",
    method: "post",
    handler: "webshop::refresh",
    access: RouteAccess::Workshop(WorkshopPermission::ManageModules),
};
const COMPLETE_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/webshop/onboarding/complete",
    method: "post",
    handler: "webshop::complete",
    access: RouteAccess::Workshop(WorkshopPermission::ManageModules),
};
const DEACTIVATE_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/webshop/deactivate",
    method: "post",
    handler: "webshop::deactivate",
    access: RouteAccess::Workshop(WorkshopPermission::ManageModules),
};

/// Least-capability state for webshop HTTP handlers.
#[derive(Clone)]
pub struct WebshopState {
    persistence: WebshopPersistence,
    public_scheme: String,
    tenant_is_local: bool,
    tenant_public_port: Option<u16>,
}

impl WebshopState {
    /// Constructs webshop handler state from reviewed application capabilities.
    #[must_use]
    pub fn new(
        persistence: WebshopPersistence,
        public_scheme: String,
        tenant_is_local: bool,
        tenant_public_port: Option<u16>,
    ) -> Self {
        Self {
            persistence,
            public_scheme,
            tenant_is_local,
            tenant_public_port,
        }
    }

    fn odoo_external_url(&self, primary_hostname: Option<&str>) -> Option<String> {
        let hostname = primary_hostname?;
        let mut origin = format!("{}://{hostname}", self.public_scheme);
        if self.tenant_is_local
            && let Some(port) = self.tenant_public_port
        {
            origin.push_str(&format!(":{port}"));
        }
        Some(origin)
    }
}

/// Authorized dashboard projection supplied by root route guards.
#[derive(Clone, Copy)]
pub struct WebshopReadScope {
    /// Workshop selected by the route.
    pub workshop_id: Uuid,
    /// Whether mutation links are visible.
    pub can_manage: bool,
}

/// Opaque evidence that the platform dashboard route was authorized.
#[derive(Clone, Copy)]
pub struct PlatformWebshopScope;

/// Request-time trace supplier for mutations that enqueue work.
pub type TraceContextSupplier = Arc<dyn Fn() -> W3cTraceContext + Send + Sync>;

/// Builds the package-owned platform dashboard route.
pub fn platform_router<S>(state: Arc<WebshopState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(PLATFORM_GET_ROUTE.path, get(platform_dashboard_handler))
        .layer(Extension(state))
}

/// Builds the package-owned workshop dashboard route.
pub fn workshop_read_router<S>(state: Arc<WebshopState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(GET_ROUTE.path, get(dashboard_handler))
        .layer(Extension(state))
}

/// Builds the package-owned workshop mutation routes.
pub fn mutation_router<S>(state: Arc<WebshopState>, trace: TraceContextSupplier) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(REFRESH_ROUTE.path, post(refresh_handler))
        .route(COMPLETE_ROUTE.path, post(complete_handler))
        .route(DEACTIVATE_ROUTE.path, post(deactivate_handler))
        .layer(Extension(trace))
        .layer(Extension(state))
}

/// Returns exact method-specific route metadata.
#[must_use]
pub const fn route_specs() -> [PublicRouteSpec; 5] {
    [
        PLATFORM_GET_ROUTE,
        GET_ROUTE,
        REFRESH_ROUTE,
        COMPLETE_ROUTE,
        DEACTIVATE_ROUTE,
    ]
}

/// One webshop readiness check.
#[derive(Debug, Serialize, ToSchema)]
pub struct WebshopCheckResponse {
    key: String,
    label: String,
    ready: bool,
    count: Option<i64>,
    next_action: String,
    href: Option<String>,
}

/// One bounded operational issue shown on the webshop dashboard.
#[derive(Debug, Serialize, ToSchema)]
pub struct WebshopIssueResponse {
    key: String,
    category: String,
    state: String,
    count: i64,
    safe_error_class: Option<String>,
    next_action: String,
    href: Option<String>,
    operation_id: Option<Uuid>,
    can_retry: bool,
}

/// Complete webshop onboarding dashboard response.
#[derive(Debug, Serialize, ToSchema)]
pub struct WebshopDashboardResponse {
    state: String,
    version: i64,
    etag: String,
    operation_id: Option<Uuid>,
    operation_state: Option<String>,
    last_checked_at: Option<String>,
    completed_at: Option<String>,
    checks: Vec<WebshopCheckResponse>,
    issues: Vec<WebshopIssueResponse>,
    can_manage: bool,
    odoo_url: Option<String>,
}

/// Accepted webshop-onboarding command response.
#[derive(Debug, Serialize, ToSchema)]
pub struct WebshopOnboardingCommandResponse {
    operation_id: Option<Uuid>,
    state: String,
    version: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RefreshReplay {
    operation_id: Uuid,
    state: String,
    version: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CompleteReplay {
    state: String,
    version: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DeactivateReplay {
    operation_id: Option<Uuid>,
    state: String,
    version: i64,
}

/// Exact route authority observed for a webshop mutation.
#[derive(Clone, Copy)]
pub struct WebshopMutationScope {
    /// Workshop selected by the route.
    pub workshop_id: Uuid,
    /// Authenticated principal.
    pub principal_id: Uuid,
    /// Role observed by route authorization.
    pub role: WorkshopRole,
    /// Authority epoch observed by route authorization.
    pub authority_epoch: i32,
}

/// Exact HTTP projection of a webshop mutation.
pub struct WebshopMutation {
    /// HTTP response status.
    pub status: StatusCode,
    /// Version used for an ETag, when this endpoint returns one.
    pub etag_version: Option<i64>,
    /// JSON response body.
    pub body: Value,
}

/// Bounded webshop application failure.
#[derive(Debug, Error)]
pub enum WebshopError {
    /// Durable resource does not exist.
    #[error("webshop resource was not found")]
    NotFound,
    /// Authenticated principal lacks current authority.
    #[error("webshop action is forbidden")]
    Forbidden,
    /// Durable state conflicts with the requested transition.
    #[error("webshop action conflicts")]
    Conflict(&'static str),
    /// Optimistic concurrency precondition is stale.
    #[error("webshop precondition failed")]
    PreconditionFailed,
    /// Persisted command data violates the response contract.
    #[error("webshop persistence contract drift")]
    ContractDrift,
    /// Command identity admission failed.
    #[error(transparent)]
    Command(#[from] CommandError),
    /// PostgreSQL could not complete the workflow.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

impl IntoResponse for WebshopError {
    fn into_response(self) -> Response {
        let kind = match self {
            Self::NotFound | Self::Persistence(PersistenceError::NotFound) => {
                ApiErrorKind::NotFound
            }
            Self::Forbidden => ApiErrorKind::Forbidden,
            Self::Conflict(message) => ApiErrorKind::Conflict(message),
            Self::PreconditionFailed => ApiErrorKind::PreconditionFailed("If-Match is stale"),
            Self::Command(CommandError::InvalidIdempotencyKey) => {
                ApiErrorKind::Validation("Idempotency-Key contains invalid characters")
            }
            Self::Command(CommandError::PayloadMismatch) => {
                ApiErrorKind::Conflict("Idempotency-Key was already used for another request")
            }
            Self::Command(CommandError::Persistence(PersistenceError::NotFound)) => {
                ApiErrorKind::NotFound
            }
            Self::Command(CommandError::Persistence(_)) | Self::Persistence(_) => {
                internal("database")
            }
            Self::Command(CommandError::Canonicalization) => internal("canonicalization"),
            Self::ContractDrift => internal("contract_drift"),
        };
        crate::error::into_response(kind)
    }
}

fn internal(class: &'static str) -> ApiErrorKind {
    ApiErrorKind::Internal(BoundedInternalError::new([class], false))
}

enum WebshopHttpError {
    Http(ApiErrorKind),
    Application(WebshopError),
}

impl From<ApiErrorKind> for WebshopHttpError {
    fn from(value: ApiErrorKind) -> Self {
        Self::Http(value)
    }
}

impl From<WebshopError> for WebshopHttpError {
    fn from(value: WebshopError) -> Self {
        Self::Application(value)
    }
}

impl IntoResponse for WebshopHttpError {
    fn into_response(self) -> Response {
        match self {
            Self::Http(error) => crate::error::into_response(error),
            Self::Application(error) => error.into_response(),
        }
    }
}

fn idempotency(headers: &HeaderMap) -> Result<&str, ApiErrorKind> {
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
        .ok_or(ApiErrorKind::Precondition("Idempotency-Key is required"))
}

fn expected_version(headers: &HeaderMap, resource: &str) -> Result<i64, ApiErrorKind> {
    let value = headers
        .get(header::IF_MATCH)
        .and_then(|value| value.to_str().ok())
        .ok_or(ApiErrorKind::Precondition("If-Match is required"))?;
    let prefix = format!("\"{resource}-v");
    value
        .strip_prefix(&prefix)
        .and_then(|value| value.strip_suffix('"'))
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|version| *version > 0)
        .ok_or(ApiErrorKind::PreconditionFailed(
            "If-Match does not match this resource",
        ))
}

fn mutation_response(
    mutation: WebshopMutation,
    resource: &str,
) -> Result<(StatusCode, HeaderMap, Json<Value>), ApiErrorKind> {
    let mut headers = HeaderMap::new();
    if let Some(version) = mutation.etag_version {
        headers.insert(
            header::ETAG,
            HeaderValue::from_str(&format!("\"{resource}-v{version}\""))
                .map_err(|_| internal("etag"))?,
        );
    }
    Ok((mutation.status, headers, Json(mutation.body)))
}

async fn dashboard_handler(
    Extension(state): Extension<Arc<WebshopState>>,
    Extension(scope): Extension<WebshopReadScope>,
) -> Result<Json<WebshopDashboardResponse>, WebshopHttpError> {
    dashboard(&state, scope).await.map_err(Into::into)
}

async fn platform_dashboard_handler(
    Extension(state): Extension<Arc<WebshopState>>,
    Extension(_scope): Extension<PlatformWebshopScope>,
    Path(workshop_id): Path<Uuid>,
) -> Result<Json<WebshopDashboardResponse>, WebshopHttpError> {
    dashboard(
        &state,
        WebshopReadScope {
            workshop_id,
            can_manage: true,
        },
    )
    .await
    .map_err(Into::into)
}

async fn dashboard(
    state: &WebshopState,
    scope: WebshopReadScope,
) -> Result<Json<WebshopDashboardResponse>, ApiErrorKind> {
    let snapshot = state
        .persistence
        .dashboard(scope.workshop_id)
        .await
        .map_err(|error| match error {
            PersistenceError::NotFound => ApiErrorKind::NotFound,
            _ => internal("database"),
        })?
        .ok_or(ApiErrorKind::NotFound)?;
    let odoo_url = state.odoo_external_url(snapshot.route.public_hostname.as_deref());
    render_dashboard(snapshot, scope.workshop_id, scope.can_manage, odoo_url)
        .map(Json)
        .map_err(|_| internal("timestamp"))
}

async fn refresh_handler(
    Extension(state): Extension<Arc<WebshopState>>,
    Extension(trace): Extension<TraceContextSupplier>,
    Extension(scope): Extension<WebshopMutationScope>,
    headers: HeaderMap,
) -> Result<(StatusCode, HeaderMap, Json<Value>), WebshopHttpError> {
    if !scope.role.can_manage_modules() {
        return Err(ApiErrorKind::Forbidden.into());
    }
    let key = idempotency(&headers)?;
    let resource = format!("webshop-onboarding-{}", scope.workshop_id);
    let expected = expected_version(&headers, &resource)?;
    let mutation = refresh(&state.persistence, scope, expected, key, trace()).await?;
    mutation_response(mutation, &resource).map_err(Into::into)
}

async fn complete_handler(
    Extension(state): Extension<Arc<WebshopState>>,
    Extension(scope): Extension<WebshopMutationScope>,
    headers: HeaderMap,
) -> Result<(StatusCode, HeaderMap, Json<Value>), WebshopHttpError> {
    if !scope.role.can_manage_modules() {
        return Err(ApiErrorKind::Forbidden.into());
    }
    let key = idempotency(&headers)?;
    let resource = format!("webshop-onboarding-{}", scope.workshop_id);
    let expected = expected_version(&headers, &resource)?;
    let mutation = complete(&state.persistence, scope, expected, key).await?;
    mutation_response(mutation, &resource).map_err(Into::into)
}

async fn deactivate_handler(
    Extension(state): Extension<Arc<WebshopState>>,
    Extension(trace): Extension<TraceContextSupplier>,
    Extension(scope): Extension<WebshopMutationScope>,
    headers: HeaderMap,
) -> Result<(StatusCode, HeaderMap, Json<Value>), WebshopHttpError> {
    if !scope.role.can_manage_modules() {
        return Err(ApiErrorKind::Forbidden.into());
    }
    let key = idempotency(&headers)?;
    let resource = format!("capability-{}-webshop", scope.workshop_id);
    let expected = expected_version(&headers, &resource)?;
    let mutation = deactivate(&state.persistence, scope, expected, key, trace()).await?;
    mutation_response(mutation, &resource).map_err(Into::into)
}

/// Starts or replays one webshop-onboarding refresh.
pub async fn refresh(
    persistence: &WebshopPersistence,
    scope: WebshopMutationScope,
    expected_version: i64,
    idempotency_key: &str,
    trace: W3cTraceContext,
) -> Result<WebshopMutation, WebshopError> {
    let outcome = persistence
        .refresh(mutation_input(
            scope,
            expected_version,
            idempotency_key,
            trace,
        ))
        .await
        .map_err(workflow_error)?;
    project_refresh(outcome)
}

/// Completes or replays one ready webshop-onboarding workflow.
pub async fn complete(
    persistence: &WebshopPersistence,
    scope: WebshopMutationScope,
    expected_version: i64,
    idempotency_key: &str,
) -> Result<WebshopMutation, WebshopError> {
    let outcome = persistence
        .complete(mutation_input(
            scope,
            expected_version,
            idempotency_key,
            W3cTraceContext::default(),
        ))
        .await
        .map_err(workflow_error)?;
    project_complete(outcome)
}

/// Deactivates or replays the webshop capability restriction workflow.
pub async fn deactivate(
    persistence: &WebshopPersistence,
    scope: WebshopMutationScope,
    expected_version: i64,
    idempotency_key: &str,
    trace: W3cTraceContext,
) -> Result<WebshopMutation, WebshopError> {
    let outcome = persistence
        .deactivate(mutation_input(
            scope,
            expected_version,
            idempotency_key,
            trace,
        ))
        .await
        .map_err(workflow_error)?;
    project_deactivate(outcome, expected_version)
}

fn mutation_input<'a>(
    scope: WebshopMutationScope,
    expected_version: i64,
    idempotency_key: &'a str,
    trace: W3cTraceContext,
) -> WebshopMutationInput<'a> {
    WebshopMutationInput {
        authority: control_persistence::api_webshop::WebshopAuthority {
            workshop_id: scope.workshop_id,
            principal_id: scope.principal_id,
            role: scope.role,
            authority_epoch: scope.authority_epoch,
        },
        expected_version,
        idempotency_key,
        correlation_id: Uuid::new_v4(),
        trace,
    }
}

fn project_refresh(outcome: WebshopMutationOutcome) -> Result<WebshopMutation, WebshopError> {
    match outcome {
        WebshopMutationOutcome::Replay { status, body } => {
            let response: RefreshReplay = decode_replay(status, StatusCode::ACCEPTED, body)?;
            if response.state != "in_progress" || response.version <= 0 {
                return Err(WebshopError::ContractDrift);
            }
            Ok(WebshopMutation {
                status: StatusCode::ACCEPTED,
                etag_version: None,
                body: serde_json::to_value(response).map_err(|_| WebshopError::ContractDrift)?,
            })
        }
        WebshopMutationOutcome::InProgress {
            command_id,
            operation_id,
        } => Ok(in_progress(command_id, operation_id, None)),
        WebshopMutationOutcome::RefreshStarted {
            operation_id,
            version,
        } => Ok(WebshopMutation {
            status: StatusCode::ACCEPTED,
            etag_version: Some(version),
            body: json!({"operation_id":operation_id,"state":"in_progress","version":version}),
        }),
        _ => Err(WebshopError::ContractDrift),
    }
}

fn project_complete(outcome: WebshopMutationOutcome) -> Result<WebshopMutation, WebshopError> {
    match outcome {
        WebshopMutationOutcome::Replay { status, body } => {
            let response: CompleteReplay = decode_replay(status, StatusCode::OK, body)?;
            if response.state != "completed" || response.version <= 0 {
                return Err(WebshopError::ContractDrift);
            }
            Ok(WebshopMutation {
                status: StatusCode::OK,
                etag_version: None,
                body: serde_json::to_value(response).map_err(|_| WebshopError::ContractDrift)?,
            })
        }
        WebshopMutationOutcome::InProgress {
            command_id,
            operation_id,
        } => Ok(in_progress(command_id, operation_id, None)),
        WebshopMutationOutcome::Completed { version } => Ok(WebshopMutation {
            status: StatusCode::OK,
            etag_version: Some(version),
            body: json!({"state":"completed","version":version}),
        }),
        _ => Err(WebshopError::ContractDrift),
    }
}

fn project_deactivate(
    outcome: WebshopMutationOutcome,
    expected_version: i64,
) -> Result<WebshopMutation, WebshopError> {
    match outcome {
        WebshopMutationOutcome::Replay { status, body } => {
            let status = StatusCode::from_u16(status).map_err(|_| WebshopError::ContractDrift)?;
            if !matches!(status, StatusCode::OK | StatusCode::ACCEPTED) {
                return Err(WebshopError::ContractDrift);
            }
            let response: DeactivateReplay = body
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| WebshopError::ContractDrift)?
                .ok_or(WebshopError::ContractDrift)?;
            let valid = response.version > 0
                && matches!(
                    (status, response.state.as_str(), response.operation_id),
                    (StatusCode::OK, "restricted", _)
                        | (StatusCode::ACCEPTED, "restricting", Some(_))
                );
            if !valid {
                return Err(WebshopError::ContractDrift);
            }
            let version = response.version;
            Ok(WebshopMutation {
                status,
                etag_version: Some(version),
                body: serde_json::to_value(response).map_err(|_| WebshopError::ContractDrift)?,
            })
        }
        WebshopMutationOutcome::InProgress {
            command_id,
            operation_id,
        } => Ok(in_progress(
            command_id,
            operation_id,
            Some(expected_version),
        )),
        WebshopMutationOutcome::AlreadyRestricted {
            operation_id,
            version,
        } => Ok(WebshopMutation {
            status: StatusCode::OK,
            etag_version: Some(version),
            body: json!({"operation_id":operation_id,"version":version,"state":"restricted"}),
        }),
        WebshopMutationOutcome::RestrictionStarted {
            operation_id,
            version,
        } => Ok(WebshopMutation {
            status: StatusCode::ACCEPTED,
            etag_version: Some(version),
            body: json!({"operation_id":operation_id,"version":version,"state":"restricting"}),
        }),
        _ => Err(WebshopError::ContractDrift),
    }
}

fn decode_replay<T: for<'de> Deserialize<'de>>(
    status: u16,
    expected_status: StatusCode,
    body: Option<Value>,
) -> Result<T, WebshopError> {
    if status != expected_status.as_u16() {
        return Err(WebshopError::ContractDrift);
    }
    body.map(serde_json::from_value)
        .transpose()
        .map_err(|_| WebshopError::ContractDrift)?
        .ok_or(WebshopError::ContractDrift)
}

fn in_progress(
    command_id: Uuid,
    operation_id: Option<Uuid>,
    etag_version: Option<i64>,
) -> WebshopMutation {
    WebshopMutation {
        status: StatusCode::ACCEPTED,
        etag_version,
        body: json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true}),
    }
}

fn workflow_error(error: WebshopWorkflowError) -> WebshopError {
    match error {
        WebshopWorkflowError::NotFound => WebshopError::NotFound,
        WebshopWorkflowError::Forbidden => WebshopError::Forbidden,
        WebshopWorkflowError::Conflict(message) => WebshopError::Conflict(message),
        WebshopWorkflowError::PreconditionFailed => WebshopError::PreconditionFailed,
        WebshopWorkflowError::ContractDrift => WebshopError::ContractDrift,
        WebshopWorkflowError::Command(error) => WebshopError::Command(error),
        WebshopWorkflowError::Persistence(error) => WebshopError::Persistence(error),
    }
}

fn bool_field(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn count_field(value: &Value, key: &str) -> Option<i64> {
    value.get(key).and_then(Value::as_i64)
}

fn configuration_check(
    observation: &Value,
    key: &str,
    label: &str,
    count_key: Option<&str>,
    odoo_url: Option<&str>,
) -> WebshopCheckResponse {
    WebshopCheckResponse {
        key: key.into(),
        label: label.into(),
        ready: bool_field(observation, key),
        count: count_key.and_then(|name| count_field(observation, name)),
        next_action: format!("Configure {label} in Odoo, then refresh this check."),
        href: odoo_url.map(|url| format!("{url}/odoo/settings")),
    }
}

/// Renders one durable dashboard snapshot without performing external effects.
pub fn render_dashboard(
    snapshot: WebshopDashboardSnapshot,
    workshop_id: Uuid,
    can_manage: bool,
    odoo_url: Option<String>,
) -> Result<WebshopDashboardResponse, TimestampError> {
    let row = snapshot.onboarding.as_ref();
    let observation = row.map_or_else(|| json!({}), |value| value.observation.clone());
    let mut checks = vec![WebshopCheckResponse {
        key: "pack".into(),
        label: "Webshop pack".into(),
        ready: snapshot.route.module_enabled,
        count: None,
        next_action: "Enable the Webshop module for this workshop.".into(),
        href: Some(format!("/workshops/{workshop_id}/modules")),
    }];
    checks.extend([
        configuration_check(
            &observation,
            "catalog",
            "a published catalogue",
            Some("product_count"),
            odoo_url.as_deref(),
        ),
        configuration_check(
            &observation,
            "online_payment",
            "a production online payment provider",
            Some("payment_count"),
            odoo_url.as_deref(),
        ),
        configuration_check(
            &observation,
            "fulfilment",
            "a published shipping or collection method",
            Some("fulfilment_count"),
            odoo_url.as_deref(),
        ),
        configuration_check(
            &observation,
            "sender",
            "the transactional sender",
            None,
            odoo_url.as_deref(),
        ),
        configuration_check(
            &observation,
            "domain",
            "the public store URL",
            None,
            odoo_url.as_deref(),
        ),
        configuration_check(
            &observation,
            "returns",
            "the returns policy",
            None,
            odoo_url.as_deref(),
        ),
        WebshopCheckResponse {
            key: "platform_route".into(),
            label: "Reachable platform service".into(),
            ready: snapshot.route.public_hostname.is_some()
                && snapshot.route.service_health == "ready",
            count: None,
            next_action:
                "Retry the failed platform operation or ask support to restore the Odoo service."
                    .into(),
            href: None,
        },
    ]);

    let mut issues = Vec::new();
    if let Some(row) = row {
        if let Some(error) = &row.last_error_class {
            issues.push(WebshopIssueResponse {
                key: "readiness-observation".into(),
                category: "onboarding".into(),
                state: "action_required".into(),
                count: 1,
                safe_error_class: Some(error.clone()),
                next_action: "Retry the readiness check after the Odoo service is available."
                    .into(),
                href: None,
                operation_id: row.operation_id,
                can_retry: row.operation_state.as_deref() == Some("dead_letter"),
            });
        }
        if let Some(entries) = row.odoo_issues.as_array() {
            for entry in entries {
                let Some(kind) = entry.get("kind").and_then(Value::as_str) else {
                    continue;
                };
                let count = entry.get("count").and_then(Value::as_i64).unwrap_or(0);
                let action_path = entry.get("action_path").and_then(Value::as_str);
                let next_action = match kind {
                    "payment" => "Review the captured payment, then retry fulfilment or refund it.",
                    "shipment" => {
                        "Review the provider outcome, then retry or reconcile the shipment."
                    }
                    "return" => "Review the return request or complete its resolution.",
                    _ => continue,
                };
                issues.push(WebshopIssueResponse {
                    key: format!("odoo-{kind}"),
                    category: kind.into(),
                    state: "action_required".into(),
                    count,
                    safe_error_class: None,
                    next_action: next_action.into(),
                    href: odoo_url
                        .as_deref()
                        .zip(action_path)
                        .map(|(url, path)| format!("{url}{path}")),
                    operation_id: None,
                    can_retry: false,
                });
            }
        }
    }
    for operation in snapshot.operation_issues {
        issues.push(WebshopIssueResponse {
            key: format!("operation-{}", operation.id),
            category: "platform".into(),
            state: "failed".into(),
            count: 1,
            safe_error_class: operation.failure_class,
            next_action: "Retry this safe, durable operation.".into(),
            href: None,
            operation_id: Some(operation.id),
            can_retry: true,
        });
    }
    if snapshot.domains.count > 0 {
        issues.push(WebshopIssueResponse {
            key: "domains".into(),
            category: "domain".into(),
            state: "action_required".into(),
            count: snapshot.domains.count,
            safe_error_class: snapshot.domains.failure_class,
            next_action: "Review DNS and TLS evidence, then retry verification.".into(),
            href: Some(format!("/workshops/{workshop_id}/domains")),
            operation_id: snapshot.domains.operation_id,
            can_retry: false,
        });
    }
    if snapshot.email_domains.count > 0 {
        issues.push(WebshopIssueResponse {
            key: "email-domains".into(),
            category: "email_domain".into(),
            state: "action_required".into(),
            count: snapshot.email_domains.count,
            safe_error_class: snapshot.email_domains.failure_class,
            next_action:
                "Review SPF, DKIM and DMARC evidence, then run the sender-domain check again."
                    .into(),
            href: Some(format!("/workshops/{workshop_id}/domains")),
            operation_id: snapshot.email_domains.operation_id,
            can_retry: false,
        });
    }
    if snapshot.delivery_failures > 0 {
        issues.push(WebshopIssueResponse {
            key: "email-delivery".into(),
            category: "email_delivery".into(),
            state: "action_required".into(),
            count: snapshot.delivery_failures,
            safe_error_class: Some("delivery_attention".into()),
            next_action:
                "Correct invalid recipients and review suppressed or deferred transactional mail."
                    .into(),
            href: odoo_url.as_ref().map(|url| format!("{url}/odoo/discuss")),
            operation_id: None,
            can_retry: false,
        });
    }
    let persisted_state = row.map_or("not_started", |value| value.state.as_str());
    let operation_pending = row.is_some_and(|value| {
        matches!(
            value.operation_state.as_deref(),
            Some("pending" | "in_flight" | "awaiting_reconciliation")
        )
    });
    let all_checks_ready = checks.iter().all(|check| check.ready);
    let visible_state = if operation_pending {
        "in_progress"
    } else if matches!(persisted_state, "ready" | "completed")
        && (!all_checks_ready || !issues.is_empty())
    {
        "action_required"
    } else {
        persisted_state
    };
    let version = row.map_or(1, |value| value.version);
    Ok(WebshopDashboardResponse {
        state: visible_state.into(),
        version,
        etag: format!("\"webshop-onboarding-{workshop_id}-v{version}\""),
        operation_id: row.and_then(|value| value.operation_id),
        operation_state: row.and_then(|value| value.operation_state.clone()),
        last_checked_at: row
            .and_then(|value| value.last_checked_at)
            .map(format_api_timestamp)
            .transpose()?,
        completed_at: row
            .and_then(|value| value.completed_at)
            .map(format_api_timestamp)
            .transpose()?,
        checks,
        issues,
        can_manage,
        odoo_url,
    })
}

#[cfg(test)]
mod tests {
    use axum::http::header;
    use control_persistence::api_webshop::{
        WebshopAttentionSummary, WebshopCompletionReadiness, WebshopRouteSnapshot,
    };

    use super::*;

    #[test]
    fn route_metadata_preserves_all_five_method_specific_authorities() {
        assert_eq!(
            route_specs(),
            [
                PublicRouteSpec {
                    path: "/v1/platform/workshops/{id}/webshop",
                    method: "get",
                    handler: "webshop::platform_get",
                    access: RouteAccess::Platform(PlatformPermission::ViewPlatform)
                },
                PublicRouteSpec {
                    path: "/v1/workshops/{id}/webshop",
                    method: "get",
                    handler: "webshop::get",
                    access: RouteAccess::Workshop(WorkshopPermission::ViewWorkshop)
                },
                PublicRouteSpec {
                    path: "/v1/workshops/{id}/webshop/onboarding/refresh",
                    method: "post",
                    handler: "webshop::refresh",
                    access: RouteAccess::Workshop(WorkshopPermission::ManageModules)
                },
                PublicRouteSpec {
                    path: "/v1/workshops/{id}/webshop/onboarding/complete",
                    method: "post",
                    handler: "webshop::complete",
                    access: RouteAccess::Workshop(WorkshopPermission::ManageModules)
                },
                PublicRouteSpec {
                    path: "/v1/workshops/{id}/webshop/deactivate",
                    method: "post",
                    handler: "webshop::deactivate",
                    access: RouteAccess::Workshop(WorkshopPermission::ManageModules)
                },
            ]
        );
    }

    #[test]
    fn mutation_headers_preserve_idempotency_before_if_match_and_exact_resources() {
        let mut headers = HeaderMap::new();
        assert!(matches!(
            idempotency(&headers),
            Err(ApiErrorKind::Precondition("Idempotency-Key is required"))
        ));
        headers.insert("idempotency-key", HeaderValue::from_static("request-1"));
        assert!(matches!(
            expected_version(&headers, "webshop-onboarding-test"),
            Err(ApiErrorKind::Precondition("If-Match is required"))
        ));
        headers.insert(
            header::IF_MATCH,
            HeaderValue::from_static("\"webshop-onboarding-test-v7\""),
        );
        assert_eq!(
            expected_version(&headers, "webshop-onboarding-test").unwrap(),
            7
        );
        assert!(matches!(
            expected_version(&headers, "capability-test-webshop"),
            Err(ApiErrorKind::PreconditionFailed(
                "If-Match does not match this resource"
            ))
        ));

        let (_, projected, _) = mutation_response(
            WebshopMutation {
                status: StatusCode::OK,
                etag_version: Some(8),
                body: json!({"state":"completed","version":8}),
            },
            "webshop-onboarding-test",
        )
        .unwrap();
        assert_eq!(
            projected.get(header::ETAG).unwrap(),
            "\"webshop-onboarding-test-v8\""
        );
    }

    #[test]
    fn missing_observations_are_never_treated_as_ready() {
        let workshop_id = Uuid::new_v4();
        let response = render_dashboard(
            WebshopDashboardSnapshot {
                route: WebshopRouteSnapshot {
                    workshop_slug: "atelier".into(),
                    public_hostname: None,
                    service_health: "failed".into(),
                    module_enabled: true,
                },
                onboarding: None,
                operation_issues: Vec::new(),
                domains: WebshopAttentionSummary {
                    count: 0,
                    operation_id: None,
                    failure_class: None,
                },
                email_domains: WebshopAttentionSummary {
                    count: 0,
                    operation_id: None,
                    failure_class: None,
                },
                delivery_failures: 0,
            },
            workshop_id,
            true,
            None,
        )
        .unwrap();
        let value = serde_json::to_value(response).unwrap();
        let catalog = value["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["key"] == "catalog")
            .unwrap();
        assert_eq!(catalog["ready"], false);
        assert_eq!(catalog["href"], Value::Null);
    }

    #[test]
    fn completion_requires_every_durable_readiness_fact() {
        let mut readiness = WebshopCompletionReadiness {
            state: "ready".into(),
            observation: json!({"launch_ready": true}),
            odoo_issues: json!([]),
            version: 7,
            platform_ready: true,
            blocking_count: 0,
        };
        assert!(completion_is_ready(&readiness));

        readiness.blocking_count = 1;
        assert!(!completion_is_ready(&readiness));
        readiness.blocking_count = 0;
        readiness.odoo_issues = json!([{"kind":"payment"}]);
        assert!(!completion_is_ready(&readiness));
        readiness.odoo_issues = json!([]);
        readiness.platform_ready = false;
        assert!(!completion_is_ready(&readiness));
        readiness.platform_ready = true;
        readiness.observation = json!({});
        assert!(!completion_is_ready(&readiness));
        readiness.observation = json!({"launch_ready": true});
        readiness.state = "in_progress".into();
        assert!(!completion_is_ready(&readiness));
    }

    #[test]
    fn refresh_projection_preserves_etag_and_replay_shapes() {
        let operation_id = Uuid::new_v4();
        let started = project_refresh(WebshopMutationOutcome::RefreshStarted {
            operation_id,
            version: 8,
        })
        .unwrap();
        assert_eq!(started.status, StatusCode::ACCEPTED);
        assert_eq!(started.etag_version, Some(8));
        assert_eq!(
            started.body,
            json!({"operation_id":operation_id,"state":"in_progress","version":8})
        );

        let replayed = project_refresh(WebshopMutationOutcome::Replay {
            status: 202,
            body: Some(started.body.clone()),
        })
        .unwrap();
        assert_eq!(replayed.status, StatusCode::ACCEPTED);
        assert_eq!(replayed.etag_version, None);
        assert_eq!(replayed.body, started.body);
    }

    #[test]
    fn complete_and_deactivate_projection_preserve_endpoint_specific_etags() {
        let completed = project_complete(WebshopMutationOutcome::Completed { version: 5 }).unwrap();
        assert_eq!(completed.status, StatusCode::OK);
        assert_eq!(completed.etag_version, Some(5));
        assert_eq!(completed.body, json!({"state":"completed","version":5}));

        let command_id = Uuid::new_v4();
        let pending = project_deactivate(
            WebshopMutationOutcome::InProgress {
                command_id,
                operation_id: None,
            },
            9,
        )
        .unwrap();
        assert_eq!(pending.status, StatusCode::ACCEPTED);
        assert_eq!(pending.etag_version, Some(9));
        assert_eq!(
            pending.body,
            json!({"command_id":command_id,"operation_id":null,"in_progress":true})
        );

        let replay = project_deactivate(
            WebshopMutationOutcome::Replay {
                status: 200,
                body: Some(json!({"state":"restricted","version":10,"operation_id":null})),
            },
            9,
        )
        .unwrap();
        assert_eq!(replay.status, StatusCode::OK);
        assert_eq!(replay.etag_version, Some(10));
    }

    #[test]
    fn projections_reject_outcomes_from_another_workflow() {
        assert!(matches!(
            project_complete(WebshopMutationOutcome::RestrictionStarted {
                operation_id: Uuid::new_v4(),
                version: 2,
            }),
            Err(WebshopError::ContractDrift)
        ));
    }

    #[test]
    fn replay_projection_rejects_missing_malformed_and_foreign_shapes() {
        for outcome in [
            WebshopMutationOutcome::Replay {
                status: 202,
                body: None,
            },
            WebshopMutationOutcome::Replay {
                status: 200,
                body: Some(
                    json!({"operation_id":Uuid::new_v4(),"state":"in_progress","version":2}),
                ),
            },
            WebshopMutationOutcome::Replay {
                status: 202,
                body: Some(
                    json!({"operation_id":Uuid::new_v4(),"state":"in_progress","version":2,"foreign":true}),
                ),
            },
            WebshopMutationOutcome::Replay {
                status: 202,
                body: Some(json!({"operation_id":Uuid::new_v4(),"state":"completed","version":2})),
            },
        ] {
            assert!(matches!(
                project_refresh(outcome),
                Err(WebshopError::ContractDrift)
            ));
        }

        for outcome in [
            WebshopMutationOutcome::Replay {
                status: 200,
                body: None,
            },
            WebshopMutationOutcome::Replay {
                status: 202,
                body: Some(json!({"state":"completed","version":2})),
            },
            WebshopMutationOutcome::Replay {
                status: 200,
                body: Some(json!({"state":"completed","version":0})),
            },
            WebshopMutationOutcome::Replay {
                status: 200,
                body: Some(json!({"state":"completed","version":2,"operation_id":null})),
            },
        ] {
            assert!(matches!(
                project_complete(outcome),
                Err(WebshopError::ContractDrift)
            ));
        }

        for outcome in [
            WebshopMutationOutcome::Replay {
                status: 202,
                body: None,
            },
            WebshopMutationOutcome::Replay {
                status: 202,
                body: Some(json!({"operation_id":null,"state":"restricting","version":2})),
            },
            WebshopMutationOutcome::Replay {
                status: 200,
                body: Some(json!({"operation_id":null,"state":"restricting","version":2})),
            },
            WebshopMutationOutcome::Replay {
                status: 200,
                body: Some(
                    json!({"operation_id":null,"state":"restricted","version":2,"foreign":true}),
                ),
            },
        ] {
            assert!(matches!(
                project_deactivate(outcome, 1),
                Err(WebshopError::ContractDrift)
            ));
        }
    }
}
