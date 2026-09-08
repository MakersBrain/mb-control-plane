use super::*;
use crate::api::state::WebshopState;
use crate::auth::WorkshopScope;
use axum::Extension;
pub(crate) use control_api::webshop::{
    WebshopCheckResponse, WebshopDashboardResponse, WebshopIssueResponse,
    WebshopOnboardingCommandResponse,
};

fn persistence(state: &WebshopState) -> control_persistence::api_webshop::WebshopPersistence {
    control_persistence::api_webshop::WebshopPersistence::new(state.tenant_store().clone())
}

fn mutation_scope(scope: &WorkshopScope) -> control_api::webshop::WebshopMutationScope {
    control_api::webshop::WebshopMutationScope {
        workshop_id: scope.workshop_id,
        principal_id: scope.principal_id,
        role: scope.role,
        authority_epoch: scope.authority_epoch,
    }
}

fn webshop_error(error: control_api::webshop::WebshopError) -> ApiError {
    use control_api::webshop::WebshopError;
    match error {
        WebshopError::NotFound => ApiError::NotFound,
        WebshopError::Forbidden => ApiError::Forbidden,
        WebshopError::Conflict(message) => ApiError::Conflict(message),
        WebshopError::PreconditionFailed => ApiError::PreconditionFailed("If-Match is stale"),
        WebshopError::ContractDrift => {
            ApiError::Internal(anyhow::anyhow!("webshop persistence contract drift"))
        }
        WebshopError::Command(error) => command_error(error),
        WebshopError::Persistence(error) => ApiError::from(error),
    }
}

fn mutation_response(
    mutation: control_api::webshop::WebshopMutation,
    resource: &str,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    let headers = mutation
        .etag_version
        .map_or_else(|| Ok(HeaderMap::new()), |version| etag(resource, version))?;
    Ok((mutation.status, headers, Json(mutation.body)))
}

async fn dashboard(
    state: &WebshopState,
    workshop: Uuid,
    can_manage: bool,
) -> ApiResult<WebshopDashboardResponse> {
    let snapshot = control_persistence::api_webshop::load_dashboard(state.tenant_store(), workshop)
        .await?
        .ok_or(ApiError::NotFound)?;
    let odoo_url = state.odoo_external_url(snapshot.route.public_hostname.as_deref());
    control_api::webshop::render_dashboard(snapshot, workshop, can_manage, odoo_url)
        .map_err(|error| ApiError::Internal(error.into()))
}

pub(super) async fn get(
    State(state): State<WebshopState>,
    Extension(scope): Extension<WorkshopScope>,
) -> ApiResult<Json<WebshopDashboardResponse>> {
    Ok(Json(
        dashboard(&state, scope.workshop_id, scope.role.can_manage_modules()).await?,
    ))
}

pub(super) async fn platform_get(
    State(state): State<WebshopState>,
    Extension(_scope): Extension<PlatformScope>,
    Path(workshop): Path<Uuid>,
) -> ApiResult<Json<WebshopDashboardResponse>> {
    Ok(Json(dashboard(&state, workshop, true).await?))
}

pub(super) async fn refresh(
    State(state): State<WebshopState>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    if !scope.role.can_manage_modules() {
        return Err(ApiError::Forbidden);
    }
    let workshop = scope.workshop_id;
    let key = idempotency(&headers)?.to_owned();
    let expected = expected_version(&headers, &format!("webshop-onboarding-{workshop}"))?;
    let mutation = control_api::webshop::refresh(
        &persistence(&state),
        mutation_scope(&scope),
        expected,
        &key,
        crate::telemetry::current_trace_context(),
    )
    .await
    .map_err(webshop_error)?;
    mutation_response(mutation, &format!("webshop-onboarding-{workshop}"))
}

pub(super) async fn complete(
    State(state): State<WebshopState>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    if !scope.role.can_manage_modules() {
        return Err(ApiError::Forbidden);
    }
    let workshop = scope.workshop_id;
    let key = idempotency(&headers)?.to_owned();
    let expected = expected_version(&headers, &format!("webshop-onboarding-{workshop}"))?;
    let mutation = control_api::webshop::complete(
        &persistence(&state),
        mutation_scope(&scope),
        expected,
        &key,
    )
    .await
    .map_err(webshop_error)?;
    mutation_response(mutation, &format!("webshop-onboarding-{workshop}"))
}

pub(super) async fn deactivate(
    State(state): State<WebshopState>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    if !scope.role.can_manage_modules() {
        return Err(ApiError::Forbidden);
    }
    let workshop = scope.workshop_id;
    let key = idempotency(&headers)?.to_owned();
    let resource = format!("capability-{workshop}-webshop");
    let expected = expected_version(&headers, &resource)?;
    let mutation = control_api::webshop::deactivate(
        &persistence(&state),
        mutation_scope(&scope),
        expected,
        &key,
        crate::telemetry::current_trace_context(),
    )
    .await
    .map_err(webshop_error)?;
    mutation_response(mutation, &resource)
}
