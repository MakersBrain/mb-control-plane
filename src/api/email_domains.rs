//! Compatibility adapter for package-owned email-domain handlers.

use super::*;
use crate::api::state::EmailDomainsAdapterState;
use crate::auth::WorkshopScope;
use axum::extract::Extension;
use control_api::email_domains::{EmailDomainsError, EmailDomainsReply, EmailDomainsScope};

pub(crate) use control_api::email_domains::{EmailDomainCreateBody, EmailDomainResponse};

fn application_scope(scope: &WorkshopScope) -> EmailDomainsScope {
    EmailDomainsScope {
        workshop_id: scope.workshop_id,
        principal_id: scope.principal_id,
        role: scope.role,
        authority_epoch: scope.authority_epoch,
        permission: scope.permission,
    }
}

fn application_error(error: EmailDomainsError) -> ApiError {
    match error {
        EmailDomainsError::Forbidden | EmailDomainsError::StaleAuthority => ApiError::Forbidden,
        EmailDomainsError::NotFound => ApiError::NotFound,
        EmailDomainsError::WebshopDisabled => {
            ApiError::Conflict("The webshop must be enabled first")
        }
        EmailDomainsError::AlreadyClaimed => {
            ApiError::Conflict("This email domain is already claimed")
        }
        EmailDomainsError::Validation(message) => ApiError::Validation(message),
        EmailDomainsError::Command(error) => command_error(error),
        EmailDomainsError::Persistence(error) => error.into(),
        error @ (EmailDomainsError::Timestamp(_)
        | EmailDomainsError::Serialization(_)
        | EmailDomainsError::ContractDrift) => ApiError::Internal(error.into()),
    }
}

fn response(reply: EmailDomainsReply) -> (StatusCode, Json<Value>) {
    (reply.status, Json(reply.body))
}

pub(super) async fn list(
    State(state): State<EmailDomainsAdapterState>,
    Extension(scope): Extension<WorkshopScope>,
) -> ApiResult<Json<Vec<EmailDomainResponse>>> {
    control_api::email_domains::list(state.application(), application_scope(&scope))
        .await
        .map(Json)
        .map_err(application_error)
}

pub(super) async fn create(
    State(state): State<EmailDomainsAdapterState>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Json(body): Json<EmailDomainCreateBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let key = idempotency(&headers)?;
    control_api::email_domains::create(
        state.application(),
        application_scope(&scope),
        key,
        body,
        crate::telemetry::current_trace_context(),
    )
    .await
    .map(response)
    .map_err(application_error)
}

pub(super) async fn check(
    State(state): State<EmailDomainsAdapterState>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Path((_workshop, domain_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let key = idempotency(&headers)?;
    control_api::email_domains::check(
        state.application(),
        application_scope(&scope),
        domain_id,
        key,
        crate::telemetry::current_trace_context(),
    )
    .await
    .map(response)
    .map_err(application_error)
}

pub(super) async fn disconnect(
    State(state): State<EmailDomainsAdapterState>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Path((_workshop, domain_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let key = idempotency(&headers)?;
    control_api::email_domains::disconnect(
        state.application(),
        application_scope(&scope),
        domain_id,
        key,
        crate::telemetry::current_trace_context(),
    )
    .await
    .map(response)
    .map_err(application_error)
}
