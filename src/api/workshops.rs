use super::*;
use control_api::contracts::{IntegrationResponse, ModuleResponse};
use control_api::workshops::WorkshopRequestError;
pub(crate) use control_api::workshops::{
    CreateWorkshop, InvitationTokenBody, InviteBody, RoleBody, TransferBody,
};
use control_persistence::api_workshops as workshop_db;

fn workshop_persistence(state: &AppState) -> workshop_db::WorkshopPersistence {
    workshop_db::WorkshopPersistence::new(
        control_persistence::Store::from_existing_pool(state.store.pool().clone()),
        state.tenant_store.clone(),
    )
}

fn workshop_state(state: &AppState) -> control_api::workshops::WorkshopState {
    control_api::workshops::WorkshopState::new(
        workshop_persistence(state),
        state.tenant_domain.clone(),
        state.invitation_signing_key_id.clone(),
        state.invitation_verifier.clone(),
    )
}

async fn workshop_authority(
    state: &AppState,
    scope: WorkshopScope,
    permission: control_domain::WorkshopPermission,
) -> ApiResult<control_api::workshops::WorkshopAuthority> {
    workshop_state(state)
        .authorize(
            scope.workshop_id,
            scope.principal_id,
            scope.role,
            scope.authority_epoch,
            permission,
        )
        .await
        .map_err(workshop_error)
}

fn workshop_request_error(error: WorkshopRequestError) -> ApiError {
    match error {
        WorkshopRequestError::Validation(message) => ApiError::Validation(message),
        WorkshopRequestError::Forbidden => ApiError::Forbidden,
    }
}

fn workshop_error(error: control_api::workshops::WorkshopError) -> ApiError {
    use control_api::workshops::WorkshopError;
    match error {
        WorkshopError::Request(error) => workshop_request_error(error),
        WorkshopError::NotFound => ApiError::NotFound,
        WorkshopError::Forbidden => ApiError::Forbidden,
        WorkshopError::Conflict(message) => ApiError::Conflict(message),
        WorkshopError::PreconditionFailed(message) => ApiError::PreconditionFailed(message),
        WorkshopError::ContractDrift => {
            ApiError::Internal(anyhow::anyhow!("workshop persistence contract drift"))
        }
        WorkshopError::Command(error) => command_error(error),
        WorkshopError::Persistence(error) => ApiError::from(error),
    }
}

pub(super) async fn workshops(
    State(state): State<Arc<AppState>>,
    Extension(who): Extension<Principal>,
) -> ApiResult<Json<Vec<WorkshopSummaryResponse>>> {
    control_api::workshops::workshops(&workshop_state(&state), who.user_id)
        .await
        .map(Json)
        .map_err(workshop_error)
}

pub(super) async fn create_workshop(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(who): Extension<Principal>,
    Json(body): Json<CreateWorkshop>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let key = control_api::command::validate_idempotency_key(&headers)?;
    let result = control_api::workshops::create_workshop(
        &workshop_state(&state),
        who.user_id,
        key,
        body,
        control_api::trace_context::current_trace_context(),
    )
    .await
    .map_err(workshop_error)?;
    Ok((result.status, Json(result.body)))
}
pub(super) async fn workshop(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
) -> ApiResult<(HeaderMap, Json<WorkshopSummaryResponse>)> {
    let id = scope.workshop_id;
    let authority = workshop_authority(
        &state,
        scope,
        control_domain::WorkshopPermission::ViewWorkshop,
    )
    .await?;
    let row = control_api::workshops::workshop(&workshop_state(&state), authority)
        .await
        .map_err(workshop_error)?;
    Ok((etag(&format!("workshop-{id}"), row.version), Json(row)))
}

pub(super) async fn integrations(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
) -> ApiResult<Json<Vec<IntegrationResponse>>> {
    let authority = workshop_authority(
        &state,
        scope,
        control_domain::WorkshopPermission::ViewWorkshop,
    )
    .await?;
    let origins = control_api::workshops::IntegrationOrigins {
        scheme: state.public_origin.scheme().to_owned(),
        tenant_domain: state.tenant_domain.clone(),
        tenant_public_port: state.tenant_public_port,
    };
    control_api::workshops::integrations(&workshop_state(&state), authority, &origins)
        .await
        .map(Json)
        .map_err(workshop_error)
}

pub(super) async fn modules(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
) -> ApiResult<Json<Vec<ModuleResponse>>> {
    let authority = workshop_authority(
        &state,
        scope,
        control_domain::WorkshopPermission::ViewWorkshop,
    )
    .await?;
    control_api::workshops::modules(&workshop_state(&state), authority)
        .await
        .map(Json)
        .map_err(workshop_error)
}

pub(super) async fn enable_module(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(scope): Extension<WorkshopScope>,
    Path((_, module_key)): Path<(Uuid, String)>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    let client_key = control_api::command::validate_idempotency_key(&headers)?.to_owned();
    let resource = format!("capability-{}-{module_key}", scope.workshop_id);
    let expected = expected_version(&headers, &resource)?;
    let prepared =
        control_api::workshops::prepare_module_enable(&module_key).map_err(workshop_error)?;
    let result = control_api::workshops::enable_module(
        &workshop_state(&state),
        control_api::workshops::ModuleEnableScope {
            workshop_id: scope.workshop_id,
            principal_id: scope.principal_id,
            role: scope.role,
            authority_epoch: scope.authority_epoch,
        },
        prepared,
        expected,
        &client_key,
        control_api::trace_context::current_trace_context(),
    )
    .await
    .map_err(workshop_error)?;
    Ok((
        result.status,
        etag(&resource, result.version),
        Json(result.body),
    ))
}

pub(super) async fn members(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
) -> ApiResult<Json<Vec<MemberResponse>>> {
    let authority = workshop_authority(
        &state,
        scope,
        control_domain::WorkshopPermission::ViewWorkshop,
    )
    .await?;
    control_api::workshops::members(&workshop_state(&state), authority)
        .await
        .map(Json)
        .map_err(workshop_error)
}

pub(super) async fn invitations(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
) -> ApiResult<Json<Vec<InvitationResponse>>> {
    let authority = workshop_authority(
        &state,
        scope,
        control_domain::WorkshopPermission::ManageMembers,
    )
    .await?;
    control_api::workshops::invitations(&workshop_state(&state), authority)
        .await
        .map(Json)
        .map_err(workshop_error)
}

pub(super) async fn invite(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(scope): Extension<WorkshopScope>,
    Json(body): Json<InviteBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let key = invite_preflight(&headers, &body)?;
    let result = control_api::workshops::invite(
        &workshop_state(&state),
        workshop_authority(
            &state,
            scope,
            control_domain::WorkshopPermission::ManageMembers,
        )
        .await?,
        key,
        body,
        control_api::trace_context::current_trace_context(),
    )
    .await
    .map_err(workshop_error)?;
    Ok((result.status, Json(result.body)))
}

fn invite_preflight<'a>(headers: &'a HeaderMap, body: &InviteBody) -> ApiResult<&'a str> {
    body.validate_before_idempotency()
        .map_err(workshop_request_error)?;
    let key = control_api::command::validate_idempotency_key(headers)?;
    normalize_email(&body.email).map_err(ApiError::Validation)?;
    Ok(key)
}
pub(super) async fn resend_invitation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(who): Extension<Principal>,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let key = control_api::command::validate_idempotency_key(&headers)?;
    let result = control_api::workshops::resend_invitation(
        &workshop_state(&state),
        who.user_id,
        id,
        key,
        control_api::trace_context::current_trace_context(),
    )
    .await
    .map_err(workshop_error)?;
    Ok((result.status, Json(result.body)))
}
pub(super) async fn revoke_invitation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(who): Extension<Principal>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let key = control_api::command::validate_idempotency_key(&headers)?;
    let result =
        control_api::workshops::revoke_invitation(&workshop_state(&state), who.user_id, id, key)
            .await
            .map_err(workshop_error)?;
    Ok(result.status)
}
pub(super) async fn validate_invitation(
    State(state): State<Arc<AppState>>,
    Json(body): Json<InvitationTokenBody>,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let claims = state
        .invitation_verifier
        .verify(&body.token)
        .map_err(|_| ApiError::NotFound)?;
    let response = control_api::workshops::validate_invitation(&workshop_state(&state), claims)
        .await
        .map_err(workshop_error)?;
    Ok((invitation_response_headers(), Json(response)))
}

pub(super) async fn accept_invitation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(verified): Extension<VerifiedToken>,
    Json(body): Json<InvitationTokenBody>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    let key = control_api::command::validate_idempotency_key(&headers)?;
    let claims = state
        .invitation_verifier
        .verify(&body.token)
        .map_err(|_| ApiError::NotFound)?;
    let acceptance = state
        .invitation_verifier
        .bind_identity(claims, verified.issuer, verified.subject, verified.email)
        .map_err(|_| ApiError::NotFound)?;
    let result = control_api::workshops::accept_invitation(
        &workshop_state(&state),
        acceptance,
        key,
        control_api::trace_context::current_trace_context(),
    )
    .await
    .map_err(workshop_error)?;
    Ok((
        result.status,
        invitation_response_headers(),
        Json(result.body),
    ))
}
fn invitation_response_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers
}

#[derive(Deserialize)]
pub(super) struct MemberPath {
    user_id: Uuid,
}

pub(super) async fn member(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
    Path(MemberPath { user_id }): Path<MemberPath>,
) -> ApiResult<(HeaderMap, Json<MemberDetailResponse>)> {
    let id = scope.workshop_id;
    let authority = workshop_authority(
        &state,
        scope,
        control_domain::WorkshopPermission::ViewWorkshop,
    )
    .await?;
    let row = control_api::workshops::member(&workshop_state(&state), authority, user_id)
        .await
        .map_err(workshop_error)?;
    let prefix = format!("member-{id}-{user_id}");
    Ok((etag(&prefix, row.version), Json(row)))
}

pub(super) async fn update_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(scope): Extension<WorkshopScope>,
    Path(MemberPath { user_id }): Path<MemberPath>,
    Json(body): Json<RoleBody>,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let resource = format!("member-{}-{user_id}", scope.workshop_id);
    body.validate().map_err(workshop_request_error)?;
    let key = control_api::command::validate_idempotency_key(&headers)?;
    let expected = expected_version(&headers, &resource)?;
    let result = control_api::workshops::update_member(
        &workshop_state(&state),
        workshop_authority(
            &state,
            scope,
            control_domain::WorkshopPermission::ManageMembers,
        )
        .await?,
        user_id,
        expected,
        key,
        body,
        control_api::trace_context::current_trace_context(),
    )
    .await
    .map_err(workshop_error)?;
    let version = result.body["version"].as_i64().unwrap_or(expected);
    Ok((etag(&resource, version), Json(result.body)))
}
pub(super) async fn remove_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(scope): Extension<WorkshopScope>,
    Path(MemberPath { user_id }): Path<MemberPath>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let resource = format!("member-{}-{user_id}", scope.workshop_id);
    let key = control_api::command::validate_idempotency_key(&headers)?;
    let expected = expected_version(&headers, &resource)?;
    let result = control_api::workshops::remove_member(
        &workshop_state(&state),
        workshop_authority(
            &state,
            scope,
            control_domain::WorkshopPermission::ManageMembers,
        )
        .await?,
        user_id,
        expected,
        key,
        control_api::trace_context::current_trace_context(),
    )
    .await
    .map_err(workshop_error)?;
    Ok((result.status, Json(result.body)))
}
pub(super) async fn ownership_transfers(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
) -> ApiResult<Json<Vec<OwnershipTransferResponse>>> {
    let authority = workshop_authority(
        &state,
        scope,
        control_domain::WorkshopPermission::ViewWorkshop,
    )
    .await?;
    control_api::workshops::ownership_transfers(&workshop_state(&state), authority)
        .await
        .map(Json)
        .map_err(workshop_error)
}

pub(super) async fn create_ownership_transfer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(scope): Extension<WorkshopScope>,
    Json(body): Json<TransferBody>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    let resource = format!("workshop-{}", scope.workshop_id);
    let key = control_api::command::validate_idempotency_key(&headers)?;
    let expected = expected_version(&headers, &resource)?;
    let result = control_api::workshops::create_ownership_transfer(
        &workshop_state(&state),
        workshop_authority(
            &state,
            scope,
            control_domain::WorkshopPermission::TransferOwnership,
        )
        .await?,
        body.to_user_id,
        expected,
        key,
    )
    .await
    .map_err(workshop_error)?;
    let version = result.body["version"].as_i64().unwrap_or(expected);
    Ok((result.status, etag(&resource, version), Json(result.body)))
}
pub(super) async fn accept_ownership_transfer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(who): Extension<Principal>,
    Path(id): Path<Uuid>,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let key = control_api::command::validate_idempotency_key(&headers)?;
    let prepared = control_api::workshops::prepare_ownership_acceptance(
        &workshop_state(&state),
        who.user_id,
        id,
    )
    .await
    .map_err(workshop_error)?;
    let resource = prepared.resource();
    let expected = expected_version(&headers, &resource)?;
    let result = control_api::workshops::accept_ownership_transfer(
        &workshop_state(&state),
        prepared,
        expected,
        key,
        control_api::trace_context::current_trace_context(),
    )
    .await
    .map_err(workshop_error)?;
    let version = result.body["version"].as_i64().unwrap_or(expected);
    Ok((etag(&resource, version), Json(result.body)))
}

#[cfg(test)]
mod tests {
    use control_domain::WorkshopRole;

    use super::*;

    fn malformed_email() -> InviteBody {
        InviteBody {
            email: "not-an-email".into(),
            role: WorkshopRole::Viewer,
            locale: "en".into(),
        }
    }

    #[test]
    fn invite_handler_preserves_head_idempotency_before_email_precedence() {
        let body = malformed_email();
        assert!(matches!(
            invite_preflight(&HeaderMap::new(), &body),
            Err(ApiError::Precondition("Idempotency-Key is required"))
        ));

        let mut headers = HeaderMap::new();
        headers.insert("idempotency-key", HeaderValue::from_static("invite-test"));
        assert!(matches!(
            invite_preflight(&headers, &body),
            Err(ApiError::Validation(_))
        ));
    }

    #[test]
    fn invite_handler_preserves_head_role_and_locale_before_idempotency() {
        let forbidden = InviteBody {
            email: "not-an-email".into(),
            role: WorkshopRole::Owner,
            locale: "de".into(),
        };
        assert!(matches!(
            invite_preflight(&HeaderMap::new(), &forbidden),
            Err(ApiError::Forbidden)
        ));
    }
}
