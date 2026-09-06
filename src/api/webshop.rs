use super::*;
use crate::api::state::WebshopState;
use crate::auth::WorkshopScope;
use axum::Extension;
pub(crate) use control_api::webshop::{
    WebshopCheckResponse, WebshopDashboardResponse, WebshopIssueResponse,
    WebshopOnboardingCommandResponse,
};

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
    let semantic = json!({"workshop_id":workshop});
    let correlation = Uuid::new_v4();
    let mut tx = state.tenant_store().begin(scope.workshop_id).await?;
    revalidate_workshop_scope(&mut tx, &scope).await?;
    let enabled = control_persistence::api_webshop::webshop_enabled(&mut tx, workshop).await?;
    if !enabled {
        return Err(ApiError::Conflict("The webshop must be enabled first"));
    }
    control_persistence::api_webshop::ensure_onboarding(&mut tx, workshop).await?;
    let command_id = match tx
        .admit_command(NewCommand {
            actor_user_id: scope.principal_id,
            scope: &format!("workshop:{workshop}:webshop-onboarding"),
            command_kind: "webshop-onboarding.refresh",
            idempotency_key: &key,
            semantic_request: &semantic,
            expected_version: Some(expected),
        })
        .await
        .map_err(command_error)?
    {
        CommandAdmission::New { command_id } => command_id,
        CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        } => {
            tx.commit().await?;
            return Ok((
                StatusCode::from_u16(response_status).unwrap_or(StatusCode::ACCEPTED),
                HeaderMap::new(),
                Json(response_body.unwrap_or_else(|| json!({"replayed":true}))),
            ));
        }
        CommandAdmission::InProgress {
            command_id,
            operation_id,
        } => {
            tx.commit().await?;
            return Ok((
                StatusCode::ACCEPTED,
                HeaderMap::new(),
                Json(json!({
                    "command_id":command_id,"operation_id":operation_id,"in_progress":true
                })),
            ));
        }
    };
    let version =
        control_persistence::api_webshop::lock_onboarding_version(&mut tx, workshop).await?;
    if version != expected {
        return Err(ApiError::PreconditionFailed("If-Match is stale"));
    }
    let operation = Store::enqueue(
        &mut tx,
        NewOperation {
            kind: OperationKind::WebshopOnboardingReconcile,
            workshop_id: Some(workshop),
            target_user_id: None,
            desired_epoch: None,
            payload: &json!({"version":version}),
            requested_by: Some(scope.principal_id),
            correlation_id: correlation,
            idempotency_key: &format!("command:{command_id}"),
        },
        crate::telemetry::current_trace_context(),
    )
    .await?;
    control_persistence::api_webshop::mark_refresh_started(&mut tx, workshop, operation).await?;
    let next = version + 1;
    let response = json!({"operation_id":operation,"state":"in_progress","version":next});
    audit_command(
        &mut tx,
        (Some(scope.principal_id), Some(workshop)),
        "webshop-onboarding.refresh",
        "webshop-onboarding",
        workshop.to_string(),
        correlation,
        command_id,
    )
    .await?;
    tx.complete_command(
        command_id,
        CommandResult {
            operation_id: Some(operation),
            response_status: StatusCode::ACCEPTED.as_u16(),
            response_body: Some(&response),
            result_ref: None,
        },
    )
    .await
    .map_err(command_error)?;
    tx.commit().await?;
    Ok((
        StatusCode::ACCEPTED,
        etag(&format!("webshop-onboarding-{workshop}"), next)?,
        Json(response),
    ))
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
    let semantic = json!({"workshop_id":workshop,"complete":true});
    let correlation = Uuid::new_v4();
    let mut tx = state.tenant_store().begin(scope.workshop_id).await?;
    revalidate_workshop_scope(&mut tx, &scope).await?;
    let command_id = match tx
        .admit_command(NewCommand {
            actor_user_id: scope.principal_id,
            scope: &format!("workshop:{workshop}:webshop-onboarding"),
            command_kind: "webshop-onboarding.complete",
            idempotency_key: &key,
            semantic_request: &semantic,
            expected_version: Some(expected),
        })
        .await
        .map_err(command_error)?
    {
        CommandAdmission::New { command_id } => command_id,
        CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        } => {
            tx.commit().await?;
            return Ok((
                StatusCode::from_u16(response_status).unwrap_or(StatusCode::OK),
                HeaderMap::new(),
                Json(response_body.unwrap_or_else(|| json!({"replayed":true}))),
            ));
        }
        CommandAdmission::InProgress {
            command_id,
            operation_id,
        } => {
            tx.commit().await?;
            return Ok((
                StatusCode::ACCEPTED,
                HeaderMap::new(),
                Json(json!({
                    "command_id":command_id,"operation_id":operation_id,"in_progress":true
                })),
            ));
        }
    };
    let current = control_persistence::api_webshop::load_completion_readiness(&mut tx, workshop)
        .await?
        .ok_or(ApiError::Conflict("Run the readiness check first"))?;
    if current.version != expected {
        return Err(ApiError::PreconditionFailed("If-Match is stale"));
    }
    if !control_api::webshop::completion_is_ready(&current) {
        return Err(ApiError::Conflict(
            "Resolve every readiness check and operational issue first",
        ));
    }
    control_persistence::api_webshop::mark_completed(&mut tx, workshop).await?;
    let next = current.version + 1;
    let response = json!({"state":"completed","version":next});
    audit_command(
        &mut tx,
        (Some(scope.principal_id), Some(workshop)),
        "webshop-onboarding.complete",
        "webshop-onboarding",
        workshop.to_string(),
        correlation,
        command_id,
    )
    .await?;
    tx.complete_command(
        command_id,
        CommandResult {
            operation_id: None,
            response_status: StatusCode::OK.as_u16(),
            response_body: Some(&response),
            result_ref: None,
        },
    )
    .await
    .map_err(command_error)?;
    tx.commit().await?;
    Ok((
        StatusCode::OK,
        etag(&format!("webshop-onboarding-{workshop}"), next)?,
        Json(response),
    ))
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
    let semantic = json!({"module_key":"webshop","reason":"merchant_deactivated"});
    let correlation = Uuid::new_v4();
    let mut tx = state.tenant_store().begin(scope.workshop_id).await?;
    revalidate_workshop_scope(&mut tx, &scope).await?;
    let command_id = match tx
        .admit_command(NewCommand {
            actor_user_id: scope.principal_id,
            scope: &format!("workshop:{workshop}:capability:webshop"),
            command_kind: "capability.deactivate",
            idempotency_key: &key,
            semantic_request: &semantic,
            expected_version: Some(expected),
        })
        .await
        .map_err(command_error)?
    {
        CommandAdmission::New { command_id } => command_id,
        CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        } => {
            let response = response_body.unwrap_or_else(|| json!({"replayed":true}));
            let version = response["version"].as_i64().unwrap_or(expected);
            tx.commit().await?;
            return Ok((
                StatusCode::from_u16(response_status).unwrap_or(StatusCode::ACCEPTED),
                etag(&resource, version)?,
                Json(response),
            ));
        }
        CommandAdmission::InProgress {
            command_id,
            operation_id,
        } => {
            tx.commit().await?;
            return Ok((
                StatusCode::ACCEPTED,
                etag(&resource, expected)?,
                Json(json!({
                    "command_id":command_id,"operation_id":operation_id,"in_progress":true
                })),
            ));
        }
    };
    lock_lifecycle(&mut tx, workshop).await?;
    ensure_lifecycle_idle(&mut tx, workshop).await?;
    let current = control_persistence::api_webshop::load_deactivation_state(&mut tx, workshop)
        .await?
        .ok_or(ApiError::Conflict(
            "Enable the webshop before deactivating it",
        ))?;
    if current.version != expected {
        return Err(ApiError::PreconditionFailed("If-Match is stale"));
    }
    if current.state == "restricted" {
        let response =
            json!({"operation_id":current.operation_id,"version":expected,"state":"restricted"});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: current.operation_id,
                response_status: StatusCode::OK.as_u16(),
                response_body: Some(&response),
                result_ref: None,
            },
        )
        .await
        .map_err(command_error)?;
        tx.commit().await?;
        return Ok((StatusCode::OK, etag(&resource, expected)?, Json(response)));
    }
    if current.state != "enabled" {
        return Err(ApiError::Conflict(
            "The webshop lifecycle is already changing",
        ));
    }
    let payload = json!({
        "module_key":"webshop","reason":"merchant_deactivated",
        "registry_version":current.registry_version,"application_release_id":current.application_release_id,
        "entitlement_version":current.entitlement_version,"resolved_implementation":current.resolved_implementation
    });
    let operation = Store::enqueue(
        &mut tx,
        NewOperation {
            kind: OperationKind::ModuleRestrict,
            workshop_id: Some(workshop),
            target_user_id: None,
            desired_epoch: None,
            payload: &payload,
            requested_by: Some(scope.principal_id),
            correlation_id: correlation,
            idempotency_key: &format!("command:{command_id}"),
        },
        crate::telemetry::current_trace_context(),
    )
    .await?;
    if !control_persistence::api_webshop::mark_restricting(&mut tx, workshop, operation, expected)
        .await?
    {
        return Err(ApiError::PreconditionFailed("If-Match is stale"));
    }
    let version = expected + 1;
    let response = json!({"operation_id":operation,"version":version,"state":"restricting"});
    audit_command(
        &mut tx,
        (Some(scope.principal_id), Some(workshop)),
        "module.deactivate",
        "workshop_module",
        "webshop".into(),
        correlation,
        command_id,
    )
    .await?;
    tx.complete_command(
        command_id,
        CommandResult {
            operation_id: Some(operation),
            response_status: StatusCode::ACCEPTED.as_u16(),
            response_body: Some(&response),
            result_ref: None,
        },
    )
    .await
    .map_err(command_error)?;
    tx.commit().await?;
    Ok((
        StatusCode::ACCEPTED,
        etag(&resource, version)?,
        Json(response),
    ))
}
