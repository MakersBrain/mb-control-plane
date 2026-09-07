use super::*;

async fn application_authority(
    state: &AppState,
    scope: &PlatformScope,
) -> ApiResult<control_api::authentication::PlatformAuthority> {
    control_api::platform::authorize(
        &platform_overview_store(&state.store),
        scope.principal(),
        scope.permission(),
    )
    .await
    .map_err(|error| match error {
        control_api::platform::PlatformError::Forbidden => ApiError::Forbidden,
        error => ApiError::Internal(error.into()),
    })
}

pub(super) fn platform_error(error: control_api::platform::PlatformError) -> ApiError {
    match error {
        control_api::platform::PlatformError::Forbidden => ApiError::Forbidden,
        control_api::platform::PlatformError::Validation(message) => ApiError::Validation(message),
        control_api::platform::PlatformError::NotFound => ApiError::NotFound,
        control_api::platform::PlatformError::Gone(message) => ApiError::Gone(message),
        control_api::platform::PlatformError::Conflict(message) => ApiError::Conflict(message),
        control_api::platform::PlatformError::Precondition(message) => {
            ApiError::Precondition(message)
        }
        control_api::platform::PlatformError::PreconditionFailed(message) => {
            ApiError::PreconditionFailed(message)
        }
        error => ApiError::Internal(error.into()),
    }
}

pub(super) async fn platform_overview(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<PlatformScope>,
) -> ApiResult<Json<PlatformOverviewResponse>> {
    let authority = application_authority(&state, &scope).await?;
    control_api::platform::overview(&platform_overview_store(&state.store), &authority)
        .await
        .map(Json)
        .map_err(|error| match error {
            control_api::platform::PlatformError::Forbidden => ApiError::Forbidden,
            error => ApiError::Internal(error.into()),
        })
}

pub(super) async fn platform_workshops(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<PlatformScope>,
) -> ApiResult<Json<Vec<PlatformWorkshopResponse>>> {
    let authority = application_authority(&state, &scope).await?;
    control_api::platform::workshops(&platform_overview_store(&state.store), &authority)
        .await
        .map(Json)
        .map_err(|error| match error {
            control_api::platform::PlatformError::Forbidden => ApiError::Forbidden,
            error => ApiError::Internal(error.into()),
        })
}

pub(super) async fn platform_workshop(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<PlatformWorkshopDetailResponse>> {
    let authority = application_authority(&state, &scope).await?;
    let origins = control_api::platform::PlatformServiceOrigins {
        scheme: state.public_origin.scheme().to_owned(),
        tenant_domain: state.tenant_domain.clone(),
        tenant_public_port: state.tenant_public_port,
    };
    control_api::platform::workshop_detail(
        &platform_overview_store(&state.store),
        &authority,
        id,
        &origins,
    )
    .await
    .map(Json)
    .map_err(platform_error)
}

pub(crate) use control_api::platform::DeleteWorkshopBody;

pub(super) async fn platform_delete_workshop(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<Uuid>,
    Json(body): Json<DeleteWorkshopBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let mutations = platform_mutation_store(&state.store, &state.tenant_store);
    let confirmed =
        control_api::platform::confirm_workshop_deletion(&mutations, scope.principal(), id, body)
            .await
            .map_err(platform_error)?;
    let client_key = idempotency(&headers)?.to_owned();
    let expected = expected_version(&headers, &format!("workshop-{id}"))?;
    let authority = application_authority(&state, &scope).await?;
    let outcome = control_api::platform::schedule_workshop_deletion(
        &mutations,
        &authority,
        confirmed,
        control_api::platform::WorkshopDeletionCommand {
            idempotency_key: client_key,
            expected_version: expected,
            recovery_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
            trace_context: crate::telemetry::current_trace_context(),
        },
    )
    .await
    .map_err(platform_error)?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        Json(outcome.body),
    ))
}

pub(super) async fn platform_reconcile_workshop(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let key = idempotency(&headers)?.to_owned();
    let authority = application_authority(&state, &scope).await?;
    let outcome = control_api::platform::reconcile_workshop(
        &platform_mutation_store(&state.store, &state.tenant_store),
        &authority,
        id,
        &key,
        &state.tenant_domain,
        Uuid::new_v4(),
        crate::telemetry::current_trace_context(),
    )
    .await
    .map_err(platform_error)?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        Json(outcome.body),
    ))
}

pub(super) async fn platform_operations(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<PlatformScope>,
    Query(query): Query<control_api::platform::PlatformOperationQuery>,
) -> ApiResult<Json<Vec<PlatformOperationResponse>>> {
    let authority = application_authority(&state, &scope).await?;
    control_api::platform::operations(&platform_overview_store(&state.store), &authority, query)
        .await
        .map(Json)
        .map_err(|error| match error {
            control_api::platform::PlatformError::Forbidden => ApiError::Forbidden,
            control_api::platform::PlatformError::Validation(message) => {
                ApiError::Validation(message)
            }
            error => ApiError::Internal(error.into()),
        })
}

pub(super) async fn platform_users(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<PlatformScope>,
) -> ApiResult<Json<Vec<PlatformUserResponse>>> {
    let authority = application_authority(&state, &scope).await?;
    control_api::platform::users(&platform_overview_store(&state.store), &authority)
        .await
        .map(Json)
        .map_err(|error| match error {
            control_api::platform::PlatformError::Forbidden => ApiError::Forbidden,
            error => ApiError::Internal(error.into()),
        })
}

pub(super) async fn platform_status(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<PlatformScope>,
) -> ApiResult<Json<PlatformStatusResponse>> {
    let authority = application_authority(&state, &scope).await?;
    control_api::platform::status(
        &platform_overview_store(&state.store),
        &authority,
        env!("CARGO_PKG_VERSION"),
        control_persistence::EMBEDDED_SCHEMA_RELEASE,
    )
    .await
    .map(Json)
    .map_err(platform_error)
}

pub(super) async fn platform_releases(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<PlatformScope>,
) -> ApiResult<Json<Vec<ApplicationReleaseResponse>>> {
    let authority = application_authority(&state, &scope).await?;
    control_api::platform::releases(&platform_overview_store(&state.store), &authority)
        .await
        .map(Json)
        .map_err(|error| match error {
            control_api::platform::PlatformError::Forbidden => ApiError::Forbidden,
            error => ApiError::Internal(error.into()),
        })
}

pub(super) async fn publish_release(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(manifest_value): Json<Value>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    release_publisher(&state, &headers)?;
    let key = idempotency(&headers)?.to_owned();
    let outcome = control_api::platform::publish_release(
        &platform_mutation_store(&state.store, &state.tenant_store),
        manifest_value,
        control_api::platform::ReleasePublicationCommand {
            idempotency_key: key,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .map_err(platform_error)?;
    let release_id = outcome
        .body
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            ApiError::Internal(anyhow::anyhow!("release publication omitted its identity"))
        })?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::CREATED),
        etag(&format!("release-{release_id}"), outcome.version)?,
        Json(outcome.body),
    ))
}

pub(super) async fn platform_release(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<String>,
) -> ApiResult<(HeaderMap, Json<ApplicationReleaseDetailResponse>)> {
    let authority = application_authority(&state, &scope).await?;
    let response =
        control_api::platform::release(&platform_overview_store(&state.store), &authority, &id)
            .await
            .map_err(platform_error)?;
    let version = response.version;
    Ok((etag(&format!("release-{id}"), version)?, Json(response)))
}

pub(super) async fn platform_release_tenants(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<TenantReleaseAdoptionResponse>>> {
    let authority = application_authority(&state, &scope).await?;
    control_api::platform::release_tenants(&platform_overview_store(&state.store), &authority, &id)
        .await
        .map(Json)
        .map_err(platform_error)
}

pub(super) async fn platform_release_preflight(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<String>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    let key = idempotency(&headers)?.to_owned();
    let resource = format!("release-{id}");
    let expected = expected_version(&headers, &resource)?;
    let authority = application_authority(&state, &scope).await?;
    let outcome = control_api::platform::preflight_release(
        &platform_mutation_store(&state.store, &state.tenant_store),
        &authority,
        &id,
        control_api::platform::ReleasePreflightCommand {
            idempotency_key: key,
            expected_version: expected,
            correlation_id: Uuid::new_v4(),
            trace_context: crate::telemetry::current_trace_context(),
        },
    )
    .await
    .map_err(platform_error)?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        etag(&resource, outcome.version)?,
        Json(outcome.body),
    ))
}

pub(crate) use control_api::platform::AdoptReleaseBody;

pub(super) async fn platform_release_adopt(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<String>,
    Json(body): Json<AdoptReleaseBody>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    let who = scope.principal();
    let confirmed = control_api::platform::confirm_release_adoption(who, id.clone(), body)
        .map_err(platform_error)?;
    let key = idempotency(&headers)?.to_owned();
    let resource = format!("release-{id}");
    let expected = expected_version(&headers, &resource)?;
    let authority = application_authority(&state, &scope).await?;
    let outcome = control_api::platform::adopt_release(
        &platform_mutation_store(&state.store, &state.tenant_store),
        &authority,
        confirmed,
        control_api::platform::ReleaseAdoptionCommand {
            idempotency_key: key,
            expected_version: expected,
            operation_id: Uuid::new_v4(),
            fleet_run_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
            trace_context: crate::telemetry::current_trace_context(),
        },
    )
    .await
    .map_err(platform_error)?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        etag(&resource, outcome.version)?,
        Json(outcome.body),
    ))
}

pub(super) async fn platform_release_retry_failed(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let _ = idempotency(&headers)?;
    let resource = format!("release-{id}");
    let _ = expected_version(&headers, &resource)?;
    let authority = application_authority(&state, &scope).await?;
    control_api::platform::retry_failed_release(
        &platform_mutation_store(&state.store, &state.tenant_store),
        &authority,
        &id,
    )
    .await
    .map_err(platform_error)?;
    Err(ApiError::Internal(anyhow::anyhow!(
        "release retry policy returned without a disposition"
    )))
}

pub(super) async fn platform_email_deliveries(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<PlatformScope>,
) -> ApiResult<Json<Vec<EmailDeliveryResponse>>> {
    let authority = application_authority(&state, &scope).await?;
    control_api::platform::email_deliveries(&platform_overview_store(&state.store), &authority)
        .await
        .map(Json)
        .map_err(|error| match error {
            control_api::platform::PlatformError::Forbidden => ApiError::Forbidden,
            error => ApiError::Internal(error.into()),
        })
}

pub(super) async fn platform_audit_events(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<PlatformScope>,
    Query(query): Query<control_api::platform::PlatformAuditQuery>,
) -> ApiResult<Json<Vec<AuditEventResponse>>> {
    let authority = application_authority(&state, &scope).await?;
    control_api::platform::audit_events(&platform_overview_store(&state.store), &authority, query)
        .await
        .map(Json)
        .map_err(platform_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gone_platform_error_preserves_http_taxonomy() {
        let response = platform_error(control_api::platform::PlatformError::Gone(
            "the export is expired, consumed, or unavailable",
        ))
        .into_response();
        assert_eq!(response.status(), StatusCode::GONE);
    }
}
