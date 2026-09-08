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
    .map_err(platform_error)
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
