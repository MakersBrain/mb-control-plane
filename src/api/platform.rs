use super::*;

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

pub(super) async fn publish_release(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(manifest_value): Json<Value>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    release_publisher(&state, &headers)?;
    let key = control_api::command::validate_idempotency_key(&headers)?.to_owned();
    let outcome = control_api::platform::publish_release(
        &control_persistence::api_platform::PlatformMutationStore::new(
            state.store.clone(),
            state.tenant_store.clone(),
        ),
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
        etag(&format!("release-{release_id}"), outcome.version),
        Json(outcome.body),
    ))
}

pub(crate) use control_api::platform::AdoptReleaseBody;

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
