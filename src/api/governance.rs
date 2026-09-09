use super::*;
use control_api::platform::CreatePrivacyRequest;

pub(crate) use control_api::platform::{PlatformRoleGrant, PlatformRoleRevoke};
pub(crate) use control_api::platform::{PrivacyDecision, ProcessorTaskAcknowledgement};

pub(super) async fn create_privacy_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(who): Extension<Principal>,
    Json(body): Json<CreatePrivacyRequest>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    let creation = control_api::platform::validate_privacy_request_creation(body)
        .map_err(super::platform::platform_error)?;
    let store = control_persistence::api_platform::PlatformMutationStore::new(
        state.store.clone(),
        state.tenant_store.clone(),
    );
    control_api::platform::authorize_privacy_request_creation(&store, &who, &creation)
        .await
        .map_err(super::platform::platform_error)?;
    let client_key = control_api::command::validate_idempotency_key(&headers)?.to_owned();
    let request_id = Uuid::new_v4();
    let outcome = control_api::platform::create_privacy_request(
        &store,
        &who,
        creation,
        control_api::platform::PrivacyRequestCreationCommand {
            idempotency_key: client_key,
            request_id,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .map_err(super::platform::platform_error)?;
    match outcome {
        control_api::platform::PrivacyRequestCreationReply::Completed { body } => {
            let headers = etag(&format!("privacy-request-{}", body.id), body.version);
            Ok((
                StatusCode::CREATED,
                headers,
                Json(serde_json::to_value(body).map_err(|error| ApiError::Internal(error.into()))?),
            ))
        }
        control_api::platform::PrivacyRequestCreationReply::InProgress { command_id } => Ok((
            StatusCode::ACCEPTED,
            HeaderMap::new(),
            Json(json!({"command_id":command_id,"in_progress":true})),
        )),
    }
}

pub(super) async fn consume_privacy_export(
    State(state): State<Arc<AppState>>,
    Extension(who): Extension<Principal>,
    Path(id): Path<Uuid>,
) -> ApiResult<Response> {
    let export = control_api::platform::consume_privacy_export(
        &control_persistence::api_platform::PlatformMutationStore::new(
            state.store.clone(),
            state.tenant_store.clone(),
        ),
        &who,
        id,
        &control_api::privacy_artifacts::FilePrivacyExportArtifacts,
    )
    .await
    .map_err(super::platform::platform_error)?;
    if let Some(error) = export.cleanup_error {
        tracing::error!(
            export_id = %export.export_id,
            error_class = error.failure_class(),
            "consumed privacy export artifact cleanup failed"
        );
    }
    let mut response = Response::new(Body::from(export.plaintext));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&export.content_type)
            .map_err(|error| ApiError::Internal(error.into()))?,
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{}\"", export.filename))
            .map_err(|error| ApiError::Internal(error.into()))?,
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    Ok(response)
}
