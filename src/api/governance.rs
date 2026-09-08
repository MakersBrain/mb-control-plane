use super::*;
use control_api::contracts::RetentionRunCommandResponse;
use control_api::platform::{
    CreateLegalHold, CreatePrivacyIncident, CreatePrivacyRequest, CreateRetentionRun,
    PrivacyIncidentAssessment, ReleaseLegalHold,
};

pub(super) async fn platform_roles_list(
    State(state): State<state::PlatformState>,
    Extension(scope): Extension<PlatformScope>,
) -> ApiResult<Json<Vec<PlatformRoleResponse>>> {
    let authority = control_api::platform::authorize(
        &platform_overview_store(state.store()),
        scope.principal(),
        control_api::authentication::PlatformPermission::ViewPlatform,
    )
    .await
    .map_err(super::platform::platform_error)?;
    control_api::platform::platform_roles(&platform_overview_store(state.store()), &authority)
        .await
        .map(Json)
        .map_err(super::platform::platform_error)
}

pub(crate) use control_api::platform::PlatformRoleGrant;

pub(super) async fn platform_role_grant(
    State(state): State<state::PlatformState>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Json(body): Json<PlatformRoleGrant>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let who = scope.principal();
    let grant = control_api::platform::validate_platform_role_grant(who, body)
        .map_err(super::platform::platform_error)?;
    let key = idempotency(&headers)?.to_owned();
    let authority = control_api::platform::authorize(
        &platform_overview_store(state.store()),
        who,
        control_api::authentication::PlatformPermission::AdministerPlatform,
    )
    .await
    .map_err(super::platform::platform_error)?;
    let outcome = control_api::platform::grant_platform_role(
        &platform_mutation_store(state.store(), state.tenant_store()),
        &authority,
        grant,
        control_api::platform::PlatformRoleGrantCommand {
            idempotency_key: key,
            assignment_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .map_err(super::platform::platform_error)?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::CREATED),
        Json(outcome.body),
    ))
}

pub(crate) use control_api::platform::PlatformRoleRevoke;

pub(super) async fn platform_role_revoke(
    State(state): State<state::PlatformState>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<Uuid>,
    Json(body): Json<PlatformRoleRevoke>,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let who = scope.principal();
    let revoke = control_api::platform::validate_platform_role_revoke(who, id, body)
        .map_err(super::platform::platform_error)?;
    let resource = format!("platform-role-{id}");
    let expected = expected_version(&headers, &resource)?;
    let key = idempotency(&headers)?.to_owned();
    let authority = control_api::platform::authorize(
        &platform_overview_store(state.store()),
        who,
        control_api::authentication::PlatformPermission::AdministerPlatform,
    )
    .await
    .map_err(super::platform::platform_error)?;
    let outcome = control_api::platform::revoke_platform_role(
        &platform_mutation_store(state.store(), state.tenant_store()),
        &authority,
        revoke,
        control_api::platform::PlatformRoleRevokeCommand {
            idempotency_key: key,
            expected_version: expected,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .map_err(super::platform::platform_error)?;
    Ok((etag(&resource, outcome.version)?, Json(outcome.body)))
}

pub(super) async fn create_privacy_request(
    State(state): State<state::PlatformState>,
    headers: HeaderMap,
    Extension(who): Extension<Principal>,
    Json(body): Json<CreatePrivacyRequest>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    let creation = control_api::platform::validate_privacy_request_creation(body)
        .map_err(super::platform::platform_error)?;
    let store = platform_mutation_store(state.store(), state.tenant_store());
    control_api::platform::authorize_privacy_request_creation(&store, &who, &creation)
        .await
        .map_err(super::platform::platform_error)?;
    let client_key = idempotency(&headers)?.to_owned();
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
            let headers = etag(&format!("privacy-request-{}", body.id), body.version)?;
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

pub(super) async fn privacy_requests(
    State(state): State<state::PlatformState>,
    Extension(who): Extension<Principal>,
) -> ApiResult<Json<Vec<PrivacyRequestResponse>>> {
    control_api::platform::subject_privacy_requests(&platform_overview_store(state.store()), &who)
        .await
        .map(Json)
        .map_err(super::platform::platform_error)
}

pub(super) async fn platform_privacy_requests(
    State(state): State<state::PlatformState>,
    Extension(scope): Extension<PlatformScope>,
) -> ApiResult<Json<Vec<PrivacyRequestResponse>>> {
    let authority = control_api::platform::authorize(
        &platform_overview_store(state.store()),
        scope.principal(),
        control_api::authentication::PlatformPermission::ViewPlatform,
    )
    .await
    .map_err(super::platform::platform_error)?;
    control_api::platform::platform_privacy_requests(
        &platform_overview_store(state.store()),
        &authority,
    )
    .await
    .map(Json)
    .map_err(super::platform::platform_error)
}

pub(super) async fn platform_privacy_overview(
    State(state): State<state::PlatformState>,
    Extension(scope): Extension<PlatformScope>,
) -> ApiResult<Json<PrivacyOverviewResponse>> {
    let authority = control_api::platform::authorize(
        &platform_overview_store(state.store()),
        scope.principal(),
        control_api::authentication::PlatformPermission::ViewPlatform,
    )
    .await
    .map_err(super::platform::platform_error)?;
    control_api::platform::privacy_overview(&platform_overview_store(state.store()), &authority)
        .await
        .map(Json)
        .map_err(super::platform::platform_error)
}

pub(super) async fn platform_privacy_retention_run(
    State(state): State<state::PlatformState>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Json(body): Json<CreateRetentionRun>,
) -> ApiResult<(StatusCode, Json<RetentionRunCommandResponse>)> {
    let who = scope.principal();
    let run = control_api::platform::validate_retention_run(who, body)
        .map_err(super::platform::platform_error)?;
    let key = idempotency(&headers)?.to_owned();
    let authority = control_api::platform::authorize(
        &platform_overview_store(state.store()),
        who,
        control_api::authentication::PlatformPermission::RunRetention,
    )
    .await
    .map_err(super::platform::platform_error)?;
    let outcome = control_api::platform::create_retention_run(
        &platform_mutation_store(state.store(), state.tenant_store()),
        &authority,
        run,
        control_api::platform::RetentionRunCommand {
            idempotency_key: key,
            run_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
            trace_context: crate::telemetry::current_trace_context(),
        },
    )
    .await
    .map_err(super::platform::platform_error)?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        Json(outcome.body),
    ))
}

pub(super) async fn consume_privacy_export(
    State(state): State<state::PlatformState>,
    Extension(who): Extension<Principal>,
    Path(id): Path<Uuid>,
) -> ApiResult<Response> {
    let export = control_api::platform::consume_privacy_export(
        &platform_mutation_store(state.store(), state.tenant_store()),
        &who,
        id,
        &RootPrivacyExportArtifacts,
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

struct RootPrivacyExportArtifacts;

impl control_api::platform::PrivacyExportArtifacts for RootPrivacyExportArtifacts {
    fn read(
        &self,
        export_id: Uuid,
        storage_ref: &str,
    ) -> Result<Vec<u8>, control_api::platform::PrivacyExportArtifactError> {
        control_privacy_crypto::read_export_artifact(export_id, storage_ref).map_err(|error| {
            match error {
                control_domain::IntegrationError::ContractDrift => {
                    control_api::platform::PrivacyExportArtifactError::Contract
                }
                _ => control_api::platform::PrivacyExportArtifactError::Unavailable,
            }
        })
    }

    fn decrypt(
        &self,
        export_id: Uuid,
        key_id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, control_api::platform::PrivacyExportArtifactError> {
        control_privacy_crypto::decrypt_export_with_key_id(export_id, key_id, nonce, ciphertext)
            .map_err(|_| control_api::platform::PrivacyExportArtifactError::Authentication)
    }

    fn delete(
        &self,
        export_id: Uuid,
        storage_ref: &str,
    ) -> Result<(), control_api::platform::PrivacyExportArtifactError> {
        control_privacy_crypto::delete_export_artifact(export_id, storage_ref).map_err(|error| {
            match error {
                control_domain::IntegrationError::ContractDrift => {
                    control_api::platform::PrivacyExportArtifactError::Contract
                }
                _ => control_api::platform::PrivacyExportArtifactError::Unavailable,
            }
        })
    }
}

pub(super) async fn privacy_request(
    State(state): State<state::PlatformState>,
    Extension(who): Extension<Principal>,
    Path(id): Path<Uuid>,
) -> ApiResult<(HeaderMap, Json<PrivacyRequestResponse>)> {
    let row = control_api::platform::subject_privacy_request(
        &platform_overview_store(state.store()),
        &who,
        id,
    )
    .await
    .map_err(super::platform::platform_error)?;
    let version = row.version;
    Ok((etag(&format!("privacy-request-{id}"), version)?, Json(row)))
}

pub(crate) use control_api::platform::PrivacyDecision;

pub(super) async fn platform_privacy_request_decision(
    State(state): State<state::PlatformState>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<Uuid>,
    Json(body): Json<PrivacyDecision>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    let who = scope.principal();
    let decision = control_api::platform::validate_privacy_decision(
        &platform_overview_store(state.store()),
        who,
        id,
        body,
    )
    .await
    .map_err(super::platform::platform_error)?;
    let resource = format!("privacy-request-{id}");
    let expected = expected_version(&headers, &resource)?;
    let key = idempotency(&headers)?.to_owned();
    let authority = control_api::platform::authorize(
        &platform_overview_store(state.store()),
        who,
        control_api::authentication::PlatformPermission::ReviewPrivacy,
    )
    .await
    .map_err(super::platform::platform_error)?;
    let outcome = control_api::platform::decide_privacy_request(
        &platform_mutation_store(state.store(), state.tenant_store()),
        &authority,
        decision,
        control_api::platform::PrivacyDecisionCommand {
            idempotency_key: key,
            expected_version: expected,
            correlation_id: Uuid::new_v4(),
            trace_context: crate::telemetry::current_trace_context(),
        },
    )
    .await
    .map_err(super::platform::platform_error)?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::OK),
        etag(&resource, outcome.version)?,
        Json(outcome.body),
    ))
}

pub(crate) use control_api::platform::ProcessorTaskAcknowledgement;

pub(super) async fn platform_privacy_processor_task_acknowledge(
    State(state): State<state::PlatformState>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<Uuid>,
    Json(body): Json<ProcessorTaskAcknowledgement>,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let who = scope.principal();
    let acknowledgement =
        control_api::platform::validate_processor_task_acknowledgement(who, id, body)
            .map_err(super::platform::platform_error)?;
    let resource = format!("privacy-processor-task-{id}");
    let expected = expected_version(&headers, &resource)?;
    let key = idempotency(&headers)?.to_owned();
    let authority = control_api::platform::authorize(
        &platform_overview_store(state.store()),
        who,
        control_api::authentication::PlatformPermission::ReviewPrivacy,
    )
    .await
    .map_err(super::platform::platform_error)?;
    let outcome = control_api::platform::acknowledge_processor_task(
        &platform_mutation_store(state.store(), state.tenant_store()),
        &authority,
        acknowledgement,
        control_api::platform::ProcessorTaskAcknowledgementCommand {
            idempotency_key: key,
            expected_version: expected,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .map_err(super::platform::platform_error)?;
    Ok((etag(&resource, outcome.version)?, Json(outcome.body)))
}

pub(super) async fn platform_privacy_incident_create(
    State(state): State<state::PlatformState>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Json(body): Json<CreatePrivacyIncident>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let who = scope.principal();
    let creation = control_api::platform::validate_privacy_incident_creation(body)
        .map_err(super::platform::platform_error)?;
    let key = idempotency(&headers)?.to_owned();
    let authority = control_api::platform::authorize(
        &platform_overview_store(state.store()),
        who,
        control_api::authentication::PlatformPermission::RespondSecurity,
    )
    .await
    .map_err(super::platform::platform_error)?;
    let outcome = control_api::platform::create_privacy_incident(
        &platform_mutation_store(state.store(), state.tenant_store()),
        &authority,
        creation,
        control_api::platform::PrivacyIncidentCreationCommand {
            idempotency_key: key,
            incident_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .map_err(super::platform::platform_error)?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::CREATED),
        Json(outcome.body),
    ))
}

pub(super) async fn platform_privacy_incident_assess(
    State(state): State<state::PlatformState>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<Uuid>,
    Json(body): Json<PrivacyIncidentAssessment>,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let who = scope.principal();
    let assessment = control_api::platform::validate_privacy_incident_assessment(who, id, body)
        .map_err(super::platform::platform_error)?;
    let resource = format!("privacy-incident-{id}");
    let expected = expected_version(&headers, &resource)?;
    let key = idempotency(&headers)?.to_owned();
    let authority = control_api::platform::authorize(
        &platform_overview_store(state.store()),
        who,
        control_api::authentication::PlatformPermission::AssessIncident,
    )
    .await
    .map_err(super::platform::platform_error)?;
    let outcome = control_api::platform::assess_privacy_incident(
        &platform_mutation_store(state.store(), state.tenant_store()),
        &authority,
        assessment,
        control_api::platform::PrivacyIncidentAssessmentCommand {
            idempotency_key: key,
            expected_version: expected,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .map_err(super::platform::platform_error)?;
    Ok((etag(&resource, outcome.version)?, Json(outcome.body)))
}

pub(super) async fn platform_privacy_legal_hold_create(
    State(state): State<state::PlatformState>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Json(body): Json<CreateLegalHold>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let who = scope.principal();
    let creation = control_api::platform::validate_legal_hold_creation(who, body)
        .map_err(super::platform::platform_error)?;
    let key = idempotency(&headers)?.to_owned();
    let authority = control_api::platform::authorize(
        &platform_overview_store(state.store()),
        who,
        control_api::authentication::PlatformPermission::ReviewPrivacy,
    )
    .await
    .map_err(super::platform::platform_error)?;
    let outcome = control_api::platform::create_legal_hold(
        &platform_mutation_store(state.store(), state.tenant_store()),
        &authority,
        creation,
        control_api::platform::LegalHoldCreationCommand {
            idempotency_key: key,
            hold_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .map_err(super::platform::platform_error)?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::CREATED),
        Json(outcome.body),
    ))
}

pub(super) async fn platform_privacy_legal_hold_release(
    State(state): State<state::PlatformState>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<Uuid>,
    Json(body): Json<ReleaseLegalHold>,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let who = scope.principal();
    let release = control_api::platform::validate_legal_hold_release(who, id, body)
        .map_err(super::platform::platform_error)?;
    let resource = format!("privacy-legal-hold-{id}");
    let expected = expected_version(&headers, &resource)?;
    let key = idempotency(&headers)?.to_owned();
    let authority = control_api::platform::authorize(
        &platform_overview_store(state.store()),
        who,
        control_api::authentication::PlatformPermission::ReviewPrivacy,
    )
    .await
    .map_err(super::platform::platform_error)?;
    let outcome = control_api::platform::release_legal_hold(
        &platform_mutation_store(state.store(), state.tenant_store()),
        &authority,
        release,
        control_api::platform::LegalHoldReleaseCommand {
            idempotency_key: key,
            expected_version: expected,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .map_err(super::platform::platform_error)?;
    Ok((etag(&resource, outcome.version)?, Json(outcome.body)))
}
