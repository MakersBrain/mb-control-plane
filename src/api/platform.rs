use super::*;

async fn application_authority(
    state: &AppState,
    scope: &PlatformScope,
) -> ApiResult<control_api::authentication::PlatformAuthority> {
    control_api::platform::authorize(
        &state.store.platform_overview(),
        scope.principal(),
        scope.permission(),
    )
    .await
    .map_err(|error| match error {
        control_api::platform::PlatformError::Forbidden => ApiError::Forbidden,
        error => ApiError::Internal(error.into()),
    })
}

fn platform_error(error: control_api::platform::PlatformError) -> ApiError {
    match error {
        control_api::platform::PlatformError::Forbidden => ApiError::Forbidden,
        control_api::platform::PlatformError::Validation(message) => ApiError::Validation(message),
        control_api::platform::PlatformError::NotFound => ApiError::NotFound,
        control_api::platform::PlatformError::Conflict(message) => ApiError::Conflict(message),
        error => ApiError::Internal(error.into()),
    }
}

pub(super) async fn platform_overview(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<PlatformScope>,
) -> ApiResult<Json<PlatformOverviewResponse>> {
    let authority = application_authority(&state, &scope).await?;
    control_api::platform::overview(&state.store.platform_overview(), &authority)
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
    control_api::platform::workshops(&state.store.platform_overview(), &authority)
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
        &state.store.platform_overview(),
        &authority,
        id,
        &origins,
    )
    .await
    .map(Json)
    .map_err(platform_error)
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct DeleteWorkshopBody {
    confirmation: String,
}

pub(super) async fn platform_delete_workshop(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<Uuid>,
    Json(body): Json<DeleteWorkshopBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let who = scope.principal();
    require_step_up(who)?;
    confirm_slug(&state, id, &body.confirmation).await?;
    let client_key = idempotency(&headers)?.to_owned();
    let expected = expected_version(&headers, &format!("workshop-{id}"))?;
    let recovery_id = Uuid::new_v4();
    let correlation = Uuid::new_v4();
    let semantic = json!({"confirmation":body.confirmation});
    let mut tx = state.store.begin().await?;
    revalidate_platform_scope(&mut tx, &scope).await?;
    let command_id = match tx
        .admit_command(NewCommand {
            actor_user_id: who.user_id,
            scope: &format!("platform:workshop:{id}"),
            command_kind: "workshop.delete.schedule",
            idempotency_key: &client_key,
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
                Json(
                    json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true}),
                ),
            ));
        }
    };
    lock_lifecycle(&mut tx, id).await?;
    let (slug, previous_status, current_version) = sqlx::query_as::<_, (String, String, i64)>(
        "select slug,status,version from control.workshops where id=$1 for update",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;
    if current_version != expected {
        return Err(ApiError::PreconditionFailed("If-Match is stale"));
    }
    if slug != body.confirmation {
        return Err(ApiError::Validation(
            "confirmation must exactly match the workshop slug",
        ));
    }
    if matches!(previous_status.as_str(), "deleting" | "deleted")
        || sqlx::query_scalar::<_, bool>(
            "select exists(select 1 from control.workshop_deletions where workshop_id=$1)",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?
    {
        return Err(ApiError::Conflict("workshop deletion is already scheduled"));
    }
    let database_id = primary_database(&mut tx, id).await?;
    ensure_lifecycle_idle(&mut tx, id).await?;
    let payload =
        json!({"action":"delete","database_id":database_id,"recovery_point_id":recovery_id});
    let operation_id = Store::enqueue(
        &mut tx,
        NewOperation {
            kind: OperationKind::TenantLifecycle,
            workshop_id: Some(id),
            target_user_id: None,
            desired_epoch: None,
            payload: &payload,
            requested_by: Some(who.user_id),
            correlation_id: correlation,
            idempotency_key: &format!("command:{command_id}"),
        },
    )
    .await?;
    let inserted_recovery = sqlx::query_scalar::<_, Uuid>(
        "select control.insert_platform_deletion_recovery_point($1,$2,$3,$4)",
    )
    .bind(recovery_id)
    .bind(id)
    .bind(database_id)
    .bind(operation_id)
    .fetch_one(&mut *tx)
    .await?;
    if inserted_recovery != recovery_id {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "platform deletion recovery capability returned an invalid identity"
        )));
    }
    sqlx::query("insert into control.workshop_deletions(workshop_id,previous_status,requested_by,operation_id,final_recovery_point_id,purge_after) values($1,$2,$3,$4,$5,now()+interval '30 days')")
        .bind(id).bind(&previous_status).bind(who.user_id).bind(operation_id).bind(recovery_id).execute(&mut *tx).await?;
    let changed=sqlx::query("update control.workshops set status='restricted',version=version+1 where id=$1 and version=$2")
        .bind(id)
        .bind(expected)
        .execute(&mut *tx)
        .await?.rows_affected();
    if changed != 1 {
        return Err(ApiError::PreconditionFailed("If-Match is stale"));
    }
    audit_command(
        &mut tx,
        (Some(who.user_id), Some(id)),
        "workshop.delete.schedule",
        "workshop",
        id.to_string(),
        correlation,
        command_id,
    )
    .await?;
    let response = json!({"operation_id":operation_id,"recovery_point_id":recovery_id,"retention_days":30,"version":expected+1});
    let result_ref = id.to_string();
    tx.complete_command(
        command_id,
        CommandResult {
            operation_id: Some(operation_id),
            response_status: StatusCode::ACCEPTED.as_u16(),
            response_body: Some(&response),
            result_ref: Some(&result_ref),
        },
    )
    .await
    .map_err(command_error)?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(response)))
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
        &state.store.platform_mutations(&state.tenant_store),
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
    control_api::platform::operations(&state.store.platform_overview(), &authority, query)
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
    control_api::platform::users(&state.store.platform_overview(), &authority)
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
        &state.store.platform_overview(),
        &authority,
        env!("CARGO_PKG_VERSION"),
        crate::persistence::EMBEDDED_SCHEMA_RELEASE,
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
    control_api::platform::releases(&state.store.platform_overview(), &authority)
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
    let manifest: crate::release::ApplicationReleaseManifest =
        serde_json::from_value(manifest_value)
            .map_err(|_| ApiError::Validation("application release manifest is invalid"))?;
    manifest
        .validate()
        .map_err(|_| ApiError::Validation("application release manifest is invalid"))?;
    let registry_version = i32::try_from(manifest.capability_registry_version)
        .map_err(|_| ApiError::Validation("capability registry version is too large"))?;
    let registry_modules = sqlx::query_scalar::<_, Vec<String>>(
        "select odoo_modules from control.capability_registry_entries
         where registry_version=$1 order by capability_key",
    )
    .bind(registry_version)
    .fetch_all(state.store.pool())
    .await?;
    if registry_modules.is_empty() {
        return Err(ApiError::Validation(
            "application release names an unknown capability registry version",
        ));
    }
    if registry_modules
        .iter()
        .flatten()
        .any(|module| !manifest.addons.contains_key(module))
    {
        return Err(ApiError::Validation(
            "application release does not contain every registry Odoo module",
        ));
    }
    let canonical =
        serde_jcs::to_vec(&manifest).map_err(|error| ApiError::Internal(error.into()))?;
    let manifest_digest = format!("sha256:{:x}", sha2::Sha256::digest(&canonical));
    let semantic =
        serde_json::to_value(&manifest).map_err(|error| ApiError::Internal(error.into()))?;
    let request_digest = crate::command::request_digest(&semantic).map_err(command_error)?;
    let published_at = OffsetDateTime::parse(&manifest.built_at, &Rfc3339)
        .map_err(|_| ApiError::Validation("built_at must be an RFC 3339 timestamp"))?;
    let change_class = match manifest.change_class {
        crate::release::ChangeClass::A => "A",
        crate::release::ChangeClass::B => "B",
        crate::release::ChangeClass::C => "C",
    };
    let compatibility = json!({"upgradeable_from":&manifest.upgradeable_from,"database_runtime_compatibility":&manifest.database_runtime_compatibility});
    let postconditions = serde_json::to_value(&manifest.required_postconditions)
        .map_err(|error| ApiError::Internal(error.into()))?;
    let addons =
        serde_json::to_value(&manifest.addons).map_err(|error| ApiError::Internal(error.into()))?;
    let mut tx = state.store.begin().await?;
    let inserted = sqlx::query(
        "insert into control.application_releases(
        id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,
        odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,
        compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,
        manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,
        publication_idempotency_key,publication_request_digest
      ) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
      on conflict do nothing",
    )
    .bind(&manifest.release_id)
    .bind(&manifest.source_commit)
    .bind(&manifest.odoo_runtime.version)
    .bind(&manifest.odoo_runtime.subject_digest)
    .bind(&manifest.extension_bundle.subject_digest)
    .bind(
        serde_json::to_value(&manifest.odoo_runtime)
            .map_err(|error| ApiError::Internal(error.into()))?,
    )
    .bind(
        serde_json::to_value(&manifest.extension_bundle)
            .map_err(|error| ApiError::Internal(error.into()))?,
    )
    .bind(
        serde_json::to_value(&manifest.pair_qualifications)
            .map_err(|error| ApiError::Internal(error.into()))?,
    )
    .bind(&manifest_digest)
    .bind(addons)
    .bind(compatibility)
    .bind(&manifest.bridge_contract)
    .bind(
        i64::try_from(manifest.schema_epoch)
            .map_err(|_| ApiError::Validation("schema_epoch is too large"))?,
    )
    .bind(change_class)
    .bind(postconditions)
    .bind(&semantic)
    .bind(&manifest.admission_signature.reference)
    .bind(&manifest.extension_bundle.platforms[0].signature.reference)
    .bind(&manifest.odoo_runtime.platforms[0].evidence.sbom.reference)
    .bind(published_at)
    .bind(&key)
    .bind(request_digest.as_slice())
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    let stored=sqlx::query_as::<_,(String,Vec<u8>,i64,String)>("select id,publication_request_digest,version,status from control.application_releases where id=$1 or publication_idempotency_key=$2 for update")
        .bind(&manifest.release_id).bind(&key).fetch_all(&mut *tx).await?;
    if stored.len() != 1
        || stored[0].0 != manifest.release_id
        || stored[0].1.as_slice() != request_digest
    {
        return Err(ApiError::Conflict(
            "release identity or idempotency key was already used for another manifest",
        ));
    }
    let correlation = Uuid::new_v4();
    if inserted {
        audit(
            &mut tx,
            None,
            None,
            "release.publish",
            "application_release",
            manifest.release_id.clone(),
            correlation,
        )
        .await?;
    }
    tx.commit().await?;
    let response = json!({"id":manifest.release_id,"manifest_digest":manifest_digest,"status":stored[0].3,"version":stored[0].2,"replayed":!inserted});
    Ok((
        if inserted {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        etag(&format!("release-{}", manifest.release_id), stored[0].2)?,
        Json(response),
    ))
}

pub(super) async fn platform_release(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<String>,
) -> ApiResult<(HeaderMap, Json<ApplicationReleaseDetailResponse>)> {
    let authority = application_authority(&state, &scope).await?;
    let response =
        control_api::platform::release(&state.store.platform_overview(), &authority, &id)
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
    control_api::platform::release_tenants(&state.store.platform_overview(), &authority, &id)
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
    let who = scope.principal();
    let key = idempotency(&headers)?.to_owned();
    let resource = format!("release-{id}");
    let expected = expected_version(&headers, &resource)?;
    let semantic = json!({"release_id":id,"phase":"preflight"});
    let correlation = Uuid::new_v4();
    let mut tx = state.store.begin().await?;
    revalidate_platform_scope(&mut tx, &scope).await?;
    let command_id = match tx
        .admit_command(NewCommand {
            actor_user_id: who.user_id,
            scope: &format!("platform:release:{id}"),
            command_kind: "release.preflight",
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
                Json(
                    json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true}),
                ),
            ));
        }
    };
    let release = sqlx::query_as::<_, (String, i64)>(
        "select status,version from control.application_releases where id=$1 for update",
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;
    if release.1 != expected {
        return Err(ApiError::PreconditionFailed("If-Match is stale"));
    }
    if release.0 != "candidate" {
        return Err(ApiError::Conflict(
            "only a candidate release can be preflighted",
        ));
    }
    let operation_id = Store::enqueue(
        &mut tx,
        NewOperation {
            kind: OperationKind::OdooReleaseAdopt,
            workshop_id: None,
            target_user_id: None,
            desired_epoch: None,
            payload: &semantic,
            requested_by: Some(who.user_id),
            correlation_id: correlation,
            idempotency_key: &format!("command:{command_id}"),
        },
    )
    .await?;
    let changed=sqlx::query("update control.application_releases set status='preflighting',version=version+1 where id=$1 and version=$2 and status='candidate'")
        .bind(&id).bind(expected).execute(&mut *tx).await?.rows_affected();
    if changed != 1 {
        return Err(ApiError::PreconditionFailed("If-Match is stale"));
    }
    let version = expected + 1;
    audit_command(
        &mut tx,
        (Some(who.user_id), None),
        "release.preflight",
        "application_release",
        id.clone(),
        correlation,
        command_id,
    )
    .await?;
    let response = json!({"operation_id":operation_id,"status":"preflighting","version":version});
    tx.complete_command(
        command_id,
        CommandResult {
            operation_id: Some(operation_id),
            response_status: StatusCode::ACCEPTED.as_u16(),
            response_body: Some(&response),
            result_ref: Some(&id),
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

#[derive(Deserialize, ToSchema)]
pub(crate) struct AdoptReleaseBody {
    confirmation: String,
}

pub(super) async fn platform_release_adopt(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(scope): Extension<PlatformScope>,
    Path(id): Path<String>,
    Json(body): Json<AdoptReleaseBody>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    let who = scope.principal();
    require_step_up(who)?;
    if body.confirmation != id {
        return Err(ApiError::Validation(
            "confirmation must exactly match the release id",
        ));
    }
    let key = idempotency(&headers)?.to_owned();
    let resource = format!("release-{id}");
    let expected = expected_version(&headers, &resource)?;
    let semantic = json!({"release_id":id,"phase":"adopt","confirmation":body.confirmation});
    let correlation = Uuid::new_v4();
    let operation_id = Uuid::new_v4();
    let fleet_run_id = Uuid::new_v4();
    let mut tx = state.store.begin().await?;
    revalidate_platform_scope(&mut tx, &scope).await?;
    let command_id = match tx
        .admit_command(NewCommand {
            actor_user_id: who.user_id,
            scope: &format!("platform:release:{id}"),
            command_kind: "release.adopt",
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
            tx.commit().await?;
            return Ok((
                StatusCode::from_u16(response_status).unwrap_or(StatusCode::ACCEPTED),
                etag(&resource, expected)?,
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
                Json(
                    json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true}),
                ),
            ));
        }
    };
    let release=sqlx::query_as::<_,(String,i64,i64,i32)>("select status,version,schema_epoch,(manifest->>'capability_registry_version')::integer from control.application_releases where id=$1 for update")
        .bind(&id).fetch_optional(&mut *tx).await?.ok_or(ApiError::NotFound)?;
    if release.1 != expected {
        return Err(ApiError::PreconditionFailed("If-Match is stale"));
    }
    if release.0 != "prepared" {
        return Err(ApiError::Conflict(
            "release preflight must be prepared before adoption",
        ));
    }
    let tenants=sqlx::query_as::<_,(Uuid,Uuid,String,bool)>("select w.id,d.id,d.database_ref,exists(select 1 from control.workshop_modules m where m.workshop_id=w.id and m.module_key='documents' and m.state='enabled') from control.workshops w join control.odoo_databases d on d.workshop_id=w.id where w.status<>'deleted' and d.kind='primary' and d.deleted_at is null order by w.created_at,w.id limit $1 for share of w,d")
        .bind(i64::try_from(crate::release::MAX_FLEET_TENANTS + 1).map_err(|error|ApiError::Internal(error.into()))?)
        .fetch_all(&mut *tx).await?;
    if tenants.len() > crate::release::MAX_FLEET_TENANTS {
        return Err(ApiError::Conflict(
            "fleet release exceeds the bounded tenant snapshot; chunked adoption is required",
        ));
    }
    if tenants.is_empty() {
        let activation = crate::persistence::activate_initial_release(&mut tx, &id)
            .await
            .map_err(|error| match error {
                crate::persistence::InitialReleaseActivationError::Conflict(message) => {
                    ApiError::Conflict(message)
                }
                crate::persistence::InitialReleaseActivationError::Database(error) => {
                    ApiError::from(error)
                }
            })?;
        audit_command(
            &mut tx,
            (Some(who.user_id), None),
            "release.activate_initial",
            "application_release",
            id.clone(),
            correlation,
            command_id,
        )
        .await?;
        let response = json!({
            "release_id":id,
            "runtime_key":"shared-odoo",
            "slot":activation.slot,
            "tenant_count":0,
            "status":"active",
            "version":activation.version,
        });
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: None,
                response_status: StatusCode::OK.as_u16(),
                response_body: Some(&response),
                result_ref: Some(&id),
            },
        )
        .await
        .map_err(command_error)?;
        tx.commit().await?;
        return Ok((
            StatusCode::OK,
            etag(&resource, activation.version)?,
            Json(response),
        ));
    }
    for tenant in &tenants {
        lock_lifecycle(&mut tx, tenant.0).await?;
        ensure_lifecycle_idle(&mut tx, tenant.0).await?;
        let module_change=sqlx::query_scalar::<_,bool>("select exists(select 1 from control.workshop_modules where workshop_id=$1 and state='requested')")
            .bind(tenant.0).fetch_one(&mut *tx).await?;
        if module_change {
            return Err(ApiError::Conflict(
                "a capability activation is already running for a fleet tenant",
            ));
        }
    }
    let trace_context = crate::telemetry::current_trace_context();
    sqlx::query("insert into control.operations(id,kind,queue,payload,requested_by,correlation_id,idempotency_key,trace_parent,trace_state) values($1,'odoo.release.adopt','release-adoption',$2,$3,$4,$5,$6,$7)")
        .bind(operation_id).bind(&semantic).bind(who.user_id).bind(correlation).bind(format!("command:{command_id}")).bind(trace_context.trace_parent).bind(trace_context.trace_state).execute(&mut *tx).await?;
    let generation = sqlx::query_scalar::<_, i64>(
        "select coalesce(max(fleet_generation),0)+1 from control.release_fleet_runs",
    )
    .fetch_one(&mut *tx)
    .await?;
    let mut snapshot_tenants = tenants.iter().collect::<Vec<_>>();
    snapshot_tenants.sort_by_key(|tenant| (tenant.0, tenant.1));
    let snapshot = snapshot_tenants
        .into_iter()
        .map(|tenant|json!({"workshop_id":tenant.0,"database_id":tenant.1,"database_ref":tenant.2,"paperless_enabled":tenant.3}))
        .collect::<Vec<_>>();
    let snapshot = Value::Array(snapshot);
    sqlx::query("insert into control.release_fleet_runs(id,release_id,operation_id,fleet_generation,state,tenant_snapshot,canary_workshop_id) values($1,$2,$3,$4,'preparing',$5,$6)")
        .bind(fleet_run_id).bind(&id).bind(operation_id).bind(generation).bind(&snapshot).bind(tenants[0].0).execute(&mut *tx).await?;
    for tenant in &tenants {
        let adoption_id = Uuid::new_v4();
        let recovery_id = Uuid::new_v4();
        let inserted_recovery = sqlx::query_as::<_, (Uuid, Option<String>)>(
            "select recovery_id,source_release_id
               from control.insert_platform_release_recovery_point($1,$2,$3,$4,$5,$6)",
        )
        .bind(recovery_id)
        .bind(fleet_run_id)
        .bind(tenant.0)
        .bind(tenant.1)
        .bind(operation_id)
        .bind(&id)
        .fetch_one(&mut *tx)
        .await?;
        if inserted_recovery.0 != recovery_id {
            return Err(ApiError::Internal(anyhow::anyhow!(
                "platform release recovery capability returned an invalid identity"
            )));
        }
        sqlx::query("insert into control.tenant_release_adoptions(id,workshop_id,database_id,release_id,source_release_id,registry_version,state,operation_id,backup_recovery_id,target_schema_epoch) values($1,$2,$3,$4,$5,$6,'pending',$7,$8,$9)")
            .bind(adoption_id).bind(tenant.0).bind(tenant.1).bind(&id).bind(inserted_recovery.1).bind(release.3).bind(operation_id).bind(recovery_id).bind(release.2).execute(&mut *tx).await?;
    }
    audit_command(
        &mut tx,
        (Some(who.user_id), None),
        "release.adopt",
        "application_release",
        id.clone(),
        correlation,
        command_id,
    )
    .await?;
    let response = json!({"operation_id":operation_id,"fleet_run_id":fleet_run_id,"tenant_count":tenants.len(),"status":"prepared","version":expected});
    tx.complete_command(
        command_id,
        CommandResult {
            operation_id: Some(operation_id),
            response_status: StatusCode::ACCEPTED.as_u16(),
            response_body: Some(&response),
            result_ref: Some(&id),
        },
    )
    .await
    .map_err(command_error)?;
    tx.commit().await?;
    Ok((
        StatusCode::ACCEPTED,
        etag(&resource, expected)?,
        Json(response),
    ))
}

pub(super) async fn platform_release_retry_failed(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(_scope): Extension<PlatformScope>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let _ = idempotency(&headers)?;
    let resource = format!("release-{id}");
    let _ = expected_version(&headers, &resource)?;
    let failed=sqlx::query_scalar::<_,i64>("select count(*) from control.tenant_release_adoptions where release_id=$1 and state='failed'").bind(&id).fetch_one(state.store.pool()).await?;
    if failed == 0 {
        return Err(ApiError::Conflict("release has no failed tenant adoptions"));
    }
    Err(ApiError::Conflict(
        "failed tenants must be restored or explicitly forward-repaired before retry",
    ))
}

pub(super) async fn platform_email_deliveries(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<PlatformScope>,
) -> ApiResult<Json<Vec<EmailDeliveryResponse>>> {
    let authority = application_authority(&state, &scope).await?;
    control_api::platform::email_deliveries(&state.store.platform_overview(), &authority)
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
    control_api::platform::audit_events(&state.store.platform_overview(), &authority, query)
        .await
        .map(Json)
        .map_err(platform_error)
}
