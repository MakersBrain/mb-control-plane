use super::*;
use axum::Extension;

use crate::auth::WorkshopScope;

use control_api::recovery::{DuplicateBody, RecoveryPointBody, RestoreBody};

fn recovery_persistence(
    state: &AppState,
) -> control_persistence::api_recovery::RecoveryPersistence {
    control_persistence::api_recovery::RecoveryPersistence::new(
        state.store.clone(),
        state.tenant_store.clone(),
    )
}

fn recovery_scope(scope: &WorkshopScope) -> control_api::recovery::RecoveryScope {
    control_api::recovery::RecoveryScope {
        workshop_id: scope.workshop_id,
        principal_id: scope.principal_id,
        role: scope.role,
        authority_epoch: scope.authority_epoch,
        permission: scope.permission,
    }
}

fn recovery_error(error: control_api::recovery::RecoveryError) -> ApiError {
    use control_api::recovery::RecoveryError;
    match error {
        RecoveryError::Forbidden => ApiError::Forbidden,
        RecoveryError::NotFound => ApiError::NotFound,
        RecoveryError::Precondition(message) => ApiError::Precondition(message),
        RecoveryError::Validation(message) => ApiError::Validation(message),
        RecoveryError::Conflict(message) => ApiError::Conflict(message),
        RecoveryError::Command(error) => command_error(error),
        RecoveryError::Persistence(error) => error.into(),
        RecoveryError::Timestamp(error) => ApiError::Internal(error.into()),
        RecoveryError::DriverConfiguration => ApiError::Internal(anyhow::anyhow!(
            "backup download driver configuration is invalid"
        )),
        RecoveryError::DriverTransport(error) => ApiError::Internal(error.into()),
        RecoveryError::DriverResponseTooLarge => ApiError::Internal(anyhow::anyhow!(
            "backup download driver response is too large"
        )),
        RecoveryError::DriverDecode(error) => ApiError::Internal(error.into()),
        RecoveryError::DriverRefused => {
            ApiError::Internal(anyhow::anyhow!("deployment driver refused backup download"))
        }
        RecoveryError::ContractDrift => {
            ApiError::Internal(anyhow::anyhow!("recovery persistence contract drift"))
        }
    }
}

pub(super) async fn database(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
) -> ApiResult<Json<DatabaseResponse>> {
    control_api::recovery::database_overview(&recovery_persistence(&state), recovery_scope(&scope))
        .await
        .map(Json)
        .map_err(recovery_error)
}

pub(super) async fn download_backup(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
    Path((_, recovery)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Value>> {
    let driver = control_api::recovery::BackupDownloadDriver::try_new(
        state.deployment_driver_client.clone(),
        &state.deployment_driver_url,
        &state.deployment_driver_authorization,
    )
    .map_err(recovery_error)?;
    control_api::recovery::download_backup(
        &recovery_persistence(&state),
        &driver,
        recovery_scope(&scope),
        recovery,
        crate::telemetry::current_trace_context(),
    )
    .await
    .map(Json)
    .map_err(recovery_error)
}

pub(super) async fn create_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Json(body): Json<RecoveryPointBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let client_key = idempotency(&headers)?;
    let outcome = control_api::recovery::create_snapshot(
        &recovery_persistence(&state),
        recovery_scope(&scope),
        body,
        client_key,
        Uuid::new_v4(),
        Uuid::new_v4(),
        crate::telemetry::current_trace_context(),
    )
    .await
    .map_err(recovery_error)?;
    Ok((outcome.status, Json(outcome.body)))
}

pub(super) async fn create_backup(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Json(body): Json<RecoveryPointBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let client_key = idempotency(&headers)?;
    let outcome = control_api::recovery::create_backup(
        &recovery_persistence(&state),
        recovery_scope(&scope),
        body,
        client_key,
        Uuid::new_v4(),
        Uuid::new_v4(),
        crate::telemetry::current_trace_context(),
    )
    .await
    .map_err(recovery_error)?;
    Ok((outcome.status, Json(outcome.body)))
}

pub(super) async fn restore_database(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
    Json(body): Json<RestoreBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let restore = control_api::recovery::validate_restore(
        &recovery_persistence(&state),
        recovery_scope(&scope),
        principal.recent_strong_authentication,
        body,
    )
    .await
    .map_err(recovery_error)?;
    let client_key = idempotency(&headers)?;
    let outcome = control_api::recovery::restore_database(
        &recovery_persistence(&state),
        restore,
        client_key,
        Uuid::new_v4(),
        Uuid::new_v4(),
        crate::telemetry::current_trace_context(),
    )
    .await
    .map_err(recovery_error)?;
    Ok((outcome.status, Json(outcome.body)))
}

pub(super) async fn duplicate_database(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
    Json(body): Json<DuplicateBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let duplicate = control_api::recovery::validate_duplicate(
        &recovery_persistence(&state),
        recovery_scope(&scope),
        principal.recent_strong_authentication,
        body,
    )
    .await
    .map_err(recovery_error)?;
    let client_key = idempotency(&headers)?;
    let outcome = control_api::recovery::duplicate_database(
        &recovery_persistence(&state),
        duplicate,
        client_key,
        Uuid::new_v4(),
        Uuid::new_v4(),
        crate::telemetry::current_trace_context(),
    )
    .await
    .map_err(recovery_error)?;
    Ok((outcome.status, Json(outcome.body)))
}

pub(super) async fn lock_lifecycle(
    tx: &mut sqlx::postgres::PgConnection,
    workshop: Uuid,
) -> ApiResult<()> {
    sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(workshop.to_string())
        .execute(&mut *tx)
        .await?;
    Ok(())
}

pub(super) async fn ensure_lifecycle_idle(
    tx: &mut sqlx::postgres::PgConnection,
    workshop: Uuid,
) -> ApiResult<()> {
    let active = sqlx::query_scalar::<_, bool>("select
        exists(select 1 from control.operations where workshop_id=$1 and kind='tenant.lifecycle' and state in ('pending','in_flight','awaiting_reconciliation'))
        or exists(select 1 from control.tenant_release_adoptions where workshop_id=$1 and state in ('pending','isolating','backing_up','upgrading','verifying','prepared','failed','restoring'))")
        .bind(workshop).fetch_one(&mut *tx).await?;
    if active {
        return Err(ApiError::Conflict(
            "another database operation is already running",
        ));
    }
    Ok(())
}
