//! Workshop database-recovery application workflows.

use axum::http::StatusCode;
use control_domain::{WorkshopPermission, WorkshopRole};
use control_persistence::W3cTraceContext;
use control_persistence::api_recovery::{
    DatabaseProjection, DuplicateDatabaseCommand, RecoveryAuthority, RecoveryPersistence,
    RecoveryPersistenceError,
};
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::contracts::{
    DatabaseResponse, DuplicateDatabaseResponse, PrimaryDatabaseResponse, RecoveryPointResponse,
};
use crate::timestamp::{TimestampError, format_api_timestamp};

/// Authorization evidence inserted by workshop route middleware.
#[derive(Clone, Copy)]
pub struct RecoveryScope {
    /// Authorized workshop.
    pub workshop_id: Uuid,
    /// Authenticated principal.
    pub principal_id: Uuid,
    /// Role observed by middleware.
    pub role: WorkshopRole,
    /// Role epoch observed by middleware.
    pub authority_epoch: i32,
    /// Permission required by the selected route.
    pub permission: WorkshopPermission,
}

/// Request body for scheduling a non-routable database duplicate.
#[derive(Deserialize, ToSchema)]
pub struct DuplicateBody {
    /// Human-readable duplicate label.
    pub label: String,
    /// Exact current workshop slug.
    pub confirmation: String,
}

/// Validated duplication input whose fields cannot be substituted by callers.
pub struct ValidatedDuplicate {
    scope: RecoveryScope,
    label: String,
    confirmation: String,
}

/// Exact HTTP mutation result, including durable replay responses.
pub struct RecoveryReply {
    /// Exact response status.
    pub status: StatusCode,
    /// Exact persisted response body.
    pub body: Value,
}

/// Bounded application failure for recovery routes.
#[derive(Debug, Error)]
pub enum RecoveryError {
    /// Route authority does not authorize database management.
    #[error("recovery route is forbidden")]
    Forbidden,
    /// Current workshop or membership does not exist.
    #[error("recovery resource was not found")]
    NotFound,
    /// Recent strong authentication is required.
    #[error("recovery request requires step-up authentication")]
    Precondition(&'static str),
    /// Request validation failed.
    #[error("recovery request validation failed")]
    Validation(&'static str),
    /// Current lifecycle state conflicts with duplication.
    #[error("recovery operation conflicts with durable state")]
    Conflict(&'static str),
    /// Stored authority data violates the closed contract.
    #[error("stored recovery authority is invalid")]
    ContractDrift,
    /// Command admission or completion failed.
    #[error(transparent)]
    Command(#[from] control_persistence::api_commands::CommandError),
    /// Durable persistence failed.
    #[error(transparent)]
    Persistence(#[from] control_persistence::PersistenceError),
    /// A persisted timestamp is outside the supported wire representation.
    #[error(transparent)]
    Timestamp(#[from] TimestampError),
}

/// Loads and renders the database overview for an authorized workshop route.
pub async fn database_overview(
    persistence: &RecoveryPersistence,
    scope: RecoveryScope,
) -> Result<DatabaseResponse, RecoveryError> {
    if scope.permission != WorkshopPermission::ViewWorkshop
        || !scope.role.allows(WorkshopPermission::ViewWorkshop)
    {
        return Err(RecoveryError::Forbidden);
    }
    let projection = persistence
        .database_projection(persistence_authority(scope))
        .await
        .map_err(map_persistence_error)?;
    Ok(render_database(projection)?)
}

fn render_database(projection: DatabaseProjection) -> Result<DatabaseResponse, TimestampError> {
    let can_manage = projection.current_role.can_manage_database();
    Ok(DatabaseResponse {
        can_manage,
        primary: projection
            .primary
            .map(|row| {
                Ok(PrimaryDatabaseResponse {
                    id: row.id,
                    public_hostname: row.public_hostname,
                    state: row.state,
                    created_at: format_api_timestamp(row.created_at)?,
                    last_restored_at: row.last_restored_at.map(format_api_timestamp).transpose()?,
                })
            })
            .transpose()?,
        duplicates: projection
            .duplicates
            .into_iter()
            .map(|row| {
                Ok(DuplicateDatabaseResponse {
                    id: row.id,
                    label: row.label,
                    state: row.state,
                    routable: false,
                    created_at: format_api_timestamp(row.created_at)?,
                })
            })
            .collect::<Result<_, TimestampError>>()?,
        recovery_points: projection
            .recovery_points
            .into_iter()
            .map(|row| {
                let downloadable = backup_is_downloadable(&row);
                Ok(RecoveryPointResponse {
                    id: row.id,
                    kind: row.kind,
                    label: row.label,
                    state: row.state,
                    size_bytes: row.size_bytes,
                    created_at: format_api_timestamp(row.created_at)?,
                    ready_at: row.ready_at.map(format_api_timestamp).transpose()?,
                    operation_id: row.operation_id,
                    operation_state: row.operation_state,
                    component_scope: row.component_scope,
                    format_version: row.format_version,
                    storage_location: row.storage_location,
                    verified_at: row.verified_at.map(format_api_timestamp).transpose()?,
                    expires_at: row.expires_at.map(format_api_timestamp).transpose()?,
                    progress_percent: row.progress_percent,
                    progress_phase: row.progress_phase,
                    progress_message: row.progress_message,
                    progress_updated_at: row
                        .progress_updated_at
                        .map(format_api_timestamp)
                        .transpose()?,
                    archive_size_bytes: row.archive_size_bytes,
                    downloadable,
                })
            })
            .collect::<Result<_, TimestampError>>()?,
    })
}

fn backup_is_downloadable(
    row: &control_persistence::api_recovery::RecoveryPointProjection,
) -> bool {
    row.kind == "backup"
        && row.state == "ready"
        && row.verification_state == "verified"
        && row.archive_object_key_present
}

fn persistence_authority(scope: RecoveryScope) -> RecoveryAuthority {
    RecoveryAuthority {
        workshop_id: scope.workshop_id,
        principal_id: scope.principal_id,
        role: scope.role,
        authority_epoch: scope.authority_epoch,
    }
}

fn map_persistence_error(error: RecoveryPersistenceError) -> RecoveryError {
    match error {
        RecoveryPersistenceError::NotFound => RecoveryError::NotFound,
        RecoveryPersistenceError::Forbidden => RecoveryError::Forbidden,
        RecoveryPersistenceError::ContractDrift => RecoveryError::ContractDrift,
        RecoveryPersistenceError::Conflict(message) => RecoveryError::Conflict(message),
        RecoveryPersistenceError::Validation(message) => RecoveryError::Validation(message),
        RecoveryPersistenceError::Command(error) => RecoveryError::Command(error),
        RecoveryPersistenceError::Persistence(error) => RecoveryError::Persistence(error),
    }
}

/// Validates authorization, step-up, exact confirmation, and label semantics
/// before idempotency headers are inspected.
pub async fn validate_duplicate(
    persistence: &RecoveryPersistence,
    scope: RecoveryScope,
    recent_strong_authentication: bool,
    body: DuplicateBody,
) -> Result<ValidatedDuplicate, RecoveryError> {
    if scope.permission != WorkshopPermission::ManageDatabase
        || !scope.role.allows(WorkshopPermission::ManageDatabase)
    {
        return Err(RecoveryError::Forbidden);
    }
    if !recent_strong_authentication {
        return Err(RecoveryError::Precondition(
            "recent multi-factor or phishing-resistant authentication is required",
        ));
    }
    if !persistence
        .confirmation_matches(scope.workshop_id, &body.confirmation)
        .await?
    {
        return Err(RecoveryError::Validation(
            "confirmation must exactly match the workshop slug",
        ));
    }
    let label = body.label.trim();
    if label.is_empty() || label.len() > 120 {
        return Err(RecoveryError::Validation(
            "label must contain 1 to 120 characters",
        ));
    }
    Ok(ValidatedDuplicate {
        scope,
        label: label.to_owned(),
        confirmation: body.confirmation,
    })
}

/// Schedules or replays one validated non-routable database duplicate.
pub async fn duplicate_database(
    persistence: &RecoveryPersistence,
    duplicate: ValidatedDuplicate,
    idempotency_key: &str,
    duplicate_id: Uuid,
    correlation_id: Uuid,
    trace_context: W3cTraceContext,
) -> Result<RecoveryReply, RecoveryError> {
    let outcome = persistence
        .duplicate_database(DuplicateDatabaseCommand {
            authority: persistence_authority(duplicate.scope),
            label: &duplicate.label,
            confirmation: &duplicate.confirmation,
            idempotency_key,
            duplicate_id,
            correlation_id,
            trace_context,
        })
        .await
        .map_err(map_persistence_error)?;
    let status = StatusCode::from_u16(outcome.status).map_err(|_| RecoveryError::ContractDrift)?;
    Ok(RecoveryReply {
        status,
        body: outcome.body,
    })
}
