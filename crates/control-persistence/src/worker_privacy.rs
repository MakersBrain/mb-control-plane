//! Durable, lease-fenced persistence capabilities for privacy workers.

use serde_json::{Value, json};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{LeasedOperation, PersistenceError, Store, TenantStore};

const EXPORT_PLACEHOLDER_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const MAX_PROCESSOR_RECEIPT_BYTES: usize = 134_217_728;
const MAX_RESTRICTION_WORKSHOPS: usize = 50;

/// Failure from a privacy persistence workflow.
#[derive(Debug, Error)]
pub enum PrivacyPersistenceError {
    /// The exact operation attempt no longer owns a live lease.
    #[error("privacy operation lease was lost")]
    LeaseLost,
    /// Immutable durable state conflicts with the requested transition.
    #[error("privacy durable state conflicts with the request")]
    Conflict,
    /// The bound request or subject does not exist.
    #[error("privacy request was not found")]
    NotFound,
    /// Stored data is outside the closed privacy protocol.
    #[error("privacy durable state violates its contract")]
    ContractDrift,
    /// PostgreSQL could not complete the workflow.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

fn database(error: sqlx::Error) -> PrivacyPersistenceError {
    PersistenceError::from(error).into()
}

fn ambiguous(error: sqlx::Error) -> PrivacyPersistenceError {
    PersistenceError::ambiguous_commit(error).into()
}

async fn lock_operation(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    operation: &LeasedOperation,
) -> Result<(), PrivacyPersistenceError> {
    sqlx::query_scalar::<_, Uuid>(
        "select id from control.operations
          where id=$1 and state='in_flight' and leased_by=$2 and attempt=$3
            and lease_expires_at>now() for update",
    )
    .bind(operation.id)
    .bind(&operation.leased_by)
    .bind(operation.attempt)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(database)?
    .ok_or(PrivacyPersistenceError::LeaseLost)?;
    Ok(())
}

/// Verifies that the exact operation attempt still owns a live lease.
pub async fn verify_operation_lease(
    store: &Store,
    operation: &LeasedOperation,
) -> Result<(), PrivacyPersistenceError> {
    let mut transaction = store.begin().await?;
    lock_operation(&mut transaction, operation).await?;
    transaction.commit().await.map_err(database)
}

/// Opaque cleanup lease returned by the database coordinator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportCleanupLease {
    owner: String,
    token: Uuid,
    fence: i64,
}

/// One terminal filesystem artifact eligible for deletion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportArtifact {
    /// Stable export identifier.
    pub id: Uuid,
    /// Exact bounded filesystem reference.
    pub storage_ref: String,
}

/// Claims the singleton export cleanup lease.
pub async fn claim_export_cleanup(
    store: &Store,
    owner: &str,
) -> Result<Option<ExportCleanupLease>, PrivacyPersistenceError> {
    let lease =
        sqlx::query_as::<_, (Uuid, i64)>("select * from control.claim_privacy_export_cleanup($1)")
            .bind(owner)
            .fetch_optional(store.pool())
            .await
            .map_err(database)?;
    Ok(lease.map(|(token, fence)| ExportCleanupLease {
        owner: owner.to_owned(),
        token,
        fence,
    }))
}

/// Renews the exact cleanup lease.
pub async fn renew_export_cleanup(
    store: &Store,
    lease: &ExportCleanupLease,
) -> Result<(), PrivacyPersistenceError> {
    let renewed = sqlx::query_scalar::<_, bool>(
        "select control.renew_privacy_export_cleanup($1,$2,$3) is true",
    )
    .bind(&lease.owner)
    .bind(lease.token)
    .bind(lease.fence)
    .fetch_one(store.pool())
    .await
    .map_err(database)?;
    if renewed {
        Ok(())
    } else {
        Err(PrivacyPersistenceError::LeaseLost)
    }
}

/// Expires database-backed export payloads and returns the affected count.
pub async fn purge_expired_exports(store: &Store) -> Result<u64, PrivacyPersistenceError> {
    let changed =
        sqlx::query_scalar::<_, i64>("select control.purge_expired_data_subject_exports()")
            .fetch_one(store.pool())
            .await
            .map_err(database)?;
    u64::try_from(changed).map_err(|_| PrivacyPersistenceError::ContractDrift)
}

/// Lists a bounded page of terminal filesystem artifacts.
pub async fn terminal_export_artifacts(
    store: &Store,
    limit: i64,
) -> Result<Vec<ExportArtifact>, PrivacyPersistenceError> {
    if !(1..=100).contains(&limit) {
        return Err(PrivacyPersistenceError::ContractDrift);
    }
    sqlx::query_as::<_, (Uuid, String)>(
        "select id,storage_ref from control.data_subject_exports
          where state in ('consumed','expired','revoked')
            and storage_ref like 'file:%.aead' order by id limit $1",
    )
    .bind(limit)
    .fetch_all(store.pool())
    .await
    .map_err(database)
    .map(|rows| {
        rows.into_iter()
            .map(|(id, storage_ref)| ExportArtifact { id, storage_ref })
            .collect()
    })
}

/// Acknowledges deletion under the exact cleanup lease.
pub async fn mark_export_artifact_purged(
    store: &Store,
    lease: &ExportCleanupLease,
    artifact: &ExportArtifact,
) -> Result<(), PrivacyPersistenceError> {
    let changed = sqlx::query_scalar::<_, bool>(
        "select control.mark_privacy_export_artifact_purged($1,$2,$3,$4,$5) is true",
    )
    .bind(artifact.id)
    .bind(&artifact.storage_ref)
    .bind(&lease.owner)
    .bind(lease.token)
    .bind(lease.fence)
    .fetch_optional(store.pool())
    .await
    .map_err(database)?
    .unwrap_or(false);
    if changed {
        Ok(())
    } else {
        Err(PrivacyPersistenceError::LeaseLost)
    }
}

/// Releases the exact cleanup lease.
pub async fn release_export_cleanup(
    store: &Store,
    lease: &ExportCleanupLease,
) -> Result<bool, PrivacyPersistenceError> {
    sqlx::query_scalar::<_, bool>("select control.release_privacy_export_cleanup($1,$2,$3) is true")
        .bind(&lease.owner)
        .bind(lease.token)
        .bind(lease.fence)
        .fetch_optional(store.pool())
        .await
        .map(|value| value.unwrap_or(false))
        .map_err(database)
}

/// Closed retention phase committed by one database batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionPhase {
    /// Expired invitations.
    Invitations,
    /// Mail delivery records.
    MailDelivery,
    /// Durable operations.
    Operations,
    /// Terminal phase.
    Complete,
}

/// Closed result from a retention batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionOutcome {
    /// More work remains.
    More,
    /// The run completed.
    Complete,
    /// Governance blocked or rejected the run.
    Rejected,
}

/// Validated result from one committed retention batch.
pub struct RetentionBatch {
    /// Durable phase.
    pub phase: RetentionPhase,
    /// Batch outcome.
    pub outcome: RetentionOutcome,
    /// Rows considered.
    pub considered: i32,
    /// Rows changed.
    pub affected: i32,
    /// Rows retained by a legal hold.
    pub held: i32,
}

/// Runs one bounded, operation-lease-fenced retention batch.
pub async fn run_retention_batch(
    store: &Store,
    operation: &LeasedOperation,
    run_id: Uuid,
    limit: i32,
) -> Result<RetentionBatch, PrivacyPersistenceError> {
    if !(1..=200).contains(&limit) {
        return Err(PrivacyPersistenceError::ContractDrift);
    }
    let (outcome, phase, considered, affected, held) =
        sqlx::query_as::<_, (String, String, i32, i32, i32)>(
            "select outcome,phase,considered,affected,held
               from control.run_privacy_retention_batch($1,$2,$3,$4,$5)",
        )
        .bind(run_id)
        .bind(operation.id)
        .bind(operation.attempt)
        .bind(&operation.leased_by)
        .bind(limit)
        .fetch_one(store.pool())
        .await
        .map_err(database)?;
    let phase = match phase.as_str() {
        "invitations" => RetentionPhase::Invitations,
        "mail-delivery" => RetentionPhase::MailDelivery,
        "operations" => RetentionPhase::Operations,
        "complete" => RetentionPhase::Complete,
        _ => return Err(PrivacyPersistenceError::ContractDrift),
    };
    if !(0..=limit).contains(&considered)
        || affected < 0
        || held < 0
        || affected.saturating_add(held) > considered
    {
        return Err(PrivacyPersistenceError::ContractDrift);
    }
    let outcome = match (outcome.as_str(), phase) {
        (
            "more",
            RetentionPhase::Invitations | RetentionPhase::MailDelivery | RetentionPhase::Operations,
        ) => RetentionOutcome::More,
        ("complete", RetentionPhase::Complete) => RetentionOutcome::Complete,
        ("blocked" | "failed", RetentionPhase::Complete) => RetentionOutcome::Rejected,
        _ => return Err(PrivacyPersistenceError::ContractDrift),
    };
    Ok(RetentionBatch {
        phase,
        outcome,
        considered,
        affected,
        held,
    })
}

/// Closed data-subject request kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataSubjectRequestKind {
    /// Access request.
    Access,
    /// Portable export request.
    Portability,
    /// Erasure request.
    Erasure,
    /// Restriction request.
    Restriction,
    /// Rectification request.
    Rectification,
    /// Objection request.
    Objection,
}

/// Closed executable request status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataSubjectRequestStatus {
    /// Approved but not started.
    Approved,
    /// Execution is in progress.
    Executing,
    /// Already completed.
    Completed,
    /// Valid request state which is not executable by the worker.
    Rejected,
}

/// Exact request bound to a durable operation and target subject.
pub struct DataSubjectRequest {
    /// Request identifier.
    pub id: Uuid,
    /// Subject user.
    pub subject_user_id: Uuid,
    /// Request kind.
    pub kind: DataSubjectRequestKind,
    /// Current status.
    pub status: DataSubjectRequestStatus,
    /// Immutable request scope.
    pub scope: Value,
}

fn request_status(value: &str) -> Result<DataSubjectRequestStatus, PrivacyPersistenceError> {
    match value {
        "approved" => Ok(DataSubjectRequestStatus::Approved),
        "executing" => Ok(DataSubjectRequestStatus::Executing),
        "completed" => Ok(DataSubjectRequestStatus::Completed),
        "received" | "identity_verification" | "controller_review" | "refused" | "cancelled" => {
            Ok(DataSubjectRequestStatus::Rejected)
        }
        _ => Err(PrivacyPersistenceError::ContractDrift),
    }
}

/// Loads one exact DSR and validates its closed vocabulary.
pub async fn data_subject_request(
    store: &Store,
    operation: &LeasedOperation,
    request_id: Uuid,
    target_user_id: Uuid,
) -> Result<DataSubjectRequest, PrivacyPersistenceError> {
    let (kind, status, subject_user_id, scope) =
        sqlx::query_as::<_, (String, String, Uuid, Value)>(
            "select request_type,status,subject_user_id,scope
           from control.data_subject_requests
          where id=$1 and operation_id=$2 and subject_user_id=$3",
        )
        .bind(request_id)
        .bind(operation.id)
        .bind(target_user_id)
        .fetch_optional(store.pool())
        .await
        .map_err(database)?
        .ok_or(PrivacyPersistenceError::NotFound)?;
    let kind = match kind.as_str() {
        "access" => DataSubjectRequestKind::Access,
        "portability" => DataSubjectRequestKind::Portability,
        "erasure" => DataSubjectRequestKind::Erasure,
        "restriction" => DataSubjectRequestKind::Restriction,
        "rectification" => DataSubjectRequestKind::Rectification,
        "objection" => DataSubjectRequestKind::Objection,
        _ => return Err(PrivacyPersistenceError::ContractDrift),
    };
    let status = request_status(&status)?;
    Ok(DataSubjectRequest {
        id: request_id,
        subject_user_id,
        kind,
        status,
        scope,
    })
}

/// Transitions an approved request to executing under its exact operation lease.
pub async fn start_data_subject_request(
    store: &Store,
    operation: &LeasedOperation,
    request_id: Uuid,
) -> Result<(), PrivacyPersistenceError> {
    let mut transaction = store.begin().await?;
    lock_operation(&mut transaction, operation).await?;
    let changed = sqlx::query(
        "update control.data_subject_requests set status='executing',version=version+1
          where id=$1 and operation_id=$2 and status='approved'",
    )
    .bind(request_id)
    .bind(operation.id)
    .execute(&mut *transaction)
    .await
    .map_err(database)?
    .rows_affected();
    if changed != 1 {
        return Err(PrivacyPersistenceError::Conflict);
    }
    transaction.commit().await.map_err(ambiguous)
}

/// Atomically installs the request-scoped restriction holds and acknowledges its task.
pub async fn apply_restriction(
    store: &Store,
    operation: &LeasedOperation,
    request: &DataSubjectRequest,
) -> Result<(), PrivacyPersistenceError> {
    let hold_scopes = restriction_hold_scopes(&request.scope)?;
    let mut transaction = store.begin().await?;
    lock_operation(&mut transaction, operation).await?;
    for workshop_id in hold_scopes {
        sqlx::query(
            "insert into control.processing_holds(
               id,data_subject_request_id,subject_user_id,workshop_id)
             select $1,$2,$3,$4 where not exists(
               select 1 from control.processing_holds
                where subject_user_id=$3 and workshop_id is not distinct from $4 and active)",
        )
        .bind(Uuid::new_v4())
        .bind(request.id)
        .bind(request.subject_user_id)
        .bind(workshop_id)
        .execute(&mut *transaction)
        .await
        .map_err(database)?;
    }
    sqlx::query(
        "update control.data_subject_processor_tasks
            set state='acknowledged',acknowledgement_ref='control:processing-hold',version=version+1
          where data_subject_request_id=$1 and processor_key='control' and action='restrict'
            and state in ('pending','sent','failed')",
    )
    .bind(request.id)
    .execute(&mut *transaction)
    .await
    .map_err(database)?;
    transaction.commit().await.map_err(ambiguous)
}

/// User row included in a subject export.
pub struct ExportUser {
    /// Email address.
    pub email: String,
    /// Optional display name.
    pub display_name: Option<String>,
    /// Locale.
    pub locale: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Disable time.
    pub disabled_at: Option<OffsetDateTime>,
}

/// External identity included in a subject export.
pub struct ExportIdentity {
    /// Issuer.
    pub issuer: String,
    /// Provider subject.
    pub subject: String,
    /// Link time.
    pub linked_at: OffsetDateTime,
    /// Disable time.
    pub disabled_at: Option<OffsetDateTime>,
}

/// Historical rights request included in an export.
pub struct ExportRequestHistory {
    /// Request identifier.
    pub id: Uuid,
    /// Request kind.
    pub kind: String,
    /// Status.
    pub status: String,
    /// Request time.
    pub requested_at: OffsetDateTime,
    /// Completion time.
    pub completed_at: Option<OffsetDateTime>,
}

/// Processor task included in an export manifest.
pub struct ExportProcessorTask {
    /// Processor key.
    pub processor: String,
    /// Action.
    pub action: String,
    /// State.
    pub state: String,
    /// Evidence reference.
    pub evidence_ref: Option<String>,
}

/// Tenant membership included in a subject export.
pub struct ExportMembership {
    /// Workshop identifier.
    pub workshop_id: Uuid,
    /// Workshop name.
    pub workshop_name: String,
    /// Role.
    pub role: String,
    /// Membership state.
    pub status: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Revocation time.
    pub revoked_at: Option<OffsetDateTime>,
}

/// Fleet-wide export snapshot and exact workshop set.
pub struct PrivacyExportSnapshot {
    /// Subject user.
    pub user: ExportUser,
    /// First linked external identity.
    pub identity: Option<ExportIdentity>,
    /// Rights request history.
    pub request_history: Vec<ExportRequestHistory>,
    /// Processor task manifest.
    pub processor_tasks: Vec<ExportProcessorTask>,
    /// Exact workshop set.
    pub workshop_ids: Vec<Uuid>,
    /// Opaque proof that this workshop set was resolved under the exact fleet
    /// operation lease before tenant reads begin.
    pub membership_authority: ExportMembershipAuthority,
}

/// Opaque authority for the tenant membership portion of an export snapshot.
pub struct ExportMembershipAuthority {
    subject_user_id: Uuid,
    workshop_ids: Vec<Uuid>,
}

fn requested_workshops(
    scope: &Value,
    maximum: usize,
) -> Result<Vec<Uuid>, PrivacyPersistenceError> {
    let values = scope
        .get("workshop_ids")
        .and_then(Value::as_array)
        .ok_or(PrivacyPersistenceError::ContractDrift)?;
    if values.len() > maximum {
        return Err(PrivacyPersistenceError::Conflict);
    }
    let mut workshops = values
        .iter()
        .map(|value| {
            value
                .as_str()
                .and_then(|value| Uuid::parse_str(value).ok())
                .ok_or(PrivacyPersistenceError::ContractDrift)
        })
        .collect::<Result<Vec<_>, _>>()?;
    workshops.sort_unstable();
    if workshops.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(PrivacyPersistenceError::ContractDrift);
    }
    Ok(workshops)
}

fn restriction_hold_scopes(scope: &Value) -> Result<Vec<Option<Uuid>>, PrivacyPersistenceError> {
    let workshops = requested_workshops(scope, MAX_RESTRICTION_WORKSHOPS)?;
    if workshops.is_empty() {
        Ok(vec![None])
    } else {
        Ok(workshops.into_iter().map(Some).collect())
    }
}

async fn subject_workshops(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    operation: &LeasedOperation,
    request_id: Uuid,
    maximum: usize,
) -> Result<Vec<Uuid>, PrivacyPersistenceError> {
    let workshops = sqlx::query_scalar::<_, Uuid>(
        "select workshop_id from control.read_privacy_subject_workshops($1,$2,$3,$4,$5)",
    )
    .bind(request_id)
    .bind(operation.id)
    .bind(operation.attempt)
    .bind(&operation.leased_by)
    .bind(i32::try_from(maximum + 1).map_err(|_| PrivacyPersistenceError::ContractDrift)?)
    .fetch_all(&mut **transaction)
    .await
    .map_err(database)?;
    if workshops.len() > maximum {
        return Err(PrivacyPersistenceError::Conflict);
    }
    Ok(workshops)
}

/// Reads a consistent fleet export snapshot under the exact operation lease.
pub async fn export_snapshot(
    store: &Store,
    operation: &LeasedOperation,
    request: &DataSubjectRequest,
    maximum_workshops: usize,
) -> Result<PrivacyExportSnapshot, PrivacyPersistenceError> {
    let mut transaction = store.begin().await?;
    lock_operation(&mut transaction, operation).await?;
    let user = sqlx::query_as::<
        _,
        (
            String,
            Option<String>,
            String,
            OffsetDateTime,
            Option<OffsetDateTime>,
        ),
    >(
        "select email,display_name,locale,created_at,disabled_at from control.users where id=$1",
    )
    .bind(request.subject_user_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .ok_or(PrivacyPersistenceError::NotFound)?;
    let identity = sqlx::query_as::<_, (String, String, OffsetDateTime, Option<OffsetDateTime>)>(
        "select issuer,subject,linked_at,disabled_at from control.external_identities
          where user_id=$1 order by linked_at,id limit 1",
    )
    .bind(request.subject_user_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?;
    let history =
        sqlx::query_as::<_, (Uuid, String, String, OffsetDateTime, Option<OffsetDateTime>)>(
            "select id,request_type,status,requested_at,completed_at
           from control.data_subject_requests where subject_user_id=$1 order by requested_at,id",
        )
        .bind(request.subject_user_id)
        .fetch_all(&mut *transaction)
        .await
        .map_err(database)?;
    let tasks = sqlx::query_as::<_, (String, String, String, Option<String>)>(
        "select processor_key,action,state,acknowledgement_ref
           from control.data_subject_processor_tasks where data_subject_request_id=$1
          order by processor_key,action",
    )
    .bind(request.id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(database)?;
    let mut workshop_ids = requested_workshops(&request.scope, maximum_workshops)?;
    if workshop_ids.is_empty() {
        workshop_ids =
            subject_workshops(&mut transaction, operation, request.id, maximum_workshops).await?;
    }
    transaction.commit().await.map_err(database)?;
    Ok(PrivacyExportSnapshot {
        user: ExportUser {
            email: user.0,
            display_name: user.1,
            locale: user.2,
            created_at: user.3,
            disabled_at: user.4,
        },
        identity: identity.map(|row| ExportIdentity {
            issuer: row.0,
            subject: row.1,
            linked_at: row.2,
            disabled_at: row.3,
        }),
        request_history: history
            .into_iter()
            .map(|row| ExportRequestHistory {
                id: row.0,
                kind: row.1,
                status: row.2,
                requested_at: row.3,
                completed_at: row.4,
            })
            .collect(),
        processor_tasks: tasks
            .into_iter()
            .map(|row| ExportProcessorTask {
                processor: row.0,
                action: row.1,
                state: row.2,
                evidence_ref: row.3,
            })
            .collect(),
        membership_authority: ExportMembershipAuthority {
            subject_user_id: request.subject_user_id,
            workshop_ids: workshop_ids.clone(),
        },
        workshop_ids,
    })
}

/// Reads exact tenant membership rows for an export.
pub async fn export_memberships(
    tenant_store: &TenantStore,
    authority: &ExportMembershipAuthority,
) -> Result<Vec<ExportMembership>, PrivacyPersistenceError> {
    let mut memberships = Vec::with_capacity(authority.workshop_ids.len());
    for workshop_id in &authority.workshop_ids {
        let mut transaction = tenant_store.begin(*workshop_id).await?;
        let row = sqlx::query_as::<
            _,
            (
                Uuid,
                String,
                String,
                String,
                OffsetDateTime,
                Option<OffsetDateTime>,
            ),
        >(
            "select m.workshop_id,w.display_name,m.role,m.status,m.created_at,m.revoked_at
               from control.memberships m join control.workshops w on w.id=m.workshop_id
              where m.workshop_id=$1 and m.user_id=$2",
        )
        .bind(workshop_id)
        .bind(authority.subject_user_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(database)?
        .ok_or(PrivacyPersistenceError::NotFound)?;
        transaction
            .commit()
            .await
            .map_err(PrivacyPersistenceError::from)?;
        memberships.push(ExportMembership {
            workshop_id: row.0,
            workshop_name: row.1,
            role: row.2,
            status: row.3,
            created_at: row.4,
            revoked_at: row.5,
        });
    }
    Ok(memberships)
}

/// Stable durable export reservation created before filesystem publication.
pub enum ExportReservation {
    /// Export bytes still need to be produced for this stable identity.
    Preparing {
        /// Stable export identifier.
        export_id: Uuid,
        /// Exact storage reference.
        storage_ref: String,
    },
    /// The export is already ready or consumed.
    Published,
}

/// Reserves a stable export identity before any filesystem effect.
pub async fn reserve_export(
    store: &Store,
    operation: &LeasedOperation,
    request_id: Uuid,
    encryption_key_ref: &str,
) -> Result<ExportReservation, PrivacyPersistenceError> {
    if encryption_key_ref.is_empty() || encryption_key_ref.len() > 100 {
        return Err(PrivacyPersistenceError::ContractDrift);
    }
    let mut transaction = store.begin().await?;
    lock_operation(&mut transaction, operation).await?;
    let export_id = Uuid::new_v4();
    let storage_ref = format!("file:{export_id}.aead");
    let inserted = sqlx::query_scalar::<_, Uuid>(
        "insert into control.data_subject_exports(
           id,data_subject_request_id,storage_ref,encryption_key_ref,manifest_digest,state,expires_at)
         select $1,request.id,$3,$4,$5,'preparing',now()+interval '7 days'
           from control.data_subject_requests request
          where request.id=$2 and request.operation_id=$6 and request.status='executing'
         on conflict(data_subject_request_id) do nothing returning id",
    ).bind(export_id).bind(request_id).bind(&storage_ref).bind(encryption_key_ref)
        .bind(EXPORT_PLACEHOLDER_DIGEST).bind(operation.id)
        .fetch_optional(&mut *transaction).await.map_err(database)?;
    let reservation = if inserted.is_some() {
        ExportReservation::Preparing {
            export_id,
            storage_ref,
        }
    } else {
        let (id, state, saved_ref) = sqlx::query_as::<_, (Uuid, String, String)>(
            "select id,state,storage_ref from control.data_subject_exports
              where data_subject_request_id=$1 for update",
        )
        .bind(request_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(database)?;
        match state.as_str() {
            "ready" | "consumed" => ExportReservation::Published,
            "preparing" => {
                let expected = format!("file:{id}.aead");
                if saved_ref != expected {
                    return Err(PrivacyPersistenceError::Conflict);
                }
                sqlx::query("update control.data_subject_exports set encryption_key_ref=$2 where id=$1 and state='preparing'")
                    .bind(id).bind(encryption_key_ref).execute(&mut *transaction).await.map_err(database)?;
                ExportReservation::Preparing {
                    export_id: id,
                    storage_ref: saved_ref,
                }
            }
            _ => return Err(PrivacyPersistenceError::Conflict),
        }
    };
    transaction.commit().await.map_err(ambiguous)?;
    Ok(reservation)
}

/// Immutable fields used to publish a prepared export.
pub struct PreparedExport<'a> {
    /// Stable export identifier.
    pub export_id: Uuid,
    /// Exact filesystem storage reference.
    pub storage_ref: &'a str,
    /// Active encryption key identifier.
    pub encryption_key_ref: &'a str,
    /// Lowercase SHA-256 manifest digest.
    pub manifest_digest: &'a str,
    /// AEAD nonce.
    pub nonce: &'a [u8],
    /// Plaintext byte count.
    pub plaintext_size: i64,
}

/// Publishes a prepared filesystem export under the exact live operation lease.
pub async fn publish_export(
    store: &Store,
    operation: &LeasedOperation,
    request_id: Uuid,
    export: PreparedExport<'_>,
) -> Result<(), PrivacyPersistenceError> {
    let expected_ref = format!("file:{}.aead", export.export_id);
    let valid_digest = export.manifest_digest.len() == 71
        && export.manifest_digest.starts_with("sha256:")
        && export.manifest_digest[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if export.storage_ref != expected_ref
        || export.encryption_key_ref.is_empty()
        || export.encryption_key_ref.len() > 100
        || !valid_digest
        || export.nonce.len() != 12
        || !(1..=134_217_728).contains(&export.plaintext_size)
    {
        return Err(PrivacyPersistenceError::ContractDrift);
    }
    let mut transaction = store.begin().await?;
    lock_operation(&mut transaction, operation).await?;
    let changed = sqlx::query(
        "update control.data_subject_exports set
           storage_ref=$3,encryption_key_ref=$4,manifest_digest=$5,state='ready',ready_at=now(),
           expires_at=now()+interval '7 days',nonce=$6,ciphertext=null,plaintext_size=$7,
           filename=$8
         where id=$1 and data_subject_request_id=$2 and state='preparing'",
    )
    .bind(export.export_id)
    .bind(request_id)
    .bind(export.storage_ref)
    .bind(export.encryption_key_ref)
    .bind(export.manifest_digest)
    .bind(export.nonce)
    .bind(export.plaintext_size)
    .bind(format!("privacy-export-{}.json", export.export_id))
    .execute(&mut *transaction)
    .await
    .map_err(database)?
    .rows_affected();
    if changed != 1 {
        return Err(PrivacyPersistenceError::Conflict);
    }
    transaction.commit().await.map_err(ambiguous)
}

/// Loads the immutable per-workshop processor receipt journal under the live lease.
pub async fn processor_receipts(
    store: &Store,
    operation: &LeasedOperation,
) -> Result<Value, PrivacyPersistenceError> {
    sqlx::query_scalar::<_, Option<Value>>(
        "select checkpoint from control.operations
          where id=$1 and state='in_flight' and leased_by=$2 and attempt=$3
            and lease_expires_at>now()",
    )
    .bind(operation.id)
    .bind(&operation.leased_by)
    .bind(operation.attempt)
    .fetch_optional(store.pool())
    .await
    .map_err(database)?
    .ok_or(PrivacyPersistenceError::LeaseLost)
    .map(|value| value.unwrap_or_else(|| json!({"privacy_processor_receipts":{}})))
}

/// Records one immutable processor export receipt before the next external effect.
pub async fn record_processor_receipt(
    store: &Store,
    operation: &LeasedOperation,
    workshop_id: Uuid,
    receipt: &Value,
) -> Result<(), PrivacyPersistenceError> {
    let encoded =
        serde_json::to_vec(receipt).map_err(|_| PrivacyPersistenceError::ContractDrift)?;
    if !receipt.is_object() || encoded.is_empty() || encoded.len() > MAX_PROCESSOR_RECEIPT_BYTES {
        return Err(PrivacyPersistenceError::ContractDrift);
    }
    let mut transaction = store.begin().await?;
    lock_operation(&mut transaction, operation).await?;
    let existing = sqlx::query_scalar::<_, Option<Value>>(
        "select checkpoint from control.operations where id=$1 for update",
    )
    .bind(operation.id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    let mut checkpoint = existing.unwrap_or_else(|| json!({"privacy_processor_receipts":{}}));
    let object = checkpoint
        .as_object_mut()
        .ok_or(PrivacyPersistenceError::Conflict)?;
    let receipts = object
        .entry("privacy_processor_receipts")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or(PrivacyPersistenceError::Conflict)?;
    let key = workshop_id.to_string();
    match receipts.get(&key) {
        Some(saved) if saved == receipt => return Ok(()),
        Some(_) => return Err(PrivacyPersistenceError::Conflict),
        None => {
            receipts.insert(key, receipt.clone());
        }
    }
    let changed = sqlx::query(
        "update control.operations set checkpoint=$4
          where id=$1 and state='in_flight' and leased_by=$2 and attempt=$3
            and lease_expires_at>now()",
    )
    .bind(operation.id)
    .bind(&operation.leased_by)
    .bind(operation.attempt)
    .bind(checkpoint)
    .execute(&mut *transaction)
    .await
    .map_err(database)?
    .rows_affected();
    if changed != 1 {
        return Err(PrivacyPersistenceError::LeaseLost);
    }
    transaction.commit().await.map_err(ambiguous)
}

/// Atomically acknowledges export evidence and completes the exact DSR.
pub async fn complete_data_subject_request(
    store: &Store,
    operation: &LeasedOperation,
    request: &DataSubjectRequest,
    acknowledge_export: bool,
) -> Result<(), PrivacyPersistenceError> {
    let mut transaction = store.begin().await?;
    lock_operation(&mut transaction, operation).await?;
    if acknowledge_export {
        let evidence = format!("control:subject-export:{}", request.id);
        sqlx::query(
            "update control.data_subject_processor_tasks set
               state='acknowledged',acknowledgement_ref=$2,safe_error_class=null,version=version+1
             where data_subject_request_id=$1 and action='export'
               and state in ('pending','sent','failed')",
        )
        .bind(request.id)
        .bind(evidence)
        .execute(&mut *transaction)
        .await
        .map_err(database)?;
    }
    let outstanding = sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.data_subject_processor_tasks
          where data_subject_request_id=$1 and state not in ('acknowledged','not_applicable'))",
    )
    .bind(request.id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    if outstanding {
        return Err(PrivacyPersistenceError::Conflict);
    }
    let changed = sqlx::query(
        "update control.data_subject_requests set status='completed',completed_at=now(),version=version+1
          where id=$1 and operation_id=$2 and status='executing'",
    ).bind(request.id).bind(operation.id).execute(&mut *transaction).await.map_err(database)?.rows_affected();
    if changed != 1 {
        return Err(PrivacyPersistenceError::Conflict);
    }
    transaction.commit().await.map_err(ambiguous)
}

/// Exact subject identity needed to create erasure tombstones.
pub struct ErasureSubject {
    /// Stable audit pseudonym.
    pub audit_subject_id: Uuid,
    /// Control-plane user identifier.
    pub user_id: Uuid,
    /// External identity subject sent only to encrypted lookup storage.
    pub external_subject: String,
}

/// Loads the exact erasure subject while proving the operation lease.
pub async fn erasure_subject(
    store: &Store,
    operation: &LeasedOperation,
    request: &DataSubjectRequest,
) -> Result<ErasureSubject, PrivacyPersistenceError> {
    let mut transaction = store.begin().await?;
    lock_operation(&mut transaction, operation).await?;
    let row = sqlx::query_as::<_, (Uuid, String)>(
        "select u.audit_subject_id,i.subject from control.users u
          join control.external_identities i on i.user_id=u.id
          where u.id=$1 order by i.linked_at,i.id limit 1",
    )
    .bind(request.subject_user_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .ok_or(PrivacyPersistenceError::NotFound)?;
    transaction.commit().await.map_err(database)?;
    Ok(ErasureSubject {
        audit_subject_id: row.0,
        user_id: request.subject_user_id,
        external_subject: row.1,
    })
}

/// Resolves the exact bounded workshop set for an erasure request.
pub async fn erasure_workshops(
    store: &Store,
    operation: &LeasedOperation,
    request: &DataSubjectRequest,
    maximum: usize,
) -> Result<Vec<Uuid>, PrivacyPersistenceError> {
    let scoped = requested_workshops(&request.scope, maximum)?;
    if !scoped.is_empty() {
        return Ok(scoped);
    }
    let mut transaction = store.begin().await?;
    lock_operation(&mut transaction, operation).await?;
    let workshops = subject_workshops(&mut transaction, operation, request.id, maximum).await?;
    transaction.commit().await.map_err(database)?;
    Ok(workshops)
}

/// Reports whether documents are enabled for the exact workshop.
pub async fn documents_enabled(
    store: &Store,
    workshop_id: Uuid,
) -> Result<bool, PrivacyPersistenceError> {
    sqlx::query_scalar(
        "select exists(select 1 from control.workshop_modules
          where workshop_id=$1 and module_key='documents' and state='enabled')",
    )
    .bind(workshop_id)
    .fetch_one(store.pool())
    .await
    .map_err(database)
}

/// Encrypted subject lookup stored with an erasure tombstone.
pub struct EncryptedErasureLookup<'a> {
    /// Encryption key identifier.
    pub key_id: &'a str,
    /// AEAD nonce.
    pub nonce: &'a [u8],
    /// AEAD ciphertext.
    pub ciphertext: &'a [u8],
}

/// Stable tombstone reservation created before lookup encryption.
pub struct ErasureTombstoneReservation {
    /// Stable tombstone identifier used as AEAD context.
    pub id: Uuid,
    /// Whether an immutable encrypted lookup already exists.
    pub lookup_exists: bool,
}

/// Reserves or replays one exact tombstone identity under the live lease.
pub async fn reserve_erasure_tombstone(
    store: &Store,
    operation: &LeasedOperation,
    request: &DataSubjectRequest,
    subject: &ErasureSubject,
    workshop_id: Option<Uuid>,
    required_locations: &[String],
) -> Result<ErasureTombstoneReservation, PrivacyPersistenceError> {
    if required_locations.is_empty() || required_locations.len() > 3 {
        return Err(PrivacyPersistenceError::ContractDrift);
    }
    let mut transaction = store.begin().await?;
    lock_operation(&mut transaction, operation).await?;
    let candidate = Uuid::new_v4();
    let inserted = sqlx::query_scalar::<_, Uuid>(
        "insert into control.erasure_tombstones(
           id,subject_key,subject_user_id,workshop_id,source_request_id,required_locations)
         values($1,$2,$3,$4,$5,$6) on conflict do nothing returning id",
    )
    .bind(candidate)
    .bind(subject.audit_subject_id)
    .bind(subject.user_id)
    .bind(workshop_id)
    .bind(request.id)
    .bind(required_locations)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?;
    let id = match inserted {
        Some(id) => id,
        None => sqlx::query_scalar::<_, Uuid>(
            "select id from control.erasure_tombstones where source_request_id=$1
              and workshop_id is not distinct from $2 for update",
        )
        .bind(request.id)
        .bind(workshop_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(database)?,
    };
    let exact = sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.erasure_tombstones where id=$1
          and subject_key=$2 and subject_user_id=$3 and workshop_id is not distinct from $4
          and source_request_id=$5 and required_locations=$6)",
    )
    .bind(id)
    .bind(subject.audit_subject_id)
    .bind(subject.user_id)
    .bind(workshop_id)
    .bind(request.id)
    .bind(required_locations)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    if !exact {
        return Err(PrivacyPersistenceError::Conflict);
    }
    let lookup_exists = sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.erasure_subject_lookups where tombstone_id=$1)",
    )
    .bind(id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    transaction.commit().await.map_err(ambiguous)?;
    Ok(ErasureTombstoneReservation { id, lookup_exists })
}

/// Records an immutable encrypted lookup for a reserved tombstone.
pub async fn record_erasure_lookup(
    store: &Store,
    operation: &LeasedOperation,
    request: &DataSubjectRequest,
    tombstone_id: Uuid,
    lookup: EncryptedErasureLookup<'_>,
) -> Result<(), PrivacyPersistenceError> {
    if lookup.key_id.is_empty() || lookup.nonce.len() != 12 || lookup.ciphertext.len() < 17 {
        return Err(PrivacyPersistenceError::ContractDrift);
    }
    let mut transaction = store.begin().await?;
    lock_operation(&mut transaction, operation).await?;
    sqlx::query(
        "insert into control.erasure_subject_lookups(tombstone_id,key_id,nonce,ciphertext)
         select $1,$2,$3,$4 where exists(select 1 from control.erasure_tombstones
          where id=$1 and source_request_id=$5)
         on conflict(tombstone_id) do nothing",
    )
    .bind(tombstone_id)
    .bind(lookup.key_id)
    .bind(lookup.nonce)
    .bind(lookup.ciphertext)
    .bind(request.id)
    .execute(&mut *transaction)
    .await
    .map_err(database)?;
    let exists = sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.erasure_subject_lookups where tombstone_id=$1)",
    )
    .bind(tombstone_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    if !exists {
        return Err(PrivacyPersistenceError::Conflict);
    }
    transaction.commit().await.map_err(ambiguous)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistence_errors_do_not_render_sql_or_connection_material() {
        let rendered = PrivacyPersistenceError::LeaseLost.to_string();
        assert!(!rendered.contains("select "));
        assert!(!rendered.contains("postgres://"));
    }

    #[test]
    fn request_statuses_fail_closed_without_misclassifying_valid_rejections() {
        for status in [
            "received",
            "identity_verification",
            "controller_review",
            "refused",
            "cancelled",
        ] {
            assert_eq!(
                request_status(status).unwrap(),
                DataSubjectRequestStatus::Rejected
            );
        }
        assert!(matches!(
            request_status("impossible"),
            Err(PrivacyPersistenceError::ContractDrift)
        ));
    }

    #[test]
    fn processor_receipt_protocol_limit_remains_exactly_128_mib() {
        assert_eq!(MAX_PROCESSOR_RECEIPT_BYTES, 128 * 1024 * 1024);
    }

    #[test]
    fn restriction_scope_is_global_only_when_no_workshops_were_requested() {
        let first = Uuid::from_u128(1);
        let second = Uuid::from_u128(2);

        assert_eq!(
            restriction_hold_scopes(&json!({"workshop_ids": []})).unwrap(),
            vec![None]
        );
        assert_eq!(
            restriction_hold_scopes(&json!({"workshop_ids": [second, first]})).unwrap(),
            vec![Some(first), Some(second)]
        );
    }

    #[test]
    fn restriction_scope_rejects_missing_duplicate_or_oversized_workshop_sets() {
        assert!(matches!(
            restriction_hold_scopes(&json!({})),
            Err(PrivacyPersistenceError::ContractDrift)
        ));
        let workshop = Uuid::new_v4();
        assert!(matches!(
            restriction_hold_scopes(&json!({"workshop_ids": [workshop, workshop]})),
            Err(PrivacyPersistenceError::ContractDrift)
        ));
        assert!(matches!(
            restriction_hold_scopes(&json!({"workshop_ids": (0..=MAX_RESTRICTION_WORKSHOPS)
                    .map(|_| Uuid::new_v4())
                    .collect::<Vec<_>>() })),
            Err(PrivacyPersistenceError::Conflict)
        ));
    }

    #[tokio::test]
    #[ignore = "requires a migrated disposable CONTROL_TEST_DATABASE_URL"]
    async fn scoped_restriction_maintains_only_its_workshop_holds() {
        let url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL is required for this ignored test");
        let store = Store::connect(&url).await.expect("connect test database");
        let user = Uuid::new_v4();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let operation_id = Uuid::new_v4();
        let request_id = Uuid::new_v4();
        let owner = format!("privacy-restriction-{operation_id}");
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(user)
            .bind(format!("{user}@privacy.invalid"))
            .execute(store.pool())
            .await
            .expect("insert restriction subject");
        for workshop in [first, second] {
            sqlx::query(
                "insert into control.workshops(id,slug,display_name,time_zone)
                 values($1,$2,'Restriction fixture','Europe/Paris')",
            )
            .bind(workshop)
            .bind(format!("restriction-{}", workshop.simple()))
            .execute(store.pool())
            .await
            .expect("insert restriction workshop");
        }
        sqlx::query(
            "insert into control.operations(
               id,kind,queue,target_user_id,payload,state,attempt,leased_by,lease_expires_at,
               correlation_id,idempotency_key)
             values($1,'privacy.data_subject_request','privacy-operations',$2,$3,
               'in_flight',1,$4,now()+interval '10 minutes',$5,$6)",
        )
        .bind(operation_id)
        .bind(user)
        .bind(json!({"request_id":request_id}))
        .bind(&owner)
        .bind(Uuid::new_v4())
        .bind(format!("privacy-restriction:{operation_id}"))
        .execute(store.pool())
        .await
        .expect("insert restriction operation");
        let scope = json!({"request_type":"restriction","workshop_ids":[second,first]});
        sqlx::query(
            "insert into control.data_subject_requests(
               id,subject_user_id,request_type,scope,status,operation_id)
             values($1,$2,'restriction',$3,'executing',$4)",
        )
        .bind(request_id)
        .bind(user)
        .bind(&scope)
        .bind(operation_id)
        .execute(store.pool())
        .await
        .expect("insert restriction request");
        sqlx::query(
            "insert into control.processing_holds(
               id,data_subject_request_id,subject_user_id,workshop_id)
             values($1,$2,$3,$4)",
        )
        .bind(Uuid::new_v4())
        .bind(request_id)
        .bind(user)
        .bind(first)
        .execute(store.pool())
        .await
        .expect("insert existing scoped hold");
        sqlx::query(
            "insert into control.data_subject_processor_tasks(
               id,data_subject_request_id,processor_key,action)
             values($1,$2,'control','restrict')",
        )
        .bind(Uuid::new_v4())
        .bind(request_id)
        .execute(store.pool())
        .await
        .expect("insert restriction task");
        let operation = LeasedOperation {
            id: operation_id,
            kind: "privacy.data_subject_request".to_owned(),
            workshop_id: None,
            target_user_id: Some(user),
            desired_epoch: None,
            payload: json!({"request_id":request_id}),
            attempt: 1,
            max_attempts: 8,
            leased_by: owner,
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        };
        let request = DataSubjectRequest {
            id: request_id,
            subject_user_id: user,
            kind: DataSubjectRequestKind::Restriction,
            status: DataSubjectRequestStatus::Executing,
            scope,
        };

        apply_restriction(&store, &operation, &request)
            .await
            .expect("apply scoped restriction");
        apply_restriction(&store, &operation, &request)
            .await
            .expect("replay scoped restriction");

        let mut holds = sqlx::query_scalar::<_, Option<Uuid>>(
            "select workshop_id from control.processing_holds
              where subject_user_id=$1 and active order by workshop_id nulls first",
        )
        .bind(user)
        .fetch_all(store.pool())
        .await
        .expect("read scoped holds");
        holds.sort_unstable();
        let mut expected = vec![Some(first), Some(second)];
        expected.sort_unstable();
        assert_eq!(holds, expected);
        assert_eq!(
            sqlx::query_as::<_, (String, Option<String>, i64)>(
                "select state,acknowledgement_ref,version
                   from control.data_subject_processor_tasks
                  where data_subject_request_id=$1 and processor_key='control' and action='restrict'",
            )
            .bind(request_id)
            .fetch_one(store.pool())
            .await
            .expect("read restriction task"),
            (
                "acknowledged".to_owned(),
                Some("control:processing-hold".to_owned()),
                2,
            )
        );
    }

    #[tokio::test]
    #[ignore = "requires a migrated disposable CONTROL_TEST_DATABASE_URL"]
    async fn export_reservation_receipts_and_publication_are_exactly_lease_fenced() {
        let url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL is required for this ignored test");
        let store = Store::connect(&url).await.expect("connect test database");
        let user = Uuid::new_v4();
        let operation_id = Uuid::new_v4();
        let request_id = Uuid::new_v4();
        let owner = format!("privacy-fixture-{operation_id}");
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(user)
            .bind(format!("{user}@privacy.invalid"))
            .execute(store.pool())
            .await
            .expect("insert user");
        sqlx::query(
            "insert into control.operations(
               id,kind,queue,target_user_id,payload,state,attempt,leased_by,lease_expires_at,
               correlation_id,idempotency_key)
             values($1,'privacy.data_subject_request','privacy-operations',$2,$3,
               'in_flight',1,$4,now()+interval '10 minutes',$5,$6)",
        )
        .bind(operation_id)
        .bind(user)
        .bind(json!({"request_id":request_id}))
        .bind(&owner)
        .bind(Uuid::new_v4())
        .bind(format!("privacy-fixture:{operation_id}"))
        .execute(store.pool())
        .await
        .expect("insert operation");
        sqlx::query(
            "insert into control.data_subject_requests(
               id,subject_user_id,request_type,status,operation_id)
             values($1,$2,'access','executing',$3)",
        )
        .bind(request_id)
        .bind(user)
        .bind(operation_id)
        .execute(store.pool())
        .await
        .expect("insert request");
        let operation = LeasedOperation {
            id: operation_id,
            kind: "privacy.data_subject_request".to_owned(),
            workshop_id: None,
            target_user_id: Some(user),
            desired_epoch: None,
            payload: json!({"request_id":request_id}),
            attempt: 1,
            max_attempts: 8,
            leased_by: owner,
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        };
        let (export_id, storage_ref) =
            match reserve_export(&store, &operation, request_id, "key-v1")
                .await
                .expect("reserve export")
            {
                ExportReservation::Preparing {
                    export_id,
                    storage_ref,
                } => (export_id, storage_ref),
                ExportReservation::Published => panic!("new export cannot already be published"),
            };
        let replay_id = match reserve_export(&store, &operation, request_id, "key-v1")
            .await
            .expect("replay reservation")
        {
            ExportReservation::Preparing { export_id, .. } => export_id,
            ExportReservation::Published => panic!("preparing export must remain resumable"),
        };
        assert_eq!(replay_id, export_id);

        let workshop = Uuid::new_v4();
        let receipt = json!({"evidence_ref":"processor:stable"});
        record_processor_receipt(&store, &operation, workshop, &receipt)
            .await
            .expect("record receipt");
        record_processor_receipt(&store, &operation, workshop, &receipt)
            .await
            .expect("replay identical receipt");
        assert!(matches!(
            record_processor_receipt(
                &store,
                &operation,
                workshop,
                &json!({"evidence_ref":"processor:different"})
            )
            .await,
            Err(PrivacyPersistenceError::Conflict)
        ));

        let mut wrong = operation.clone();
        wrong.leased_by = "wrong-owner".to_owned();
        let prepared = PreparedExport {
            export_id,
            storage_ref: &storage_ref,
            encryption_key_ref: "key-v1",
            manifest_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            nonce: &[7_u8; 12],
            plaintext_size: 128,
        };
        assert!(matches!(
            publish_export(&store, &wrong, request_id, prepared).await,
            Err(PrivacyPersistenceError::LeaseLost)
        ));
        publish_export(
            &store,
            &operation,
            request_id,
            PreparedExport {
                export_id,
                storage_ref: &storage_ref,
                encryption_key_ref: "key-v1",
                manifest_digest:
                    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                nonce: &[7_u8; 12],
                plaintext_size: 128,
            },
        )
        .await
        .expect("publish with live exact lease");
        assert!(matches!(
            reserve_export(&store, &operation, request_id, "key-v1")
                .await
                .expect("published replay"),
            ExportReservation::Published
        ));
    }
}
