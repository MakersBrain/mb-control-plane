//! Tenant-scoped database-recovery API persistence workflows.

use std::str::FromStr as _;

use control_domain::{OperationKind, WorkshopPermission, WorkshopRole, opaque_database_ref};
use serde_json::{Value, json};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api_commands::{
    CommandAdmission, CommandError, CommandResult, CommandTransaction as _, NewCommand,
};
use crate::{
    NewOperation, PersistenceError, Store, TenantStore, W3cTraceContext, WorkshopTransaction,
};

/// Middleware authority facts revalidated inside a tenant transaction.
#[derive(Clone, Copy)]
pub struct RecoveryAuthority {
    /// Authorized workshop.
    pub workshop_id: Uuid,
    /// Authenticated principal.
    pub principal_id: Uuid,
    /// Membership role observed by middleware.
    pub role: WorkshopRole,
    /// Membership epoch observed by middleware.
    pub authority_epoch: i32,
}

/// Validated inputs for one database-duplication command.
pub struct DuplicateDatabaseCommand<'a> {
    /// Authority that must remain current until commit.
    pub authority: RecoveryAuthority,
    /// Normalized public duplicate label.
    pub label: &'a str,
    /// Exact workshop slug confirmation.
    pub confirmation: &'a str,
    /// Validated client idempotency key.
    pub idempotency_key: &'a str,
    /// Newly allocated duplicate identity.
    pub duplicate_id: Uuid,
    /// Newly allocated correlation identity.
    pub correlation_id: Uuid,
    /// Validated inbound trace context.
    pub trace_context: W3cTraceContext,
}

/// Closed recovery-point operation selected by the API route.
#[derive(Clone, Copy)]
pub enum RecoveryPointKind {
    /// Fast local recovery point.
    Snapshot,
    /// Portable backup archive.
    Backup,
}

impl RecoveryPointKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Snapshot => "snapshot",
            Self::Backup => "backup",
        }
    }
}

/// Validated inputs for one recovery-point creation command.
pub struct CreateRecoveryPointCommand<'a> {
    /// Authority that must remain current until commit.
    pub authority: RecoveryAuthority,
    /// Route-selected recovery-point kind.
    pub kind: RecoveryPointKind,
    /// Normalized public recovery-point label.
    pub label: &'a str,
    /// Validated client idempotency key.
    pub idempotency_key: &'a str,
    /// Newly allocated recovery-point identity.
    pub recovery_point_id: Uuid,
    /// Newly allocated correlation identity.
    pub correlation_id: Uuid,
    /// Validated inbound trace context.
    pub trace_context: W3cTraceContext,
}

/// Validated inputs for one database-restore command.
pub struct RestoreDatabaseCommand<'a> {
    /// Authority that must remain current until commit.
    pub authority: RecoveryAuthority,
    /// Exact ready recovery point selected by the caller.
    pub recovery_point_id: Uuid,
    /// Workshop slug confirmed during application preflight and transaction admission.
    pub confirmation: &'a str,
    /// Validated client idempotency key.
    pub idempotency_key: &'a str,
    /// Newly allocated pre-restore safety backup identity.
    pub safety_recovery_point_id: Uuid,
    /// Newly allocated correlation identity.
    pub correlation_id: Uuid,
    /// Validated inbound trace context.
    pub trace_context: W3cTraceContext,
}

/// Exact durable HTTP outcome, including replay and in-progress responses.
pub struct RecoveryMutationOutcome {
    /// Stored HTTP status.
    pub status: u16,
    /// Stable response body.
    pub body: Value,
}

/// Durable facts used to authorize one backup archive download.
pub struct BackupDownloadReadiness {
    /// Recovery-point kind.
    pub kind: String,
    /// Current recovery-point state.
    pub state: String,
    /// Current archive verification state.
    pub verification_state: String,
    /// Whether a driver-readable archive object key exists.
    pub archive_object_key_present: bool,
}

/// Returns whether durable facts satisfy the exact backup-download contract.
#[must_use]
pub fn backup_is_downloadable(
    kind: &str,
    state: &str,
    verification_state: &str,
    archive_object_key_present: bool,
) -> bool {
    kind == "backup"
        && state == "ready"
        && verification_state == "verified"
        && archive_object_key_present
}

#[cfg(test)]
mod tests {
    use super::backup_is_downloadable;

    #[test]
    fn backup_downloadability_requires_every_durable_readiness_fact() {
        assert!(backup_is_downloadable("backup", "ready", "verified", true));
        assert!(!backup_is_downloadable(
            "snapshot", "ready", "verified", true
        ));
        assert!(!backup_is_downloadable(
            "backup", "queued", "verified", true
        ));
        assert!(!backup_is_downloadable("backup", "ready", "pending", true));
        assert!(!backup_is_downloadable(
            "backup", "ready", "verified", false
        ));
    }
}

/// Database and recovery-point read model for one workshop.
pub struct DatabaseProjection {
    /// Current locked membership role used for capability projection.
    pub current_role: WorkshopRole,
    /// Current primary database, when provisioned.
    pub primary: Option<PrimaryDatabaseProjection>,
    /// Non-deleted duplicate databases in reverse creation order.
    pub duplicates: Vec<DuplicateDatabaseProjection>,
    /// Non-deleted recovery points in reverse creation order.
    pub recovery_points: Vec<RecoveryPointProjection>,
}

/// Persistence-owned primary database projection.
pub struct PrimaryDatabaseProjection {
    /// Stable database identity.
    pub id: Uuid,
    /// Publicly routable hostname.
    pub public_hostname: String,
    /// Current lifecycle state.
    pub state: String,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Most recent successful restore timestamp.
    pub last_restored_at: Option<OffsetDateTime>,
}

/// Persistence-owned duplicate database projection.
pub struct DuplicateDatabaseProjection {
    /// Stable database identity.
    pub id: Uuid,
    /// Human-readable label.
    pub label: String,
    /// Current lifecycle state.
    pub state: String,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
}

/// Persistence-owned recovery-point projection.
#[derive(sqlx::FromRow)]
pub struct RecoveryPointProjection {
    /// Stable recovery-point identity.
    pub id: Uuid,
    /// Recovery kind.
    pub kind: String,
    /// Human-readable label.
    pub label: String,
    /// Current lifecycle state.
    pub state: String,
    /// Logical recovery size.
    pub size_bytes: Option<i64>,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Ready timestamp.
    pub ready_at: Option<OffsetDateTime>,
    /// Producing operation identity.
    pub operation_id: Option<Uuid>,
    /// Producing operation state.
    pub operation_state: Option<String>,
    /// Included processor components.
    pub component_scope: Vec<String>,
    /// Recovery format version.
    pub format_version: String,
    /// Storage location class.
    pub storage_location: String,
    /// Verification timestamp.
    pub verified_at: Option<OffsetDateTime>,
    /// Current archive verification state.
    pub verification_state: String,
    /// Expiry timestamp.
    pub expires_at: Option<OffsetDateTime>,
    /// Producing operation progress percentage.
    pub progress_percent: i16,
    /// Producing operation progress phase.
    pub progress_phase: Option<String>,
    /// Producing operation progress message.
    pub progress_message: Option<String>,
    /// Producing operation progress timestamp.
    pub progress_updated_at: Option<OffsetDateTime>,
    /// Portable archive size when materialized.
    pub archive_size_bytes: Option<i64>,
    /// Whether the portable archive has a driver-readable object key.
    pub archive_object_key_present: bool,
}

/// Bounded database-recovery workflow failure.
#[derive(Debug, Error)]
pub enum RecoveryPersistenceError {
    /// Current membership no longer exists.
    #[error("recovery membership was not found")]
    NotFound,
    /// Middleware authority is stale or lacks database-management permission.
    #[error("recovery authority is forbidden")]
    Forbidden,
    /// Stored role data violates the closed role contract.
    #[error("stored recovery role is invalid")]
    ContractDrift,
    /// A conflicting lifecycle or release operation is active.
    #[error("recovery workflow conflicts with durable state")]
    Conflict(&'static str),
    /// A caller-supplied value no longer matches locked durable state.
    #[error("recovery workflow validation failed")]
    Validation(&'static str),
    /// Command admission or completion failed.
    #[error(transparent)]
    Command(#[from] CommandError),
    /// Durable persistence failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Persistence capability for database-recovery API routes.
#[derive(Clone)]
pub struct RecoveryPersistence {
    store: Store,
    tenant_store: TenantStore,
}

impl RecoveryPersistence {
    /// Constructs the recovery capability from platform and tenant stores.
    #[must_use]
    pub fn new(store: Store, tenant_store: TenantStore) -> Self {
        Self {
            store,
            tenant_store,
        }
    }

    /// Loads the database and recovery-point projection for one tenant.
    pub async fn database_projection(
        &self,
        authority: RecoveryAuthority,
    ) -> Result<DatabaseProjection, RecoveryPersistenceError> {
        let mut transaction = self.tenant_store.begin(authority.workshop_id).await?;
        let current_role = revalidate_authority(
            &mut transaction,
            authority,
            WorkshopPermission::ViewWorkshop,
        )
        .await?;
        let primary =
            sqlx::query_as::<_, (Uuid, String, String, OffsetDateTime, Option<OffsetDateTime>)>(
                "select id,public_hostname,state,created_at,last_restored_at
             from control.odoo_databases
             where workshop_id=$1 and kind='primary' and deleted_at is null",
            )
            .bind(authority.workshop_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?
            .map(|row| PrimaryDatabaseProjection {
                id: row.0,
                public_hostname: row.1,
                state: row.2,
                created_at: row.3,
                last_restored_at: row.4,
            });
        let duplicates = sqlx::query_as::<_, (Uuid, String, String, OffsetDateTime)>(
            "select id,label,state,created_at from control.odoo_databases
             where workshop_id=$1 and kind='duplicate' and deleted_at is null
             order by created_at desc",
        )
        .bind(authority.workshop_id)
        .fetch_all(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .into_iter()
        .map(|row| DuplicateDatabaseProjection {
            id: row.0,
            label: row.1,
            state: row.2,
            created_at: row.3,
        })
        .collect();
        let recovery_points = sqlx::query_as::<_, RecoveryPointProjection>(
            "select r.id,r.kind,r.label,r.state,r.size_bytes,r.created_at,r.ready_at,
                    r.operation_id,o.state as operation_state,r.component_scope,r.format_version,
                    r.storage_location,r.verified_at,r.verification_state,r.expires_at,
                    coalesce(o.progress_percent,0::smallint) as progress_percent,
                    o.progress_phase,o.progress_message,
                    o.progress_updated_at,r.archive_size_bytes,
                    (r.archive_object_key is not null) as archive_object_key_present
             from control.workshop_recovery_points r
             left join control.operations o
               on o.id=r.operation_id and o.workshop_id=r.workshop_id
             where r.workshop_id=$1 and r.state<>'deleted'
             order by r.created_at desc",
        )
        .bind(authority.workshop_id)
        .fetch_all(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
        transaction.commit().await?;
        Ok(DatabaseProjection {
            current_role,
            primary,
            duplicates,
            recovery_points,
        })
    }

    /// Revalidates download authority and loads exact archive-readiness facts.
    pub async fn backup_download_readiness(
        &self,
        authority: RecoveryAuthority,
        recovery_point_id: Uuid,
    ) -> Result<Option<BackupDownloadReadiness>, RecoveryPersistenceError> {
        let mut transaction = self.tenant_store.begin(authority.workshop_id).await?;
        revalidate_authority(
            &mut transaction,
            authority,
            WorkshopPermission::ManageDatabase,
        )
        .await?;
        let readiness = sqlx::query_as::<_, (String, String, String, bool)>(
            "select kind,state,verification_state,(archive_object_key is not null)
             from control.workshop_recovery_points
             where id=$1 and workshop_id=$2",
        )
        .bind(recovery_point_id)
        .bind(authority.workshop_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .map(|row| BackupDownloadReadiness {
            kind: row.0,
            state: row.1,
            verification_state: row.2,
            archive_object_key_present: row.3,
        });
        transaction.commit().await?;
        Ok(readiness)
    }

    /// Checks an exact destructive confirmation without exposing the slug.
    pub async fn confirmation_matches(
        &self,
        workshop_id: Uuid,
        confirmation: &str,
    ) -> Result<bool, PersistenceError> {
        sqlx::query_scalar("select slug=$2 from control.workshops where id=$1")
            .bind(workshop_id)
            .bind(confirmation)
            .fetch_one(self.store.pool())
            .await
            .map_err(PersistenceError::from)
    }

    /// Atomically admits, schedules, audits, and completes recovery-point creation.
    pub async fn create_recovery_point(
        &self,
        command: CreateRecoveryPointCommand<'_>,
    ) -> Result<RecoveryMutationOutcome, RecoveryPersistenceError> {
        let authority = command.authority;
        let kind = command.kind.as_str();
        let semantic = json!({"kind":kind,"label":command.label});
        let mut transaction = self.tenant_store.begin(authority.workshop_id).await?;
        revalidate_authority(
            &mut transaction,
            authority,
            WorkshopPermission::ManageDatabase,
        )
        .await?;
        let command_scope = format!("workshop:{}:recovery", authority.workshop_id);
        let command_kind = format!("database.{kind}");
        let command_id = match transaction
            .admit_command(NewCommand {
                actor_user_id: authority.principal_id,
                scope: &command_scope,
                command_kind: &command_kind,
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                transaction.commit().await?;
                return Ok(RecoveryMutationOutcome {
                    status: response_status,
                    body: response_body.unwrap_or_else(|| json!({"replayed":true})),
                });
            }
            CommandAdmission::InProgress {
                command_id,
                operation_id,
            } => {
                transaction.commit().await?;
                return Ok(RecoveryMutationOutcome {
                    status: 202,
                    body: json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true}),
                });
            }
        };
        lock_recovery_lifecycle(&mut transaction, authority.workshop_id).await?;
        let database_id = sqlx::query_scalar::<_, Uuid>(
            "select id from control.odoo_databases
             where workshop_id=$1 and kind='primary' and deleted_at is null",
        )
        .bind(authority.workshop_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(RecoveryPersistenceError::Conflict(
            "Odoo database is not provisioned",
        ))?;
        ensure_recovery_lifecycle_idle(&mut transaction, authority.workshop_id).await?;
        let documents_enabled = sqlx::query_scalar::<_, bool>(
            "select exists(select 1 from control.workshop_modules where workshop_id=$1 and module_key='documents' and state='enabled')",
        )
        .bind(authority.workshop_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
        let component_scope = if documents_enabled {
            vec!["odoo", "paperless"]
        } else {
            vec!["odoo"]
        };
        let payload = json!({
            "action": kind,
            "database_id": database_id,
            "recovery_point_id": command.recovery_point_id,
        });
        let operation_id = Store::enqueue(
            &mut transaction,
            NewOperation {
                kind: OperationKind::TenantLifecycle,
                workshop_id: Some(authority.workshop_id),
                target_user_id: None,
                desired_epoch: None,
                payload: &payload,
                requested_by: Some(authority.principal_id),
                correlation_id: command.correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            command.trace_context,
        )
        .await?;
        sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,operation_id,kind,label,requested_by,component_scope,format_version) values($1,$2,$3,$4,$5,$6,$7,$8,'mb-workshop-recovery-v2')")
            .bind(command.recovery_point_id).bind(authority.workshop_id).bind(database_id)
            .bind(operation_id).bind(kind).bind(command.label).bind(authority.principal_id)
            .bind(&component_scope).execute(&mut *transaction).await
            .map_err(PersistenceError::from)?;
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),$3,$4,'workshop_recovery_point',$5,$6,'accepted',jsonb_build_object('command_id',$7,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$7")
            .bind(Uuid::new_v4()).bind(authority.principal_id).bind(authority.workshop_id)
            .bind(&command_kind).bind(command.recovery_point_id.to_string())
            .bind(command.correlation_id).bind(command_id).execute(&mut *transaction).await
            .map_err(PersistenceError::from)?;
        let body = json!({"id":command.recovery_point_id,"operation_id":operation_id});
        transaction
            .complete_command(
                command_id,
                CommandResult {
                    operation_id: Some(operation_id),
                    response_status: 202,
                    response_body: Some(&body),
                    result_ref: None,
                },
            )
            .await?;
        transaction.commit().await?;
        Ok(RecoveryMutationOutcome { status: 202, body })
    }

    /// Atomically admits, schedules, audits, and records a database restore.
    pub async fn restore_database(
        &self,
        command: RestoreDatabaseCommand<'_>,
    ) -> Result<RecoveryMutationOutcome, RecoveryPersistenceError> {
        let authority = command.authority;
        let semantic = json!({
            "recovery_point_id": command.recovery_point_id,
            "confirmation": command.confirmation,
        });
        let mut transaction = self.tenant_store.begin(authority.workshop_id).await?;
        revalidate_authority(
            &mut transaction,
            authority,
            WorkshopPermission::ManageDatabase,
        )
        .await?;
        let confirmation_matches = sqlx::query_scalar::<_, bool>(
            "select slug=$2 from control.workshops where id=$1 for share",
        )
        .bind(authority.workshop_id)
        .bind(command.confirmation)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(RecoveryPersistenceError::NotFound)?;
        if !confirmation_matches {
            return Err(RecoveryPersistenceError::Validation(
                "confirmation must exactly match the workshop slug",
            ));
        }
        let command_scope = format!("workshop:{}:database", authority.workshop_id);
        let command_id = match transaction
            .admit_command(NewCommand {
                actor_user_id: authority.principal_id,
                scope: &command_scope,
                command_kind: "database.restore",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                transaction.commit().await?;
                return Ok(RecoveryMutationOutcome {
                    status: response_status,
                    body: response_body.unwrap_or_else(|| json!({"replayed":true})),
                });
            }
            CommandAdmission::InProgress {
                command_id,
                operation_id,
            } => {
                transaction.commit().await?;
                return Ok(RecoveryMutationOutcome {
                    status: 202,
                    body: json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true}),
                });
            }
        };
        lock_recovery_lifecycle(&mut transaction, authority.workshop_id).await?;
        let database_id = sqlx::query_scalar::<_, Uuid>(
            "select id from control.odoo_databases
             where workshop_id=$1 and kind='primary' and deleted_at is null for share",
        )
        .bind(authority.workshop_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(RecoveryPersistenceError::Conflict(
            "Odoo database is not provisioned",
        ))?;
        ensure_recovery_lifecycle_idle(&mut transaction, authority.workshop_id).await?;
        // Read without a row lock, which this role may not take: only a lifecycle
        // operation changes a recovery point, and none runs at this point.
        let recovery = sqlx::query_as::<_, (Vec<String>, OffsetDateTime)>(
            "select component_scope,created_at from control.workshop_recovery_points
             where id=$1 and workshop_id=$2 and database_id=$3 and state='ready'
               and verification_state='verified' and storage_ref is not null
               and (expires_at is null or expires_at > now())",
        )
        .bind(command.recovery_point_id)
        .bind(authority.workshop_id)
        .bind(database_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(RecoveryPersistenceError::Validation(
            "recovery point is not ready and verified",
        ))?;
        let recovery_scope = recovery.0;
        // Tombstones are never changed, so they need no lock either.
        let tombstones = sqlx::query_as::<_, (Uuid, Vec<String>, bool)>(
            "select t.id,t.required_locations,control.erasure_lookup_available(t.id)
             from control.erasure_tombstones t
             where t.workshop_id=$1 and t.applies_before>$2
               and 'backups'=any(t.required_locations)
             order by t.sequence",
        )
        .bind(authority.workshop_id)
        .bind(recovery.1)
        .fetch_all(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
        if tombstones.iter().any(|row| !row.2) {
            return Err(RecoveryPersistenceError::Conflict(
                "this recovery point predates an erasure whose protected processor lookup is unavailable",
            ));
        }
        let documents_state = sqlx::query_scalar::<_, String>(
            "select state from control.workshop_modules
             where workshop_id=$1 and module_key='documents' for share",
        )
        .bind(authority.workshop_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
        let documents_enabled = documents_state.as_deref() == Some("enabled");
        if recovery_scope.iter().any(|item| item == "paperless") != documents_enabled {
            return Err(RecoveryPersistenceError::Validation(
                "recovery point module scope does not match the workshop",
            ));
        }
        let safety_scope = if documents_enabled {
            vec!["odoo", "paperless"]
        } else {
            vec!["odoo"]
        };
        let replay_required = !tombstones.is_empty();
        let tombstone_ids = tombstones.iter().map(|row| row.0).collect::<Vec<_>>();
        let payload = json!({
            "action": "restore",
            "database_id": database_id,
            "recovery_point_id": command.recovery_point_id,
            "safety_recovery_point_id": command.safety_recovery_point_id,
            "erasure_replay_required": replay_required,
            "erasure_tombstone_ids": tombstone_ids,
        });
        let operation_id = Store::enqueue(
            &mut transaction,
            NewOperation {
                kind: OperationKind::TenantLifecycle,
                workshop_id: Some(authority.workshop_id),
                target_user_id: None,
                desired_epoch: None,
                payload: &payload,
                requested_by: Some(authority.principal_id),
                correlation_id: command.correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            command.trace_context,
        )
        .await?;
        for (tombstone_id, required_locations, _) in &tombstones {
            let restored_locations = required_locations
                .iter()
                .filter(|location| recovery_scope.contains(location))
                .cloned()
                .collect::<Vec<_>>();
            if restored_locations.is_empty() {
                return Err(RecoveryPersistenceError::ContractDrift);
            }
            sqlx::query(
                "insert into control.erasure_restore_replays(
                   id,workshop_id,tombstone_id,recovery_point_id,operation_id,required_locations)
                 values($1,$2,$3,$4,$5,$6)",
            )
            .bind(Uuid::new_v4())
            .bind(authority.workshop_id)
            .bind(tombstone_id)
            .bind(command.recovery_point_id)
            .bind(operation_id)
            .bind(restored_locations)
            .execute(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?;
        }
        sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,operation_id,kind,label,requested_by,component_scope,format_version) values($1,$2,$3,$4,'backup','Automatic pre-restore safety backup',$5,$6,'mb-workshop-recovery-v2')")
            .bind(command.safety_recovery_point_id).bind(authority.workshop_id).bind(database_id)
            .bind(operation_id).bind(authority.principal_id).bind(&safety_scope)
            .execute(&mut *transaction).await.map_err(PersistenceError::from)?;
        let updated = sqlx::query(
            "update control.odoo_databases set state='restoring' where id=$1 and workshop_id=$2",
        )
        .bind(database_id)
        .bind(authority.workshop_id)
        .execute(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected();
        if updated != 1 {
            return Err(RecoveryPersistenceError::ContractDrift);
        }
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),$3,'database.restore','workshop_recovery_point',$4,$5,'accepted',jsonb_build_object('command_id',$6,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$6")
            .bind(Uuid::new_v4()).bind(authority.principal_id).bind(authority.workshop_id)
            .bind(command.recovery_point_id.to_string()).bind(command.correlation_id).bind(command_id)
            .execute(&mut *transaction).await.map_err(PersistenceError::from)?;
        let body = json!({
            "operation_id": operation_id,
            "safety_recovery_point_id": command.safety_recovery_point_id,
        });
        transaction
            .complete_command(
                command_id,
                CommandResult {
                    operation_id: Some(operation_id),
                    response_status: 202,
                    response_body: Some(&body),
                    result_ref: None,
                },
            )
            .await?;
        transaction.commit().await?;
        Ok(RecoveryMutationOutcome { status: 202, body })
    }

    /// Atomically admits, schedules, audits, and completes database duplication.
    pub async fn duplicate_database(
        &self,
        command: DuplicateDatabaseCommand<'_>,
    ) -> Result<RecoveryMutationOutcome, RecoveryPersistenceError> {
        let authority = command.authority;
        let duplicate_ref = opaque_database_ref(command.duplicate_id);
        let semantic = json!({
            "label": command.label,
            "confirmation": command.confirmation,
        });
        let mut transaction = self.tenant_store.begin(authority.workshop_id).await?;
        revalidate_authority(
            &mut transaction,
            authority,
            WorkshopPermission::ManageDatabase,
        )
        .await?;
        let confirmation_matches = sqlx::query_scalar::<_, bool>(
            "select slug=$2 from control.workshops where id=$1 for share",
        )
        .bind(authority.workshop_id)
        .bind(command.confirmation)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(RecoveryPersistenceError::NotFound)?;
        if !confirmation_matches {
            return Err(RecoveryPersistenceError::Validation(
                "confirmation must exactly match the workshop slug",
            ));
        }
        let command_scope = format!("workshop:{}:database", authority.workshop_id);
        let command_id = match transaction
            .admit_command(NewCommand {
                actor_user_id: authority.principal_id,
                scope: &command_scope,
                command_kind: "database.duplicate",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                transaction.commit().await?;
                return Ok(RecoveryMutationOutcome {
                    status: response_status,
                    body: response_body.unwrap_or_else(|| json!({"replayed":true})),
                });
            }
            CommandAdmission::InProgress {
                command_id,
                operation_id,
            } => {
                transaction.commit().await?;
                return Ok(RecoveryMutationOutcome {
                    status: 202,
                    body: json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true}),
                });
            }
        };
        lock_recovery_lifecycle(&mut transaction, authority.workshop_id).await?;
        let source_id = sqlx::query_scalar::<_, Uuid>(
            "select id from control.odoo_databases where workshop_id=$1 and kind='primary'
             and deleted_at is null and state='ready' and routable=true",
        )
        .bind(authority.workshop_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(RecoveryPersistenceError::Conflict(
            "Odoo database is not provisioned",
        ))?;
        ensure_recovery_lifecycle_idle(&mut transaction, authority.workshop_id).await?;
        sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,label,state,source_database_id,routable) values($1,$2,'duplicate',$3,$4,'duplicating',$5,false)")
            .bind(command.duplicate_id).bind(authority.workshop_id).bind(&duplicate_ref)
            .bind(command.label).bind(source_id).execute(&mut *transaction).await
            .map_err(PersistenceError::from)?;
        let payload = json!({
            "action": "duplicate",
            "database_id": source_id,
            "target_database_id": command.duplicate_id,
            "routable": false,
        });
        let operation_id = Store::enqueue(
            &mut transaction,
            NewOperation {
                kind: OperationKind::TenantLifecycle,
                workshop_id: Some(authority.workshop_id),
                target_user_id: None,
                desired_epoch: None,
                payload: &payload,
                requested_by: Some(authority.principal_id),
                correlation_id: command.correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            command.trace_context,
        )
        .await?;
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),$3,'database.duplicate','odoo_database',$4,$5,'accepted',jsonb_build_object('command_id',$6,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$6")
            .bind(Uuid::new_v4()).bind(authority.principal_id).bind(authority.workshop_id)
            .bind(command.duplicate_id.to_string()).bind(command.correlation_id).bind(command_id)
            .execute(&mut *transaction).await.map_err(PersistenceError::from)?;
        let body = json!({"id":command.duplicate_id,"operation_id":operation_id,"routable":false});
        transaction
            .complete_command(
                command_id,
                CommandResult {
                    operation_id: Some(operation_id),
                    response_status: 202,
                    response_body: Some(&body),
                    result_ref: None,
                },
            )
            .await?;
        transaction.commit().await?;
        Ok(RecoveryMutationOutcome { status: 202, body })
    }
}

async fn lock_recovery_lifecycle(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<(), RecoveryPersistenceError> {
    sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(workshop_id.to_string())
        .execute(&mut **transaction)
        .await
        .map_err(PersistenceError::from)?;
    Ok(())
}

async fn ensure_recovery_lifecycle_idle(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<(), RecoveryPersistenceError> {
    let active = sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.operations where workshop_id=$1 and kind='tenant.lifecycle' and state in ('pending','in_flight','awaiting_reconciliation'))
                or exists(select 1 from control.application_releases where status='upgrading')",
    )
    .bind(workshop_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    if active {
        return Err(RecoveryPersistenceError::Conflict(
            "another database operation is already running",
        ));
    }
    Ok(())
}

async fn revalidate_authority(
    transaction: &mut WorkshopTransaction<'_>,
    authority: RecoveryAuthority,
    permission: WorkshopPermission,
) -> Result<WorkshopRole, RecoveryPersistenceError> {
    let current = sqlx::query_as::<_, (String, i32)>(
        "select role,authority_epoch from control.memberships
         where workshop_id=$1 and user_id=$2 and status='active' for share",
    )
    .bind(authority.workshop_id)
    .bind(authority.principal_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?
    .ok_or(RecoveryPersistenceError::NotFound)?;
    let current_role =
        WorkshopRole::from_str(&current.0).map_err(|_| RecoveryPersistenceError::ContractDrift)?;
    if current_role != authority.role
        || current.1 != authority.authority_epoch
        || !current_role.allows(permission)
    {
        return Err(RecoveryPersistenceError::Forbidden);
    }
    Ok(current_role)
}
