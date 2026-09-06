//! Durable backup admission and recovery-rehearsal persistence workflows.

use control_domain::OperationKind;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{NewOperation, Store, TenantStore, W3cTraceContext};

/// A fleet-discovered nightly backup candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupCandidate {
    /// Owning workshop.
    pub workshop_id: Uuid,
    /// Ready primary database.
    pub database_id: Uuid,
    /// Active workshop owner requesting the backup.
    pub owner_user_id: Uuid,
}

/// A recoverable rehearsal candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RehearsalCandidate {
    /// Existing rehearsal identifier for a retry, or absent for a new rehearsal.
    pub rehearsal_id: Option<Uuid>,
    /// Owning workshop.
    pub workshop_id: Uuid,
    /// Verified recovery point.
    pub recovery_point_id: Uuid,
}

/// A fenced rehearsal claim that may be sent to the deployment driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RehearsalClaim {
    /// Rehearsal identifier.
    pub rehearsal_id: Uuid,
    /// Owning workshop.
    pub workshop_id: Uuid,
    /// Verified recovery point.
    pub recovery_point_id: Uuid,
    /// Lease fence.
    pub lease_token: Uuid,
    /// Current attempt number.
    pub attempt: i32,
    /// Maximum attempt count.
    pub max_attempts: i32,
}

/// Safe rehearsal completion supplied after the external effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RehearsalResult {
    /// Whether the driver proved successful completion.
    pub succeeded: bool,
    /// Stable non-sensitive failure class.
    pub safe_error: Option<&'static str>,
    /// Whether another attempt may be scheduled.
    pub retryable: bool,
}

/// Bounded backup persistence failure.
#[derive(Debug, thiserror::Error)]
pub enum BackupPersistenceError {
    /// PostgreSQL state was unavailable or rejected the operation.
    #[error("backup persistence unavailable")]
    Unavailable,
    /// A fenced mutation did not affect exactly its claimed row.
    #[error("backup persistence contract drift")]
    ContractDrift,
}

/// Persistence capability for backup scheduling and recovery rehearsal claims.
#[derive(Clone)]
pub struct BackupSchedulerPersistence {
    store: Store,
    tenant_store: TenantStore,
    scheduler_id: Uuid,
}

impl BackupSchedulerPersistence {
    /// Constructs the capability from the application store.
    #[must_use]
    pub fn new(store: Store, scheduler_id: Uuid) -> Self {
        let tenant_store = store.worker_tenant_scope();
        Self {
            store,
            tenant_store,
            scheduler_id,
        }
    }

    /// Discovers bounded nightly backup candidates.
    pub async fn due_backups(&self) -> Result<Vec<BackupCandidate>, BackupPersistenceError> {
        sqlx::query_as::<_, (Uuid, Uuid, Uuid)>(
            "select workshop_id,database_id,owner_user_id from control.discover_due_backup_memberships(100)",
        )
        .fetch_all(self.store.pool())
        .await
        .map(|rows| rows.into_iter().map(|(workshop_id, database_id, owner_user_id)| BackupCandidate { workshop_id, database_id, owner_user_id }).collect())
        .map_err(|_| BackupPersistenceError::Unavailable)
    }

    /// Atomically revalidates and admits one nightly backup.
    pub async fn admit_backup(
        &self,
        candidate: BackupCandidate,
        trace_context: W3cTraceContext,
    ) -> Result<bool, BackupPersistenceError> {
        let mut tx = self
            .tenant_store
            .begin(candidate.workshop_id)
            .await
            .map_err(|_| BackupPersistenceError::Unavailable)?;
        sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind(candidate.workshop_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(|_| BackupPersistenceError::Unavailable)?;
        let owned = sqlx::query_scalar::<_, bool>("select exists(select 1 from control.odoo_databases database join control.memberships owner on owner.workshop_id=database.workshop_id and owner.user_id=$3 and owner.role='owner' and owner.status='active' where database.id=$2 and database.workshop_id=$1 and database.kind='primary' and database.state='ready' and database.deleted_at is null)")
            .bind(candidate.workshop_id).bind(candidate.database_id).bind(candidate.owner_user_id).fetch_one(&mut *tx).await.map_err(|_| BackupPersistenceError::Unavailable)?;
        let lifecycle = sqlx::query_scalar::<_, bool>("select exists(select 1 from control.operations where workshop_id=$1 and kind='tenant.lifecycle' and state in ('pending','in_flight','awaiting_reconciliation'))")
            .bind(candidate.workshop_id).fetch_one(&mut *tx).await.map_err(|_| BackupPersistenceError::Unavailable)?;
        let recent = sqlx::query_scalar::<_, bool>("select exists(select 1 from control.workshop_recovery_points where workshop_id=$1 and kind='backup' and created_at > now()-interval '24 hours' and state in ('queued','creating','ready'))")
            .bind(candidate.workshop_id).fetch_one(&mut *tx).await.map_err(|_| BackupPersistenceError::Unavailable)?;
        if !owned || lifecycle || recent {
            tx.rollback()
                .await
                .map_err(|_| BackupPersistenceError::Unavailable)?;
            return Ok(false);
        }
        let documents = sqlx::query_scalar::<_, bool>("select exists(select 1 from control.workshop_modules where workshop_id=$1 and module_key='documents' and state='enabled')")
            .bind(candidate.workshop_id).fetch_one(&mut *tx).await.map_err(|_| BackupPersistenceError::Unavailable)?;
        let scope = if documents {
            vec!["odoo", "paperless"]
        } else {
            vec!["odoo"]
        };
        let recovery = Uuid::new_v4();
        let correlation = Uuid::new_v4();
        let date = OffsetDateTime::now_utc().date();
        let attempts = sqlx::query_scalar::<_, i64>("select count(*) from control.workshop_recovery_points where workshop_id=$1 and kind='backup' and created_at::date=$2")
            .bind(candidate.workshop_id).bind(date).fetch_one(&mut *tx).await.map_err(|_| BackupPersistenceError::Unavailable)?;
        let key = if attempts == 0 {
            format!("nightly-backup:{}:{date}", candidate.workshop_id)
        } else {
            format!(
                "nightly-backup:{}:{date}:retry-{}",
                candidate.workshop_id,
                attempts + 1
            )
        };
        let payload = json!({"action":"backup","database_id":candidate.database_id,"recovery_point_id":recovery});
        let operation = Store::enqueue(
            tx.as_transaction(),
            NewOperation {
                kind: OperationKind::TenantLifecycle,
                workshop_id: Some(candidate.workshop_id),
                target_user_id: None,
                desired_epoch: None,
                payload: &payload,
                requested_by: Some(candidate.owner_user_id),
                correlation_id: correlation,
                idempotency_key: &key,
            },
            trace_context,
        )
        .await
        .map_err(|_| BackupPersistenceError::Unavailable)?;
        let inserted = sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,operation_id,kind,label,requested_by,component_scope,format_version) values($1,$2,$3,$4,'backup','Nightly workshop backup',$5,$6,'mb-workshop-recovery-v2')")
            .bind(recovery).bind(candidate.workshop_id).bind(candidate.database_id).bind(operation).bind(candidate.owner_user_id).bind(&scope).execute(&mut *tx).await.map_err(|_| BackupPersistenceError::Unavailable)?.rows_affected();
        if inserted != 1 {
            return Err(BackupPersistenceError::ContractDrift);
        }
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) values($1,null,$2,'database.backup.schedule','workshop_recovery_point',$3,$4,'accepted',$5)")
            .bind(Uuid::new_v4()).bind(candidate.workshop_id).bind(recovery.to_string()).bind(correlation).bind(json!({"schedule":"nightly","requested_for_owner":candidate.owner_user_id})).execute(&mut *tx).await.map_err(|_| BackupPersistenceError::Unavailable)?;
        tx.commit()
            .await
            .map_err(|_| BackupPersistenceError::Unavailable)?;
        Ok(true)
    }

    /// Discovers retryable or expired rehearsal claims.
    pub async fn rehearsal_retries(
        &self,
    ) -> Result<Vec<RehearsalCandidate>, BackupPersistenceError> {
        sqlx::query_as::<_, (Uuid, Uuid, Uuid)>("select h.id,h.workshop_id,h.recovery_point_id from control.workshop_recovery_rehearsals h join control.workshop_recovery_points r on r.id=h.recovery_point_id and r.workshop_id=h.workshop_id where ((h.state='failed' and h.next_attempt_at <= now()) or (h.state='running' and h.lease_expires_at <= now())) and h.attempt < h.max_attempts and r.state='ready' and r.verification_state='verified' and (r.expires_at is null or r.expires_at > now()) order by h.finished_at limit 20")
            .fetch_all(self.store.pool()).await.map(|rows| rows.into_iter().map(|(rehearsal_id, workshop_id, recovery_point_id)| RehearsalCandidate { rehearsal_id: Some(rehearsal_id), workshop_id, recovery_point_id }).collect()).map_err(|_| BackupPersistenceError::Unavailable)
    }

    /// Discovers new verified recovery points eligible for rehearsal.
    pub async fn due_rehearsals(
        &self,
        limit: i64,
    ) -> Result<Vec<RehearsalCandidate>, BackupPersistenceError> {
        sqlx::query_as::<_, (Uuid, Uuid)>("select distinct on (r.workshop_id) r.workshop_id,r.id from control.workshop_recovery_points r where r.kind='backup' and r.state='ready' and r.verification_state='verified' and r.storage_location='s3' and (r.expires_at is null or r.expires_at > now()) and not exists (select 1 from control.workshop_recovery_rehearsals h where h.workshop_id=r.workshop_id and ((h.state='succeeded' and h.started_at > now()-interval '30 days') or (h.recovery_point_id=r.id and h.started_at > now()-interval '24 hours'))) order by r.workshop_id,r.ready_at desc nulls last limit $1")
            .bind(limit).fetch_all(self.store.pool()).await.map(|rows| rows.into_iter().map(|(workshop_id, recovery_point_id)| RehearsalCandidate { rehearsal_id: None, workshop_id, recovery_point_id }).collect()).map_err(|_| BackupPersistenceError::Unavailable)
    }

    /// Atomically claims a retry or new rehearsal candidate.
    pub async fn claim_rehearsal(
        &self,
        candidate: RehearsalCandidate,
    ) -> Result<Option<RehearsalClaim>, BackupPersistenceError> {
        let mut tx = self
            .tenant_store
            .begin(candidate.workshop_id)
            .await
            .map_err(|_| BackupPersistenceError::Unavailable)?;
        let rehearsal = candidate.rehearsal_id.unwrap_or_else(Uuid::new_v4);
        let lease_token = Uuid::new_v4();
        let query = if candidate.rehearsal_id.is_some() {
            "update control.workshop_recovery_rehearsals rehearsal set state='running',started_at=now(),finished_at=null,safe_error=null,next_attempt_at=null,attempt=attempt+1,lease_owner=$4,lease_token=$5,lease_expires_at=now()+interval '20 minutes' where rehearsal.id=$1 and rehearsal.workshop_id=$2 and rehearsal.recovery_point_id=$3 and ((rehearsal.state='failed' and rehearsal.next_attempt_at<=now()) or (rehearsal.state='running' and rehearsal.lease_expires_at<=now())) and rehearsal.attempt < rehearsal.max_attempts and exists(select 1 from control.workshop_recovery_points recovery where recovery.id=rehearsal.recovery_point_id and recovery.workshop_id=rehearsal.workshop_id and recovery.state='ready' and recovery.verification_state='verified' and (recovery.expires_at is null or recovery.expires_at>now())) returning rehearsal.attempt,rehearsal.max_attempts"
        } else {
            "insert into control.workshop_recovery_rehearsals(id,recovery_point_id,workshop_id,state,attempt,lease_owner,lease_token,lease_expires_at) select $1,recovery.id,recovery.workshop_id,'running',1,$4,$5,now()+interval '20 minutes' from control.workshop_recovery_points recovery where recovery.id=$3 and recovery.workshop_id=$2 and recovery.kind='backup' and recovery.state='ready' and recovery.verification_state='verified' and recovery.storage_location='s3' and (recovery.expires_at is null or recovery.expires_at>now()) and not exists(select 1 from control.workshop_recovery_rehearsals existing where existing.workshop_id=$2 and existing.state='running') on conflict do nothing returning attempt,max_attempts"
        };
        let claimed = sqlx::query_as::<_, (i32, i32)>(query)
            .bind(rehearsal)
            .bind(candidate.workshop_id)
            .bind(candidate.recovery_point_id)
            .bind(self.scheduler_id)
            .bind(lease_token)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| BackupPersistenceError::Unavailable)?;
        tx.commit()
            .await
            .map_err(|_| BackupPersistenceError::Unavailable)?;
        Ok(claimed.map(|(attempt, max_attempts)| RehearsalClaim {
            rehearsal_id: rehearsal,
            workshop_id: candidate.workshop_id,
            recovery_point_id: candidate.recovery_point_id,
            lease_token,
            attempt,
            max_attempts,
        }))
    }

    /// Records a driver result against the exact fenced rehearsal claim.
    pub async fn complete_rehearsal(
        &self,
        claim: RehearsalClaim,
        result: RehearsalResult,
    ) -> Result<(), BackupPersistenceError> {
        let retry_delay_seconds = 60_i64
            * (1_i64
                << u32::try_from((claim.attempt - 1).min(6))
                    .map_err(|_| BackupPersistenceError::ContractDrift)?);
        let retry_at = result.retryable && claim.attempt < claim.max_attempts;
        let state = if result.succeeded {
            "succeeded"
        } else {
            "failed"
        };
        let mut tx = self
            .tenant_store
            .begin(claim.workshop_id)
            .await
            .map_err(|_| BackupPersistenceError::Unavailable)?;
        let changed = sqlx::query("update control.workshop_recovery_rehearsals set state=$4,safe_error=$5,finished_at=now(),next_attempt_at=case when $8 then now()+$9*interval '1 second' else null end,lease_owner=null,lease_token=null,lease_expires_at=null where id=$1 and workshop_id=$2 and recovery_point_id=$3 and state='running' and lease_owner=$6 and lease_token=$7")
            .bind(claim.rehearsal_id).bind(claim.workshop_id).bind(claim.recovery_point_id).bind(state).bind(result.safe_error).bind(self.scheduler_id).bind(claim.lease_token).bind(retry_at).bind(retry_delay_seconds).execute(&mut *tx).await.map_err(|_| BackupPersistenceError::Unavailable)?.rows_affected();
        if changed != 1 {
            return Err(BackupPersistenceError::ContractDrift);
        }
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) values($1,null,$2,'database.recovery.rehearse','workshop_recovery_point',$3,$4,$5,$6)")
            .bind(Uuid::new_v4()).bind(claim.workshop_id).bind(claim.recovery_point_id.to_string()).bind(claim.rehearsal_id).bind(state).bind(json!({"rehearsal_id":claim.rehearsal_id,"safe_error":result.safe_error,"attempt":claim.attempt,"retry_scheduled":retry_at})).execute(&mut *tx).await.map_err(|_| BackupPersistenceError::Unavailable)?;
        tx.commit()
            .await
            .map_err(|_| BackupPersistenceError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistence_error_never_exposes_sqlx() {
        assert_eq!(
            BackupPersistenceError::Unavailable.to_string(),
            "backup persistence unavailable"
        );
    }

    #[test]
    fn retry_result_is_explicit_and_secret_free() {
        let result = RehearsalResult {
            succeeded: false,
            safe_error: Some("driver_unavailable"),
            retryable: true,
        };
        assert!(result.retryable);
        assert_eq!(result.safe_error, Some("driver_unavailable"));
    }
}
