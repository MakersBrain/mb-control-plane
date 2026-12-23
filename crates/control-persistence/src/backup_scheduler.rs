//! Durable nightly backup admission.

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

/// Persistence capability for nightly backup admission.
#[derive(Clone)]
pub struct BackupSchedulerPersistence {
    store: Store,
    tenant_store: TenantStore,
}

impl BackupSchedulerPersistence {
    /// Constructs the capability from the application store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        let tenant_store = store.worker_tenant_scope();
        Self {
            store,
            tenant_store,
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
}
