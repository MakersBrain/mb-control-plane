//! Durable lifecycle admission and route-projection capabilities.

use control_domain::IntegrationError;
use sqlx::PgConnection;
use thiserror::Error;
use uuid::Uuid;

use crate::route_projection::{self, CommittedRouteProjection};
use crate::{LeasedOperation, PersistenceError, TenantStore};

/// Counts in-flight invoice operations within an already authenticated tenant transaction.
pub async fn count_in_flight_invoice_operations(
    connection: &mut PgConnection,
    workshop: Uuid,
) -> Result<i64, PersistenceError> {
    sqlx::query_scalar(
        "select count(*) from control.operations
          where workshop_id=$1 and kind='invoice.capture' and state='in_flight'",
    )
    .bind(workshop)
    .fetch_one(connection)
    .await
    .map_err(PersistenceError::from)
}

/// Closed lifecycle resource target supplied by the worker application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleTarget {
    /// Creates an operator snapshot.
    Snapshot {
        /// Primary database being snapshotted.
        database: Uuid,
        /// Recovery point receiving the snapshot.
        recovery: Uuid,
    },
    /// Creates a retained backup.
    Backup {
        /// Primary database being backed up.
        database: Uuid,
        /// Recovery point receiving the backup.
        recovery: Uuid,
    },
    /// Creates the final backup and deletes the workshop.
    Delete {
        /// Primary database being quarantined.
        database: Uuid,
        /// Final recovery point receiving the backup.
        recovery: Uuid,
    },
    /// Restores a verified recovery point.
    Restore {
        /// Primary database receiving the restore.
        database: Uuid,
        /// Verified recovery point being restored.
        source_recovery: Uuid,
        /// Safety backup created before restore.
        safety_recovery: Uuid,
        /// Whether restored erasure tombstones must be replayed.
        replay_erasures: bool,
    },
    /// Creates a non-routable duplicate database.
    Duplicate {
        /// Primary source database.
        source_database: Uuid,
        /// Non-routable duplicate target.
        target_database: Uuid,
    },
}

use LifecycleTarget as LifecycleCommand;

/// Bounded lifecycle persistence failure.
#[derive(Debug, Error)]
pub enum LifecyclePersistenceError {
    /// The lifecycle contract or resource ownership did not match durable state.
    #[error("lifecycle durable contract drift")]
    ContractDrift,
    /// The exact operation attempt lost authority.
    #[error("lifecycle operation authority was lost")]
    LeaseLost,
    /// PostgreSQL rejected or failed the request.
    #[error("lifecycle persistence request failed")]
    Persistence(#[from] PersistenceError),
}

fn route_error(error: IntegrationError) -> LifecyclePersistenceError {
    match error {
        IntegrationError::UnknownOutcome => LifecyclePersistenceError::LeaseLost,
        IntegrationError::ContractDrift | IntegrationError::NotFound => {
            LifecyclePersistenceError::ContractDrift
        }
        IntegrationError::Unauthorized
        | IntegrationError::Rejected
        | IntegrationError::RateLimited { .. }
        | IntegrationError::Unavailable
        | IntegrationError::TooLarge => {
            LifecyclePersistenceError::Persistence(PersistenceError::Unavailable)
        }
    }
}

/// Locks delete ownership, commits its tombstone projection, and returns the
/// only capability accepted by route I/O.
pub async fn commit_delete_tombstone(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    database_id: Uuid,
    recovery_id: Uuid,
) -> Result<CommittedRouteProjection, LifecyclePersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    route_projection::lock_authority(&mut transaction, operation)
        .await
        .map_err(route_error)?;
    let source_locked = sqlx::query_scalar::<_, bool>("select true from control.workshops workshop join control.odoo_databases database on database.workshop_id=workshop.id and database.id=$2 join control.workshop_recovery_points recovery on recovery.workshop_id=workshop.id and recovery.database_id=database.id and recovery.id=$3 and recovery.operation_id=$4 and recovery.kind='backup' join control.workshop_deletions deletion on deletion.workshop_id=workshop.id and deletion.operation_id=$4 and deletion.final_recovery_point_id=recovery.id where workshop.id=$1 and workshop.status in ('restricted','deleting') and database.kind='primary' and database.deleted_at is null for update of workshop,database,recovery,deletion")
        .bind(workshop_id).bind(database_id).bind(recovery_id).bind(operation.id)
        .fetch_optional(&mut *transaction).await.map_err(PersistenceError::from)?.unwrap_or(false);
    if !source_locked {
        return Err(LifecyclePersistenceError::ContractDrift);
    }
    let tombstone = route_projection::materialize_tombstone(&mut transaction, operation)
        .await
        .map_err(route_error)?;
    route_projection::commit_projection(transaction, tombstone)
        .await
        .map_err(Into::into)
}

fn map_changed(changed: u64) -> Result<(), LifecyclePersistenceError> {
    if changed == 1 {
        Ok(())
    } else {
        Err(LifecyclePersistenceError::ContractDrift)
    }
}

async fn validate_ownership(
    transaction: &mut crate::WorkshopTransaction<'_>,
    operation: &LeasedOperation,
    command: LifecycleCommand,
) -> Result<(), LifecyclePersistenceError> {
    route_projection::lock_current_operation(transaction, operation)
        .await
        .map_err(route_error)?;
    let workshop = transaction.workshop_id();
    let owned = match command {
        LifecycleCommand::Snapshot { database, recovery } | LifecycleCommand::Backup { database, recovery } | LifecycleCommand::Delete { database, recovery } => {
            let kind = if matches!(command, LifecycleCommand::Snapshot { .. }) { "snapshot" } else { "backup" };
            sqlx::query_scalar::<_, bool>("select exists(select 1 from control.odoo_databases d join control.workshop_recovery_points r on r.database_id=d.id and r.workshop_id=d.workshop_id where d.id=$1 and d.workshop_id=$2 and d.kind='primary' and r.id=$3 and r.operation_id=$4 and r.kind=$5 and ($6=false or exists(select 1 from control.workshop_deletions deletion where deletion.workshop_id=$2 and deletion.operation_id=$4 and deletion.final_recovery_point_id=$3)))")
                .bind(database).bind(workshop).bind(recovery).bind(operation.id).bind(kind).bind(matches!(command, LifecycleCommand::Delete { .. })).fetch_one(&mut **transaction).await.map_err(PersistenceError::from)?
        }
        LifecycleCommand::Restore { database, source_recovery: source, safety_recovery: safety, .. } => {
            sqlx::query_scalar::<_, bool>("select exists(select 1 from control.odoo_databases d join control.workshop_recovery_points source on source.database_id=d.id and source.workshop_id=d.workshop_id join control.workshop_recovery_points safety on safety.database_id=d.id and safety.workshop_id=d.workshop_id where d.id=$1 and d.workshop_id=$2 and d.kind='primary' and source.id=$3 and source.state='ready' and source.verification_state='verified' and source.storage_ref is not null and (source.expires_at is null or source.expires_at>now()) and safety.id=$4 and safety.operation_id=$5 and safety.kind='backup')")
                .bind(database).bind(workshop).bind(source).bind(safety).bind(operation.id).fetch_one(&mut **transaction).await.map_err(PersistenceError::from)?
        }
        LifecycleCommand::Duplicate { source_database: source, target_database: target } => {
            sqlx::query_scalar::<_, bool>("select exists(select 1 from control.odoo_databases source join control.odoo_databases target on target.source_database_id=source.id and target.workshop_id=source.workshop_id where source.id=$1 and source.workshop_id=$2 and source.kind='primary' and source.deleted_at is null and target.id=$3 and target.kind='duplicate' and target.state='duplicating' and target.routable=false and target.deleted_at is null)")
                .bind(source).bind(workshop).bind(target).fetch_one(&mut **transaction).await.map_err(PersistenceError::from)?
        }
    };
    if owned {
        Ok(())
    } else {
        Err(LifecyclePersistenceError::ContractDrift)
    }
}

/// Validates restore ownership in a committed transaction before maintenance I/O.
pub async fn validate_restore_ownership(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    command: LifecycleCommand,
) -> Result<(), LifecyclePersistenceError> {
    let mut transaction = store.begin(workshop).await?;
    validate_ownership(&mut transaction, operation, command).await?;
    transaction.commit().await.map_err(Into::into)
}

/// Reports whether this operation already restored the workshop. The restore
/// date of the database is no proof: a later restore changes it too.
pub async fn restore_is_finalized(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    command: LifecycleCommand,
) -> Result<bool, LifecyclePersistenceError> {
    let LifecycleCommand::Restore {
        database,
        safety_recovery,
        replay_erasures,
        ..
    } = command
    else {
        return Ok(false);
    };
    let mut transaction = store.begin(workshop).await?;
    route_projection::lock_current_operation(&mut transaction, operation)
        .await
        .map_err(route_error)?;
    let finalized = sqlx::query_scalar::<_, bool>("select exists(select 1 from control.odoo_databases database where database.id=$1 and database.workshop_id=$2 and database.kind='primary' and database.state='ready') and exists(select 1 from control.operations operation where operation.id=$4 and operation.progress_phase='restored') and exists(select 1 from control.workshop_recovery_points recovery where recovery.id=$3 and recovery.workshop_id=$2 and recovery.operation_id=$4 and recovery.state='ready' and recovery.verification_state='verified') and ($5=false or not exists(select 1 from control.erasure_restore_replays replay where replay.operation_id=$4 and replay.state<>'complete'))")
        .bind(database).bind(workshop).bind(safety_recovery).bind(operation.id).bind(replay_erasures).fetch_one(&mut *transaction).await.map_err(PersistenceError::from)?;
    transaction.commit().await?;
    Ok(finalized)
}

/// Reports whether a non-restore lifecycle command already reached its terminal state.
pub async fn command_is_finalized(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    command: LifecycleCommand,
) -> Result<bool, LifecyclePersistenceError> {
    let mut tx = store.begin(workshop).await?;
    route_projection::lock_current_operation(&mut tx, operation)
        .await
        .map_err(route_error)?;
    let finalized = match command {
        LifecycleCommand::Snapshot { database, recovery }
        | LifecycleCommand::Backup { database, recovery } => sqlx::query_scalar::<_, bool>("select exists(select 1 from control.odoo_databases where id=$1 and workshop_id=$2 and state='ready') and exists(select 1 from control.workshop_recovery_points where id=$3 and workshop_id=$2 and operation_id=$4 and state='ready' and verification_state='verified')").bind(database).bind(workshop).bind(recovery).bind(operation.id).fetch_one(&mut *tx).await.map_err(PersistenceError::from)?,
        LifecycleCommand::Delete { database, recovery } => sqlx::query_scalar::<_, bool>("select exists(select 1 from control.odoo_databases where id=$1 and workshop_id=$2 and state='suspended') and exists(select 1 from control.workshop_recovery_points where id=$3 and workshop_id=$2 and operation_id=$4 and state='ready' and verification_state='verified') and exists(select 1 from control.workshop_deletions where workshop_id=$2 and operation_id=$4 and final_recovery_point_id=$3 and state='retained') and exists(select 1 from control.workshops where id=$2 and status='deleted')").bind(database).bind(workshop).bind(recovery).bind(operation.id).fetch_one(&mut *tx).await.map_err(PersistenceError::from)?,
        LifecycleCommand::Duplicate { target_database, .. } => sqlx::query_scalar::<_, bool>("select exists(select 1 from control.odoo_databases where id=$1 and workshop_id=$2 and kind='duplicate' and routable=false and state='ready')").bind(target_database).bind(workshop).fetch_one(&mut *tx).await.map_err(PersistenceError::from)?,
        LifecycleCommand::Restore { .. } => false,
    };
    tx.commit().await?;
    Ok(finalized)
}

/// Reports whether the operation's driver receipt is already durably verified.
pub async fn receipt_is_ready(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    command: LifecycleTarget,
) -> Result<bool, LifecyclePersistenceError> {
    let recovery = match command {
        LifecycleTarget::Snapshot { recovery, .. }
        | LifecycleTarget::Backup { recovery, .. }
        | LifecycleTarget::Delete { recovery, .. } => recovery,
        // The driver marks the safety backup ready before it restores anything,
        // so that says nothing about the restore. Only the driver knows.
        LifecycleTarget::Restore { .. } | LifecycleTarget::Duplicate { .. } => return Ok(false),
    };
    let mut tx = store.begin(workshop).await?;
    route_projection::lock_current_operation(&mut tx, operation)
        .await
        .map_err(route_error)?;
    let ready = sqlx::query_scalar::<_, bool>("select exists(select 1 from control.workshop_recovery_points where id=$1 and workshop_id=$2 and operation_id=$3 and state='ready' and verification_state='verified' and storage_ref is not null and manifest_digest is not null)")
        .bind(recovery).bind(workshop).bind(operation.id).fetch_one(&mut *tx).await.map_err(PersistenceError::from)?;
    tx.commit().await?;
    Ok(ready)
}

/// Atomically admits the lifecycle resources and records preparing progress.
pub async fn prepare(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    command: LifecycleCommand,
) -> Result<(), LifecyclePersistenceError> {
    let mut transaction = store.begin(workshop).await?;
    validate_ownership(&mut transaction, operation, command).await?;
    map_changed(sqlx::query("update control.operations set progress_percent=2,progress_phase='preparing',progress_message='Preparing workshop recovery operation',progress_updated_at=now() where id=$1 and workshop_id=$2 and kind='tenant.lifecycle' and state='in_flight'").bind(operation.id).bind(workshop).execute(&mut *transaction).await.map_err(PersistenceError::from)?.rows_affected())?;
    match command {
        LifecycleCommand::Snapshot { database, recovery } | LifecycleCommand::Backup { database, recovery } | LifecycleCommand::Delete { database, recovery } => {
            map_changed(sqlx::query("update control.odoo_databases database set state='snapshotting' where id=$1 and workshop_id=$2 and state in ('ready','snapshotting') and exists(select 1 from control.workshop_recovery_points recovery where recovery.id=$3 and recovery.workshop_id=$2 and recovery.operation_id=$4 and (recovery.state in ('queued','failed','creating') or (database.state='snapshotting' and recovery.state='ready')))").bind(database).bind(workshop).bind(recovery).bind(operation.id).execute(&mut *transaction).await.map_err(PersistenceError::from)?.rows_affected())?;
            map_changed(sqlx::query("update control.workshop_recovery_points set state=case when state='ready' then state else 'creating' end,verification_state=case when state='ready' then verification_state else 'pending' end where id=$1 and workshop_id=$2 and operation_id=$3 and state in ('queued','failed','creating','ready')").bind(recovery).bind(workshop).bind(operation.id).execute(&mut *transaction).await.map_err(PersistenceError::from)?.rows_affected())?;
            if matches!(command, LifecycleCommand::Delete { .. }) {
                map_changed(sqlx::query("update control.workshop_deletions set state='quarantining',failure_class=null where workshop_id=$1 and operation_id=$2 and final_recovery_point_id=$3 and state in ('scheduled','quarantining')").bind(workshop).bind(operation.id).bind(recovery).execute(&mut *transaction).await.map_err(PersistenceError::from)?.rows_affected())?;
                map_changed(sqlx::query("update control.workshops set status='deleting' where id=$1 and status in ('restricted','deleting')").bind(workshop).execute(&mut *transaction).await.map_err(PersistenceError::from)?.rows_affected())?;
            }
        }
        LifecycleCommand::Restore { database, safety_recovery, .. } => {
            map_changed(sqlx::query("update control.odoo_databases set state='restoring' where id=$1 and workshop_id=$2 and state in ('ready','restoring')").bind(database).bind(workshop).execute(&mut *transaction).await.map_err(PersistenceError::from)?.rows_affected())?;
            map_changed(sqlx::query("update control.workshop_recovery_points set state=case when state='ready' then state else 'creating' end,verification_state=case when state='ready' then verification_state else 'pending' end where id=$1 and workshop_id=$2 and operation_id=$3 and state in ('queued','failed','creating','ready')").bind(safety_recovery).bind(workshop).bind(operation.id).execute(&mut *transaction).await.map_err(PersistenceError::from)?.rows_affected())?;
        }
        LifecycleCommand::Duplicate { target_database, .. } => map_changed(sqlx::query("update control.odoo_databases set state='duplicating' where id=$1 and workshop_id=$2 and kind='duplicate' and routable=false and state in ('duplicating','failed')").bind(target_database).bind(workshop).execute(&mut *transaction).await.map_err(PersistenceError::from)?.rows_affected())?,
    }
    transaction.commit().await.map_err(Into::into)
}

/// One validated recovery component returned by the driver.
pub struct RecoveryComponent<'a> {
    /// Component name.
    pub name: &'a str,
    /// Object-storage path.
    pub path: &'a str,
    /// Stored byte count.
    pub size_bytes: i64,
    /// Stored SHA-256 digest.
    pub digest: &'a str,
    /// Optional plaintext SHA-256 digest.
    pub plaintext_digest: Option<&'a str>,
}

/// Validated recovery receipt returned by the lifecycle driver.
pub struct RecoveryReceipt<'a> {
    /// Stable storage reference.
    pub storage_ref: &'a str,
    /// Total stored byte count.
    pub size_bytes: i64,
    /// Manifest digest.
    pub manifest_digest: &'a str,
    /// Backup format version.
    pub format_version: &'a str,
    /// Bounded storage location.
    pub storage_location: &'a str,
    /// Source release identifier.
    pub source_release: &'a str,
    /// Optional Paperless version.
    pub paperless_version: Option<&'a str>,
    /// Optional encryption key identifier.
    pub encryption_key_id: Option<&'a str>,
    /// Optional object prefix.
    pub object_prefix: Option<&'a str>,
    /// Optional archive object key.
    pub archive_object_key: Option<&'a str>,
    /// Optional archive byte count.
    pub archive_size_bytes: Option<i64>,
    /// Optional archive digest.
    pub archive_digest: Option<&'a str>,
    /// Retention period in days.
    pub retention_days: i32,
    /// Exactly validated recovery components.
    pub components: Vec<RecoveryComponent<'a>>,
}

/// Records a complete recovery receipt and replaces its component rows atomically.
pub async fn record_recovery_ready(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    recovery: Uuid,
    receipt: RecoveryReceipt<'_>,
) -> Result<(), LifecyclePersistenceError> {
    let mut tx = store.begin(workshop).await?;
    route_projection::lock_current_operation(&mut tx, operation)
        .await
        .map_err(route_error)?;
    let changed = sqlx::query("update control.workshop_recovery_points set state='ready',storage_ref=$4,size_bytes=$5,ready_at=coalesce(ready_at,now()),verification_state='verified',verified_at=coalesce(verified_at,now()),manifest_digest=$6,format_version=$7,storage_location=$8,source_release=$9,paperless_version=$10,encryption_key_id=$11,object_prefix=$12,expires_at=case when kind='backup' and expires_at is null then now()+make_interval(days=>$13) else expires_at end,archive_object_key=$14,archive_size_bytes=$15,archive_digest=$16 where id=$1 and workshop_id=$2 and operation_id=$3 and state in ('creating','ready')")
        .bind(recovery).bind(workshop).bind(operation.id).bind(receipt.storage_ref).bind(receipt.size_bytes).bind(receipt.manifest_digest).bind(receipt.format_version).bind(receipt.storage_location).bind(receipt.source_release).bind(receipt.paperless_version).bind(receipt.encryption_key_id).bind(receipt.object_prefix).bind(receipt.retention_days).bind(receipt.archive_object_key).bind(receipt.archive_size_bytes).bind(receipt.archive_digest)
        .execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected();
    map_changed(changed)?;
    sqlx::query("delete from control.workshop_recovery_components component where component.recovery_point_id=$1 and exists(select 1 from control.workshop_recovery_points recovery where recovery.id=component.recovery_point_id and recovery.workshop_id=$2 and recovery.operation_id=$3)").bind(recovery).bind(workshop).bind(operation.id).execute(&mut *tx).await.map_err(PersistenceError::from)?;
    for component in receipt.components {
        sqlx::query("insert into control.workshop_recovery_components(recovery_point_id,workshop_id,component,object_key,size_bytes,digest,plaintext_digest,state,verified_at) values($1,$2,$3,$4,$5,$6,$7,'verified',now())")
            .bind(recovery).bind(workshop).bind(component.name).bind(component.path).bind(component.size_bytes).bind(component.digest).bind(component.plaintext_digest).execute(&mut *tx).await.map_err(PersistenceError::from)?;
    }
    tx.commit().await.map_err(Into::into)
}

/// Finalizes database and deletion state after a validated lifecycle receipt.
pub async fn finalize_resources(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    command: LifecycleCommand,
) -> Result<(), LifecyclePersistenceError> {
    let mut tx = store.begin(workshop).await?;
    route_projection::lock_current_operation(&mut tx, operation)
        .await
        .map_err(route_error)?;
    match command {
        LifecycleCommand::Snapshot { database, .. } | LifecycleCommand::Backup { database, .. } => map_changed(sqlx::query("update control.odoo_databases set state='ready' where id=$1 and workshop_id=$2 and state in ('snapshotting','ready')").bind(database).bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected())?,
        LifecycleCommand::Delete { database, recovery } => {
            map_changed(sqlx::query("update control.odoo_databases set state='suspended' where id=$1 and workshop_id=$2 and state in ('snapshotting','suspended')").bind(database).bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected())?;
            map_changed(sqlx::query("update control.workshop_deletions set state='retained',quarantined_at=coalesce(quarantined_at,now()),failure_class=null where workshop_id=$1 and operation_id=$2 and final_recovery_point_id=$3 and state in ('quarantining','retained')").bind(workshop).bind(operation.id).bind(recovery).execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected())?;
            map_changed(sqlx::query("update control.workshops set status='deleted',version=case when status='deleted' then version else version+1 end where id=$1 and status in ('deleting','deleted')").bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected())?;
            sqlx::query("update control.service_instances set health='suspended',safe_error_class=null,last_observed_at=now() where workshop_id=$1").bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?;
            sqlx::query("update control.carrier_secrets set state='deleted',deleted_at=now(),cleanup_pending_ref=null,version=version+1 where workshop_id=$1 and state<>'deleted'").bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?;
        }
        LifecycleCommand::Restore { database, .. } => {
            map_changed(sqlx::query("update control.odoo_databases set state='ready',last_restored_at=now() where id=$1 and workshop_id=$2 and state='restoring'").bind(database).bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected())?;
            map_changed(sqlx::query("update control.operations set progress_phase='restored',progress_updated_at=now() where id=$1 and workshop_id=$2").bind(operation.id).bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected())?;
        }
        LifecycleCommand::Duplicate { target_database, .. } => map_changed(sqlx::query("update control.odoo_databases set state='ready' where id=$1 and workshop_id=$2 and kind='duplicate' and routable=false and state in ('duplicating','ready')").bind(target_database).bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected())?,
    }
    tx.commit().await.map_err(Into::into)
}

/// Opens a workshop again after its restore failed and was undone.
pub async fn record_restore_undone(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    database: Uuid,
) -> Result<(), LifecyclePersistenceError> {
    let mut tx = store.begin(workshop).await?;
    route_projection::lock_current_operation(&mut tx, operation)
        .await
        .map_err(route_error)?;
    map_changed(sqlx::query("update control.odoo_databases set state='ready' where id=$1 and workshop_id=$2 and state in ('restoring','ready')").bind(database).bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected())?;
    map_changed(sqlx::query("update control.operations set progress_phase='restore_undone',progress_message='The restore failed. The workshop is as it was before. Start a new restore to try again.',progress_updated_at=now() where id=$1 and workshop_id=$2").bind(operation.id).bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected())?;
    tx.commit().await.map_err(Into::into)
}

/// One encrypted erasure replay and its durable completion set.
pub struct ErasureReplay {
    /// Replay row identifier.
    pub replay_id: Uuid,
    /// Tombstone identifier.
    pub tombstone_id: Uuid,
    /// Required provider locations.
    pub required_locations: Vec<String>,
    /// Already completed provider locations.
    pub completed_locations: Vec<String>,
    /// Stable subject key.
    pub subject_key: Uuid,
    /// Encryption key identifier.
    pub key_id: String,
    /// Authenticated-encryption nonce.
    pub nonce: Vec<u8>,
    /// Encrypted lookup payload.
    pub ciphertext: Vec<u8>,
}

/// Loads incomplete erasure replays and validates the empty terminal state.
pub async fn load_erasure_replays(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    recovery: Uuid,
) -> Result<Vec<ErasureReplay>, LifecyclePersistenceError> {
    let mut tx = store.begin(workshop).await?;
    route_projection::lock_current_operation(&mut tx, operation)
        .await
        .map_err(route_error)?;
    let rows = sqlx::query_as::<_, (Uuid, Uuid, Vec<String>, Vec<String>, Uuid, String, Vec<u8>, Vec<u8>)>("select r.id,t.id,r.required_locations,r.completed_locations,t.subject_key,l.key_id,l.nonce,l.ciphertext from control.erasure_restore_replays r join control.erasure_tombstones t on t.id=r.tombstone_id join control.workshop_recovery_points recovery on recovery.id=r.recovery_point_id join control.erasure_subject_lookups l on l.tombstone_id=t.id where r.operation_id=$1 and r.recovery_point_id=$2 and t.workshop_id=$3 and recovery.workshop_id=$3 and r.state<>'complete' order by t.sequence")
        .bind(operation.id).bind(recovery).bind(workshop).fetch_all(&mut *tx).await.map_err(PersistenceError::from)?;
    if rows.is_empty() {
        let complete = sqlx::query_scalar::<_, bool>("select exists(select 1 from control.erasure_restore_replays r join control.erasure_tombstones t on t.id=r.tombstone_id join control.workshop_recovery_points recovery on recovery.id=r.recovery_point_id where r.operation_id=$1 and r.recovery_point_id=$2 and t.workshop_id=$3 and recovery.workshop_id=$3) and not exists(select 1 from control.erasure_restore_replays r join control.erasure_tombstones t on t.id=r.tombstone_id join control.workshop_recovery_points recovery on recovery.id=r.recovery_point_id where r.operation_id=$1 and r.recovery_point_id=$2 and t.workshop_id=$3 and recovery.workshop_id=$3 and r.state<>'complete')").bind(operation.id).bind(recovery).bind(workshop).fetch_one(&mut *tx).await.map_err(PersistenceError::from)?;
        tx.commit().await?;
        return if complete {
            Ok(Vec::new())
        } else {
            Err(LifecyclePersistenceError::ContractDrift)
        };
    }
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| ErasureReplay {
            replay_id: r.0,
            tombstone_id: r.1,
            required_locations: r.2,
            completed_locations: r.3,
            subject_key: r.4,
            key_id: r.5,
            nonce: r.6,
            ciphertext: r.7,
        })
        .collect())
}

/// Marks an erasure replay applying before provider I/O.
pub async fn mark_replay_applying(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    recovery: Uuid,
    replay_id: Uuid,
) -> Result<(), LifecyclePersistenceError> {
    let mut tx = store.begin(workshop).await?;
    route_projection::lock_current_operation(&mut tx, operation)
        .await
        .map_err(route_error)?;
    map_changed(sqlx::query("update control.erasure_restore_replays replay set state='applying',started_at=coalesce(started_at,now()),safe_error_class=null where replay.id=$1 and replay.operation_id=$2 and replay.recovery_point_id=$3 and exists(select 1 from control.erasure_tombstones tombstone where tombstone.id=replay.tombstone_id and tombstone.workshop_id=$4) and exists(select 1 from control.workshop_recovery_points recovery where recovery.id=replay.recovery_point_id and recovery.workshop_id=$4)").bind(replay_id).bind(operation.id).bind(recovery).bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected())?;
    tx.commit().await.map_err(Into::into)
}

/// Records one provider location after its external effect completed.
pub async fn complete_replay_location(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    recovery: Uuid,
    replay_id: Uuid,
    location: &str,
) -> Result<(), LifecyclePersistenceError> {
    let mut tx = store.begin(workshop).await?;
    route_projection::lock_current_operation(&mut tx, operation)
        .await
        .map_err(route_error)?;
    let changed = sqlx::query("update control.erasure_restore_replays replay set completed_locations=array_append(completed_locations,$2) where replay.id=$1 and replay.operation_id=$3 and replay.recovery_point_id=$4 and not ($2=any(replay.completed_locations)) and exists(select 1 from control.erasure_tombstones tombstone where tombstone.id=replay.tombstone_id and tombstone.workshop_id=$5) and exists(select 1 from control.workshop_recovery_points recovery where recovery.id=replay.recovery_point_id and recovery.workshop_id=$5)").bind(replay_id).bind(location).bind(operation.id).bind(recovery).bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected();
    if changed != 1 {
        return Err(LifecyclePersistenceError::LeaseLost);
    }
    tx.commit().await.map_err(Into::into)
}

/// Marks an erasure replay complete after every required location completed.
pub async fn complete_replay(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    recovery: Uuid,
    replay_id: Uuid,
) -> Result<(), LifecyclePersistenceError> {
    let mut tx = store.begin(workshop).await?;
    route_projection::lock_current_operation(&mut tx, operation)
        .await
        .map_err(route_error)?;
    let changed = sqlx::query("update control.erasure_restore_replays replay set state='complete',completed_at=now(),safe_error_class=null where replay.id=$1 and replay.operation_id=$2 and replay.recovery_point_id=$3 and replay.completed_locations @> replay.required_locations and exists(select 1 from control.erasure_tombstones tombstone where tombstone.id=replay.tombstone_id and tombstone.workshop_id=$4) and exists(select 1 from control.workshop_recovery_points recovery where recovery.id=replay.recovery_point_id and recovery.workshop_id=$4)").bind(replay_id).bind(operation.id).bind(recovery).bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected();
    if changed != 1 {
        return Err(LifecyclePersistenceError::LeaseLost);
    }
    tx.commit().await.map_err(Into::into)
}

/// Best-effort durable failure annotation for one erasure replay.
pub async fn fail_replay(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    recovery: Uuid,
    replay_id: Uuid,
    failure_class: &str,
) -> Result<(), LifecyclePersistenceError> {
    let mut tx = store.begin(workshop).await?;
    route_projection::lock_current_operation(&mut tx, operation)
        .await
        .map_err(route_error)?;
    sqlx::query("update control.erasure_restore_replays replay set state='failed',safe_error_class=$2 where replay.id=$1 and replay.operation_id=$3 and replay.recovery_point_id=$4 and replay.state<>'complete' and exists(select 1 from control.erasure_tombstones tombstone where tombstone.id=replay.tombstone_id and tombstone.workshop_id=$5) and exists(select 1 from control.workshop_recovery_points recovery where recovery.id=replay.recovery_point_id and recovery.workshop_id=$5)").bind(replay_id).bind(failure_class).bind(operation.id).bind(recovery).bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?;
    tx.commit().await.map_err(Into::into)
}

/// Atomically performs fenced lifecycle failure cleanup.
pub async fn failure_cleanup(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    command: LifecycleCommand,
) -> Result<(), LifecyclePersistenceError> {
    let mut tx = store.begin(workshop).await?;
    if !crate::lock_current_operation_lease(&mut tx, operation).await? {
        return Err(LifecyclePersistenceError::LeaseLost);
    }
    match command {
        LifecycleCommand::Snapshot { database, recovery }
        | LifecycleCommand::Backup { database, recovery }
        | LifecycleCommand::Delete { database, recovery } => {
            sqlx::query("update control.odoo_databases set state='ready' where id=$1 and workshop_id=$2 and state='snapshotting'").bind(database).bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?;
            sqlx::query("update control.workshop_recovery_points set state='failed',verification_state='failed' where id=$1 and workshop_id=$2 and operation_id=$3 and state='creating'").bind(recovery).bind(workshop).bind(operation.id).execute(&mut *tx).await.map_err(PersistenceError::from)?;
        }
        LifecycleCommand::Restore {
            database,
            safety_recovery,
            ..
        } => {
            sqlx::query("update control.workshop_recovery_points set state='failed',verification_state='failed' where id=$1 and workshop_id=$2 and operation_id=$3 and state='creating'").bind(safety_recovery).bind(workshop).bind(operation.id).execute(&mut *tx).await.map_err(PersistenceError::from)?;
            sqlx::query("update control.odoo_databases set state='failed' where id=$1 and workshop_id=$2 and state='restoring'").bind(database).bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?;
        }
        LifecycleCommand::Duplicate {
            target_database, ..
        } => {
            sqlx::query("update control.odoo_databases set state='failed' where id=$1 and workshop_id=$2 and kind='duplicate' and routable=false and state='duplicating'").bind(target_database).bind(workshop).execute(&mut *tx).await.map_err(PersistenceError::from)?;
        }
    }
    if matches!(command, LifecycleCommand::Delete { .. }) {
        sqlx::query("with failed as (update control.workshop_deletions set state='failed',failure_class='lifecycle_failed' where workshop_id=$1 and operation_id=$2 and state='quarantining' returning previous_status) update control.workshops set status=failed.previous_status from failed where id=$1").bind(workshop).bind(operation.id).execute(&mut *tx).await.map_err(PersistenceError::from)?;
    }
    tx.commit().await.map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn leased_operation(
        id: Uuid,
        workshop: Uuid,
        database: Uuid,
        recovery: Uuid,
    ) -> LeasedOperation {
        LeasedOperation {
            id,
            kind: "tenant.lifecycle".into(),
            workshop_id: Some(workshop),
            target_user_id: None,
            desired_epoch: None,
            payload: json!({"action":"snapshot","database_id":database,"recovery_point_id":recovery}),
            attempt: 1,
            max_attempts: 3,
            leased_by: "stale-lifecycle-worker".into(),
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        }
    }

    #[test]
    fn lifecycle_errors_do_not_expose_database_detail() {
        let error = LifecyclePersistenceError::Persistence(PersistenceError::Unavailable);
        assert_eq!(error.to_string(), "lifecycle persistence request failed");
        assert!(!format!("{error:?}").contains("postgres://sentinel"));
    }

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn stale_lease_and_cross_tenant_resources_cannot_mutate_prepare_state() {
        let url = std::env::var("CONTROL_TEST_DATABASE_URL").expect("disposable database URL");
        let store = crate::Store::connect(&url).await.unwrap();
        let mut migrator = sqlx::migrate!("../../migrations");
        migrator.dangerous_set_table_name("public._sqlx_migrations");
        migrator.run(store.pool()).await.unwrap();
        let workshop = Uuid::new_v4();
        let other = Uuid::new_v4();
        for id in [workshop, other] {
            sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Lifecycle test','Europe/Paris')").bind(id).bind(format!("lifecycle-{}", id.simple())).execute(store.pool()).await.unwrap();
        }
        let user = Uuid::new_v4();
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(user)
            .bind(format!("lifecycle-{user}@example.test"))
            .execute(store.pool())
            .await
            .unwrap();
        let operation_id = Uuid::new_v4();
        sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,correlation_id,idempotency_key,state,attempt,leased_by,lease_expires_at) values($1,'tenant.lifecycle','tenant-lifecycle',$2,'{}',$3,$4,'in_flight',2,'current-worker',now()+interval '5 minutes')").bind(operation_id).bind(workshop).bind(Uuid::new_v4()).bind(format!("lifecycle:{operation_id}")).execute(store.pool()).await.unwrap();
        let database = Uuid::new_v4();
        sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)").bind(database).bind(other).bind(format!("mb_{}", database.simple())).bind(format!("{}.example.test", database.simple())).execute(store.pool()).await.unwrap();
        let recovery = Uuid::new_v4();
        sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,operation_id,kind,label,state,requested_by) values($1,$2,$3,$4,'snapshot','Snapshot','queued',$5)").bind(recovery).bind(other).bind(database).bind(operation_id).bind(user).execute(store.pool()).await.unwrap();
        let operation = leased_operation(operation_id, workshop, database, recovery);
        assert!(matches!(
            prepare(
                &store.worker_tenant_scope(),
                workshop,
                &operation,
                LifecycleCommand::Snapshot { database, recovery }
            )
            .await,
            Err(LifecyclePersistenceError::LeaseLost)
        ));
        let progress: i16 =
            sqlx::query_scalar("select progress_percent from control.operations where id=$1")
                .bind(operation_id)
                .fetch_one(store.pool())
                .await
                .unwrap();
        assert_eq!(progress, 0);
        let state: String =
            sqlx::query_scalar("select state from control.odoo_databases where id=$1")
                .bind(database)
                .fetch_one(store.pool())
                .await
                .unwrap();
        assert_eq!(state, "ready");

        sqlx::query("update control.operations set attempt=$2,leased_by=$3 where id=$1")
            .bind(operation_id)
            .bind(operation.attempt)
            .bind(&operation.leased_by)
            .execute(store.pool())
            .await
            .unwrap();
        assert!(matches!(
            prepare(
                &store.worker_tenant_scope(),
                workshop,
                &operation,
                LifecycleTarget::Snapshot { database, recovery }
            )
            .await,
            Err(LifecyclePersistenceError::ContractDrift)
        ));
        let unchanged: (String, String, i16) = sqlx::query_as(
            "select database.state,recovery.state,operation.progress_percent
               from control.odoo_databases database
               join control.workshop_recovery_points recovery on recovery.database_id=database.id
               join control.operations operation on operation.id=$3
              where database.id=$1 and recovery.id=$2",
        )
        .bind(database)
        .bind(recovery)
        .bind(operation_id)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(unchanged, ("ready".into(), "queued".into(), 0));

        let rollback_database = Uuid::new_v4();
        sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Rollback primary','failed',true)").bind(rollback_database).bind(workshop).bind(format!("mb_{}", rollback_database.simple())).bind(format!("{}.example.test", rollback_database.simple())).execute(store.pool()).await.unwrap();
        let rollback_recovery = Uuid::new_v4();
        sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,operation_id,kind,label,state,requested_by) values($1,$2,$3,$4,'snapshot','Rollback snapshot','queued',$5)").bind(rollback_recovery).bind(workshop).bind(rollback_database).bind(operation_id).bind(user).execute(store.pool()).await.unwrap();
        let rollback =
            leased_operation(operation_id, workshop, rollback_database, rollback_recovery);
        assert!(matches!(
            prepare(
                &store.worker_tenant_scope(),
                workshop,
                &rollback,
                LifecycleTarget::Snapshot {
                    database: rollback_database,
                    recovery: rollback_recovery,
                },
            )
            .await,
            Err(LifecyclePersistenceError::ContractDrift)
        ));
        let rolled_back: (i16, String) = sqlx::query_as(
            "select operation.progress_percent,recovery.state
               from control.operations operation
               join control.workshop_recovery_points recovery on recovery.id=$2
              where operation.id=$1",
        )
        .bind(operation_id)
        .bind(rollback_recovery)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(rolled_back, (0, "queued".into()));
        sqlx::query("delete from control.workshop_recovery_points where id=$1")
            .bind(rollback_recovery)
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("delete from control.odoo_databases where id=$1")
            .bind(rollback_database)
            .execute(store.pool())
            .await
            .unwrap();

        let owned_database = Uuid::new_v4();
        sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Owned primary','ready',true)").bind(owned_database).bind(workshop).bind(format!("mb_{}", owned_database.simple())).bind(format!("{}.example.test", owned_database.simple())).execute(store.pool()).await.unwrap();
        let owned_recovery = Uuid::new_v4();
        sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,operation_id,kind,label,state,requested_by) values($1,$2,$3,$4,'snapshot','Replay snapshot','queued',$5)").bind(owned_recovery).bind(workshop).bind(owned_database).bind(operation_id).bind(user).execute(store.pool()).await.unwrap();
        let replay = leased_operation(operation_id, workshop, owned_database, owned_recovery);
        prepare(
            &store.worker_tenant_scope(),
            workshop,
            &replay,
            LifecycleTarget::Snapshot {
                database: owned_database,
                recovery: owned_recovery,
            },
        )
        .await
        .unwrap();
        sqlx::query("update control.workshop_recovery_points set state='ready',verification_state='verified',storage_ref='opaque/ref',size_bytes=42,ready_at=now(),verified_at=now(),manifest_digest=$2,source_release='test-release' where id=$1")
            .bind(owned_recovery)
            .bind("a".repeat(64))
            .execute(store.pool())
            .await
            .unwrap();
        prepare(
            &store.worker_tenant_scope(),
            workshop,
            &replay,
            LifecycleTarget::Snapshot {
                database: owned_database,
                recovery: owned_recovery,
            },
        )
        .await
        .unwrap();
        assert!(
            receipt_is_ready(
                &store.worker_tenant_scope(),
                workshop,
                &replay,
                LifecycleTarget::Snapshot {
                    database: owned_database,
                    recovery: owned_recovery,
                },
            )
            .await
            .unwrap()
        );
        sqlx::query("update control.odoo_databases set state='ready' where id=$1")
            .bind(owned_database)
            .execute(store.pool())
            .await
            .unwrap();
        failure_cleanup(
            &store.worker_tenant_scope(),
            workshop,
            &replay,
            LifecycleTarget::Snapshot {
                database: owned_database,
                recovery: owned_recovery,
            },
        )
        .await
        .unwrap();
        let terminal: (String, String, String) = sqlx::query_as(
            "select database.state,recovery.state,recovery.verification_state
               from control.odoo_databases database
               join control.workshop_recovery_points recovery on recovery.database_id=database.id
              where database.id=$1 and recovery.id=$2",
        )
        .bind(owned_database)
        .bind(owned_recovery)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(
            terminal,
            ("ready".into(), "ready".into(), "verified".into())
        );
    }
}
