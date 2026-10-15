//! Recovery-point, lifecycle-marker and erasure-replay persistence for the
//! deployment driver.
//!
//! Every workflow either runs on the control ledger or opens one
//! workshop-scoped transaction, so the driver never issues SQL of its own for
//! recovery. Statements that must commit together stay in one function.

use sqlx::FromRow;
use thiserror::Error;
use uuid::Uuid;

use crate::{PersistenceError, Store, TenantStore};

/// Failure of a driver recovery persistence workflow.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum DriverRecoveryError {
    /// The scoped row the workflow must change no longer exists or no longer
    /// matches its compare-and-set precondition.
    #[error("scoped recovery target was lost")]
    TargetLost,
    /// Database observation failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

fn database(error: sqlx::Error) -> DriverRecoveryError {
    DriverRecoveryError::Persistence(PersistenceError::from(error))
}

/// Reads the archive object key of a ready, verified backup.
pub async fn backup_archive_object_key(
    tenants: &TenantStore,
    workshop: Uuid,
    recovery: Uuid,
) -> Result<Option<String>, DriverRecoveryError> {
    let mut tx = tenants.begin(workshop).await?;
    let key = sqlx::query_scalar(
        "select archive_object_key from control.workshop_recovery_points
         where id=$1 and workshop_id=$2 and kind='backup' and state='ready'
           and verification_state='verified' and archive_object_key is not null",
    )
    .bind(recovery)
    .bind(workshop)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database)?;
    tx.commit().await?;
    Ok(key)
}

/// Identity of one erasure replay the driver is asked to apply.
pub struct ErasureReplayRequest<'a> {
    /// Replay identifier.
    pub replay: Uuid,
    /// Erasure tombstone the replay belongs to.
    pub tombstone: Uuid,
    /// Restore operation applying the replay.
    pub operation: Uuid,
    /// Processor location, `odoo` or `paperless`.
    pub location: &'a str,
}

/// Processor endpoint an authorized erasure replay is sent to.
#[derive(Clone, Debug)]
pub struct ErasureReplayTarget {
    /// Processor base URL.
    pub base_url: String,
    /// Tenant-scoped credential reference.
    pub secret_ref: String,
    /// Primary Odoo database reference, present only for Odoo.
    pub database_ref: Option<String>,
}

/// Result of resolving an erasure replay's processor target.
#[derive(Clone, Debug)]
pub enum ErasureReplayLookup {
    /// No applying replay of this operation requires the location.
    NotAuthorized,
    /// The workshop has no service instance at the location.
    ServiceNotFound,
    /// The replay is authorized and its processor was found.
    Found(ErasureReplayTarget),
}

/// Authorizes one applying erasure replay and resolves its processor.
///
/// Both reads share one workshop-scoped transaction.
pub async fn erasure_replay_target(
    tenants: &TenantStore,
    workshop: Uuid,
    request: &ErasureReplayRequest<'_>,
) -> Result<ErasureReplayLookup, DriverRecoveryError> {
    let mut tx = tenants.begin(workshop).await?;
    let authorized: bool = sqlx::query_scalar(
        "select exists(
             select 1 from control.erasure_restore_replays r
             join control.erasure_tombstones t on t.id=r.tombstone_id
             where r.id=$1 and r.tombstone_id=$2 and r.operation_id=$3
               and r.workshop_id=$4 and t.workshop_id=r.workshop_id
               and r.state='applying' and $5=any(r.required_locations)
         )",
    )
    .bind(request.replay)
    .bind(request.tombstone)
    .bind(request.operation)
    .bind(workshop)
    .bind(request.location)
    .fetch_one(&mut *tx)
    .await
    .map_err(database)?;
    if !authorized {
        return Ok(ErasureReplayLookup::NotAuthorized);
    }
    let row: Option<(String, String, Option<String>)> = sqlx::query_as(
        "select si.base_url,si.secret_ref,od.database_ref
         from control.service_instances si
         left join control.odoo_databases od on od.workshop_id=si.workshop_id
           and od.kind='primary' and od.deleted_at is null and si.service='odoo'
         where si.workshop_id=$1 and si.service=$2",
    )
    .bind(workshop)
    .bind(request.location)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database)?;
    tx.commit().await?;
    Ok(match row {
        None => ErasureReplayLookup::ServiceNotFound,
        Some((base_url, secret_ref, database_ref)) => {
            ErasureReplayLookup::Found(ErasureReplayTarget {
                base_url,
                secret_ref,
                database_ref,
            })
        }
    })
}

/// Records the connection limit to restore once a lifecycle quiesce ends.
pub async fn record_connection_limit_marker(
    tenants: &TenantStore,
    workshop: Uuid,
    database_id: Uuid,
    previous_limit: i32,
) -> Result<(), DriverRecoveryError> {
    let mut tx = tenants.begin(workshop).await?;
    let changed = sqlx::query(
        "update control.odoo_databases
            set connection_limit_before_lifecycle=$3
          where id=$1 and workshop_id=$2",
    )
    .bind(database_id)
    .bind(workshop)
    .bind(previous_limit)
    .execute(&mut *tx)
    .await
    .map_err(database)?
    .rows_affected();
    if changed != 1 {
        return Err(DriverRecoveryError::TargetLost);
    }
    tx.commit().await?;
    Ok(())
}

/// Returns a database to `ready` after a restore was rolled back to its safety backup.
pub async fn mark_database_ready(
    tenants: &TenantStore,
    workshop: Uuid,
    database_id: Uuid,
) -> Result<(), DriverRecoveryError> {
    let mut tx = tenants.begin(workshop).await?;
    let changed = sqlx::query(
        "update control.odoo_databases set state='ready' where id=$1 and workshop_id=$2",
    )
    .bind(database_id)
    .bind(workshop)
    .execute(&mut *tx)
    .await
    .map_err(database)?
    .rows_affected();
    if changed != 1 {
        return Err(DriverRecoveryError::TargetLost);
    }
    tx.commit().await?;
    Ok(())
}

/// Clears the lifecycle marker, only if it still holds `previous_limit`.
pub async fn clear_connection_limit_marker(
    tenants: &TenantStore,
    workshop: Uuid,
    database_id: Uuid,
    previous_limit: i32,
) -> Result<(), DriverRecoveryError> {
    let mut tx = tenants.begin(workshop).await?;
    let changed = sqlx::query(
        "update control.odoo_databases
            set connection_limit_before_lifecycle=null
          where id=$1 and workshop_id=$2
            and connection_limit_before_lifecycle=$3",
    )
    .bind(database_id)
    .bind(workshop)
    .bind(previous_limit)
    .execute(&mut *tx)
    .await
    .map_err(database)?
    .rows_affected();
    if changed != 1 {
        return Err(DriverRecoveryError::TargetLost);
    }
    tx.commit().await?;
    Ok(())
}

/// Verified result recorded when a recovery point becomes ready.
pub struct RecoveryReady<'a> {
    /// Storage reference of the recovery set.
    pub storage_ref: &'a str,
    /// Total size in bytes.
    pub size_bytes: i64,
    /// Manifest digest.
    pub manifest_digest: &'a str,
    /// Recovery format version.
    pub format_version: &'a str,
    /// Storage location label.
    pub storage_location: &'a str,
    /// Release the recovery was taken from.
    pub source_release: &'a str,
    /// Paperless version, when Paperless is in scope.
    pub paperless_version: Option<&'a str>,
    /// Encryption key identifier.
    pub encryption_key_id: Option<&'a str>,
    /// Object-store prefix.
    pub object_prefix: Option<&'a str>,
    /// Days the recovery point is retained.
    pub retention_days: i32,
}

/// One verified component of a recovery set.
pub struct RecoveryComponent<'a> {
    /// Component name.
    pub name: &'a str,
    /// Object key of the encrypted component.
    pub path: &'a str,
    /// Size in bytes.
    pub size_bytes: i64,
    /// Digest of the stored object.
    pub sha256: &'a str,
    /// Digest of the plaintext, when recorded.
    pub plaintext_sha256: Option<&'a str>,
}

/// Marks a recovery point ready and replaces its component list atomically.
pub async fn mark_recovery_ready(
    tenants: &TenantStore,
    workshop: Uuid,
    recovery: Uuid,
    ready: &RecoveryReady<'_>,
    components: &[RecoveryComponent<'_>],
) -> Result<(), DriverRecoveryError> {
    let mut tx = tenants.begin(workshop).await?;
    let changed = sqlx::query("update control.workshop_recovery_points set state='ready',storage_ref=$3,size_bytes=$4,ready_at=now(),verification_state='verified',verified_at=now(),manifest_digest=$5,format_version=$6,storage_location=$7,source_release=$8,paperless_version=$9,encryption_key_id=$10,object_prefix=$11,expires_at=now()+make_interval(days=>$12) where id=$1 and workshop_id=$2")
        .bind(recovery)
        .bind(workshop)
        .bind(ready.storage_ref)
        .bind(ready.size_bytes)
        .bind(ready.manifest_digest)
        .bind(ready.format_version)
        .bind(ready.storage_location)
        .bind(ready.source_release)
        .bind(ready.paperless_version)
        .bind(ready.encryption_key_id)
        .bind(ready.object_prefix)
        .bind(ready.retention_days)
        .execute(&mut *tx)
        .await
        .map_err(database)?
        .rows_affected();
    if changed != 1 {
        return Err(DriverRecoveryError::TargetLost);
    }
    sqlx::query("delete from control.workshop_recovery_components where recovery_point_id=$1 and workshop_id=$2")
        .bind(recovery)
        .bind(workshop)
        .execute(&mut *tx)
        .await
        .map_err(database)?;
    for component in components {
        sqlx::query("insert into control.workshop_recovery_components(recovery_point_id,workshop_id,component,object_key,size_bytes,digest,plaintext_digest,state,verified_at) values($1,$2,$3,$4,$5,$6,$7,'verified',now())")
            .bind(recovery)
            .bind(workshop)
            .bind(component.name)
            .bind(component.path)
            .bind(component.size_bytes)
            .bind(component.sha256)
            .bind(component.plaintext_sha256)
            .execute(&mut *tx)
            .await
            .map_err(database)?;
    }
    tx.commit().await?;
    Ok(())
}

/// Reads the component scope of any recovery point of the workshop.
pub async fn recovery_scope(
    tenants: &TenantStore,
    workshop: Uuid,
    recovery: Uuid,
) -> Result<Option<Vec<String>>, DriverRecoveryError> {
    let mut tx = tenants.begin(workshop).await?;
    let scope = sqlx::query_scalar(
        "select component_scope from control.workshop_recovery_points where id=$1 and workshop_id=$2",
    )
    .bind(recovery)
    .bind(workshop)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database)?;
    tx.commit().await?;
    Ok(scope)
}

/// A ready, verified, unexpired recovery point.
#[derive(Clone, Debug, FromRow)]
pub struct StoredRecovery {
    /// Storage reference of the recovery set.
    pub storage_ref: String,
    /// Components the recovery covers.
    pub component_scope: Vec<String>,
    /// Recovery format version.
    pub format_version: String,
}

/// Reads a ready, verified, unexpired recovery point.
pub async fn stored_recovery(
    tenants: &TenantStore,
    workshop: Uuid,
    recovery: Uuid,
) -> Result<Option<StoredRecovery>, DriverRecoveryError> {
    let mut tx = tenants.begin(workshop).await?;
    let stored = sqlx::query_as(
        "select storage_ref,component_scope,format_version from control.workshop_recovery_points where id=$1 and workshop_id=$2 and state='ready' and verification_state='verified' and storage_ref is not null and (expires_at is null or expires_at > now())",
    )
    .bind(recovery)
    .bind(workshop)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database)?;
    tx.commit().await?;
    Ok(stored)
}

/// Reads the physical reference of a live Odoo database.
pub async fn odoo_database_ref(
    tenants: &TenantStore,
    workshop: Uuid,
    database_id: Uuid,
) -> Result<Option<String>, DriverRecoveryError> {
    let mut tx = tenants.begin(workshop).await?;
    let reference = sqlx::query_scalar(
        "select database_ref from control.odoo_databases where id=$1 and workshop_id=$2 and deleted_at is null",
    )
    .bind(database_id)
    .bind(workshop)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database)?;
    tx.commit().await?;
    Ok(reference)
}

/// Reads the physical reference of a pending non-routable duplicate of `source`.
pub async fn duplicate_target_ref(
    tenants: &TenantStore,
    workshop: Uuid,
    source_database: Uuid,
    target_database: Uuid,
) -> Result<Option<String>, DriverRecoveryError> {
    let mut tx = tenants.begin(workshop).await?;
    let reference = sqlx::query_scalar(
        "select target.database_ref
           from control.odoo_databases source
           join control.odoo_databases target
             on target.source_database_id=source.id
            and target.workshop_id=source.workshop_id
          where source.id=$1 and source.workshop_id=$2
            and source.kind='primary' and source.deleted_at is null
            and target.id=$3 and target.kind='duplicate'
            and target.state='duplicating' and target.routable=false
            and target.deleted_at is null",
    )
    .bind(source_database)
    .bind(workshop)
    .bind(target_database)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database)?;
    tx.commit().await?;
    Ok(reference)
}

/// Reads the identifier of the active immutable application release.
pub async fn active_release_id(store: &Store) -> Result<Option<String>, DriverRecoveryError> {
    sqlx::query_scalar("select id from control.application_releases where status='active'")
        .fetch_optional(store.pool())
        .await
        .map_err(database)
}

/// Resolves the application release a workshop database is running or upgrading from.
pub async fn source_workshop_release(
    tenants: &TenantStore,
    workshop: Uuid,
    database_ref: &str,
) -> Result<Option<String>, DriverRecoveryError> {
    let mut tx = tenants.begin(workshop).await?;
    let release: Option<Option<String>> = sqlx::query_scalar(
        "select coalesce(
            (select a.source_release_id from control.tenant_release_adoptions a
             join control.odoo_databases d on d.id=a.database_id
             where a.workshop_id=$1 and d.database_ref=$2
               and a.state in ('isolating','backing_up','upgrading','verifying','prepared','failed','restoring')
               and a.source_release_id is not null order by a.created_at desc limit 1),
            (select a.release_id from control.tenant_release_adoptions a
             join control.odoo_databases d on d.id=a.database_id
             where a.workshop_id=$1 and d.database_ref=$2 and a.state='active'
             order by a.activated_at desc limit 1),
            (select s.release_id from control.service_instances s
             join control.application_releases r on r.id=s.release_id
             where s.workshop_id=$1 and s.service='odoo' limit 1)
        )",
    )
    .bind(workshop)
    .bind(database_ref)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database)?;
    tx.commit().await?;
    Ok(release.flatten())
}

/// One verified component of an existing recovery point.
#[derive(Clone, Debug, FromRow)]
pub struct ExistingComponent {
    /// Component name.
    #[sqlx(rename = "component")]
    pub name: String,
    /// Object key of the encrypted component.
    #[sqlx(rename = "object_key")]
    pub path: String,
    /// Size in bytes.
    pub size_bytes: i64,
    /// Digest of the stored object.
    #[sqlx(rename = "digest")]
    pub sha256: String,
    /// Digest of the plaintext, when recorded.
    #[sqlx(rename = "plaintext_digest")]
    pub plaintext_sha256: Option<String>,
}

/// A ready, verified recovery point with its components.
#[derive(Clone, Debug, FromRow)]
pub struct ExistingRecovery {
    /// Storage reference.
    pub storage_ref: String,
    /// Storage location label.
    pub storage_location: String,
    /// Size in bytes, absent only for an incompletely recorded point.
    pub size_bytes: Option<i64>,
    /// Manifest digest, absent only for an incompletely recorded point.
    pub manifest_digest: Option<String>,
    /// Recovery format version.
    pub format_version: String,
    /// Source release, absent only for an incompletely recorded point.
    pub source_release: Option<String>,
    /// Paperless version.
    pub paperless_version: Option<String>,
    /// Encryption key identifier.
    pub encryption_key_id: Option<String>,
    /// Object-store prefix.
    pub object_prefix: Option<String>,
    /// Archive object key.
    pub archive_object_key: Option<String>,
    /// Archive size in bytes.
    pub archive_size_bytes: Option<i64>,
    /// Archive digest.
    pub archive_digest: Option<String>,
    /// Components in name order.
    #[sqlx(skip)]
    pub components: Vec<ExistingComponent>,
}

/// Reads a ready, verified recovery point and its components coherently.
pub async fn existing_recovery(
    tenants: &TenantStore,
    workshop: Uuid,
    recovery: Uuid,
) -> Result<Option<ExistingRecovery>, DriverRecoveryError> {
    let mut tx = tenants.begin(workshop).await?;
    let point: Option<ExistingRecovery> = sqlx::query_as("select storage_ref,storage_location,size_bytes,manifest_digest,format_version,source_release,paperless_version,encryption_key_id,object_prefix,archive_object_key,archive_size_bytes,archive_digest from control.workshop_recovery_points where id=$1 and workshop_id=$2 and state='ready' and verification_state='verified' and storage_ref is not null")
        .bind(recovery)
        .bind(workshop)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database)?;
    let Some(mut point) = point else {
        tx.commit().await?;
        return Ok(None);
    };
    point.components = sqlx::query_as("select component,object_key,size_bytes,digest,plaintext_digest from control.workshop_recovery_components where recovery_point_id=$1 and workshop_id=$2 order by component")
        .bind(recovery)
        .bind(workshop)
        .fetch_all(&mut *tx)
        .await
        .map_err(database)?;
    tx.commit().await?;
    Ok(Some(point))
}

/// Publishes a progress update on the in-flight operation owning a recovery point.
pub async fn update_recovery_progress(
    tenants: &TenantStore,
    workshop: Uuid,
    recovery: Uuid,
    percent: i16,
    phase: &str,
    message: &str,
) -> Result<(), DriverRecoveryError> {
    let mut tx = tenants.begin(workshop).await?;
    sqlx::query(
        "update control.operations o set progress_percent=$3,progress_phase=$4,
                progress_message=$5,progress_updated_at=now()
         from control.workshop_recovery_points r
         where r.id=$1 and r.workshop_id=$2
           and r.operation_id=o.id and o.workshop_id=r.workshop_id
           and o.state='in_flight'",
    )
    .bind(recovery)
    .bind(workshop)
    .bind(percent)
    .bind(phase)
    .bind(message)
    .execute(&mut *tx)
    .await
    .map_err(database)?;
    tx.commit().await?;
    Ok(())
}
