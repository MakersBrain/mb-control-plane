//! Release-worker persistence: read the release being adopted, then record
//! whether the driver activated it or rolled it back.

use thiserror::Error;
use uuid::Uuid;

use crate::{LeasedOperation, PersistenceError, Store};

/// A bounded release persistence failure.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ReleasePersistenceError {
    /// The exact operation attempt no longer owns an unexpired lease.
    #[error("release operation lease was lost")]
    LeaseLost,
    /// The release does not exist.
    #[error("release record was not found")]
    NotFound,
    /// The release is not in a state that permits the transition.
    #[error("release transition was rejected")]
    Rejected,
    /// PostgreSQL could not execute the request.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

fn database(error: sqlx::Error) -> ReleasePersistenceError {
    ReleasePersistenceError::Persistence(PersistenceError::from(error))
}

/// The release an adoption operation targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdoptedRelease {
    /// Release identifier.
    pub id: String,
    /// Odoo image with the addons baked in.
    pub odoo_image: String,
    /// `upgrading` while the adoption runs; `active` once it succeeded.
    pub status: String,
}

/// Reads the release an adoption operation targets.
pub async fn adopted_release(
    store: &Store,
    release_id: &str,
) -> Result<AdoptedRelease, ReleasePersistenceError> {
    let (odoo_image, status) = sqlx::query_as::<_, (String, String)>(
        "select odoo_image,status from control.application_releases where id=$1",
    )
    .bind(release_id)
    .fetch_optional(store.pool())
    .await
    .map_err(database)?
    .ok_or(ReleasePersistenceError::NotFound)?;
    Ok(AdoptedRelease {
        id: release_id.to_owned(),
        odoo_image,
        status,
    })
}

async fn lock_lease(
    transaction: &mut sqlx::PgConnection,
    operation: &LeasedOperation,
) -> Result<(), ReleasePersistenceError> {
    let locked = sqlx::query_scalar::<_, Uuid>(
        "select id from control.operations where id=$1 and state='in_flight'
         and leased_by=$2 and attempt=$3 and lease_expires_at>now() for update",
    )
    .bind(operation.id)
    .bind(&operation.leased_by)
    .bind(operation.attempt)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?;
    if locked.is_none() {
        return Err(ReleasePersistenceError::LeaseLost);
    }
    Ok(())
}

/// Records that the driver upgraded every workshop to `release_id`: the
/// previous active release is retained, and every workshop's adoption row and
/// enabled modules move to the new release.
pub async fn activate(
    store: &Store,
    operation: &LeasedOperation,
    release_id: &str,
) -> Result<(), ReleasePersistenceError> {
    let mut transaction = store.begin().await?;
    lock_lease(&mut transaction, operation).await?;
    let release = sqlx::query_as::<_, (String, i32)>(
        "select status,capability_registry_version from control.application_releases
          where id=$1 for update",
    )
    .bind(release_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .ok_or(ReleasePersistenceError::NotFound)?;
    if release.0 == "active" {
        return Ok(());
    }
    if release.0 != "upgrading" {
        return Err(ReleasePersistenceError::Rejected);
    }
    sqlx::query(
        "update control.application_releases
            set status='retained',version=version+1,updated_at=now()
          where status='active'",
    )
    .execute(&mut *transaction)
    .await
    .map_err(database)?;
    sqlx::query(
        "update control.application_releases
            set status='active',failure=null,activated_at=now(),version=version+1,updated_at=now()
          where id=$1",
    )
    .bind(release_id)
    .execute(&mut *transaction)
    .await
    .map_err(database)?;
    sqlx::query(
        "update control.tenant_release_adoptions
            set release_id=$1,registry_version=$2,activated_at=now(),version=version+1,updated_at=now()
          where release_id<>$1",
    )
    .bind(release_id)
    .bind(release.1)
    .execute(&mut *transaction)
    .await
    .map_err(database)?;
    sqlx::query(
        "update control.workshop_modules
            set application_release_id=$1,registry_version=$2,version=version+1
          where state='enabled' and application_release_id is distinct from $1",
    )
    .bind(release_id)
    .bind(release.1)
    .execute(&mut *transaction)
    .await
    .map_err(database)?;
    sqlx::query(
        "insert into control.audit_events(id,action,target_type,target_id,correlation_id,outcome,detail)
         values($1,'release.activate','application_release',$2,
                (select correlation_id from control.operations where id=$3),'succeeded',
                jsonb_build_object('operation_id',$3::text))",
    )
    .bind(Uuid::new_v4())
    .bind(release_id)
    .bind(operation.id)
    .execute(&mut *transaction)
    .await
    .map_err(database)?;
    transaction
        .commit()
        .await
        .map_err(|_| ReleasePersistenceError::Persistence(PersistenceError::AmbiguousCommit))
}

/// Records that an adoption failed. The driver has already restored every
/// workshop, or left them in maintenance for an operator.
pub async fn fail(
    store: &Store,
    operation: &LeasedOperation,
    release_id: &str,
    reason: &str,
) -> Result<(), ReleasePersistenceError> {
    let reason: String = reason.chars().take(500).collect();
    let mut transaction = store.begin().await?;
    let changed = sqlx::query(
        "update control.application_releases
            set status='failed',failure=$2,version=version+1,updated_at=now()
          where id=$1 and status='upgrading'",
    )
    .bind(release_id)
    .bind(&reason)
    .execute(&mut *transaction)
    .await
    .map_err(database)?
    .rows_affected();
    if changed == 0 {
        return Ok(());
    }
    sqlx::query(
        "insert into control.audit_events(id,action,target_type,target_id,correlation_id,outcome,detail)
         values($1,'release.activate','application_release',$2,
                (select correlation_id from control.operations where id=$3),'failed',
                jsonb_build_object('operation_id',$3::text,'reason',$4::text))",
    )
    .bind(Uuid::new_v4())
    .bind(release_id)
    .bind(operation.id)
    .bind(&reason)
    .execute(&mut *transaction)
    .await
    .map_err(database)?;
    transaction
        .commit()
        .await
        .map_err(|_| ReleasePersistenceError::Persistence(PersistenceError::AmbiguousCommit))
}
