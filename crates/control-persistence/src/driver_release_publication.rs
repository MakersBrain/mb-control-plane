//! Exact authority adapters for immutable whole-fleet release route publication.
#![allow(missing_docs)]
use crate::driver_release_operation::Lease;
use crate::{PersistenceError, Store};
use serde_json::Value;
use sqlx::{FromRow, Row};
use uuid::Uuid;

macro_rules! authority {
    ($sql:literal,$lease:expr) => {
        sqlx::query($sql)
            .bind($lease.driver_operation_id())
            .bind($lease.instance_owner())
            .bind($lease.execution_token())
            .bind($lease.resource_lease_token())
            .bind($lease.resource_lease_token())
            .bind($lease.fence_token())
    };
}
#[derive(Debug, FromRow)]
pub struct Snapshot {
    pub workshop_id: Uuid,
    pub database_id: Uuid,
    pub database_ref: String,
    pub paperless_enabled: bool,
    pub generation: i64,
    pub projection_digest: String,
    pub canonical_projection: Value,
    pub applied_rendered_digest: String,
    pub applied_fence_token: i64,
    pub route_fence_token: i64,
    pub target_slot: String,
}
#[derive(Debug)]
pub struct Admission {
    pub target_slot: String,
    pub reserved_workshops: Vec<Uuid>,
}
fn accepted(outcome: &str) -> Result<(), PersistenceError> {
    if matches!(
        outcome,
        "recorded" | "replay" | "sealed" | "started" | "observed"
    ) {
        Ok(())
    } else {
        Err(PersistenceError::Constraint)
    }
}
pub async fn admit(store: &Store, lease: &Lease) -> Result<Admission, PersistenceError> {
    let r = authority!(
        "select * from control.admit_immutable_release_route_publication($1,$2,$3,$4,$5,$6,$7)",
        lease
    )
    .bind(1200_i32)
    .fetch_one(store.pool())
    .await?;
    let outcome: String = r.try_get("outcome")?;
    if !matches!(outcome.as_str(), "acquired" | "replay") {
        return Err(PersistenceError::Constraint);
    }
    Ok(Admission {
        target_slot: r.try_get("target_slot")?,
        reserved_workshops: r.try_get("reserved_workshops")?,
    })
}
pub async fn renew(store: &Store, lease: &Lease) -> Result<bool, PersistenceError> {
    authority!(
        "select control.renew_immutable_release_route_publication($1,$2,$3,$4,$5,$6,$7) as result",
        lease
    )
    .bind(1200_i32)
    .fetch_one(store.pool())
    .await?
    .try_get("result")
    .map_err(Into::into)
}
pub async fn snapshot(store: &Store, lease: &Lease) -> Result<Vec<Snapshot>, PersistenceError> {
    let rows=authority!("select * from control.read_immutable_release_route_snapshot_batch($1,$2,$3,$4,$5,$6,$7,$8)",lease)
 .bind(None::<Uuid>).bind(500_i32).fetch_all(store.pool()).await?;
    rows.iter()
        .map(Snapshot::from_row)
        .collect::<Result<Vec<_>, _>>()
        .map_err(Into::into)
}
pub async fn prior(
    store: &Store,
    lease: &Lease,
    selector: &str,
    device: i64,
    inode: i64,
    identity: &Value,
) -> Result<(), PersistenceError> {
    let r=authority!("select control.record_immutable_release_route_prior($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) as result",lease)
 .bind(selector).bind(device).bind(inode).bind(identity).fetch_one(store.pool()).await?;
    accepted(r.try_get::<String, _>("result")?.as_str())
}
pub async fn record(
    store: &Store,
    lease: &Lease,
    kind: &str,
    snapshot: &Snapshot,
    digest: &str,
) -> Result<(), PersistenceError> {
    let r=authority!("select control.record_immutable_release_route_candidate($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) as result",lease)
 .bind(kind).bind(snapshot.workshop_id).bind(snapshot.generation).bind(&snapshot.projection_digest)
 .bind(&snapshot.applied_rendered_digest).bind(digest).fetch_one(store.pool()).await?;
    accepted(r.try_get::<String, _>("result")?.as_str())
}
pub struct Sealed<'a> {
    pub kind: &'a str,
    pub selector: &'a str,
    pub device: i64,
    pub inode: i64,
    pub count: i32,
    pub digest: &'a str,
}
pub async fn seal(
    store: &Store,
    lease: &Lease,
    sealed: &Sealed<'_>,
) -> Result<(), PersistenceError> {
    let r=authority!("select control.seal_immutable_release_route_overlay($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) as result",lease)
 .bind(sealed.kind).bind(sealed.selector).bind(sealed.device).bind(sealed.inode).bind(sealed.count).bind(sealed.digest)
 .fetch_one(store.pool()).await?;
    accepted(r.try_get::<String, _>("result")?.as_str())
}
pub async fn start(store: &Store, lease: &Lease, kind: &str) -> Result<(), PersistenceError> {
    let r = authority!(
        "select control.start_immutable_release_route_publication($1,$2,$3,$4,$5,$6,$7) as result",
        lease
    )
    .bind(kind)
    .fetch_one(store.pool())
    .await?;
    accepted(r.try_get::<String, _>("result")?.as_str())
}
pub async fn observe(
    store: &Store,
    lease: &Lease,
    fleet: Uuid,
    target: &str,
    sealed: &Sealed<'_>,
) -> Result<(), PersistenceError> {
    let r=authority!("select control.observe_immutable_release_route_publication($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) as result",lease)
 .bind(sealed.kind).bind(1_i16).bind(fleet).bind(lease.driver_operation_id()).bind(lease.fence_token())
 .bind(sealed.kind).bind(sealed.digest).bind(target).bind(sealed.selector).bind(sealed.device).bind(sealed.inode)
 .fetch_one(store.pool()).await?;
    accepted(r.try_get::<String, _>("result")?.as_str())
}
pub async fn begin_effects(store: &Store, lease: &Lease) -> Result<(), PersistenceError> {
    let r = authority!(
        "select control.begin_immutable_release_external_effects($1,$2,$3,$4,$5,$6) as result",
        lease
    )
    .fetch_one(store.pool())
    .await?;
    accepted(r.try_get::<String, _>("result")?.as_str())
}
pub async fn finish(
    store: &Store,
    lease: &Lease,
    response: &Value,
) -> Result<bool, PersistenceError> {
    let r = authority!(
        "select * from control.finish_immutable_release_route_publication($1,$2,$3,$4,$5,$6,$7)",
        lease
    )
    .bind(response)
    .fetch_one(store.pool())
    .await?;
    Ok(matches!(
        r.try_get::<String, _>("outcome")?.as_str(),
        "finished" | "replay"
    ))
}
pub async fn quarantine(store: &Store, lease: &Lease) -> Result<bool, PersistenceError> {
    authority!("select control.quarantine_immutable_release_route_publication($1,$2,$3,$4,$5,$6,$7) as result",lease)
 .bind("release_route_publication_outcome_unknown").fetch_one(store.pool()).await?.try_get("result").map_err(Into::into)
}

pub async fn cancel_before_maintenance(
    store: &Store,
    lease: &Lease,
) -> Result<bool, PersistenceError> {
    authority!(
        "select control.cancel_release_before_maintenance($1,$2,$3,$4,$5,$6) as result",
        lease
    )
    .fetch_one(store.pool())
    .await?
    .try_get("result")
    .map_err(Into::into)
}
