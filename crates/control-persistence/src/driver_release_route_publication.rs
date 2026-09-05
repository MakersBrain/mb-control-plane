//! Durable SQL workflow for immutable fleet-release route publication.

use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

use crate::{PersistenceError, Store};

/// Raw driver-admission database row.
pub type DriverAdmissionRow = (
    String,
    Option<Uuid>,
    Option<i64>,
    Option<Value>,
    Option<Vec<Uuid>>,
);
/// Raw route-publication admission database row.
pub type PublicationAdmissionRow = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<Vec<Uuid>>,
);
/// Raw immutable fleet snapshot row.
pub type SnapshotRow = (
    Uuid,
    Uuid,
    String,
    bool,
    i64,
    String,
    Value,
    String,
    i64,
    i64,
    String,
);

/// A bounded request, persistence, or ambiguous durable-write failure.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ReleaseRoutePublicationError {
    /// Supplied durable authority or a protocol bound was invalid.
    #[error("release route publication request is invalid")]
    InvalidRequest,
    /// PostgreSQL deterministically rejected the request.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// A mutating database function may have committed before its response was lost.
    #[error("release route publication outcome is unknown")]
    OutcomeUnknown,
}

/// Durable control-operation authority used to admit a fleet driver operation.
pub struct DriverAdmission<'a> {
    /// Control operation identifier.
    pub operation_id: Uuid,
    /// Positive operation attempt.
    pub operation_attempt: i32,
    /// Operation lease owner.
    pub operation_owner: &'a str,
    /// Bounded idempotency key.
    pub idempotency_key: &'a str,
    /// Fleet run identifier.
    pub fleet_run_id: Uuid,
    /// Bare SHA-256 request digest.
    pub request_digest: &'a str,
    /// Driver instance owner.
    pub instance_owner: Uuid,
    /// Unforgeable execution token.
    pub execution_token: Uuid,
    /// Global lease token.
    pub global_lease_token: Uuid,
    /// Bounded lease duration.
    pub ttl_seconds: i32,
}

/// Fenced authority shared by immutable route-publication transitions.
pub struct PublicationLease {
    /// Durable driver operation identifier.
    pub driver_operation_id: Uuid,
    /// Driver instance owner.
    pub instance_owner: Uuid,
    /// Unforgeable execution token.
    pub execution_token: Uuid,
    /// Global lease token.
    pub global_lease_token: Uuid,
    /// Route-publication lease token.
    pub route_lease_token: Uuid,
    /// Positive global fencing token.
    pub global_fence_token: i64,
    /// Bounded lease duration.
    pub ttl_seconds: i32,
}

impl PublicationLease {
    fn validate(&self) -> Result<(), ReleaseRoutePublicationError> {
        if self.driver_operation_id.is_nil()
            || self.instance_owner.is_nil()
            || self.execution_token.is_nil()
            || self.global_lease_token.is_nil()
            || self.route_lease_token.is_nil()
            || self.global_fence_token <= 0
            || !(60..=1_200).contains(&self.ttl_seconds)
        {
            return Err(ReleaseRoutePublicationError::InvalidRequest);
        }
        Ok(())
    }
}

/// Admits the exact fleet driver operation that owns route publication.
pub async fn admit_driver(
    store: &Store,
    request: &DriverAdmission<'_>,
) -> Result<DriverAdmissionRow, ReleaseRoutePublicationError> {
    if request.operation_id.is_nil()
        || request.operation_attempt <= 0
        || request.operation_owner.trim().is_empty()
        || request.idempotency_key.is_empty()
        || request.idempotency_key.len() > 200
        || request.fleet_run_id.is_nil()
        || !bare_sha256(request.request_digest)
        || request.instance_owner.is_nil()
        || request.execution_token.is_nil()
        || request.global_lease_token.is_nil()
        || !(60..=1_200).contains(&request.ttl_seconds)
    {
        return Err(ReleaseRoutePublicationError::InvalidRequest);
    }
    sqlx::query_as(
        "select outcome,driver_operation_id,fence_token,stored_response,reserved_workshops
         from control.admit_release_driver_operation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(request.operation_id)
    .bind(request.operation_attempt)
    .bind(request.operation_owner)
    .bind(request.idempotency_key)
    .bind(format!("fleet/{}", request.fleet_run_id))
    .bind(request.fleet_run_id)
    .bind(request.request_digest)
    .bind(request.instance_owner)
    .bind(request.execution_token)
    .bind(request.global_lease_token)
    .bind(request.ttl_seconds)
    .bind(1_i16)
    .bind(2_i16)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)
}

/// Admits immutable route publication under an acquired driver lease.
pub async fn admit_publication(
    store: &Store,
    lease: &PublicationLease,
) -> Result<PublicationAdmissionRow, ReleaseRoutePublicationError> {
    lease.validate()?;
    sqlx::query_as(
        "select outcome,target_slot,maintenance_selector,candidate_selector,reserved_workshops
         from control.admit_immutable_release_route_publication($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(lease.driver_operation_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(lease.ttl_seconds)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)
}

/// Renews exact immutable route-publication authority.
pub async fn renew(
    store: &Store,
    lease: &PublicationLease,
) -> Result<bool, ReleaseRoutePublicationError> {
    lease.validate()?;
    sqlx::query_scalar(
        "select control.renew_immutable_release_route_publication($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(lease.driver_operation_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(lease.ttl_seconds)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)
}

/// Records the selected prior generation and its authenticated identity.
pub async fn record_prior(
    store: &Store,
    lease: &PublicationLease,
    target: &str,
    directory_device: i64,
    directory_inode: i64,
    identity: &Value,
) -> Result<String, ReleaseRoutePublicationError> {
    lease.validate()?;
    sqlx::query_scalar(
        "select control.record_immutable_release_route_prior($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(lease.driver_operation_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(target)
    .bind(directory_device)
    .bind(directory_inode)
    .bind(identity)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)
}

/// Reads a bounded page from the frozen fleet route snapshot.
pub async fn read_snapshot(
    store: &Store,
    lease: &PublicationLease,
    after: Option<Uuid>,
    limit: i32,
) -> Result<Vec<SnapshotRow>, ReleaseRoutePublicationError> {
    lease.validate()?;
    if !(1..=500).contains(&limit) || after.is_some_and(|id| id.is_nil()) {
        return Err(ReleaseRoutePublicationError::InvalidRequest);
    }
    sqlx::query_as(
        "select workshop_id,database_id,database_ref,paperless_enabled,generation,projection_digest,
         canonical_projection,applied_rendered_digest,applied_fence_token,route_fence_token,target_slot
         from control.read_immutable_release_route_snapshot_batch($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(lease.driver_operation_id).bind(lease.instance_owner).bind(lease.execution_token)
    .bind(lease.global_lease_token).bind(lease.route_lease_token).bind(lease.global_fence_token)
    .bind(after).bind(limit).fetch_all(store.pool()).await
    .map_err(PersistenceError::from).map_err(Into::into)
}

/// Records one route entry in a candidate or maintenance overlay.
#[allow(clippy::too_many_arguments)]
pub async fn record_overlay_entry(
    store: &Store,
    lease: &PublicationLease,
    kind: &str,
    workshop_id: Uuid,
    projection_generation: i64,
    projection_digest: &str,
    applied_rendered_digest: &str,
    rendered_digest: &str,
) -> Result<String, ReleaseRoutePublicationError> {
    lease.validate()?;
    sqlx::query_scalar("select control.record_immutable_release_route_candidate($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)")
        .bind(lease.driver_operation_id).bind(lease.instance_owner).bind(lease.execution_token)
        .bind(lease.global_lease_token).bind(lease.route_lease_token).bind(lease.global_fence_token)
        .bind(kind).bind(workshop_id).bind(projection_generation).bind(projection_digest)
        .bind(applied_rendered_digest).bind(rendered_digest).fetch_one(store.pool()).await
        .map_err(mutation_error)
}

/// Seals a complete immutable candidate or maintenance overlay.
#[allow(clippy::too_many_arguments)]
pub async fn seal_overlay(
    store: &Store,
    lease: &PublicationLease,
    kind: &str,
    selector: &str,
    directory_device: i64,
    directory_inode: i64,
    route_count: i32,
    route_set_digest: &str,
) -> Result<String, ReleaseRoutePublicationError> {
    lease.validate()?;
    sqlx::query_scalar("select control.seal_immutable_release_route_overlay($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)")
        .bind(lease.driver_operation_id).bind(lease.instance_owner).bind(lease.execution_token)
        .bind(lease.global_lease_token).bind(lease.route_lease_token).bind(lease.global_fence_token)
        .bind(kind).bind(selector).bind(directory_device).bind(directory_inode).bind(route_count)
        .bind(route_set_digest).fetch_one(store.pool()).await.map_err(mutation_error)
}

/// Records the durable publication-start linearization point.
pub async fn start(
    store: &Store,
    lease: &PublicationLease,
    kind: &str,
) -> Result<String, ReleaseRoutePublicationError> {
    lease.validate()?;
    transition_with_kind(store, lease, kind, "start").await
}

/// Records observed filesystem identity after selector publication.
#[allow(clippy::too_many_arguments)]
pub async fn observe(
    store: &Store,
    lease: &PublicationLease,
    kind: &str,
    protocol_version: i16,
    fleet_run_id: Uuid,
    identity_driver_operation_id: Uuid,
    original_fence_token: i64,
    identity_kind: &str,
    route_set_digest: &str,
    target_slot: &str,
    observed_target: &str,
    directory_device: i64,
    directory_inode: i64,
) -> Result<String, ReleaseRoutePublicationError> {
    lease.validate()?;
    sqlx::query_scalar(
        "select control.observe_immutable_release_route_publication(
         $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
    )
    .bind(lease.driver_operation_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(kind)
    .bind(protocol_version)
    .bind(fleet_run_id)
    .bind(identity_driver_operation_id)
    .bind(original_fence_token)
    .bind(identity_kind)
    .bind(route_set_digest)
    .bind(target_slot)
    .bind(observed_target)
    .bind(directory_device)
    .bind(directory_inode)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)
}

/// Records the boundary before any external release effect is attempted.
pub async fn begin_external_effects(
    store: &Store,
    lease: &PublicationLease,
) -> Result<String, ReleaseRoutePublicationError> {
    lease.validate()?;
    sqlx::query_scalar("select control.begin_immutable_release_external_effects($1,$2,$3,$4,$5,$6)")
        .bind(lease.driver_operation_id)
        .bind(lease.instance_owner)
        .bind(lease.execution_token)
        .bind(lease.global_lease_token)
        .bind(lease.route_lease_token)
        .bind(lease.global_fence_token)
        .fetch_one(store.pool())
        .await
        .map_err(mutation_error)
}

/// Quarantines publication after an ambiguous external or durable effect.
pub async fn quarantine(
    store: &Store,
    lease: &PublicationLease,
) -> Result<bool, ReleaseRoutePublicationError> {
    lease.validate()?;
    sqlx::query_scalar(
        "select control.quarantine_immutable_release_route_publication($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(lease.driver_operation_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind("release_route_publication_outcome_unknown")
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)
}

/// Finishes publication with an already validated exact response.
pub async fn finish(
    store: &Store,
    lease: &PublicationLease,
    response: &Value,
) -> Result<(String, Option<Value>), ReleaseRoutePublicationError> {
    lease.validate()?;
    sqlx::query_as(
        "select outcome,stored_response from control.finish_immutable_release_route_publication(
         $1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(lease.driver_operation_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(response)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)
}

/// Reads the durable result without acquiring publication authority.
pub async fn read_result(
    store: &Store,
    driver_operation_id: Uuid,
    fleet_run_id: Uuid,
) -> Result<(String, Option<Value>), ReleaseRoutePublicationError> {
    if driver_operation_id.is_nil() || fleet_run_id.is_nil() {
        return Err(ReleaseRoutePublicationError::InvalidRequest);
    }
    sqlx::query_as(
        "select outcome,stored_response
         from control.read_immutable_release_route_publication_result($1,$2)",
    )
    .bind(driver_operation_id)
    .bind(fleet_run_id)
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)
    .map_err(Into::into)
}

async fn transition_with_kind(
    store: &Store,
    lease: &PublicationLease,
    kind: &str,
    operation: &str,
) -> Result<String, ReleaseRoutePublicationError> {
    debug_assert_eq!(operation, "start");
    sqlx::query_scalar(
        "select control.start_immutable_release_route_publication($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(lease.driver_operation_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(kind)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)
}

fn mutation_error(error: sqlx::Error) -> ReleaseRoutePublicationError {
    match error {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            ReleaseRoutePublicationError::Persistence(PersistenceError::from(error))
        }
        _ => ReleaseRoutePublicationError::OutcomeUnknown,
    }
}

fn bare_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_lease_is_fenced_and_bounded_before_sql() {
        let lease = PublicationLease {
            driver_operation_id: Uuid::new_v4(),
            instance_owner: Uuid::new_v4(),
            execution_token: Uuid::new_v4(),
            global_lease_token: Uuid::new_v4(),
            route_lease_token: Uuid::new_v4(),
            global_fence_token: 1,
            ttl_seconds: 60,
        };
        assert_eq!(lease.validate(), Ok(()));
    }

    #[test]
    fn lost_mutation_response_is_unknown() {
        assert_eq!(
            mutation_error(sqlx::Error::PoolClosed),
            ReleaseRoutePublicationError::OutcomeUnknown
        );
    }
}
