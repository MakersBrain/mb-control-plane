//! Durable workflows for forward-only fleet-release reconciliation.

use serde_json::Value;
use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;

use crate::{PersistenceError, Store};

/// A bounded failure while durably finishing fleet reconciliation.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum FleetReconciliationError {
    /// PostgreSQL deterministically rejected the operation.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// The database function may have committed before its response was lost.
    #[error("fleet reconciliation outcome is unknown")]
    OutcomeUnknown,
}

/// Authority required to finish one exact reconciliation attempt.
pub struct FleetReconciliationLease {
    /// Durable reconciliation identifier.
    pub reconciliation_id: Uuid,
    /// Driver instance that owns the reconciliation lease.
    pub instance_owner: Uuid,
    /// Unforgeable token for this execution attempt.
    pub execution_token: Uuid,
}

/// Immutable fleet-run facts needed for forward observation.
pub struct ReconcilingFleetRun {
    /// Canonical tenant snapshot frozen by fleet admission.
    pub tenant_snapshot: Value,
    /// Monotonic generation assigned to the fleet run.
    pub fleet_generation: i64,
    /// Durable control operation that admitted the run.
    pub operation_id: Uuid,
}

/// Prepared release facts needed for forward observation.
pub struct ReconcilingRelease {
    /// Frozen application-release manifest.
    pub manifest: Value,
    /// Current release lifecycle state.
    pub status: String,
    /// Expected Odoo runtime subject digest.
    pub odoo_subject_digest: String,
}

/// Exact original request identity used to admit initial-release reconciliation.
pub struct InitialReconciliationAdmission<'a> {
    /// Upstream durable control operation.
    pub operation_id: Uuid,
    /// Positive upstream attempt.
    pub operation_attempt: i32,
    /// Current upstream lease owner.
    pub operation_owner: &'a str,
    /// Original idempotency key.
    pub idempotency_key: &'a str,
    /// Original `initial/<release>` target key.
    pub target_key: &'a str,
    /// Original bare SHA-256 request digest.
    pub request_digest: &'a str,
    /// Current driver instance.
    pub instance_owner: Uuid,
    /// Fresh execution capability.
    pub execution_token: Uuid,
    /// Bounded reconciliation lease duration.
    pub ttl_seconds: i32,
}

/// Closed PostgreSQL result for initial-release reconciliation admission.
pub struct InitialReconciliationAdmissionResult {
    /// Closed outcome label.
    pub outcome: String,
    /// Reconciliation identity when present.
    pub reconciliation_id: Option<Uuid>,
    /// Original driver operation when present.
    pub driver_operation_id: Option<Uuid>,
    /// Original positive fence when present.
    pub original_fence_token: Option<i64>,
    /// Frozen runtime evidence when present.
    pub stored_evidence: Option<Value>,
}

/// Admits reconciliation using the exact original request identity.
///
/// # Errors
///
/// Returns a deterministic persistence error or an ambiguous mutation outcome.
pub async fn admit_initial(
    pool: &PgPool,
    request: &InitialReconciliationAdmission<'_>,
) -> Result<InitialReconciliationAdmissionResult, FleetReconciliationError> {
    let row = sqlx::query_as::<
        _,
        (
            String,
            Option<Uuid>,
            Option<Uuid>,
            Option<i64>,
            Option<Value>,
        ),
    >(
        "select outcome,reconciliation_id,driver_operation_id,
                original_fence_token,stored_evidence
           from control.admit_initial_release_reconciliation(
             $1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(request.operation_id)
    .bind(request.operation_attempt)
    .bind(request.operation_owner)
    .bind(request.idempotency_key)
    .bind(request.target_key)
    .bind(request.request_digest)
    .bind(request.instance_owner)
    .bind(request.execution_token)
    .bind(request.ttl_seconds)
    .fetch_one(pool)
    .await
    .map_err(mutation_error)?;
    Ok(InitialReconciliationAdmissionResult {
        outcome: row.0,
        reconciliation_id: row.1,
        driver_operation_id: row.2,
        original_fence_token: row.3,
        stored_evidence: row.4,
    })
}

/// Finishes an exact fleet-release reconciliation attempt.
///
/// `Ok(false)` means the attempt lost its durable fence and callers must retain
/// quarantine rather than treating the requested outcome as committed.
pub async fn finish(
    store: &Store,
    lease: &FleetReconciliationLease,
    outcome: &str,
    response: Option<&Value>,
) -> Result<bool, FleetReconciliationError> {
    sqlx::query_scalar("select control.finish_fleet_release_reconciliation($1,$2,$3,$4,$5)")
        .bind(lease.reconciliation_id)
        .bind(lease.instance_owner)
        .bind(lease.execution_token)
        .bind(outcome)
        .bind(response)
        .fetch_one(store.pool())
        .await
        .map_err(mutation_error)
}

fn mutation_error(error: sqlx::Error) -> FleetReconciliationError {
    match error {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            FleetReconciliationError::Persistence(PersistenceError::from(error))
        }
        _ => FleetReconciliationError::OutcomeUnknown,
    }
}

/// Loads the exact active fleet run bound to a release and original driver
/// fence. Missing or mismatched state is returned as `None`.
pub async fn load_run(
    store: &Store,
    fleet_run_id: Uuid,
    release_id: &str,
    original_fence_token: i64,
) -> Result<Option<ReconcilingFleetRun>, PersistenceError> {
    let row = sqlx::query_as::<_, (Value, i64, Uuid)>(
        "select tenant_snapshot,fleet_generation,operation_id from control.release_fleet_runs
          where id=$1 and release_id=$2 and state in ('preparing','activating')
            and driver_fence_token=$3",
    )
    .bind(fleet_run_id)
    .bind(release_id)
    .bind(original_fence_token)
    .fetch_optional(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    Ok(row.map(
        |(tenant_snapshot, fleet_generation, operation_id)| ReconcilingFleetRun {
            tenant_snapshot,
            fleet_generation,
            operation_id,
        },
    ))
}

/// Loads immutable release facts for reconciliation. Missing releases are
/// returned as `None` so the driver can classify identity drift explicitly.
pub async fn load_release(
    store: &Store,
    release_id: &str,
) -> Result<Option<ReconcilingRelease>, PersistenceError> {
    let row = sqlx::query_as::<_, (Value, String, String)>(
        "select manifest,status,odoo_subject_digest from control.application_releases where id=$1",
    )
    .bind(release_id)
    .fetch_optional(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    Ok(row.map(
        |(manifest, status, odoo_subject_digest)| ReconcilingRelease {
            manifest,
            status,
            odoo_subject_digest,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::{FleetReconciliationError, mutation_error};

    #[test]
    fn lost_finish_response_is_an_unknown_outcome() {
        assert_eq!(
            mutation_error(sqlx::Error::PoolClosed),
            FleetReconciliationError::OutcomeUnknown
        );
    }
}
