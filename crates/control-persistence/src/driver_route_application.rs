//! Durable legacy route-application authority used during route-set cutover.
//!
//! This named capability keeps the currently active flat route writer fenced
//! while the immutable route-set protocol is introduced. It owns exact bind
//! order for disposition validation, admission, renewal, and finalization.

use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

use crate::{PersistenceError, Store};

/// Persistence or commit-ambiguous route-application failure.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RouteApplicationError {
    /// PostgreSQL deterministically rejected the operation.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// A fenced mutation may have committed before its response was lost.
    #[error("route application outcome is unknown")]
    OutcomeUnknown,
}

/// Exact authority and request identity for route-application admission.
pub struct AdmissionRequest<'a> {
    /// Upstream control operation.
    pub control_operation_id: Uuid,
    /// Positive upstream attempt.
    pub control_operation_attempt: i32,
    /// Current upstream owner.
    pub control_operation_owner: &'a str,
    /// Workshop owning the projection.
    pub workshop_id: Uuid,
    /// Closed driver action.
    pub action: &'a str,
    /// Original idempotency key.
    pub idempotency_key: &'a str,
    /// Original bare request digest.
    pub request_digest: &'a str,
    /// Exact projection generation.
    pub projection_generation: i64,
    /// Exact prefixed projection digest.
    pub projection_digest: &'a str,
    /// Driver instance owner.
    pub instance_owner: Uuid,
    /// Fresh execution token.
    pub execution_token: Uuid,
    /// Fresh resource lease token.
    pub resource_lease_token: Uuid,
    /// Bounded lease duration.
    pub ttl_seconds: i32,
}

/// Closed database response from route-application admission.
pub struct AdmissionResult {
    /// Closed admission outcome.
    pub outcome: String,
    /// Driver operation identity when authority exists.
    pub driver_operation_id: Option<Uuid>,
    /// Positive route fence when authority exists.
    pub fence_token: Option<i64>,
    /// Stored terminal response for replay/supersession.
    pub stored_response: Option<Value>,
    authority: Option<Lease>,
}

impl AdmissionResult {
    /// Consumes the result and returns authority minted only for acquisition.
    #[must_use]
    pub fn into_authority(self) -> Option<Lease> {
        self.authority
    }
}

/// Exact fenced route-application authority.
#[derive(Clone)]
pub struct Lease {
    driver_operation_id: Uuid,
    control_operation_id: Uuid,
    control_operation_attempt: i32,
    control_operation_owner: String,
    instance_owner: Uuid,
    execution_token: Uuid,
    resource_lease_token: Uuid,
    fence_token: i64,
}

impl Lease {
    /// Driver operation identity authenticated at admission.
    #[must_use]
    pub const fn driver_operation_id(&self) -> Uuid {
        self.driver_operation_id
    }

    /// Positive fence authenticated at admission.
    #[must_use]
    pub const fn fence_token(&self) -> i64 {
        self.fence_token
    }
}

/// ```compile_fail
/// use control_persistence::driver_route_application::Lease;
/// # use uuid::Uuid;
/// let _forged = Lease { driver_operation_id: Uuid::nil(), control_operation_id: Uuid::nil(),
/// control_operation_attempt: 1, control_operation_owner: String::new(),
/// instance_owner: Uuid::nil(), execution_token: Uuid::nil(),
/// resource_lease_token: Uuid::nil(), fence_token: 1 };
/// ```
pub struct LeaseCannotBeForged;

/// Reads the exact durable disposition for one projection identity.
///
/// # Errors
///
/// Returns a deterministic persistence failure.
pub async fn read_disposition(
    store: &Store,
    workshop_id: Uuid,
    generation: i64,
    digest: &str,
) -> Result<Option<String>, RouteApplicationError> {
    sqlx::query_scalar(
        "select disposition
           from control.read_workshop_route_projection_disposition($1,$2,$3)",
    )
    .bind(workshop_id)
    .bind(generation)
    .bind(digest)
    .fetch_optional(store.pool())
    .await
    .map_err(|error| RouteApplicationError::Persistence(PersistenceError::from(error)))
}

/// Admits the exact route-application request.
///
/// # Errors
///
/// Returns deterministic persistence errors or an ambiguous mutation outcome.
pub async fn admit(
    store: &Store,
    request: &AdmissionRequest<'_>,
) -> Result<AdmissionResult, RouteApplicationError> {
    let row = sqlx::query_as::<_, (String, Option<Uuid>, Option<i64>, Option<Value>)>(
        "select outcome,driver_operation_id,fence_token,stored_response
           from control.admit_workshop_route_application(
             $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(request.control_operation_id)
    .bind(request.control_operation_attempt)
    .bind(request.control_operation_owner)
    .bind(request.workshop_id)
    .bind(request.action)
    .bind(request.idempotency_key)
    .bind(request.request_digest)
    .bind(request.projection_generation)
    .bind(request.projection_digest)
    .bind(request.instance_owner)
    .bind(request.execution_token)
    .bind(request.resource_lease_token)
    .bind(request.ttl_seconds)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    let authority = (row.0 == "acquired")
        .then(|| {
            Some(Lease {
                driver_operation_id: row.1?,
                control_operation_id: request.control_operation_id,
                control_operation_attempt: request.control_operation_attempt,
                control_operation_owner: request.control_operation_owner.to_owned(),
                instance_owner: request.instance_owner,
                execution_token: request.execution_token,
                resource_lease_token: request.resource_lease_token,
                fence_token: row.2?,
            })
        })
        .flatten();
    Ok(AdmissionResult {
        outcome: row.0,
        driver_operation_id: row.1,
        fence_token: row.2,
        stored_response: row.3,
        authority,
    })
}

/// Renews one exact route-application lease.
///
/// # Errors
///
/// Returns deterministic persistence errors or an ambiguous mutation outcome.
pub async fn renew(
    store: &Store,
    lease: &Lease,
    ttl_seconds: i32,
) -> Result<bool, RouteApplicationError> {
    sqlx::query_scalar(
        "select control.renew_workshop_route_application(
            $1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .bind(ttl_seconds)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)
}

/// Finalizes one exact fenced route-application attempt.
///
/// # Errors
///
/// Returns deterministic persistence errors or an ambiguous mutation outcome.
pub async fn finish(
    store: &Store,
    lease: &Lease,
    outcome: &str,
    response: Option<&Value>,
    rendered_digest: Option<&str>,
    safe_error: Option<&str>,
) -> Result<bool, RouteApplicationError> {
    sqlx::query_scalar(
        "select control.finish_workshop_route_application(
            $1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(lease.driver_operation_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .bind(outcome)
    .bind(response)
    .bind(rendered_digest)
    .bind(safe_error)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)
}

fn mutation_error(error: sqlx::Error) -> RouteApplicationError {
    match error {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            RouteApplicationError::Persistence(PersistenceError::from(error))
        }
        _ => RouteApplicationError::OutcomeUnknown,
    }
}
