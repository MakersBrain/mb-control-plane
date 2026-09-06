//! Durable shared-runtime release operation authority.

use serde_json::Value;
use sqlx::FromRow;
use thiserror::Error;
use uuid::Uuid;

use crate::{PersistenceError, Store};

/// Persistence or commit-ambiguous release-operation failure.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ReleaseOperationError {
    /// Supplied identity or bounded protocol value is invalid.
    #[error("release operation request is invalid")]
    InvalidRequest,
    /// PostgreSQL deterministically rejected the operation.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// A fenced mutation may have committed before its response was lost.
    #[error("release operation outcome is unknown")]
    OutcomeUnknown,
}

/// Exact release-operation admission request.
pub struct AdmissionRequest<'a> {
    /// Upstream operation identity.
    pub control_operation_id: Uuid,
    /// Positive upstream attempt.
    pub control_operation_attempt: i32,
    /// Current upstream owner.
    pub control_operation_owner: &'a str,
    /// Original idempotency key.
    pub idempotency_key: &'a str,
    /// Initial or fleet target key.
    pub target_key: &'a str,
    /// Fleet run for non-initial release.
    pub fleet_run_id: Option<Uuid>,
    /// Original bare request digest.
    pub request_digest: &'a str,
    /// Driver instance owner.
    pub instance_owner: Uuid,
    /// Fresh execution token.
    pub execution_token: Uuid,
    /// Fresh shared-resource token.
    pub resource_lease_token: Uuid,
    /// Bounded lease duration.
    pub ttl_seconds: i32,
}

/// Closed database response from release admission.
pub struct AdmissionResult {
    /// Closed admission outcome.
    pub outcome: String,
    /// Stored terminal response for replay.
    pub stored_response: Option<Value>,
    /// Exact route reservations frozen by admission.
    pub reserved_workshops: Vec<Uuid>,
    authority: Option<Lease>,
}

impl AdmissionResult {
    /// Consumes an acquired result and returns its non-forgeable authority.
    #[must_use]
    pub fn into_authority(self) -> Option<Lease> {
        self.authority
    }
}

/// Exact fenced release authority minted only by acquired admission.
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
    /// Durable driver operation identity.
    #[must_use]
    pub const fn driver_operation_id(&self) -> Uuid {
        self.driver_operation_id
    }
    /// Upstream control operation identity.
    #[must_use]
    pub const fn control_operation_id(&self) -> Uuid {
        self.control_operation_id
    }
    /// Upstream operation attempt.
    #[must_use]
    pub const fn control_operation_attempt(&self) -> i32 {
        self.control_operation_attempt
    }
    /// Upstream operation owner.
    #[must_use]
    pub fn control_operation_owner(&self) -> &str {
        &self.control_operation_owner
    }
    /// Driver instance owner.
    #[must_use]
    pub const fn instance_owner(&self) -> Uuid {
        self.instance_owner
    }
    /// Execution capability.
    #[must_use]
    pub const fn execution_token(&self) -> Uuid {
        self.execution_token
    }
    /// Shared-resource capability.
    #[must_use]
    pub const fn resource_lease_token(&self) -> Uuid {
        self.resource_lease_token
    }
    /// Positive global fence.
    #[must_use]
    pub const fn fence_token(&self) -> i64 {
        self.fence_token
    }
}

/// One tenant frozen into an admitted fleet release snapshot.
#[derive(Debug, FromRow)]
pub struct ReleaseTenant {
    /// Tenant release-adoption identity.
    pub id: Uuid,
    /// Owning workshop.
    pub workshop_id: Uuid,
    /// Durable database identity.
    pub database_id: Uuid,
    /// Physical database identifier.
    pub database_ref: String,
    /// Public Odoo hostname.
    pub public_hostname: String,
    /// Recovery point reserved by release preparation.
    pub backup_recovery_id: Uuid,
    /// Closed component scope.
    pub component_scope: Vec<String>,
}

/// Admits a release and mints authority only for an exact acquired response.
///
/// # Errors
///
/// Returns deterministic persistence or ambiguous-write failure.
pub async fn admit(
    store: &Store,
    request: &AdmissionRequest<'_>,
) -> Result<AdmissionResult, ReleaseOperationError> {
    // The durable function owns admission classification. In particular,
    // malformed and stale upstream authority have distinct public outcomes;
    // intercepting them here would collapse the existing HTTP contract.
    let row = sqlx::query_as::<
        _,
        (
            String,
            Option<Uuid>,
            Option<i64>,
            Option<Value>,
            Option<Vec<Uuid>>,
        ),
    >(
        "select outcome,driver_operation_id,fence_token,stored_response,reserved_workshops
         from control.admit_release_driver_operation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(request.control_operation_id)
    .bind(request.control_operation_attempt)
    .bind(request.control_operation_owner)
    .bind(request.idempotency_key)
    .bind(request.target_key)
    .bind(request.fleet_run_id)
    .bind(request.request_digest)
    .bind(request.instance_owner)
    .bind(request.execution_token)
    .bind(request.resource_lease_token)
    .bind(request.ttl_seconds)
    .bind(1_i16)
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
        stored_response: row.3,
        reserved_workshops: row.4.unwrap_or_default(),
        authority,
    })
}

/// Renews exact release authority.
pub async fn renew(
    store: &Store,
    lease: &Lease,
    ttl_seconds: i32,
) -> Result<bool, ReleaseOperationError> {
    if !(60..=1_200).contains(&ttl_seconds) {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    sqlx::query_scalar("select control.renew_release_driver_lease($1,$2,$3,$4,$5,$6,$7,$8,$9)")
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

/// Reads the fleet tenant snapshot under exact admitted release authority.
///
/// # Errors
///
/// Returns a deterministic persistence failure when durable authority or fleet
/// identity no longer matches.
pub async fn tenants(
    store: &Store,
    lease: &Lease,
    fleet_run_id: Uuid,
    release_id: &str,
) -> Result<Vec<ReleaseTenant>, ReleaseOperationError> {
    sqlx::query_as(
        "select * from control.read_release_driver_tenants(
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(fleet_run_id)
    .bind(release_id)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_all(store.pool())
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))
}

async fn finish(
    store: &Store,
    lease: &Lease,
    outcome: &'static str,
    response: Option<&Value>,
    safe_error: Option<&'static str>,
) -> Result<bool, ReleaseOperationError> {
    sqlx::query_scalar("select control.finish_release_driver_operation($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(lease.driver_operation_id)
        .bind(lease.instance_owner)
        .bind(lease.execution_token)
        .bind(lease.resource_lease_token)
        .bind(lease.fence_token)
        .bind(outcome)
        .bind(response)
        .bind(safe_error)
        .fetch_one(store.pool())
        .await
        .map_err(mutation_error)
}

/// Finalizes successful dispatch with its exact response.
pub async fn finish_succeeded(
    store: &Store,
    lease: &Lease,
    response: &Value,
) -> Result<bool, ReleaseOperationError> {
    finish(store, lease, "succeeded", Some(response), None).await
}

/// Quarantines authority after any failed or uncertain dispatch.
pub async fn finish_dispatch_uncertain(
    store: &Store,
    lease: &Lease,
) -> Result<bool, ReleaseOperationError> {
    finish(
        store,
        lease,
        "unknown",
        None,
        Some("runtime_outcome_unknown"),
    )
    .await
}

fn mutation_error(error: sqlx::Error) -> ReleaseOperationError {
    match error {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            ReleaseOperationError::Persistence(PersistenceError::from(error))
        }
        _ => ReleaseOperationError::OutcomeUnknown,
    }
}

/// ```compile_fail
/// use control_persistence::driver_release_operation::Lease;
/// # use uuid::Uuid;
/// let _forged = Lease { driver_operation_id: Uuid::nil(), control_operation_id: Uuid::nil(),
/// control_operation_attempt: 1, control_operation_owner: String::new(), instance_owner: Uuid::nil(),
/// execution_token: Uuid::nil(), resource_lease_token: Uuid::nil(), fence_token: 1 };
/// ```
pub struct LeaseCannotBeForged;
