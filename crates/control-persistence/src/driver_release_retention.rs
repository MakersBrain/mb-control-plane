//! Durable claim workflow for immutable fleet-release overlay retention.

use serde_json::Value;
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PersistenceError, Store};

const MIN_TTL_SECONDS: i32 = 30;
const MAX_TTL_SECONDS: i32 = 3_600;
const MAX_DISCOVERY: i32 = 100;

type ClaimTuple = (
    String,
    Option<i64>,
    Option<Uuid>,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<Value>,
    Option<Value>,
    Option<i32>,
);

/// A persistence or bounded-protocol failure in release-overlay retention.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ReleaseRetentionError {
    /// The caller supplied an invalid bound or empty authority identifier.
    #[error("release retention request is invalid")]
    InvalidRequest,
    /// PostgreSQL returned an outcome outside the closed protocol vocabulary.
    #[error("release retention outcome is invalid")]
    InvalidOutcome,
    /// A mutating database function may have committed before its response was lost.
    #[error("release retention outcome is unknown")]
    OutcomeUnknown,
    /// PostgreSQL rejected or could not complete the workflow.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Ordered cursor for candidate discovery.
pub struct RetentionCursor<'a> {
    /// Previous driver operation identifier.
    pub driver_operation_id: Uuid,
    /// Previous closed overlay-kind label.
    pub overlay_kind: &'a str,
}

/// One immutable release-overlay candidate returned by discovery.
pub struct RetentionCandidateRow {
    /// Durable driver operation identifier.
    pub driver_operation_id: Uuid,
    /// Closed overlay-kind label, validated by the driver policy layer.
    pub overlay_kind: String,
    /// Expected selector target.
    pub selector: String,
    /// Earliest instant at which retention may claim this generation.
    pub retention_not_before: OffsetDateTime,
}

/// Authority used to claim one exact release overlay.
pub struct RetentionClaimRequest<'a> {
    /// Durable driver operation identifier.
    pub driver_operation_id: Uuid,
    /// Closed overlay-kind label.
    pub overlay_kind: &'a str,
    /// Driver instance attempting the claim.
    pub instance_owner: Uuid,
    /// Unforgeable claim token for this attempt.
    pub claim_token: Uuid,
    /// Requested bounded lease duration.
    pub ttl_seconds: i32,
}

/// Raw claim response whose shape is authenticated by driver typestate.
pub struct RetentionClaimRow {
    /// Closed claim outcome returned by the database function.
    pub outcome: String,
    /// Monotonic claim fence for acquired or replayed authority.
    pub claim_fence: Option<i64>,
    /// Fleet run bound to the retained overlay.
    pub fleet_run_id: Option<Uuid>,
    /// Expected selector target.
    pub selector: Option<String>,
    /// Sealed directory device identity.
    pub directory_device: Option<i64>,
    /// Sealed directory inode identity.
    pub directory_inode: Option<i64>,
    /// Frozen generation intent.
    pub expected_intent: Option<Value>,
    /// Frozen generation identity.
    pub expected_identity: Option<Value>,
    /// Projected route count.
    pub route_count: Option<i32>,
}

/// Exact authority supplied to claim renewal and completion.
pub struct RetentionClaimLease<'a> {
    /// Durable driver operation identifier.
    pub driver_operation_id: Uuid,
    /// Closed overlay-kind label.
    pub overlay_kind: &'a str,
    /// Driver instance owning the claim.
    pub instance_owner: Uuid,
    /// Unforgeable claim token.
    pub claim_token: Uuid,
    /// Monotonic claim fence.
    pub claim_fence: i64,
    /// Bounded lease duration.
    pub ttl_seconds: i32,
}

/// Discovers an ordered bounded page of release-overlay retention candidates.
pub async fn discover(
    store: &Store,
    after: Option<RetentionCursor<'_>>,
    limit: i32,
) -> Result<Vec<RetentionCandidateRow>, ReleaseRetentionError> {
    if after
        .as_ref()
        .is_some_and(|cursor| cursor.driver_operation_id.is_nil())
        || !(1..=MAX_DISCOVERY).contains(&limit)
    {
        return Err(ReleaseRetentionError::InvalidRequest);
    }
    let rows: Vec<(Uuid, String, String, OffsetDateTime)> = sqlx::query_as(
        "select driver_operation_id,overlay_kind,selector,retention_not_before
           from control.discover_fleet_release_generation_retention_candidates($1,$2,$3)",
    )
    .bind(after.as_ref().map(|cursor| cursor.driver_operation_id))
    .bind(after.as_ref().map(|cursor| cursor.overlay_kind))
    .bind(limit)
    .fetch_all(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    Ok(rows
        .into_iter()
        .map(
            |(driver_operation_id, overlay_kind, selector, retention_not_before)| {
                RetentionCandidateRow {
                    driver_operation_id,
                    overlay_kind,
                    selector,
                    retention_not_before,
                }
            },
        )
        .collect())
}

/// Attempts to claim one exact release-overlay candidate.
pub async fn claim(
    store: &Store,
    request: &RetentionClaimRequest<'_>,
) -> Result<RetentionClaimRow, ReleaseRetentionError> {
    validate_request(request)?;
    let row: ClaimTuple = sqlx::query_as(
        "select outcome,claim_fence,fleet_run_id,selector,directory_device,directory_inode,
                expected_intent,expected_identity,route_count
           from control.claim_fleet_release_generation_retention($1,$2,$3,$4,$5)",
    )
    .bind(request.driver_operation_id)
    .bind(request.overlay_kind)
    .bind(request.instance_owner)
    .bind(request.claim_token)
    .bind(request.ttl_seconds)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    if !matches!(
        row.0.as_str(),
        "acquired" | "replay" | "busy" | "ineligible" | "not_found" | "invalid"
    ) {
        return Err(ReleaseRetentionError::InvalidOutcome);
    }
    Ok(RetentionClaimRow {
        outcome: row.0,
        claim_fence: row.1,
        fleet_run_id: row.2,
        selector: row.3,
        directory_device: row.4,
        directory_inode: row.5,
        expected_intent: row.6,
        expected_identity: row.7,
        route_count: row.8,
    })
}

/// Renews one exact release-overlay retention claim.
pub async fn renew(
    store: &Store,
    claim: &RetentionClaimLease<'_>,
) -> Result<bool, ReleaseRetentionError> {
    validate_lease(claim)?;
    sqlx::query_scalar(
        "select control.renew_fleet_release_generation_retention_claim($1,$2,$3,$4,$5,$6)",
    )
    .bind(claim.driver_operation_id)
    .bind(claim.overlay_kind)
    .bind(claim.instance_owner)
    .bind(claim.claim_token)
    .bind(claim.claim_fence)
    .bind(claim.ttl_seconds)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)
}

/// Finishes one exact release-overlay retention claim.
pub async fn finish(
    store: &Store,
    claim: &RetentionClaimLease<'_>,
    resolution: &str,
    evidence: &Value,
) -> Result<String, ReleaseRetentionError> {
    validate_lease(claim)?;
    let outcome: String = sqlx::query_scalar(
        "select control.finish_fleet_release_generation_retention($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(claim.driver_operation_id)
    .bind(claim.overlay_kind)
    .bind(claim.instance_owner)
    .bind(claim.claim_token)
    .bind(claim.claim_fence)
    .bind(resolution)
    .bind(evidence)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    if !matches!(
        outcome.as_str(),
        "deleted"
            | "already_absent"
            | "protected_current"
            | "identity_mismatch"
            | "replay"
            | "conflict"
            | "claim_lost"
            | "not_found"
            | "invalid"
            | "evidence_mismatch"
    ) {
        return Err(ReleaseRetentionError::InvalidOutcome);
    }
    Ok(outcome)
}

fn validate_request(request: &RetentionClaimRequest<'_>) -> Result<(), ReleaseRetentionError> {
    if request.driver_operation_id.is_nil()
        || request.instance_owner.is_nil()
        || request.claim_token.is_nil()
        || !matches!(request.overlay_kind, "candidate" | "maintenance")
        || !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&request.ttl_seconds)
    {
        return Err(ReleaseRetentionError::InvalidRequest);
    }
    Ok(())
}

fn validate_lease(claim: &RetentionClaimLease<'_>) -> Result<(), ReleaseRetentionError> {
    if claim.claim_fence <= 0 {
        return Err(ReleaseRetentionError::InvalidRequest);
    }
    validate_request(&RetentionClaimRequest {
        driver_operation_id: claim.driver_operation_id,
        overlay_kind: claim.overlay_kind,
        instance_owner: claim.instance_owner,
        claim_token: claim.claim_token,
        ttl_seconds: claim.ttl_seconds,
    })
}

fn mutation_error(error: sqlx::Error) -> ReleaseRetentionError {
    match error {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            ReleaseRetentionError::Persistence(PersistenceError::from(error))
        }
        _ => ReleaseRetentionError::OutcomeUnknown,
    }
}

#[cfg(test)]
mod tests {
    use super::{ReleaseRetentionError, RetentionClaimRequest, mutation_error, validate_request};
    use uuid::Uuid;

    #[test]
    fn claim_authority_and_overlay_kind_are_closed_before_sql() {
        let mut request = RetentionClaimRequest {
            driver_operation_id: Uuid::new_v4(),
            overlay_kind: "candidate",
            instance_owner: Uuid::new_v4(),
            claim_token: Uuid::new_v4(),
            ttl_seconds: 30,
        };
        assert_eq!(validate_request(&request), Ok(()));
        request.overlay_kind = "other";
        assert_eq!(
            validate_request(&request),
            Err(ReleaseRetentionError::InvalidRequest)
        );
    }

    #[test]
    fn lost_claim_or_finish_response_is_an_unknown_outcome() {
        assert_eq!(
            mutation_error(sqlx::Error::PoolClosed),
            ReleaseRetentionError::OutcomeUnknown
        );
    }
}
