//! Durable claim workflow for immutable route-set generation retention.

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
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<Value>,
    Option<Value>,
    Option<i32>,
    Option<i32>,
);

/// A persistence or bounded-protocol failure in route-set retention.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RouteSetRetentionError {
    /// The caller supplied an invalid bound or empty authority identifier.
    #[error("route-set retention request is invalid")]
    InvalidRequest,
    /// PostgreSQL returned an outcome outside the closed protocol vocabulary.
    #[error("route-set retention outcome is invalid")]
    InvalidOutcome,
    /// A mutating database function may have committed before its response was lost.
    #[error("route-set retention outcome is unknown")]
    OutcomeUnknown,
    /// PostgreSQL rejected or could not complete the workflow.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// One ordered immutable-generation candidate returned by discovery.
pub struct RetentionCandidateRow {
    /// Durable publication identifier.
    pub publication_id: Uuid,
    /// Closed publication-kind label, validated by the driver policy layer.
    pub publication_kind: String,
    /// Expected selector target.
    pub selector: String,
    /// Earliest instant at which retention may claim this generation.
    pub retention_not_before: OffsetDateTime,
}

/// Authority used to claim one exact route-set generation.
pub struct RetentionClaimRequest {
    /// Durable publication identifier.
    pub publication_id: Uuid,
    /// Driver instance attempting the claim.
    pub instance_owner: Uuid,
    /// Unforgeable claim token for this attempt.
    pub claim_token: Uuid,
    /// Requested bounded lease duration.
    pub ttl_seconds: i32,
}

/// Raw claim response whose closed shape is authenticated by driver typestate.
pub struct RetentionClaimRow {
    /// Closed claim outcome returned by the database function.
    pub outcome: String,
    /// Monotonic claim fence for acquired or replayed authority.
    pub claim_fence: Option<i64>,
    /// Closed publication-kind label.
    pub publication_kind: Option<String>,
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
    /// Total projected route count.
    pub route_count: Option<i32>,
    /// Present route-file count.
    pub present_count: Option<i32>,
}

/// Exact authority supplied to claim renewal and completion.
pub struct RetentionClaimLease {
    /// Durable publication identifier.
    pub publication_id: Uuid,
    /// Driver instance owning the claim.
    pub instance_owner: Uuid,
    /// Unforgeable claim token.
    pub claim_token: Uuid,
    /// Monotonic claim fence.
    pub claim_fence: i64,
    /// Bounded lease duration.
    pub ttl_seconds: i32,
}

/// Discovers an ordered bounded page of retention candidates.
pub async fn discover(
    store: &Store,
    after: Option<Uuid>,
    limit: i32,
) -> Result<Vec<RetentionCandidateRow>, RouteSetRetentionError> {
    if !(1..=MAX_DISCOVERY).contains(&limit) {
        return Err(RouteSetRetentionError::InvalidRequest);
    }
    let rows: Vec<(Uuid, String, String, OffsetDateTime)> = sqlx::query_as(
        "select publication_id,publication_kind,selector,retention_not_before
           from control.discover_route_set_generation_retention_candidates($1,$2)",
    )
    .bind(after)
    .bind(limit)
    .fetch_all(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    Ok(rows
        .into_iter()
        .map(
            |(publication_id, publication_kind, selector, retention_not_before)| {
                RetentionCandidateRow {
                    publication_id,
                    publication_kind,
                    selector,
                    retention_not_before,
                }
            },
        )
        .collect())
}

/// Attempts to claim one exact retention candidate.
pub async fn claim(
    store: &Store,
    request: &RetentionClaimRequest,
) -> Result<RetentionClaimRow, RouteSetRetentionError> {
    validate_request(request)?;
    let row: ClaimTuple = sqlx::query_as(
        "select outcome,claim_fence,publication_kind,selector,directory_device,directory_inode,
                expected_intent,expected_identity,route_count,present_count
           from control.claim_route_set_generation_retention($1,$2,$3,$4)",
    )
    .bind(request.publication_id)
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
        return Err(RouteSetRetentionError::InvalidOutcome);
    }
    Ok(RetentionClaimRow {
        outcome: row.0,
        claim_fence: row.1,
        publication_kind: row.2,
        selector: row.3,
        directory_device: row.4,
        directory_inode: row.5,
        expected_intent: row.6,
        expected_identity: row.7,
        route_count: row.8,
        present_count: row.9,
    })
}

/// Renews one exact retention claim, returning `false` on fence loss.
pub async fn renew(
    store: &Store,
    claim: &RetentionClaimLease,
) -> Result<bool, RouteSetRetentionError> {
    validate_lease(claim)?;
    sqlx::query_scalar("select control.renew_route_set_generation_retention_claim($1,$2,$3,$4,$5)")
        .bind(claim.publication_id)
        .bind(claim.instance_owner)
        .bind(claim.claim_token)
        .bind(claim.claim_fence)
        .bind(claim.ttl_seconds)
        .fetch_one(store.pool())
        .await
        .map_err(mutation_error)
}

/// Finishes one exact retention claim with already validated evidence.
pub async fn finish(
    store: &Store,
    claim: &RetentionClaimLease,
    resolution: &str,
    evidence: &Value,
) -> Result<String, RouteSetRetentionError> {
    validate_lease(claim)?;
    let outcome: String = sqlx::query_scalar(
        "select control.finish_route_set_generation_retention($1,$2,$3,$4,$5,$6)",
    )
    .bind(claim.publication_id)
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
        return Err(RouteSetRetentionError::InvalidOutcome);
    }
    Ok(outcome)
}

fn validate_request(request: &RetentionClaimRequest) -> Result<(), RouteSetRetentionError> {
    if request.publication_id.is_nil()
        || request.instance_owner.is_nil()
        || request.claim_token.is_nil()
        || !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&request.ttl_seconds)
    {
        return Err(RouteSetRetentionError::InvalidRequest);
    }
    Ok(())
}

fn validate_lease(claim: &RetentionClaimLease) -> Result<(), RouteSetRetentionError> {
    if claim.claim_fence <= 0 {
        return Err(RouteSetRetentionError::InvalidRequest);
    }
    validate_request(&RetentionClaimRequest {
        publication_id: claim.publication_id,
        instance_owner: claim.instance_owner,
        claim_token: claim.claim_token,
        ttl_seconds: claim.ttl_seconds,
    })
}

fn mutation_error(error: sqlx::Error) -> RouteSetRetentionError {
    match error {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            RouteSetRetentionError::Persistence(PersistenceError::from(error))
        }
        _ => RouteSetRetentionError::OutcomeUnknown,
    }
}

#[cfg(test)]
mod tests {
    use super::{RetentionClaimRequest, RouteSetRetentionError, mutation_error, validate_request};
    use uuid::Uuid;

    #[test]
    fn claim_authority_is_non_nil_and_ttl_bounded_before_sql() {
        let mut request = RetentionClaimRequest {
            publication_id: Uuid::new_v4(),
            instance_owner: Uuid::new_v4(),
            claim_token: Uuid::new_v4(),
            ttl_seconds: 30,
        };
        assert_eq!(validate_request(&request), Ok(()));
        request.ttl_seconds = 29;
        assert_eq!(
            validate_request(&request),
            Err(RouteSetRetentionError::InvalidRequest)
        );
        request.ttl_seconds = 3_600;
        request.claim_token = Uuid::nil();
        assert_eq!(
            validate_request(&request),
            Err(RouteSetRetentionError::InvalidRequest)
        );
    }

    #[test]
    fn lost_claim_or_finish_response_is_an_unknown_outcome() {
        assert_eq!(
            mutation_error(sqlx::Error::PoolClosed),
            RouteSetRetentionError::OutcomeUnknown
        );
    }
}
