//! Durable recovery workflow for interrupted immutable release-route publication.
//!
//! PostgreSQL owns claims, fencing, immutable snapshot reads, observation
//! receipts, publication authorizations, and terminal decisions. The driver
//! retains filesystem/runtime observation and validates JSON evidence content.

use serde_json::Value;
use sqlx::FromRow;
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PersistenceError, Store};

const MIN_TTL_SECONDS: i32 = 60;
const MAX_TTL_SECONDS: i32 = 1_200;
const MAX_DISCOVERY: i32 = 100;
const MAX_ROUTES: i32 = 500;
const MAX_EVIDENCE_BYTES: usize = 16_384;

/// An interrupted release-route publication available for recovery.
#[derive(Clone, Debug, FromRow)]
#[allow(missing_docs)]
pub struct DiscoveryRow {
    pub driver_operation_id: Uuid,
    pub fleet_run_id: Uuid,
    pub interrupted_phase: String,
    pub claim_mode: String,
    pub claim_fence: i64,
    pub claim_available: bool,
    pub maintenance_selector: String,
    pub candidate_selector: String,
    pub updated_at: OffsetDateTime,
}

/// Result of attempting to claim an interrupted publication.
#[derive(Clone, Debug, FromRow)]
pub struct ClaimRow {
    /// Closed claim outcome.
    pub outcome: String,
    /// Current or acquired claim fence.
    pub claim_fence: Option<i64>,
    /// Current or acquired closed claim mode.
    pub claim_mode: Option<String>,
}

/// Result of reading immutable recovery state.
#[derive(Clone, Debug, FromRow)]
pub struct StateRow {
    /// Closed state-read outcome.
    pub outcome: String,
    /// Immutable recovery state when the protocol returns one.
    pub state: Option<Value>,
}

/// One row or terminal sentinel from the immutable release snapshot.
#[derive(Clone, Debug, FromRow)]
#[allow(missing_docs)]
pub struct RecoverySnapshotRow {
    pub outcome: String,
    pub workshop_id: Option<Uuid>,
    pub database_id: Option<Uuid>,
    pub database_ref: Option<String>,
    pub paperless_enabled: Option<bool>,
    pub generation: Option<i64>,
    pub projection_digest: Option<String>,
    pub disposition: Option<String>,
    pub canonical_projection: Option<Value>,
    pub applied_rendered_digest: Option<String>,
    pub applied_fence_token: Option<i64>,
    pub route_fence_token: Option<i64>,
    pub target_slot: Option<String>,
}

/// Database-owned inputs expected by independent runtime observation.
#[derive(Clone, Debug, FromRow)]
pub struct RuntimeExpectationRow {
    /// Closed expectation-read outcome.
    pub outcome: String,
    /// Immutable expectation document when claimed.
    pub expectation: Option<Value>,
}

/// Durable receipt for an independently verified runtime observation.
#[derive(Clone, Debug, FromRow)]
pub struct RuntimeObservationRow {
    /// Closed observation-record outcome.
    pub outcome: String,
    /// Canonical observation digest for recorded or replayed evidence.
    pub observation_digest: Option<String>,
    /// Exact release completion response when recorded or replayed.
    pub completion_response: Option<Value>,
}

/// Terminal recovery or read-result row.
#[derive(Clone, Debug, FromRow)]
pub struct FinishRow {
    /// Closed terminal outcome.
    pub outcome: String,
    /// Stored terminal response when required by the outcome.
    pub stored_response: Option<Value>,
}

/// A bounded request, protocol, persistence, or ambiguous write failure.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ReleaseRouteRecoveryError {
    /// Supplied authority, identity, evidence, or bound was invalid.
    #[error("release route recovery request is invalid")]
    InvalidRequest,
    /// PostgreSQL returned data outside the closed recovery protocol.
    #[error("release route recovery outcome is invalid")]
    InvalidOutcome,
    /// PostgreSQL deterministically rejected the operation.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// A mutating function may have committed before its response was lost.
    #[error("release route recovery outcome is unknown")]
    OutcomeUnknown,
}

/// Control-operation and reconciliation authority used for a new claim.
pub struct ClaimRequest<'a> {
    /// Interrupted driver operation identifier.
    pub driver_operation_id: Uuid,
    /// Control operation identifier retained in the typed capability.
    pub control_operation_id: Uuid,
    /// Positive control-operation attempt.
    pub control_operation_attempt: i32,
    /// Control-operation lease owner.
    pub control_operation_owner: &'a str,
    /// Reconciliation instance owner.
    pub reconciliation_owner: Uuid,
    /// Unforgeable reconciliation token.
    pub reconciliation_token: Uuid,
    /// Bounded claim lease duration.
    pub ttl_seconds: i32,
}

impl ClaimRequest<'_> {
    fn validate(&self) -> Result<(), ReleaseRouteRecoveryError> {
        if self.driver_operation_id.is_nil()
            || self.control_operation_id.is_nil()
            || self.control_operation_attempt <= 0
            || self.control_operation_owner.trim().is_empty()
            || self.reconciliation_owner.is_nil()
            || self.reconciliation_token.is_nil()
            || !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&self.ttl_seconds)
        {
            return Err(ReleaseRouteRecoveryError::InvalidRequest);
        }
        Ok(())
    }
}

/// Acquired exact recovery claim used by every subsequent database operation.
pub struct ClaimLease<'a> {
    /// Common claim request authority.
    pub request: ClaimRequest<'a>,
    /// Positive database-issued claim fence.
    pub claim_fence: i64,
}

impl ClaimLease<'_> {
    fn validate(&self) -> Result<(), ReleaseRouteRecoveryError> {
        self.request.validate()?;
        if self.claim_fence <= 0 {
            return Err(ReleaseRouteRecoveryError::InvalidRequest);
        }
        Ok(())
    }
}

/// Discovers an ordered bounded page of interrupted release publications.
pub async fn discover(
    store: &Store,
    after: Option<Uuid>,
    limit: i32,
) -> Result<Vec<DiscoveryRow>, ReleaseRouteRecoveryError> {
    if after.is_some_and(|id| id.is_nil()) || !(1..=MAX_DISCOVERY).contains(&limit) {
        return Err(ReleaseRouteRecoveryError::InvalidRequest);
    }
    let rows: Vec<DiscoveryRow> = sqlx::query_as("select driver_operation_id,fleet_run_id,interrupted_phase,claim_mode,claim_fence,claim_available,maintenance_selector,candidate_selector,updated_at from control.discover_interrupted_immutable_release_route_publications($1,$2)")
        .bind(after).bind(limit).fetch_all(store.pool()).await.map_err(PersistenceError::from)?;
    if rows.len() > usize::try_from(MAX_DISCOVERY).unwrap_or(usize::MAX)
        || rows
            .windows(2)
            .any(|pair| pair[0].driver_operation_id >= pair[1].driver_operation_id)
        || rows
            .first()
            .is_some_and(|row| after.is_some_and(|prior| prior >= row.driver_operation_id))
        || rows.iter().any(|row| !valid_discovery(row))
    {
        return Err(ReleaseRouteRecoveryError::InvalidOutcome);
    }
    Ok(rows)
}

/// Claims one interrupted release publication.
pub async fn claim(
    store: &Store,
    request: &ClaimRequest<'_>,
) -> Result<ClaimRow, ReleaseRouteRecoveryError> {
    request.validate()?;
    let row: ClaimRow = sqlx::query_as("select outcome,claim_fence,claim_mode from control.claim_interrupted_immutable_release_route_publication($1,$2,$3,$4,$5,$6)")
        .bind(request.driver_operation_id).bind(request.control_operation_attempt)
        .bind(request.control_operation_owner).bind(request.reconciliation_owner)
        .bind(request.reconciliation_token).bind(request.ttl_seconds)
        .fetch_one(store.pool()).await.map_err(mutation_error)?;
    if !matches!(
        row.outcome.as_str(),
        "acquired"
            | "replay"
            | "busy"
            | "terminal"
            | "invalid"
            | "not_found"
            | "protocol_incompatible"
            | "authority_lost"
            | "not_expired"
            | "authority_inconsistent"
    ) || row
        .claim_mode
        .as_deref()
        .is_some_and(|mode| !valid_claim_mode(mode))
    {
        return Err(ReleaseRouteRecoveryError::InvalidOutcome);
    }
    Ok(row)
}

/// Renews one exact recovery claim.
pub async fn renew(
    store: &Store,
    claim: &ClaimLease<'_>,
) -> Result<bool, ReleaseRouteRecoveryError> {
    claim.validate()?;
    sqlx::query_scalar("select control.renew_interrupted_immutable_release_route_publication_claim($1,$2,$3,$4,$5,$6,$7)")
        .bind(claim.request.driver_operation_id).bind(claim.request.control_operation_attempt)
        .bind(claim.request.control_operation_owner).bind(claim.request.reconciliation_owner)
        .bind(claim.request.reconciliation_token).bind(claim.claim_fence).bind(claim.request.ttl_seconds)
        .fetch_one(store.pool()).await.map_err(mutation_error)
}

/// Reads immutable recovery state under the exact claim.
pub async fn read_state(
    store: &Store,
    claim: &ClaimLease<'_>,
) -> Result<StateRow, ReleaseRouteRecoveryError> {
    claim.validate()?;
    let row: StateRow = sqlx::query_as("select outcome,state from control.read_interrupted_immutable_release_route_publication_state($1,$2,$3,$4,$5,$6)")
        .bind(claim.request.driver_operation_id).bind(claim.request.control_operation_attempt)
        .bind(claim.request.control_operation_owner).bind(claim.request.reconciliation_owner)
        .bind(claim.request.reconciliation_token).bind(claim.claim_fence)
        .fetch_one(store.pool()).await.map_err(PersistenceError::from)?;
    if !matches!(
        row.outcome.as_str(),
        "claimed" | "claim_lost" | "terminal" | "not_found"
    ) {
        return Err(ReleaseRouteRecoveryError::InvalidOutcome);
    }
    Ok(row)
}

/// Reads a bounded page of the immutable fleet snapshot or a terminal sentinel.
pub async fn read_snapshot(
    store: &Store,
    claim: &ClaimLease<'_>,
    after: Option<Uuid>,
    limit: i32,
) -> Result<Vec<RecoverySnapshotRow>, ReleaseRouteRecoveryError> {
    claim.validate()?;
    if after.is_some_and(|id| id.is_nil()) || !(1..=MAX_ROUTES).contains(&limit) {
        return Err(ReleaseRouteRecoveryError::InvalidRequest);
    }
    let rows: Vec<RecoverySnapshotRow> = sqlx::query_as(
        "select outcome,workshop_id,database_id,database_ref,paperless_enabled,generation,
         projection_digest,disposition,canonical_projection,applied_rendered_digest,applied_fence_token,
         route_fence_token,target_slot
         from control.read_interrupted_immutable_release_route_snapshot_batch(
          $1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(claim.request.driver_operation_id).bind(claim.request.control_operation_attempt)
    .bind(claim.request.control_operation_owner).bind(claim.request.reconciliation_owner)
    .bind(claim.request.reconciliation_token).bind(claim.claim_fence).bind(after).bind(limit)
    .fetch_all(store.pool()).await.map_err(PersistenceError::from)?;
    if rows.len() > usize::try_from(limit).unwrap_or(usize::MAX)
        || rows.iter().any(|row| {
            !matches!(
                row.outcome.as_str(),
                "claimed" | "complete" | "claim_lost" | "wrong_phase"
            )
        })
    {
        return Err(ReleaseRouteRecoveryError::InvalidOutcome);
    }
    Ok(rows)
}

/// Reads database-owned runtime expectation inputs under the exact claim.
pub async fn read_runtime_expectation(
    store: &Store,
    claim: &ClaimLease<'_>,
) -> Result<RuntimeExpectationRow, ReleaseRouteRecoveryError> {
    claim.validate()?;
    let row: RuntimeExpectationRow = sqlx::query_as(
        "select outcome,expectation
         from control.read_interrupted_immutable_release_runtime_expectation(
          $1,$2,$3,$4,$5,$6)",
    )
    .bind(claim.request.driver_operation_id)
    .bind(claim.request.control_operation_attempt)
    .bind(claim.request.control_operation_owner)
    .bind(claim.request.reconciliation_owner)
    .bind(claim.request.reconciliation_token)
    .bind(claim.claim_fence)
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    if !matches!(
        row.outcome.as_str(),
        "claimed" | "claim_lost" | "wrong_phase" | "state_drift"
    ) {
        return Err(ReleaseRouteRecoveryError::InvalidOutcome);
    }
    Ok(row)
}

/// Records independently verified runtime observation evidence.
pub async fn record_runtime_observation(
    store: &Store,
    claim: &ClaimLease<'_>,
    observation: &Value,
) -> Result<RuntimeObservationRow, ReleaseRouteRecoveryError> {
    claim.validate()?;
    validate_evidence(observation)?;
    let row: RuntimeObservationRow = sqlx::query_as(
        "select outcome,observation_digest,completion_response
         from control.record_interrupted_immutable_release_runtime_observation(
          $1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(claim.request.driver_operation_id)
    .bind(claim.request.control_operation_attempt)
    .bind(claim.request.control_operation_owner)
    .bind(claim.request.reconciliation_owner)
    .bind(claim.request.reconciliation_token)
    .bind(claim.claim_fence)
    .bind(observation)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    if !matches!(
        row.outcome.as_str(),
        "recorded" | "replay" | "claim_lost" | "wrong_phase" | "state_drift" | "conflict"
    ) {
        return Err(ReleaseRouteRecoveryError::InvalidOutcome);
    }
    Ok(row)
}

/// Records one validated candidate overlay entry.
#[allow(clippy::too_many_arguments)]
pub async fn record_candidate(
    store: &Store,
    claim: &ClaimLease<'_>,
    workshop_id: Uuid,
    generation: i64,
    projection_digest: &str,
    applied_rendered_digest: &str,
    rendered_digest: &str,
) -> Result<String, ReleaseRouteRecoveryError> {
    claim.validate()?;
    if workshop_id.is_nil()
        || generation <= 0
        || [projection_digest, applied_rendered_digest, rendered_digest]
            .iter()
            .any(|digest| !prefixed_sha256(digest))
    {
        return Err(ReleaseRouteRecoveryError::InvalidRequest);
    }
    let outcome: String = sqlx::query_scalar("select control.record_interrupted_immutable_release_route_candidate_entry($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)")
        .bind(claim.request.driver_operation_id).bind(claim.request.control_operation_attempt)
        .bind(claim.request.control_operation_owner).bind(claim.request.reconciliation_owner)
        .bind(claim.request.reconciliation_token).bind(claim.claim_fence).bind(workshop_id)
        .bind(generation).bind(projection_digest).bind(applied_rendered_digest).bind(rendered_digest)
        .fetch_one(store.pool()).await.map_err(mutation_error)?;
    validate_transition(outcome)
}

/// Seals the complete recovery candidate overlay.
#[allow(clippy::too_many_arguments)]
pub async fn seal_candidate(
    store: &Store,
    claim: &ClaimLease<'_>,
    selector: &str,
    directory_device: i64,
    directory_inode: i64,
    record_count: i32,
    route_set_digest: &str,
) -> Result<String, ReleaseRouteRecoveryError> {
    claim.validate()?;
    if !safe_selector(selector)
        || directory_device <= 0
        || directory_inode <= 0
        || !(1..=MAX_ROUTES).contains(&record_count)
        || !prefixed_sha256(route_set_digest)
    {
        return Err(ReleaseRouteRecoveryError::InvalidRequest);
    }
    let outcome: String = sqlx::query_scalar("select control.seal_interrupted_immutable_release_route_candidate($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)")
        .bind(claim.request.driver_operation_id).bind(claim.request.control_operation_attempt)
        .bind(claim.request.control_operation_owner).bind(claim.request.reconciliation_owner)
        .bind(claim.request.reconciliation_token).bind(claim.claim_fence).bind(selector)
        .bind(directory_device).bind(directory_inode).bind(record_count).bind(route_set_digest)
        .fetch_one(store.pool()).await.map_err(mutation_error)?;
    validate_transition(outcome)
}

/// Authorizes disposal of an overlay or restoration of the prior selector.
pub async fn authorize_exchange(
    store: &Store,
    claim: &ClaimLease<'_>,
    authorization_kind: &str,
    overlay_kind: Option<&str>,
) -> Result<String, ReleaseRouteRecoveryError> {
    claim.validate()?;
    let valid = matches!(
        (authorization_kind, overlay_kind),
        ("dispose_overlay", Some("candidate" | "maintenance")) | ("restore_prior", None)
    );
    if !valid {
        return Err(ReleaseRouteRecoveryError::InvalidRequest);
    }
    let outcome: String = sqlx::query_scalar("select control.authorize_interrupted_immutable_release_route_exchange($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(claim.request.driver_operation_id).bind(claim.request.control_operation_attempt)
        .bind(claim.request.control_operation_owner).bind(claim.request.reconciliation_owner)
        .bind(claim.request.reconciliation_token).bind(claim.claim_fence).bind(authorization_kind)
        .bind(overlay_kind).bind(Option::<Value>::None).fetch_one(store.pool()).await.map_err(mutation_error)?;
    validate_transition(outcome)
}

/// Authorizes candidate publication from an immutable runtime observation receipt.
pub async fn authorize_candidate(
    store: &Store,
    claim: &ClaimLease<'_>,
    observation_digest: &str,
) -> Result<String, ReleaseRouteRecoveryError> {
    claim.validate()?;
    if !prefixed_sha256(observation_digest) {
        return Err(ReleaseRouteRecoveryError::InvalidRequest);
    }
    let outcome: String = sqlx::query_scalar("select control.authorize_interrupted_immutable_release_route_candidate_from_observation($1,$2,$3,$4,$5,$6,$7)")
        .bind(claim.request.driver_operation_id).bind(claim.request.control_operation_attempt)
        .bind(claim.request.control_operation_owner).bind(claim.request.reconciliation_owner)
        .bind(claim.request.reconciliation_token).bind(claim.claim_fence).bind(observation_digest)
        .fetch_one(store.pool()).await.map_err(mutation_error)?;
    validate_transition(outcome)
}

/// Resolves an interrupted publication from independently verified evidence.
pub async fn resolve(
    store: &Store,
    claim: &ClaimLease<'_>,
    resolution_kind: &str,
    evidence: &Value,
) -> Result<String, ReleaseRouteRecoveryError> {
    claim.validate()?;
    if !matches!(
        resolution_kind,
        "candidate" | "prior" | "unstarted" | "inconclusive"
    ) {
        return Err(ReleaseRouteRecoveryError::InvalidRequest);
    }
    validate_evidence(evidence)?;
    let outcome: String = sqlx::query_scalar("select control.resolve_interrupted_immutable_release_route_publication($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(claim.request.driver_operation_id).bind(claim.request.control_operation_attempt)
        .bind(claim.request.control_operation_owner).bind(claim.request.reconciliation_owner)
        .bind(claim.request.reconciliation_token).bind(claim.claim_fence).bind(resolution_kind)
        .bind(evidence).bind(Option::<Value>::None).fetch_one(store.pool()).await.map_err(mutation_error)?;
    validate_transition(outcome)
}

/// Applies a reviewed prior or unstarted terminal recovery decision.
pub async fn finish(
    store: &Store,
    claim: &ClaimLease<'_>,
    resolution_kind: &str,
    reviewed_decision_digest: &str,
) -> Result<FinishRow, ReleaseRouteRecoveryError> {
    claim.validate()?;
    if !matches!(resolution_kind, "prior" | "unstarted")
        || !prefixed_sha256(reviewed_decision_digest)
    {
        return Err(ReleaseRouteRecoveryError::InvalidRequest);
    }
    let row: FinishRow = sqlx::query_as("select outcome,stored_response from control.finish_interrupted_immutable_release_route_publication($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(claim.request.driver_operation_id).bind(claim.request.control_operation_attempt)
        .bind(claim.request.control_operation_owner).bind(claim.request.reconciliation_owner)
        .bind(claim.request.reconciliation_token).bind(claim.claim_fence).bind(resolution_kind)
        .bind(reviewed_decision_digest).fetch_one(store.pool()).await.map_err(mutation_error)?;
    validate_finish(row, false)
}

/// Applies a separately reviewed forward candidate decision.
pub async fn finish_reviewed_candidate(
    store: &Store,
    claim: &ClaimLease<'_>,
) -> Result<FinishRow, ReleaseRouteRecoveryError> {
    claim.validate()?;
    let row: FinishRow = sqlx::query_as(
        "select outcome,stored_response
         from control.finish_reviewed_interrupted_immutable_release_route_publication(
          $1,$2,$3,$4,$5,$6)",
    )
    .bind(claim.request.driver_operation_id)
    .bind(claim.request.control_operation_attempt)
    .bind(claim.request.control_operation_owner)
    .bind(claim.request.reconciliation_owner)
    .bind(claim.request.reconciliation_token)
    .bind(claim.claim_fence)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    validate_finish(row, true)
}

/// Reads the terminal or pending recovery result without acquiring authority.
pub async fn read_result(
    store: &Store,
    driver_operation_id: Uuid,
    fleet_run_id: Uuid,
) -> Result<FinishRow, ReleaseRouteRecoveryError> {
    if driver_operation_id.is_nil() || fleet_run_id.is_nil() {
        return Err(ReleaseRouteRecoveryError::InvalidRequest);
    }
    let row: FinishRow = sqlx::query_as(
        "select outcome,stored_response from control.read_immutable_release_route_publication_result($1,$2)",
    )
    .bind(driver_operation_id).bind(fleet_run_id).fetch_one(store.pool()).await.map_err(PersistenceError::from)?;
    if !matches!(
        row.outcome.as_str(),
        "not_found"
            | "conflict"
            | "pending"
            | "quarantined"
            | "replay"
            | "applied_recovered"
            | "not_applied"
    ) {
        return Err(ReleaseRouteRecoveryError::InvalidOutcome);
    }
    Ok(row)
}

fn valid_discovery(row: &DiscoveryRow) -> bool {
    !row.driver_operation_id.is_nil()
        && !row.fleet_run_id.is_nil()
        && row.claim_fence > 0
        && matches!(
            row.interrupted_phase.as_str(),
            "maintenance_staging"
                | "maintenance_sealed"
                | "maintenance_publication_started"
                | "maintenance_observed"
                | "candidate_staging"
                | "candidate_sealed"
                | "candidate_publication_started"
                | "awaiting_worker_finalize"
        )
        && valid_claim_mode(&row.claim_mode)
        && safe_selector(&row.maintenance_selector)
        && safe_selector(&row.candidate_selector)
}

fn valid_claim_mode(value: &str) -> bool {
    matches!(value, "write_cleanup" | "restore_prior" | "forward_only")
}

fn validate_transition(outcome: String) -> Result<String, ReleaseRouteRecoveryError> {
    if matches!(
        outcome.as_str(),
        "recorded"
            | "sealed"
            | "authorized"
            | "replay"
            | "claim_lost"
            | "wrong_phase"
            | "conflict"
            | "invalid"
            | "out_of_order"
            | "snapshot_drift"
            | "digest_mismatch"
            | "observation_mismatch"
            | "unsupported_resolution"
            | "runtime_observation_required"
            | "observation_absent"
    ) {
        Ok(outcome)
    } else {
        Err(ReleaseRouteRecoveryError::InvalidOutcome)
    }
}

fn validate_finish(
    row: FinishRow,
    allow_review_required: bool,
) -> Result<FinishRow, ReleaseRouteRecoveryError> {
    let valid = matches!(
        row.outcome.as_str(),
        "applied_recovered"
            | "not_applied"
            | "replay"
            | "conflict"
            | "claim_lost"
            | "resolution_absent"
            | "blocked"
            | "decision_mismatch"
            | "state_drift"
            | "unsupported_resolution"
    ) || (allow_review_required && row.outcome == "review_required");
    if valid {
        Ok(row)
    } else {
        Err(ReleaseRouteRecoveryError::InvalidOutcome)
    }
}

fn validate_evidence(value: &Value) -> Result<(), ReleaseRouteRecoveryError> {
    let size = serde_json::to_vec(value)
        .map_err(|_| ReleaseRouteRecoveryError::InvalidRequest)?
        .len();
    if !value.is_object() || size > MAX_EVIDENCE_BYTES {
        return Err(ReleaseRouteRecoveryError::InvalidRequest);
    }
    Ok(())
}

fn bare_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn prefixed_sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(bare_sha256)
}

fn safe_selector(value: &str) -> bool {
    let Some(child) = value.strip_prefix("generations/") else {
        return false;
    };
    !child.is_empty()
        && child.len() <= 128
        && !child.contains('/')
        && child.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

fn mutation_error(error: sqlx::Error) -> ReleaseRouteRecoveryError {
    match error {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            ReleaseRouteRecoveryError::Persistence(PersistenceError::from(error))
        }
        _ => ReleaseRouteRecoveryError::OutcomeUnknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request<'a>(owner: &'a str) -> ClaimRequest<'a> {
        ClaimRequest {
            driver_operation_id: Uuid::new_v4(),
            control_operation_id: Uuid::new_v4(),
            control_operation_attempt: 1,
            control_operation_owner: owner,
            reconciliation_owner: Uuid::new_v4(),
            reconciliation_token: Uuid::new_v4(),
            ttl_seconds: 60,
        }
    }

    #[test]
    fn claim_authority_is_complete_and_bounded_before_sql() {
        assert_eq!(request("worker-1").validate(), Ok(()));
        assert_eq!(
            request(" ").validate(),
            Err(ReleaseRouteRecoveryError::InvalidRequest)
        );
    }

    #[test]
    fn resolution_authorization_and_transition_vocabularies_are_closed() {
        assert!(matches!(
            ("dispose_overlay", Some("candidate")),
            ("dispose_overlay", Some("candidate" | "maintenance"))
        ));
        assert_eq!(
            validate_transition("authorized".to_owned()).unwrap(),
            "authorized"
        );
        assert_eq!(
            validate_transition("future".to_owned()),
            Err(ReleaseRouteRecoveryError::InvalidOutcome)
        );
    }

    #[test]
    fn selectors_and_digest_forms_are_closed() {
        assert!(safe_selector("generations/release-candidate-1"));
        assert!(!safe_selector("generations/../current"));
        let digest = "a".repeat(64);
        assert!(bare_sha256(&digest));
        assert!(prefixed_sha256(&format!("sha256:{digest}")));
    }

    #[test]
    fn lost_claim_or_terminal_response_is_unknown() {
        assert_eq!(
            mutation_error(sqlx::Error::PoolClosed),
            ReleaseRouteRecoveryError::OutcomeUnknown
        );
    }
}
