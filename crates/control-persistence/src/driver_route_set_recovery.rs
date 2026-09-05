//! Durable recovery workflow for interrupted route-set publication.
//!
//! PostgreSQL owns discovery, claims, fencing, immutable state reads,
//! observation receipts, and reviewed terminal decisions. The driver retains
//! filesystem observation and validation of the returned JSON documents.

use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::FromRow;
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PersistenceError, Store};

const MAX_DOCUMENT_BYTES: usize = 262_144;
const EMPTY_SHA256: &str =
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const STATE_KEYS: [&str; 27] = [
    "protocol_version",
    "publication_id",
    "publication_kind",
    "recovery_effect_run_id",
    "interrupted_phase",
    "claim_mode",
    "claim_fence",
    "target_workshop_id",
    "original_global_fence_token",
    "target_route_fence_token",
    "target_generation",
    "target_projection_digest",
    "target_disposition",
    "selector",
    "prior_selector",
    "prior_directory_device",
    "prior_directory_inode",
    "prior_loaded_identity",
    "candidate_directory_device",
    "candidate_directory_inode",
    "sealed_count",
    "sealed_present_count",
    "route_set_digest",
    "record_count",
    "publication_started_at",
    "observed_selector",
    "observed_loaded_identity",
];

const MIN_TTL_SECONDS: i32 = 60;
const MAX_TTL_SECONDS: i32 = 1_200;
const MAX_DISCOVERY_LIMIT: i32 = 100;

/// One interrupted publication available for recovery.
#[derive(Clone, Debug, FromRow)]
pub struct DiscoveryRow {
    /// Durable publication identifier.
    pub publication_id: Uuid,
    /// Target workshop.
    pub target_workshop_id: Uuid,
    /// Closed publication kind.
    pub publication_kind: String,
    /// Closed interrupted phase.
    pub interrupted_phase: String,
    /// Closed recovery claim mode.
    pub claim_mode: String,
    /// Current claim fence, or zero before the first claim.
    pub claim_fence: i64,
    /// Whether the publication may currently be claimed.
    pub claim_available: bool,
    /// Canonical immutable generation selector.
    pub selector: String,
    /// Sealed route-set digest outside the staging phase.
    pub route_set_digest: Option<String>,
    /// Last durable transition time.
    pub updated_at: OffsetDateTime,
}

/// Result of attempting to claim an interrupted publication.
#[derive(Clone, Debug, FromRow)]
pub struct ClaimRow {
    /// Closed claim outcome.
    pub outcome: String,
    /// Acquired, current, or terminal claim fence.
    pub claim_fence: Option<i64>,
    /// Closed acquired or current claim mode.
    pub claim_mode: Option<String>,
}

#[derive(Clone, Debug, FromRow)]
struct StateRow {
    outcome: String,
    state: Option<Value>,
}

/// Validated immutable recovery state read under an authoritative claim.
///
/// Values of this type can only be produced by [`read_state`].
#[derive(Clone, Debug)]
pub struct ClaimedState {
    document: Value,
}

impl ClaimedState {
    /// Returns the exact database state document that was validated.
    pub fn document(&self) -> &Value {
        &self.document
    }
}

/// Result of reading immutable recovery state.
#[derive(Clone, Debug)]
pub enum ReadState {
    /// The claim remains authoritative and the state document is valid.
    Claimed(ClaimedState),
    /// The claim is no longer authoritative.
    ClaimLost,
}

/// Durable observation resolution result.
#[derive(Clone, Debug, FromRow)]
pub struct ResolutionRow {
    /// Closed resolution outcome.
    pub outcome: String,
    /// Database-authenticated evidence for recorded or replayed outcomes.
    pub evidence: Option<Value>,
}

/// Durable terminal recovery result.
#[derive(Clone, Debug, FromRow)]
pub struct FinishRow {
    /// Closed terminal outcome.
    pub outcome: String,
    /// Stored terminal response for completed or replayed outcomes.
    pub response: Option<Value>,
}

/// A bounded request, protocol, persistence, or ambiguous write failure.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RouteSetRecoveryError {
    /// Supplied authority, identity, evidence, or bound was invalid.
    #[error("route-set recovery request is invalid")]
    InvalidRequest,
    /// PostgreSQL returned data outside the closed recovery protocol.
    #[error("route-set recovery outcome is invalid")]
    InvalidOutcome,
    /// PostgreSQL deterministically rejected the operation.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// A mutating function may have committed before its response was lost.
    #[error("route-set recovery outcome is unknown")]
    OutcomeUnknown,
}

/// Authority supplied when claiming an interrupted publication.
pub struct ClaimRequest<'a> {
    /// Durable interrupted publication identifier.
    pub publication_id: Uuid,
    /// Reconciliation control-operation identifier.
    pub reconciliation_operation_id: Uuid,
    /// Positive reconciliation attempt.
    pub reconciliation_operation_attempt: i32,
    /// Reconciliation control-operation lease owner.
    pub reconciliation_operation_owner: &'a str,
    /// Driver instance acquiring the claim.
    pub reconciliation_owner: Uuid,
    /// Unforgeable reconciliation token.
    pub reconciliation_token: Uuid,
    /// Bounded claim duration.
    pub ttl_seconds: i32,
}

impl ClaimRequest<'_> {
    fn validate(&self) -> Result<(), RouteSetRecoveryError> {
        if self.publication_id.is_nil()
            || self.reconciliation_operation_id.is_nil()
            || self.reconciliation_operation_attempt <= 0
            || self.reconciliation_operation_owner.trim().is_empty()
            || self.reconciliation_owner.is_nil()
            || self.reconciliation_token.is_nil()
            || !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&self.ttl_seconds)
        {
            return Err(RouteSetRecoveryError::InvalidRequest);
        }
        Ok(())
    }
}

/// Exact fenced authority for post-claim recovery operations.
pub struct RecoveryClaim<'a> {
    /// Durable interrupted publication identifier.
    pub publication_id: Uuid,
    /// Reconciliation control-operation identifier.
    pub reconciliation_operation_id: Uuid,
    /// Positive reconciliation attempt.
    pub reconciliation_operation_attempt: i32,
    /// Reconciliation control-operation lease owner.
    pub reconciliation_operation_owner: &'a str,
    /// Driver instance holding the claim.
    pub reconciliation_owner: Uuid,
    /// Unforgeable reconciliation token.
    pub reconciliation_token: Uuid,
    /// Positive recovery claim fence.
    pub claim_fence: i64,
    /// Closed claim mode.
    pub claim_mode: &'a str,
    /// Bounded claim duration.
    pub ttl_seconds: i32,
}

impl RecoveryClaim<'_> {
    fn validate(&self) -> Result<(), RouteSetRecoveryError> {
        ClaimRequest {
            publication_id: self.publication_id,
            reconciliation_operation_id: self.reconciliation_operation_id,
            reconciliation_operation_attempt: self.reconciliation_operation_attempt,
            reconciliation_operation_owner: self.reconciliation_operation_owner,
            reconciliation_owner: self.reconciliation_owner,
            reconciliation_token: self.reconciliation_token,
            ttl_seconds: self.ttl_seconds,
        }
        .validate()?;
        if self.claim_fence <= 0 || !valid_claim_mode(self.claim_mode) {
            return Err(RouteSetRecoveryError::InvalidRequest);
        }
        Ok(())
    }
}

/// Filesystem observation recorded against an exact recovery claim.
pub struct Observation<'a> {
    /// Closed resolution kind.
    pub resolution_kind: &'a str,
    /// Observed selector for candidate or prior resolutions.
    pub selector: Option<&'a str>,
    /// Positive observed directory device.
    pub directory_device: Option<i64>,
    /// Positive observed directory inode.
    pub directory_inode: Option<i64>,
    /// Loaded generation identity for candidate or prior resolutions.
    pub loaded_identity: Option<&'a Value>,
}

impl Observation<'_> {
    fn validate(&self) -> Result<(), RouteSetRecoveryError> {
        let exact = self.selector.is_some()
            && self.directory_device.is_some_and(|value| value > 0)
            && self.directory_inode.is_some_and(|value| value > 0)
            && self.loaded_identity.is_some();
        let empty = self.selector.is_none()
            && self.directory_device.is_none()
            && self.directory_inode.is_none()
            && self.loaded_identity.is_none();
        let valid_shape = match self.resolution_kind {
            "candidate" | "prior" => exact,
            "unstarted" | "inconclusive" => empty,
            _ => false,
        };
        if !valid_shape
            || self.selector.is_some_and(|value| !safe_selector(value))
            || self.loaded_identity.is_some_and(|value| {
                value.as_object().is_none_or(serde_json::Map::is_empty)
                    || self
                        .selector
                        .is_none_or(|selector| !identity_matches_selector(value, selector))
                    || serde_json::to_vec(value)
                        .map_or(true, |bytes| bytes.len() > MAX_DOCUMENT_BYTES)
            })
        {
            return Err(RouteSetRecoveryError::InvalidRequest);
        }
        Ok(())
    }
}

fn identity_matches_selector(value: &Value, selector: &str) -> bool {
    prior_identity_matches_selector(value, selector)
}

/// Separately reviewed terminal decision for an exact recorded observation.
pub struct TerminalDecision<'a> {
    /// Closed conclusive resolution kind.
    pub resolution_kind: &'a str,
    /// Decision verb; migration 0031 accepts only `accept`.
    pub decision: &'a str,
    /// Bare lower-case SHA-256 digest of the reviewed decision preimage.
    pub decision_digest: &'a str,
    /// Exact independently reviewed resolution evidence.
    pub evidence: &'a Value,
    /// Exact sealed publication state independently reviewed with the evidence.
    pub state: &'a Value,
}

impl TerminalDecision<'_> {
    fn validate(&self, claim: &RecoveryClaim<'_>) -> Result<(), RouteSetRecoveryError> {
        if !matches!(self.resolution_kind, "candidate" | "prior" | "unstarted")
            || self.decision != "accept"
            || !bare_sha256(self.decision_digest)
            || terminal_decision_digest(claim, self.evidence, self.resolution_kind, self.decision)
                .as_deref()
                != Some(self.decision_digest)
            || !valid_state_document(self.state, claim)
            || self.evidence.get("interrupted_phase") != self.state.get("interrupted_phase")
        {
            return Err(RouteSetRecoveryError::InvalidRequest);
        }
        Ok(())
    }
}

/// Discovers a bounded, ordered page of interrupted publications.
pub async fn discover(
    store: &Store,
    after: Option<Uuid>,
    limit: i32,
) -> Result<Vec<DiscoveryRow>, RouteSetRecoveryError> {
    if after.is_some_and(|id| id.is_nil()) || !(1..=MAX_DISCOVERY_LIMIT).contains(&limit) {
        return Err(RouteSetRecoveryError::InvalidRequest);
    }
    let rows: Vec<DiscoveryRow> = sqlx::query_as("select publication_id,target_workshop_id,publication_kind,interrupted_phase,claim_mode,claim_fence,claim_available,selector,route_set_digest,updated_at from control.discover_interrupted_route_set_publications($1,$2)")
        .bind(after)
        .bind(limit)
        .fetch_all(store.pool())
        .await
        .map_err(PersistenceError::from)?;
    validate_discovery(after, limit, rows)
}

/// Attempts to claim an interrupted publication with exact upstream authority.
pub async fn claim(
    store: &Store,
    request: &ClaimRequest<'_>,
) -> Result<ClaimRow, RouteSetRecoveryError> {
    request.validate()?;
    let row: ClaimRow = sqlx::query_as("select outcome,claim_fence,claim_mode from control.claim_interrupted_route_set_publication($1,$2,$3,$4,$5,$6,$7)")
        .bind(request.publication_id)
        .bind(request.reconciliation_operation_id)
        .bind(request.reconciliation_operation_attempt)
        .bind(request.reconciliation_operation_owner)
        .bind(request.reconciliation_owner)
        .bind(request.reconciliation_token)
        .bind(request.ttl_seconds)
        .fetch_one(store.pool())
        .await
        .map_err(mutation_error)?;
    validate_claim_row(row)
}

/// Renews an exact fenced recovery claim.
pub async fn renew(
    store: &Store,
    claim: &RecoveryClaim<'_>,
) -> Result<String, RouteSetRecoveryError> {
    claim.validate()?;
    let outcome: String = sqlx::query_scalar(
        "select control.renew_interrupted_route_set_publication_claim($1,$2,$3,$4,$5)",
    )
    .bind(claim.publication_id)
    .bind(claim.reconciliation_owner)
    .bind(claim.reconciliation_token)
    .bind(claim.claim_fence)
    .bind(claim.ttl_seconds)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    closed(outcome, &["renewed", "claim_lost", "invalid"])
}

/// Reads immutable recovery state under an exact fenced claim.
pub async fn read_state(
    store: &Store,
    claim: &RecoveryClaim<'_>,
) -> Result<ReadState, RouteSetRecoveryError> {
    claim.validate()?;
    let row: StateRow = sqlx::query_as("select outcome,state from control.read_interrupted_route_set_publication_state($1,$2,$3,$4)")
        .bind(claim.publication_id)
        .bind(claim.reconciliation_owner)
        .bind(claim.reconciliation_token)
        .bind(claim.claim_fence)
        .fetch_one(store.pool())
        .await
        .map_err(PersistenceError::from)?;
    match (row.outcome.as_str(), row.state) {
        ("claimed", Some(document)) if valid_state_document(&document, claim) => {
            Ok(ReadState::Claimed(ClaimedState { document }))
        }
        ("claim_lost", None) => Ok(ReadState::ClaimLost),
        _ => Err(RouteSetRecoveryError::InvalidOutcome),
    }
}

/// Records one independently observed resolution under an exact claim.
pub async fn resolve_observation(
    store: &Store,
    claim: &RecoveryClaim<'_>,
    state: &ClaimedState,
    observation: &Observation<'_>,
) -> Result<ResolutionRow, RouteSetRecoveryError> {
    claim.validate()?;
    validate_observation(state, claim, observation)?;
    let row: ResolutionRow = sqlx::query_as("select outcome,evidence from control.resolve_interrupted_route_set_publication_observation($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(claim.publication_id)
        .bind(claim.reconciliation_owner)
        .bind(claim.reconciliation_token)
        .bind(claim.claim_fence)
        .bind(observation.resolution_kind)
        .bind(observation.selector)
        .bind(observation.directory_device)
        .bind(observation.directory_inode)
        .bind(observation.loaded_identity)
        .fetch_one(store.pool())
        .await
        .map_err(mutation_error)?;
    validate_resolution(row, claim, state, observation)
}

/// Applies a separately reviewed terminal decision under exact authority.
pub async fn finish(
    store: &Store,
    claim: &RecoveryClaim<'_>,
    decision: &TerminalDecision<'_>,
) -> Result<FinishRow, RouteSetRecoveryError> {
    claim.validate()?;
    decision.validate(claim)?;
    let row: FinishRow = sqlx::query_as(
        "select outcome,response from control.finish_route_set_publication_recovery($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(claim.publication_id)
    .bind(claim.claim_fence)
    .bind(claim.reconciliation_operation_id)
    .bind(claim.reconciliation_operation_attempt)
    .bind(claim.reconciliation_operation_owner)
    .bind(claim.reconciliation_owner)
    .bind(claim.reconciliation_token)
    .bind(decision.resolution_kind)
    .bind(decision.decision)
    .bind(decision.decision_digest)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    validate_finish(row, claim, decision)
}

fn validate_discovery(
    after: Option<Uuid>,
    limit: i32,
    rows: Vec<DiscoveryRow>,
) -> Result<Vec<DiscoveryRow>, RouteSetRecoveryError> {
    let mut previous = after;
    if rows.len() > usize::try_from(limit).unwrap_or(usize::MAX) {
        return Err(RouteSetRecoveryError::InvalidOutcome);
    }
    for row in &rows {
        let valid = !row.publication_id.is_nil()
            && !row.target_workshop_id.is_nil()
            && previous.is_none_or(|id| id < row.publication_id)
            && valid_publication_kind(&row.publication_kind)
            && valid_phase(&row.interrupted_phase)
            && valid_claim_mode(&row.claim_mode)
            && !(row.claim_mode == "write_cleanup"
                && !matches!(row.interrupted_phase.as_str(), "staging" | "sealed"))
            && row.claim_fence >= 0
            && row.selector == expected_selector(row.publication_id, &row.publication_kind)
            && row.route_set_digest.as_deref().is_none_or(prefixed_sha256)
            && (row.interrupted_phase == "staging") == row.route_set_digest.is_none();
        if !valid {
            return Err(RouteSetRecoveryError::InvalidOutcome);
        }
        previous = Some(row.publication_id);
    }
    Ok(rows)
}

fn validate_claim_row(row: ClaimRow) -> Result<ClaimRow, RouteSetRecoveryError> {
    let positive_fence = row.claim_fence.is_some_and(|fence| fence > 0);
    let valid_mode = row.claim_mode.as_deref().is_some_and(valid_claim_mode);
    let valid = match row.outcome.as_str() {
        "acquired" | "replay" | "busy" => positive_fence && valid_mode,
        "terminal" => row.claim_fence.is_some_and(|fence| fence >= 0) && row.claim_mode.is_none(),
        "invalid"
        | "absent"
        | "protocol_inactive"
        | "reconciliation_lease_lost"
        | "wrong_phase"
        | "authority_inconsistent"
        | "not_expired" => row.claim_fence.is_none() && row.claim_mode.is_none(),
        _ => false,
    };
    if valid {
        Ok(row)
    } else {
        Err(RouteSetRecoveryError::InvalidOutcome)
    }
}

fn validate_resolution(
    row: ResolutionRow,
    claim: &RecoveryClaim<'_>,
    state: &ClaimedState,
    observation: &Observation<'_>,
) -> Result<ResolutionRow, RouteSetRecoveryError> {
    let valid = match row.outcome.as_str() {
        "recorded" | "replay" => row
            .evidence
            .as_ref()
            .is_some_and(|evidence| valid_resolution_evidence(evidence, claim, state, observation)),
        "conflict" | "claim_lost" | "evidence_mismatch" | "invalid" => row.evidence.is_none(),
        _ => false,
    };
    if valid {
        Ok(row)
    } else {
        Err(RouteSetRecoveryError::InvalidOutcome)
    }
}

fn validate_finish(
    row: FinishRow,
    claim: &RecoveryClaim<'_>,
    decision: &TerminalDecision<'_>,
) -> Result<FinishRow, RouteSetRecoveryError> {
    let valid = match row.outcome.as_str() {
        "completed" | "replay" => row
            .response
            .as_ref()
            .is_some_and(|response| valid_terminal_response(response, claim, decision)),
        "invalid"
        | "absent"
        | "conflict"
        | "protocol_inactive"
        | "observation_mismatch"
        | "reconciliation_lease_lost"
        | "authority_inconsistent" => row.response.is_none(),
        _ => false,
    };
    if valid {
        Ok(row)
    } else {
        Err(RouteSetRecoveryError::InvalidOutcome)
    }
}

fn valid_state_document(value: &Value, claim: &RecoveryClaim<'_>) -> bool {
    let Some(object) = value.as_object().filter(|object| {
        object.len() == STATE_KEYS.len() && STATE_KEYS.iter().all(|key| object.contains_key(*key))
    }) else {
        return false;
    };
    let kind = object.get("publication_kind").and_then(Value::as_str);
    let phase = object.get("interrupted_phase").and_then(Value::as_str);
    let selector = object.get("selector").and_then(Value::as_str);
    let route_set_digest = object
        .get("route_set_digest")
        .filter(|value| !value.is_null());
    serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() <= MAX_DOCUMENT_BYTES)
        && object.get("protocol_version").and_then(Value::as_u64) == Some(1)
        && object.get("publication_id").and_then(Value::as_str)
            == Some(claim.publication_id.to_string().as_str())
        && kind.is_some_and(valid_publication_kind)
        && phase.is_some_and(valid_phase)
        && kind.is_some_and(|kind| valid_recovery_effect_run_id(object, kind))
        && object.get("claim_mode").and_then(Value::as_str) == Some(claim.claim_mode)
        && object.get("claim_fence").and_then(Value::as_i64) == Some(claim.claim_fence)
        && object
            .get("target_workshop_id")
            .and_then(Value::as_str)
            .and_then(|id| Uuid::parse_str(id).ok())
            .is_some_and(|id| !id.is_nil())
        && object
            .get("original_global_fence_token")
            .and_then(Value::as_i64)
            .is_some_and(|v| v > 0)
        && object
            .get("target_route_fence_token")
            .and_then(Value::as_i64)
            .is_some_and(|v| v > 0)
        && object
            .get("target_generation")
            .and_then(Value::as_i64)
            .is_some_and(|v| v > 0)
        && object
            .get("target_projection_digest")
            .and_then(Value::as_str)
            .is_some_and(prefixed_sha256)
        && object
            .get("target_disposition")
            .and_then(Value::as_str)
            .is_some_and(|v| matches!(v, "present" | "absent"))
        && selector.zip(kind).is_some_and(|(selector, kind)| {
            selector == expected_selector(claim.publication_id, kind)
        })
        && object
            .get("record_count")
            .and_then(Value::as_i64)
            .is_some_and(|v| (0..=500).contains(&v))
        && (phase == Some("staging")) == route_set_digest.is_none()
        && route_set_digest.is_none_or(|digest| digest.as_str().is_some_and(prefixed_sha256))
        && !(claim.claim_mode == "write_cleanup" && !matches!(phase, Some("staging" | "sealed")))
        && phase.is_some_and(|phase| valid_phase_shape(object, phase))
}

fn valid_recovery_effect_run_id(object: &serde_json::Map<String, Value>, kind: &str) -> bool {
    match kind {
        "projection" => object
            .get("recovery_effect_run_id")
            .is_some_and(Value::is_null),
        "recovery_maintenance" | "recovery_restore" => object
            .get("recovery_effect_run_id")
            .and_then(uuid_value)
            .is_some(),
        _ => false,
    }
}

fn valid_phase_shape(object: &serde_json::Map<String, Value>, phase: &str) -> bool {
    let prior = prior_identity(object);
    let candidate = candidate_identity(object);
    let counts = sealed_counts(object);
    let publication_started = object
        .get("publication_started_at")
        .and_then(Value::as_str)
        .is_some_and(|value| {
            OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).is_ok()
        });
    let observed = object.get("observed_selector") == object.get("selector")
        && expected_candidate_identity(object).as_ref() == object.get("observed_loaded_identity");
    match phase {
        "staging" => {
            prior.is_some()
                && candidate == Some(false)
                && counts == Some(false)
                && object
                    .get("publication_started_at")
                    .is_some_and(Value::is_null)
                && object.get("observed_selector").is_some_and(Value::is_null)
                && object
                    .get("observed_loaded_identity")
                    .is_some_and(Value::is_null)
        }
        "sealed" => {
            prior == Some(true)
                && candidate == Some(true)
                && counts == Some(true)
                && object
                    .get("publication_started_at")
                    .is_some_and(Value::is_null)
                && object.get("observed_selector").is_some_and(Value::is_null)
                && object
                    .get("observed_loaded_identity")
                    .is_some_and(Value::is_null)
        }
        "publication_started" => {
            prior == Some(true)
                && candidate == Some(true)
                && counts == Some(true)
                && publication_started
                && object.get("observed_selector").is_some_and(Value::is_null)
                && object
                    .get("observed_loaded_identity")
                    .is_some_and(Value::is_null)
        }
        "observed" => {
            prior == Some(true)
                && candidate == Some(true)
                && counts == Some(true)
                && publication_started
                && observed
        }
        _ => false,
    }
}

fn prior_identity(object: &serde_json::Map<String, Value>) -> Option<bool> {
    match (
        object.get("prior_selector"),
        object.get("prior_directory_device"),
        object.get("prior_directory_inode"),
        object.get("prior_loaded_identity"),
    ) {
        (Some(Value::Null), Some(Value::Null), Some(Value::Null), Some(Value::Null)) => Some(false),
        (Some(Value::String(selector)), Some(device), Some(inode), Some(identity))
            if safe_selector(selector)
                && device.as_i64().is_some_and(|value| value > 0)
                && inode.as_i64().is_some_and(|value| value > 0)
                && prior_identity_matches_selector(identity, selector) =>
        {
            Some(true)
        }
        (Some(Value::String(selector)), Some(device), Some(inode), Some(Value::Null))
            if selector == "generations/boot-live"
                && device.as_i64().is_some_and(|value| value > 0)
                && inode.as_i64().is_some_and(|value| value > 0) =>
        {
            Some(true)
        }
        _ => None,
    }
}

fn candidate_identity(object: &serde_json::Map<String, Value>) -> Option<bool> {
    match (
        object.get("candidate_directory_device"),
        object.get("candidate_directory_inode"),
    ) {
        (Some(Value::Null), Some(Value::Null)) => Some(false),
        (Some(device), Some(inode))
            if device.as_i64().is_some_and(|value| value > 0)
                && inode.as_i64().is_some_and(|value| value > 0) =>
        {
            Some(true)
        }
        _ => None,
    }
}

fn sealed_counts(object: &serde_json::Map<String, Value>) -> Option<bool> {
    match (
        object.get("sealed_count"),
        object.get("sealed_present_count"),
    ) {
        (Some(Value::Null), Some(Value::Null)) => Some(false),
        (Some(total), Some(present)) => total
            .as_i64()
            .zip(present.as_i64())
            .zip(object.get("record_count").and_then(Value::as_i64))
            .filter(|((total, present), records)| {
                *total == *records && (0..=*total).contains(present)
            })
            .map(|_| true),
        _ => None,
    }
}

fn prior_identity_matches_selector(value: &Value, selector: &str) -> bool {
    if selector.starts_with("generations/startup-") {
        let keys = ["effect_run_id", "sealed_digest"];
        return exact_keys(value, &keys)
            && value.get("effect_run_id").and_then(uuid_value).is_some()
            && value
                .get("sealed_digest")
                .and_then(Value::as_str)
                .is_some_and(prefixed_sha256)
            && value
                .get("effect_run_id")
                .and_then(Value::as_str)
                .is_some_and(|effect_run_id| {
                    selector == format!("generations/startup-{effect_run_id}")
                });
    }
    if selector.starts_with("generations/release-") {
        let keys = [
            "protocol_version",
            "fleet_run_id",
            "driver_operation_id",
            "original_global_fence_token",
            "overlay_kind",
            "route_set_digest",
            "target_slot",
        ];
        let fleet_run_id = value.get("fleet_run_id").and_then(uuid_value);
        let overlay_kind = value.get("overlay_kind").and_then(Value::as_str);
        return exact_keys(value, &keys)
            && value.get("protocol_version").and_then(Value::as_u64) == Some(1)
            && fleet_run_id.is_some()
            && value
                .get("driver_operation_id")
                .and_then(uuid_value)
                .is_some()
            && value
                .get("original_global_fence_token")
                .and_then(Value::as_i64)
                .is_some_and(|value| value > 0)
            && matches!(overlay_kind, Some("candidate" | "maintenance"))
            && value
                .get("route_set_digest")
                .and_then(Value::as_str)
                .is_some_and(prefixed_sha256)
            && matches!(
                value.get("target_slot").and_then(Value::as_str),
                Some("blue" | "green")
            )
            && fleet_run_id
                .zip(overlay_kind)
                .is_some_and(|(fleet_run_id, kind)| {
                    selector == format!("generations/release-{}-{kind}", fleet_run_id.simple())
                });
    }
    if value.get("publication_kind").and_then(Value::as_str) == Some("startup") {
        let keys = [
            "protocol_version",
            "publication_id",
            "publication_kind",
            "startup_effect_run_id",
            "global_fence_token",
            "route_set_digest",
        ];
        return exact_keys(value, &keys)
            && value.get("protocol_version").and_then(Value::as_u64) == Some(1)
            && value.get("publication_id").and_then(uuid_value).is_some()
            && value
                .get("startup_effect_run_id")
                .and_then(uuid_value)
                .is_some()
            && value
                .get("global_fence_token")
                .and_then(Value::as_i64)
                .is_some_and(|value| value > 0)
            && value
                .get("route_set_digest")
                .and_then(Value::as_str)
                .is_some_and(prefixed_sha256)
            && value
                .get("publication_id")
                .and_then(uuid_value)
                .is_some_and(|publication_id| {
                    selector == format!("generations/route-{}-startup", publication_id.simple())
                });
    }
    let keys = [
        "protocol_version",
        "publication_id",
        "publication_kind",
        "global_fence_token",
        "target_workshop_id",
        "target_route_fence_token",
        "route_set_digest",
    ];
    let publication_id = value.get("publication_id").and_then(uuid_value);
    let kind = value.get("publication_kind").and_then(Value::as_str);
    exact_keys(value, &keys)
        && value.get("protocol_version").and_then(Value::as_u64) == Some(1)
        && publication_id.is_some()
        && kind.is_some_and(valid_publication_kind)
        && value
            .get("global_fence_token")
            .and_then(Value::as_i64)
            .is_some_and(|value| value > 0)
        && value
            .get("target_workshop_id")
            .and_then(uuid_value)
            .is_some()
        && value
            .get("target_route_fence_token")
            .and_then(Value::as_i64)
            .is_some_and(|value| value > 0)
        && value
            .get("route_set_digest")
            .and_then(Value::as_str)
            .is_some_and(prefixed_sha256)
        && publication_id
            .zip(kind)
            .is_some_and(|(publication_id, kind)| {
                selector == expected_selector(publication_id, kind)
            })
}

fn expected_candidate_identity(object: &serde_json::Map<String, Value>) -> Option<Value> {
    Some(serde_json::json!({
        "protocol_version": 1,
        "publication_id": object.get("publication_id")?,
        "publication_kind": object.get("publication_kind")?,
        "global_fence_token": object.get("original_global_fence_token")?,
        "target_workshop_id": object.get("target_workshop_id")?,
        "target_route_fence_token": object.get("target_route_fence_token")?,
        "route_set_digest": object.get("route_set_digest")?,
    }))
}

fn validate_observation(
    state: &ClaimedState,
    claim: &RecoveryClaim<'_>,
    observation: &Observation<'_>,
) -> Result<(), RouteSetRecoveryError> {
    observation.validate()?;
    if !valid_state_document(&state.document, claim) {
        return Err(RouteSetRecoveryError::InvalidRequest);
    }
    let object = state
        .document
        .as_object()
        .ok_or(RouteSetRecoveryError::InvalidRequest)?;
    let phase = object
        .get("interrupted_phase")
        .and_then(Value::as_str)
        .ok_or(RouteSetRecoveryError::InvalidRequest)?;
    let valid = match observation.resolution_kind {
        "candidate" => {
            matches!(phase, "publication_started" | "observed")
                && observation.selector == object.get("selector").and_then(Value::as_str)
                && observation.directory_device
                    == object
                        .get("candidate_directory_device")
                        .and_then(Value::as_i64)
                && observation.directory_inode
                    == object
                        .get("candidate_directory_inode")
                        .and_then(Value::as_i64)
                && observation.loaded_identity == expected_candidate_identity(object).as_ref()
        }
        "prior" => {
            matches!(phase, "staging" | "sealed" | "publication_started")
                && observation.selector == object.get("prior_selector").and_then(Value::as_str)
                && observation.directory_device
                    == object.get("prior_directory_device").and_then(Value::as_i64)
                && observation.directory_inode
                    == object.get("prior_directory_inode").and_then(Value::as_i64)
                && observation.loaded_identity == object.get("prior_loaded_identity")
        }
        "unstarted" => {
            phase == "staging"
                && object.get("record_count").and_then(Value::as_i64) == Some(0)
                && prior_identity(object) == Some(false)
                && candidate_identity(object) == Some(false)
                && sealed_counts(object) == Some(false)
                && object.get("route_set_digest").is_some_and(Value::is_null)
                && object
                    .get("publication_started_at")
                    .is_some_and(Value::is_null)
        }
        "inconclusive" => true,
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(RouteSetRecoveryError::InvalidRequest)
    }
}

fn valid_resolution_evidence(
    value: &Value,
    claim: &RecoveryClaim<'_>,
    state: &ClaimedState,
    observation: &Observation<'_>,
) -> bool {
    let keys = [
        "publication_id",
        "claim_fence",
        "claim_mode",
        "reconciliation_operation_id",
        "reconciliation_operation_attempt",
        "reconciliation_operation_lease_owner",
        "resolution_kind",
        "interrupted_phase",
        "observed_selector",
        "observed_directory_device",
        "observed_directory_inode",
        "observed_loaded_identity",
    ];
    value.as_object().is_some_and(|object| {
        object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
    }) && serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() <= MAX_DOCUMENT_BYTES)
        && value.get("publication_id").and_then(Value::as_str)
            == Some(claim.publication_id.to_string().as_str())
        && value.get("claim_fence").and_then(Value::as_i64) == Some(claim.claim_fence)
        && value.get("claim_mode").and_then(Value::as_str) == Some(claim.claim_mode)
        && value
            .get("reconciliation_operation_id")
            .and_then(Value::as_str)
            == Some(claim.reconciliation_operation_id.to_string().as_str())
        && value
            .get("reconciliation_operation_attempt")
            .and_then(Value::as_i64)
            == Some(i64::from(claim.reconciliation_operation_attempt))
        && value
            .get("reconciliation_operation_lease_owner")
            .and_then(Value::as_str)
            == Some(claim.reconciliation_operation_owner)
        && value.get("resolution_kind").and_then(Value::as_str) == Some(observation.resolution_kind)
        && value.get("interrupted_phase") == state.document.get("interrupted_phase")
        && value.get("observed_selector").and_then(Value::as_str) == observation.selector
        && value
            .get("observed_directory_device")
            .and_then(Value::as_i64)
            == observation.directory_device
        && value
            .get("observed_directory_inode")
            .and_then(Value::as_i64)
            == observation.directory_inode
        && value.get("observed_loaded_identity") == observation.loaded_identity
}

fn valid_terminal_response(
    value: &Value,
    claim: &RecoveryClaim<'_>,
    decision: &TerminalDecision<'_>,
) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let state = decision.state;
    let publication_kind = state.get("publication_kind").and_then(Value::as_str);
    let projection_keys = [
        "outcome",
        "publication_id",
        "driver_operation_id",
        "target_workshop_id",
        "resolution_claim_fence",
        "resolution_kind",
        "reconciliation_operation_id",
        "reconciliation_operation_attempt",
        "reconciliation_operation_lease_owner",
        "decision_digest",
        "driver_response",
    ];
    let recovery_keys = [
        "outcome",
        "publication_id",
        "effect_run_id",
        "publication_kind",
        "target_workshop_id",
        "resolution_claim_fence",
        "resolution_kind",
        "reconciliation_operation_id",
        "reconciliation_operation_attempt",
        "reconciliation_operation_lease_owner",
        "decision_digest",
        "effect_response",
    ];
    let exact_terminal_keys = match publication_kind {
        Some("projection") => exact_object_keys(object, &projection_keys),
        Some("recovery_maintenance" | "recovery_restore") => {
            exact_object_keys(object, &recovery_keys)
        }
        _ => false,
    };
    exact_terminal_keys
        && serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() <= MAX_DOCUMENT_BYTES)
        && object.get("publication_id").and_then(Value::as_str)
            == Some(claim.publication_id.to_string().as_str())
        && object.get("resolution_claim_fence").and_then(Value::as_i64) == Some(claim.claim_fence)
        && object.get("resolution_kind").and_then(Value::as_str) == Some(decision.resolution_kind)
        && object
            .get("reconciliation_operation_id")
            .and_then(Value::as_str)
            == Some(claim.reconciliation_operation_id.to_string().as_str())
        && object
            .get("reconciliation_operation_attempt")
            .and_then(Value::as_i64)
            == Some(i64::from(claim.reconciliation_operation_attempt))
        && object
            .get("reconciliation_operation_lease_owner")
            .and_then(Value::as_str)
            == Some(claim.reconciliation_operation_owner)
        && object.get("decision_digest").and_then(Value::as_str) == Some(decision.decision_digest)
        && object.get("target_workshop_id") == state.get("target_workshop_id")
        && match publication_kind {
            Some("projection") => valid_projection_terminal(object, state, decision),
            Some("recovery_maintenance" | "recovery_restore") => {
                valid_recovery_terminal(object, state, decision)
            }
            _ => false,
        }
}

fn valid_projection_terminal(
    object: &serde_json::Map<String, Value>,
    state: &Value,
    decision: &TerminalDecision<'_>,
) -> bool {
    let Some(driver_operation_id) = object.get("driver_operation_id").and_then(uuid_value) else {
        return false;
    };
    match decision.resolution_kind {
        "candidate" => {
            object.get("outcome").and_then(Value::as_str) == Some("applied_recovered")
                && object.get("driver_response").is_some_and(|response| {
                    valid_route_response(response, state, driver_operation_id)
                })
        }
        "prior" | "unstarted" => {
            object.get("outcome").and_then(Value::as_str) == Some("not_applied")
                && object.get("driver_response").is_some_and(Value::is_null)
        }
        _ => false,
    }
}

fn valid_route_response(value: &Value, state: &Value, driver_operation_id: Uuid) -> bool {
    let outer = [
        "outcome",
        "workshop_id",
        "route_evidence",
        "route_set_evidence",
    ];
    let route = [
        "driver_operation_id",
        "workshop_id",
        "route_generation",
        "projection_digest",
        "disposition",
        "rendered_digest",
        "route_fence_token",
    ];
    let set = [
        "protocol_version",
        "publication_id",
        "publication_kind",
        "selector",
        "route_set_digest",
        "snapshot_count",
        "present_count",
        "global_fence_token",
        "directory_device",
        "directory_inode",
    ];
    exact_keys(value, &outer)
        && value.get("outcome").and_then(Value::as_str) == Some("applied")
        && value.get("workshop_id") == state.get("target_workshop_id")
        && value.get("route_evidence").is_some_and(|evidence| {
            exact_keys(evidence, &route)
                && evidence.get("driver_operation_id").and_then(uuid_value)
                    == Some(driver_operation_id)
                && evidence.get("workshop_id") == state.get("target_workshop_id")
                && evidence.get("route_generation") == state.get("target_generation")
                && evidence.get("projection_digest") == state.get("target_projection_digest")
                && evidence.get("disposition") == state.get("target_disposition")
                && evidence.get("route_fence_token") == state.get("target_route_fence_token")
                && valid_rendered_digest(evidence, state)
        })
        && value.get("route_set_evidence").is_some_and(|evidence| {
            exact_keys(evidence, &set) && valid_route_set_evidence(evidence, state)
        })
}

fn valid_recovery_terminal(
    object: &serde_json::Map<String, Value>,
    state: &Value,
    decision: &TerminalDecision<'_>,
) -> bool {
    if object.get("effect_run_id") != state.get("recovery_effect_run_id")
        || object.get("publication_kind") != state.get("publication_kind")
    {
        return false;
    }
    match decision.resolution_kind {
        "candidate" => {
            let expected = if state.get("publication_kind").and_then(Value::as_str)
                == Some("recovery_maintenance")
            {
                "maintenance_recovered"
            } else {
                "restored_recovered"
            };
            object.get("outcome").and_then(Value::as_str) == Some(expected)
                && object
                    .get("effect_response")
                    .is_some_and(|response| valid_recovery_effect_response(response, state))
        }
        "prior" | "unstarted" => {
            object.get("outcome").and_then(Value::as_str) == Some("not_applied")
                && object.get("effect_response").is_some_and(Value::is_null)
        }
        _ => false,
    }
}

fn valid_recovery_effect_response(value: &Value, state: &Value) -> bool {
    let common = [
        "outcome",
        "effect_run_id",
        "route_evidence",
        "route_set_evidence",
    ];
    let maintenance = [
        "outcome",
        "effect_run_id",
        "route_fence_token",
        "route_evidence",
        "route_set_evidence",
    ];
    let route = [
        "effect_run_id",
        "workshop_id",
        "generation",
        "projection_digest",
        "disposition",
        "rendered_digest",
        "route_fence_token",
        "mode",
    ];
    let is_maintenance =
        state.get("publication_kind").and_then(Value::as_str) == Some("recovery_maintenance");
    let keys_valid = if is_maintenance {
        exact_keys(value, &maintenance)
    } else {
        exact_keys(value, &common)
    };
    keys_valid
        && value.get("outcome").and_then(Value::as_str)
            == Some(if is_maintenance {
                "maintenance"
            } else {
                "restored"
            })
        && value.get("effect_run_id") == state.get("recovery_effect_run_id")
        && (!is_maintenance
            || value.get("route_fence_token") == state.get("target_route_fence_token"))
        && value.get("route_evidence").is_some_and(|evidence| {
            exact_keys(evidence, &route)
                && evidence.get("effect_run_id") == state.get("recovery_effect_run_id")
                && evidence.get("workshop_id") == state.get("target_workshop_id")
                && evidence.get("generation") == state.get("target_generation")
                && evidence.get("projection_digest") == state.get("target_projection_digest")
                && evidence.get("disposition") == state.get("target_disposition")
                && evidence.get("route_fence_token") == state.get("target_route_fence_token")
                && evidence.get("mode").and_then(Value::as_str)
                    == Some(if is_maintenance {
                        "maintenance"
                    } else {
                        "restored"
                    })
                && valid_rendered_digest(evidence, state)
        })
        && value.get("route_set_evidence").is_some_and(|evidence| {
            let keys = [
                "protocol_version",
                "publication_id",
                "publication_kind",
                "selector",
                "route_set_digest",
                "snapshot_count",
                "present_count",
                "global_fence_token",
                "directory_device",
                "directory_inode",
            ];
            exact_keys(evidence, &keys) && valid_route_set_evidence(evidence, state)
        })
}

fn valid_route_set_evidence(evidence: &Value, state: &Value) -> bool {
    evidence.get("protocol_version").and_then(Value::as_u64) == Some(1)
        && evidence.get("publication_id") == state.get("publication_id")
        && evidence.get("publication_kind") == state.get("publication_kind")
        && evidence.get("selector") == state.get("selector")
        && evidence.get("route_set_digest") == state.get("route_set_digest")
        && evidence.get("snapshot_count") == state.get("sealed_count")
        && evidence.get("present_count") == state.get("sealed_present_count")
        && evidence.get("global_fence_token") == state.get("original_global_fence_token")
        && evidence.get("directory_device") == state.get("candidate_directory_device")
        && evidence.get("directory_inode") == state.get("candidate_directory_inode")
}

fn valid_rendered_digest(evidence: &Value, state: &Value) -> bool {
    evidence
        .get("rendered_digest")
        .and_then(Value::as_str)
        .is_some_and(|digest| {
            prefixed_sha256(digest)
                && (state.get("target_disposition").and_then(Value::as_str) != Some("absent")
                    || digest == EMPTY_SHA256)
        })
}

fn exact_object_keys(object: &serde_json::Map<String, Value>, keys: &[&str]) -> bool {
    object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
}

fn exact_keys(value: &Value, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|object| exact_object_keys(object, keys))
}

fn uuid_value(value: &Value) -> Option<Uuid> {
    value
        .as_str()
        .and_then(|value| Uuid::parse_str(value).ok())
        .filter(|id| !id.is_nil())
}

fn closed(value: String, allowed: &[&str]) -> Result<String, RouteSetRecoveryError> {
    if allowed.contains(&value.as_str()) {
        Ok(value)
    } else {
        Err(RouteSetRecoveryError::InvalidOutcome)
    }
}
fn valid_publication_kind(value: &str) -> bool {
    matches!(
        value,
        "projection" | "recovery_maintenance" | "recovery_restore"
    )
}
fn valid_phase(value: &str) -> bool {
    matches!(
        value,
        "staging" | "sealed" | "publication_started" | "observed"
    )
}
fn valid_claim_mode(value: &str) -> bool {
    matches!(value, "write_cleanup" | "observe_only")
}
fn expected_selector(publication_id: Uuid, kind: &str) -> String {
    let suffix = match kind {
        "projection" => "projection",
        "recovery_maintenance" => "recovery-maintenance",
        "recovery_restore" => "recovery-restore",
        _ => "invalid",
    };
    format!("generations/route-{}-{suffix}", publication_id.simple())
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
fn bare_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}
fn terminal_decision_digest(
    claim: &RecoveryClaim<'_>,
    evidence: &Value,
    resolution_kind: &str,
    decision: &str,
) -> Option<String> {
    let evidence_text = postgres_jsonb_text(evidence)?;
    let token_digest = Sha256::digest(
        [
            b"mb-route-set-reconciliation-token-v1".as_slice(),
            claim.reconciliation_token.as_bytes(),
        ]
        .concat(),
    );
    let mut digest = Sha256::new();
    digest.update(b"mb-route-set-terminal-decision-v1");
    digest.update(claim.publication_id.as_bytes());
    digest.update(claim.claim_fence.to_be_bytes());
    digest.update(claim.reconciliation_operation_id.as_bytes());
    digest.update(claim.reconciliation_operation_attempt.to_be_bytes());
    update_length_prefixed(&mut digest, claim.reconciliation_operation_owner.as_bytes())?;
    digest.update(claim.reconciliation_owner.as_bytes());
    digest.update(token_digest);
    update_length_prefixed(&mut digest, resolution_kind.as_bytes())?;
    update_length_prefixed(&mut digest, decision.as_bytes())?;
    digest.update(Sha256::digest(evidence_text.as_bytes()));
    Some(format!("{:x}", digest.finalize()))
}
fn update_length_prefixed(hasher: &mut Sha256, value: &[u8]) -> Option<()> {
    let length = i32::try_from(value.len()).ok()?;
    hasher.update(length.to_be_bytes());
    hasher.update(value);
    Some(())
}
fn postgres_jsonb_text(value: &Value) -> Option<String> {
    match value {
        Value::Null => Some("null".into()),
        Value::Bool(value) => Some(value.to_string()),
        Value::Number(value) => Some(value.to_string()),
        Value::String(value) => serde_json::to_string(value).ok(),
        Value::Array(values) => values
            .iter()
            .map(postgres_jsonb_text)
            .collect::<Option<Vec<_>>>()
            .map(|values| format!("[{}]", values.join(", "))),
        Value::Object(values) => {
            let mut entries = values.iter().collect::<Vec<_>>();
            entries.sort_by(|(left, _), (right, _)| {
                left.len()
                    .cmp(&right.len())
                    .then_with(|| left.as_bytes().cmp(right.as_bytes()))
            });
            entries
                .into_iter()
                .map(|(key, value)| {
                    Some(format!(
                        "{}: {}",
                        serde_json::to_string(key).ok()?,
                        postgres_jsonb_text(value)?
                    ))
                })
                .collect::<Option<Vec<_>>>()
                .map(|entries| format!("{{{}}}", entries.join(", ")))
        }
    }
}
fn prefixed_sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(bare_sha256)
}
fn mutation_error(error: sqlx::Error) -> RouteSetRecoveryError {
    match error {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            RouteSetRecoveryError::Persistence(PersistenceError::from(error))
        }
        _ => RouteSetRecoveryError::OutcomeUnknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_authority_requires_closed_mode_and_positive_fence() {
        let valid = ClaimRow {
            outcome: "acquired".to_owned(),
            claim_fence: Some(1),
            claim_mode: Some("observe_only".to_owned()),
        };
        assert_eq!(validate_claim_row(valid).unwrap().claim_fence, Some(1));

        let malformed = ClaimRow {
            outcome: "acquired".to_owned(),
            claim_fence: Some(0),
            claim_mode: Some("future".to_owned()),
        };
        assert_eq!(
            validate_claim_row(malformed).unwrap_err(),
            RouteSetRecoveryError::InvalidOutcome
        );
    }

    #[test]
    fn observation_shapes_are_resolution_specific() {
        let publication_id = Uuid::new_v4();
        let workshop_id = Uuid::new_v4();
        let selector = expected_selector(publication_id, "projection");
        let identity = serde_json::json!({
            "protocol_version": 1,
            "publication_id": publication_id,
            "publication_kind": "projection",
            "global_fence_token": 1,
            "target_workshop_id": workshop_id,
            "target_route_fence_token": 2,
            "route_set_digest": format!("sha256:{}", "a".repeat(64)),
        });
        let candidate = Observation {
            resolution_kind: "candidate",
            selector: Some(&selector),
            directory_device: Some(1),
            directory_inode: Some(2),
            loaded_identity: Some(&identity),
        };
        assert_eq!(candidate.validate(), Ok(()));

        let incomplete = Observation {
            loaded_identity: None,
            ..candidate
        };
        assert_eq!(
            incomplete.validate(),
            Err(RouteSetRecoveryError::InvalidRequest)
        );
    }

    #[test]
    fn response_shapes_and_outcome_vocabularies_are_closed() {
        assert_eq!(
            closed("renewed".to_owned(), &["renewed", "claim_lost", "invalid"]).unwrap(),
            "renewed"
        );
        assert_eq!(
            closed("future".to_owned(), &["renewed"]),
            Err(RouteSetRecoveryError::InvalidOutcome)
        );
        let malformed = FinishRow {
            outcome: "completed".to_owned(),
            response: None,
        };
        let claim = RecoveryClaim {
            publication_id: Uuid::new_v4(),
            reconciliation_operation_id: Uuid::new_v4(),
            reconciliation_operation_attempt: 1,
            reconciliation_operation_owner: "worker",
            reconciliation_owner: Uuid::new_v4(),
            reconciliation_token: Uuid::new_v4(),
            claim_fence: 1,
            claim_mode: "observe_only",
            ttl_seconds: 60,
        };
        let evidence = serde_json::json!({});
        let state = serde_json::json!({});
        let decision = TerminalDecision {
            resolution_kind: "candidate",
            decision: "accept",
            decision_digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            evidence: &evidence,
            state: &state,
        };
        assert_eq!(
            validate_finish(malformed, &claim, &decision).unwrap_err(),
            RouteSetRecoveryError::InvalidOutcome
        );
    }

    #[test]
    fn discovery_enforces_order_and_phase_digest_correlation() {
        let first = Uuid::from_u128(1);
        let row = DiscoveryRow {
            publication_id: first,
            target_workshop_id: Uuid::new_v4(),
            publication_kind: "projection".to_owned(),
            interrupted_phase: "staging".to_owned(),
            claim_mode: "write_cleanup".to_owned(),
            claim_fence: 0,
            claim_available: true,
            selector: expected_selector(first, "projection"),
            route_set_digest: None,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        };
        assert_eq!(validate_discovery(None, 1, vec![row]).unwrap().len(), 1);
    }

    #[test]
    fn lost_mutation_response_is_unknown() {
        assert_eq!(
            mutation_error(sqlx::Error::PoolClosed),
            RouteSetRecoveryError::OutcomeUnknown
        );
    }

    fn recovery_claim(publication_id: Uuid) -> RecoveryClaim<'static> {
        RecoveryClaim {
            publication_id,
            reconciliation_operation_id: Uuid::from_u128(11),
            reconciliation_operation_attempt: 1,
            reconciliation_operation_owner: "worker",
            reconciliation_owner: Uuid::from_u128(12),
            reconciliation_token: Uuid::from_u128(13),
            claim_fence: 7,
            claim_mode: "observe_only",
            ttl_seconds: 60,
        }
    }

    fn started_state(publication_id: Uuid) -> Value {
        serde_json::json!({
            "protocol_version": 1,
            "publication_id": publication_id,
            "publication_kind": "projection",
            "recovery_effect_run_id": null,
            "interrupted_phase": "publication_started",
            "claim_mode": "observe_only",
            "claim_fence": 7,
            "target_workshop_id": Uuid::from_u128(21),
            "original_global_fence_token": 31,
            "target_route_fence_token": 32,
            "target_generation": 33,
            "target_projection_digest": format!("sha256:{}", "a".repeat(64)),
            "target_disposition": "present",
            "selector": expected_selector(publication_id, "projection"),
            "prior_selector": "generations/boot-live",
            "prior_directory_device": 41,
            "prior_directory_inode": 42,
            "prior_loaded_identity": null,
            "candidate_directory_device": 51,
            "candidate_directory_inode": 52,
            "sealed_count": 1,
            "sealed_present_count": 1,
            "route_set_digest": format!("sha256:{}", "b".repeat(64)),
            "record_count": 1,
            "publication_started_at": "2026-09-05T12:00:00Z",
            "observed_selector": null,
            "observed_loaded_identity": null,
        })
    }

    #[test]
    fn state_requires_recovery_effect_run_id_for_recovery_kinds_only() {
        let publication_id = Uuid::new_v4();
        let claim = recovery_claim(publication_id);
        let mut state = started_state(publication_id);
        state["publication_kind"] = serde_json::json!("recovery_restore");
        state["selector"] =
            serde_json::json!(expected_selector(publication_id, "recovery_restore"));

        assert!(!valid_state_document(&state, &claim));

        state["recovery_effect_run_id"] = serde_json::json!(Uuid::new_v4());
        assert!(valid_state_document(&state, &claim));
    }

    #[test]
    fn state_rejects_inexact_prior_identity() {
        let publication_id = Uuid::new_v4();
        let claim = recovery_claim(publication_id);
        let prior_publication = Uuid::new_v4();
        let mut state = started_state(publication_id);
        state["prior_selector"] =
            serde_json::json!(expected_selector(prior_publication, "projection"));
        state["prior_loaded_identity"] = serde_json::json!({
            "protocol_version": 1,
            "publication_id": prior_publication,
            "publication_kind": "projection",
            "global_fence_token": 61,
            "target_workshop_id": Uuid::new_v4(),
            "target_route_fence_token": 62,
            "route_set_digest": format!("sha256:{}", "c".repeat(64)),
            "unexpected": true,
        });

        assert!(!valid_state_document(&state, &claim));
    }

    #[test]
    fn observed_state_requires_exact_candidate_identity() {
        let publication_id = Uuid::new_v4();
        let claim = recovery_claim(publication_id);
        let mut state = started_state(publication_id);
        let identity = expected_candidate_identity(state.as_object().unwrap()).unwrap();
        state["interrupted_phase"] = serde_json::json!("observed");
        state["observed_selector"] = state["selector"].clone();
        state["observed_loaded_identity"] = identity;
        assert!(valid_state_document(&state, &claim));

        state["observed_loaded_identity"]["unexpected"] = serde_json::json!(true);
        assert!(!valid_state_document(&state, &claim));
    }

    #[test]
    fn candidate_observation_must_match_validated_state_and_phase() {
        let publication_id = Uuid::new_v4();
        let claim = recovery_claim(publication_id);
        let document = started_state(publication_id);
        let identity = expected_candidate_identity(document.as_object().unwrap()).unwrap();
        let state = ClaimedState { document };
        let selector = state.document["selector"].as_str().unwrap();
        let observation = Observation {
            resolution_kind: "candidate",
            selector: Some(selector),
            directory_device: Some(51),
            directory_inode: Some(52),
            loaded_identity: Some(&identity),
        };

        assert_eq!(validate_observation(&state, &claim, &observation), Ok(()));

        let wrong_inode = Observation {
            directory_inode: Some(53),
            ..observation
        };
        assert_eq!(
            validate_observation(&state, &claim, &wrong_inode),
            Err(RouteSetRecoveryError::InvalidRequest)
        );
    }

    #[test]
    fn resolution_evidence_must_preserve_interrupted_phase() {
        let publication_id = Uuid::new_v4();
        let claim = recovery_claim(publication_id);
        let document = started_state(publication_id);
        let identity = expected_candidate_identity(document.as_object().unwrap()).unwrap();
        let state = ClaimedState { document };
        let selector = state.document["selector"].as_str().unwrap();
        let observation = Observation {
            resolution_kind: "candidate",
            selector: Some(selector),
            directory_device: Some(51),
            directory_inode: Some(52),
            loaded_identity: Some(&identity),
        };
        let evidence = serde_json::json!({
            "publication_id": publication_id,
            "claim_fence": 7,
            "claim_mode": "observe_only",
            "reconciliation_operation_id": claim.reconciliation_operation_id,
            "reconciliation_operation_attempt": 1,
            "reconciliation_operation_lease_owner": "worker",
            "resolution_kind": "candidate",
            "interrupted_phase": "sealed",
            "observed_selector": selector,
            "observed_directory_device": 51,
            "observed_directory_inode": 52,
            "observed_loaded_identity": identity,
        });

        assert!(!valid_resolution_evidence(
            &evidence,
            &claim,
            &state,
            &observation
        ));
    }
}
