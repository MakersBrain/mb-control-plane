//! Durable startup route-set publication and interrupted-publication recovery.
//!
//! This module owns all PostgreSQL calls for the startup publication protocol.
//! The deployment driver retains filesystem generation typestate and validates
//! the semantic content of returned JSON evidence.

use serde_json::Value;
use sqlx::FromRow;
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PersistenceError, Store};

const MIN_TTL_SECONDS: i32 = 60;
const MAX_TTL_SECONDS: i32 = 1_200;
const MAX_PAGE: i32 = 100;
const MAX_ROUTES: i32 = 500;

/// One interrupted startup publication discovered for recovery.
#[derive(Clone, Debug, FromRow)]
pub struct StartupDiscoveryRow {
    /// Durable publication identifier.
    pub publication_id: Uuid,
    /// Startup effect-run identifier.
    pub effect_run_id: Uuid,
    /// Closed interrupted-phase label.
    pub interrupted_phase: String,
    /// Closed write-cleanup or observe-only claim mode.
    pub claim_mode: String,
    /// Frozen selector target.
    pub selector: String,
    /// Sealed route-set digest, when the interrupted phase requires one.
    pub route_set_digest: Option<String>,
    /// Frozen route snapshot count.
    pub snapshot_count: i32,
    /// Last durable transition time.
    pub updated_at: OffsetDateTime,
}

/// Startup admission facts returned by PostgreSQL.
#[derive(Clone, Debug, FromRow)]
#[allow(missing_docs)]
pub struct AdmissionRow {
    pub outcome: String,
    pub publication_id: Option<Uuid>,
    pub effect_run_id: Option<Uuid>,
    pub global_fence_token: Option<i64>,
    pub snapshot_count: Option<i32>,
    pub selector: Option<String>,
    pub active_runtime_slot: Option<String>,
    pub active_runtime_release_id: Option<String>,
    pub active_runtime_subject_digest: Option<String>,
    pub active_runtime_deployment_ref: Option<String>,
    pub active_runtime_config_digest: Option<String>,
    pub active_runtime_slot_version: Option<i64>,
    pub fleet_release_unresolved: Option<bool>,
    pub stored_response: Option<Value>,
}

/// Durable startup publication result, when one exists.
#[derive(Clone, Debug, FromRow)]
pub struct StartupResultRow {
    /// Closed durable result outcome.
    pub outcome: String,
    /// Durable publication identifier.
    pub publication_id: Uuid,
    /// Startup effect-run identifier.
    pub effect_run_id: Uuid,
    /// Stored terminal response, when required by the outcome.
    pub response: Option<Value>,
}

/// Result of claiming an interrupted startup publication.
#[derive(Clone, Debug, FromRow)]
pub struct RecoveryClaimResult {
    /// Closed claim outcome.
    pub outcome: String,
    /// Positive claim fence for acquired, replayed, or busy authority.
    pub claim_fence: Option<i64>,
    /// Closed recovery claim mode.
    pub claim_mode: Option<String>,
}

/// Result of reading recovery state under an exact claim.
#[derive(Clone, Debug, FromRow)]
pub struct RecoveryStateResult {
    /// Closed read outcome.
    pub outcome: String,
    /// Frozen recovery state for a claimed outcome.
    pub state: Option<Value>,
}

/// A durable transition paired with an optional stored response.
#[derive(Clone, Debug, FromRow)]
pub struct OutcomeResponse {
    /// Closed transition outcome.
    pub outcome: String,
    /// Stored response when required by the outcome.
    pub response: Option<Value>,
}

/// A bounded protocol, persistence, or ambiguous durable-write failure.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum StartupPublicationError {
    /// Supplied durable authority, identity, or page bound was invalid.
    #[error("startup route-set publication request is invalid")]
    InvalidRequest,
    /// PostgreSQL returned a label outside the closed startup protocol.
    #[error("startup route-set publication outcome is invalid")]
    InvalidOutcome,
    /// PostgreSQL deterministically rejected the request.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// A mutating function may have committed before its response was lost.
    #[error("startup route-set publication outcome is unknown")]
    OutcomeUnknown,
}

/// Authority used to read or acquire startup publication admission.
pub struct StartupAdmission<'a> {
    /// Unique process boot identifier.
    pub boot_id: Uuid,
    /// Bounded idempotency key.
    pub idempotency_key: &'a str,
    /// Bare lower-case SHA-256 request digest.
    pub request_digest: &'a str,
    /// Driver instance that may acquire publication authority.
    pub instance_owner: Uuid,
    /// Unforgeable token for this execution attempt.
    pub execution_token: Uuid,
    /// Global fleet lease token.
    pub global_lease_token: Uuid,
    /// Route publication lease token.
    pub route_lease_token: Uuid,
    /// Requested bounded lease duration.
    pub ttl_seconds: i32,
}

impl StartupAdmission<'_> {
    fn validate(&self) -> Result<(), StartupPublicationError> {
        if self.boot_id.is_nil()
            || self.idempotency_key.trim().is_empty()
            || self.idempotency_key.len() > 180
            || !bare_sha256(self.request_digest)
            || self.instance_owner.is_nil()
            || self.execution_token.is_nil()
            || self.global_lease_token.is_nil()
            || self.route_lease_token.is_nil()
            || !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&self.ttl_seconds)
        {
            return Err(StartupPublicationError::InvalidRequest);
        }
        Ok(())
    }
}

/// Exact fenced authority for a startup publication.
pub struct StartupPublicationLease {
    /// Durable publication identifier.
    pub publication_id: Uuid,
    /// Startup effect-run identifier.
    pub effect_run_id: Uuid,
    /// Process boot identifier bound by admission.
    pub boot_id: Uuid,
    /// Driver instance holding publication authority.
    pub instance_owner: Uuid,
    /// Unforgeable token for this execution attempt.
    pub execution_token: Uuid,
    /// Global fleet lease token.
    pub global_lease_token: Uuid,
    /// Route publication lease token.
    pub route_lease_token: Uuid,
    /// Positive global fencing token.
    pub global_fence_token: i64,
    /// Frozen number of snapshot rows.
    pub snapshot_count: i32,
    /// Bounded lease duration.
    pub ttl_seconds: i32,
}

impl StartupPublicationLease {
    fn validate(&self) -> Result<(), StartupPublicationError> {
        if self.publication_id.is_nil()
            || self.effect_run_id.is_nil()
            || self.boot_id.is_nil()
            || self.instance_owner.is_nil()
            || self.execution_token.is_nil()
            || self.global_lease_token.is_nil()
            || self.route_lease_token.is_nil()
            || self.global_fence_token <= 0
            || !(0..=MAX_ROUTES).contains(&self.snapshot_count)
            || !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&self.ttl_seconds)
        {
            return Err(StartupPublicationError::InvalidRequest);
        }
        Ok(())
    }
}

/// Exact authority for an interrupted startup publication recovery claim.
pub struct StartupRecoveryClaim {
    /// Durable startup publication identifier.
    pub publication_id: Uuid,
    /// Recovery claimant instance.
    pub owner: Uuid,
    /// Unforgeable recovery claim token.
    pub token: Uuid,
    /// Positive recovery claim fence.
    pub claim_fence: i64,
}

impl StartupRecoveryClaim {
    fn validate(&self) -> Result<(), StartupPublicationError> {
        if self.publication_id.is_nil()
            || self.owner.is_nil()
            || self.token.is_nil()
            || self.claim_fence <= 0
        {
            return Err(StartupPublicationError::InvalidRequest);
        }
        Ok(())
    }
}

/// One raw startup route projection row frozen by publication admission.
#[derive(Clone, Debug, FromRow)]
#[allow(missing_docs)]
pub struct StartupSnapshotRow {
    pub workshop_id: Uuid,
    pub generation: i64,
    pub projection_digest: String,
    pub disposition: String,
    pub canonical_projection: Value,
    pub baseline_applied_generation: Option<i64>,
    pub baseline_applied_digest: Option<String>,
    pub baseline_applied_disposition: Option<String>,
    pub baseline_applied_rendered_digest: Option<String>,
    pub baseline_applied_driver_operation_id: Option<Uuid>,
    pub baseline_applied_effect_run_id: Option<Uuid>,
    pub baseline_applied_fence_token: Option<i64>,
    pub route_fence_token: i64,
    pub database_id: Option<Uuid>,
    pub database_ref: Option<String>,
    pub public_hostname: Option<String>,
    pub action: String,
    pub paperless_mode: String,
    pub paperless_hostname: Option<String>,
    pub paperless_service_id: Option<Uuid>,
    pub paperless_service_health: Option<String>,
    pub paperless_service_base_url: Option<String>,
    pub paperless_service_desired_epoch: Option<i32>,
    pub paperless_service_applied_epoch: Option<i32>,
    pub paperless_runtime_spec: Option<Value>,
    pub unresolved_operation: bool,
}

/// One already validated route projection to record in the startup snapshot.
pub struct StartupRecordEntry<'a> {
    /// Workshop owning the projection.
    pub workshop_id: Uuid,
    /// Projection generation.
    pub generation: i64,
    /// Canonical projection digest.
    pub projection_digest: &'a str,
    /// Closed present/absent disposition.
    pub disposition: &'a str,
    /// Prior applied rendered digest, when present.
    pub baseline_applied_rendered_digest: Option<&'a str>,
    /// Positive route fencing token.
    pub route_fence_token: i64,
    /// Closed runtime observation outcome.
    pub runtime_outcome: &'a str,
    /// Validated runtime observation evidence.
    pub runtime_evidence: &'a Value,
    /// Digest of the newly rendered route bytes.
    pub rendered_digest: &'a str,
}

/// Discovers a bounded ordered page of interrupted startup publications.
pub async fn discover_interrupted(
    store: &Store,
    after: Option<Uuid>,
    limit: i32,
) -> Result<Vec<StartupDiscoveryRow>, StartupPublicationError> {
    if after.is_some_and(|id| id.is_nil()) || !(1..=MAX_PAGE).contains(&limit) {
        return Err(StartupPublicationError::InvalidRequest);
    }
    let rows: Vec<StartupDiscoveryRow> = sqlx::query_as(
        "select publication_id,effect_run_id,interrupted_phase,claim_mode,selector,
                route_set_digest,snapshot_count,updated_at
           from control.discover_interrupted_route_set_startup_publications($1,$2)",
    )
    .bind(after)
    .bind(limit)
    .fetch_all(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    if rows.len() > usize::try_from(MAX_PAGE).unwrap_or(usize::MAX)
        || rows.iter().any(|row| {
            row.publication_id.is_nil()
                || row.effect_run_id.is_nil()
                || !matches!(
                    row.interrupted_phase.as_str(),
                    "staging" | "sealed" | "publication_started" | "observed"
                )
                || !matches!(row.claim_mode.as_str(), "write_cleanup" | "observe_only")
                || !safe_selector(&row.selector)
                || !(0..=MAX_ROUTES).contains(&row.snapshot_count)
                || match row.interrupted_phase.as_str() {
                    "staging" => row.route_set_digest.is_some(),
                    _ => row
                        .route_set_digest
                        .as_deref()
                        .is_none_or(|digest| !prefixed_sha256(digest)),
                }
        })
        || rows
            .windows(2)
            .any(|pair| pair[0].publication_id >= pair[1].publication_id)
        || rows
            .first()
            .is_some_and(|row| after.is_some_and(|prior| prior >= row.publication_id))
    {
        return Err(StartupPublicationError::InvalidOutcome);
    }
    Ok(rows)
}

/// Claims one interrupted startup publication for bounded recovery.
pub async fn claim_recovery(
    store: &Store,
    publication_id: Uuid,
    owner: Uuid,
    token: Uuid,
    ttl_seconds: i32,
) -> Result<RecoveryClaimResult, StartupPublicationError> {
    if publication_id.is_nil()
        || owner.is_nil()
        || token.is_nil()
        || !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&ttl_seconds)
    {
        return Err(StartupPublicationError::InvalidRequest);
    }
    let result: RecoveryClaimResult = sqlx::query_as(
        "select outcome,claim_fence,claim_mode
           from control.claim_interrupted_route_set_startup_publication($1,$2,$3,$4)",
    )
    .bind(publication_id)
    .bind(owner)
    .bind(token)
    .bind(ttl_seconds)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    if !matches!(
        result.outcome.as_str(),
        "acquired"
            | "replay"
            | "terminal"
            | "invalid"
            | "not_found"
            | "not_expired"
            | "authority_inconsistent"
            | "busy"
    ) || result
        .claim_mode
        .as_deref()
        .is_some_and(|mode| !matches!(mode, "write_cleanup" | "observe_only"))
    {
        return Err(StartupPublicationError::InvalidOutcome);
    }
    Ok(result)
}

/// Reads the exact frozen recovery state under an acquired claim.
pub async fn read_recovery_state(
    store: &Store,
    claim: &StartupRecoveryClaim,
) -> Result<RecoveryStateResult, StartupPublicationError> {
    claim.validate()?;
    let result: RecoveryStateResult = sqlx::query_as(
        "select outcome,state from control.read_interrupted_route_set_startup_publication_state($1,$2,$3,$4)",
    )
    .bind(claim.publication_id)
    .bind(claim.owner)
    .bind(claim.token)
    .bind(claim.claim_fence)
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    if !matches!(
        result.outcome.as_str(),
        "claimed" | "claim_lost" | "not_found"
    ) {
        return Err(StartupPublicationError::InvalidOutcome);
    }
    Ok(result)
}

/// Records an observation-only interrupted-publication resolution.
pub async fn resolve_recovery_observation(
    store: &Store,
    claim: &StartupRecoveryClaim,
    resolution_kind: &str,
    evidence: &Value,
) -> Result<String, StartupPublicationError> {
    claim.validate()?;
    if !matches!(resolution_kind, "candidate" | "prior" | "unstarted") {
        return Err(StartupPublicationError::InvalidRequest);
    }
    let outcome: String = sqlx::query_scalar(
        "select control.resolve_interrupted_route_set_startup_publication_observation($1,$2,$3,$4,$5,$6)",
    )
    .bind(claim.publication_id)
    .bind(claim.owner)
    .bind(claim.token)
    .bind(claim.claim_fence)
    .bind(resolution_kind)
    .bind(evidence)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    validate_transition(outcome)
}

/// Computes the canonical decision digest and then finishes startup recovery.
///
/// Both calls stay in this ordered workflow so callers cannot interleave a
/// different durable effect or submit a digest obtained for another claim.
pub async fn finish_recovery(
    store: &Store,
    claim: &StartupRecoveryClaim,
    resolution_kind: &str,
    decision: &str,
) -> Result<OutcomeResponse, StartupPublicationError> {
    claim.validate()?;
    if !matches!(
        (resolution_kind, decision),
        ("candidate", "finish_candidate") | ("prior" | "unstarted", "cancel_unstarted")
    ) {
        return Err(StartupPublicationError::InvalidRequest);
    }
    finish_recovery_with_port(
        &SqlRecoveryFinishPort { store },
        claim,
        resolution_kind,
        decision,
    )
    .await
}

#[async_trait::async_trait]
trait RecoveryFinishPort {
    async fn decision_digest(
        &self,
        claim: &StartupRecoveryClaim,
        resolution_kind: &str,
        decision: &str,
    ) -> Result<String, StartupPublicationError>;

    async fn finish(
        &self,
        claim: &StartupRecoveryClaim,
        resolution_kind: &str,
        decision: &str,
        decision_digest: &str,
    ) -> Result<OutcomeResponse, StartupPublicationError>;
}

struct SqlRecoveryFinishPort<'a> {
    store: &'a Store,
}

#[async_trait::async_trait]
impl RecoveryFinishPort for SqlRecoveryFinishPort<'_> {
    async fn decision_digest(
        &self,
        claim: &StartupRecoveryClaim,
        resolution_kind: &str,
        decision: &str,
    ) -> Result<String, StartupPublicationError> {
        sqlx::query_scalar(
            "select control.route_set_startup_terminal_decision_digest($1,$2,$3,$4,$5)",
        )
        .bind(claim.publication_id)
        .bind(claim.claim_fence)
        .bind(claim.owner)
        .bind(resolution_kind)
        .bind(decision)
        .fetch_one(self.store.pool())
        .await
        .map_err(PersistenceError::from)
        .map_err(Into::into)
    }

    async fn finish(
        &self,
        claim: &StartupRecoveryClaim,
        resolution_kind: &str,
        decision: &str,
        decision_digest: &str,
    ) -> Result<OutcomeResponse, StartupPublicationError> {
        sqlx::query_as(
            "select outcome,response from control.finish_route_set_startup_publication_recovery($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(claim.publication_id)
        .bind(claim.claim_fence)
        .bind(claim.owner)
        .bind(claim.token)
        .bind(resolution_kind)
        .bind(decision)
        .bind(decision_digest)
        .fetch_one(self.store.pool())
        .await
        .map_err(mutation_error)
    }
}

async fn finish_recovery_with_port(
    port: &impl RecoveryFinishPort,
    claim: &StartupRecoveryClaim,
    resolution_kind: &str,
    decision: &str,
) -> Result<OutcomeResponse, StartupPublicationError> {
    let digest = port
        .decision_digest(claim, resolution_kind, decision)
        .await?;
    if !bare_sha256(&digest) {
        return Err(StartupPublicationError::InvalidRequest);
    }
    let result = port
        .finish(claim, resolution_kind, decision, &digest)
        .await?;
    validate_recovery_finish(result)
}

/// Reads prior startup admission without acquiring publication authority.
pub async fn read_admission(
    store: &Store,
    request: &StartupAdmission<'_>,
) -> Result<AdmissionRow, StartupPublicationError> {
    request.validate()?;
    let row: AdmissionRow = sqlx::query_as(
        "select outcome,publication_id,effect_run_id,global_fence_token,snapshot_count,selector,
                active_runtime_slot,active_runtime_release_id,active_runtime_subject_digest,
                active_runtime_deployment_ref,active_runtime_config_digest,active_runtime_slot_version,
                fleet_release_unresolved,stored_response
           from control.read_route_set_startup_admission($1,$2,$3)",
    )
    .bind(request.boot_id)
    .bind(request.idempotency_key)
    .bind(request.request_digest)
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    validate_admission(row, false)
}

/// Admits a new startup publication or replays its existing durable outcome.
pub async fn admit(
    store: &Store,
    request: &StartupAdmission<'_>,
) -> Result<AdmissionRow, StartupPublicationError> {
    request.validate()?;
    let row: AdmissionRow = sqlx::query_as(
        "select outcome,publication_id,effect_run_id,global_fence_token,snapshot_count,selector,
                active_runtime_slot,active_runtime_release_id,active_runtime_subject_digest,
                active_runtime_deployment_ref,active_runtime_config_digest,active_runtime_slot_version,
                fleet_release_unresolved,stored_response
           from control.admit_route_set_startup_publication(
             $1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(request.boot_id)
    .bind(request.idempotency_key)
    .bind(request.request_digest)
    .bind(request.instance_owner)
    .bind(request.execution_token)
    .bind(request.global_lease_token)
    .bind(request.route_lease_token)
    .bind(request.ttl_seconds)
    .bind(1_i16)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    validate_admission(row, true)
}

/// Renews the exact fenced startup publication lease.
pub async fn renew(
    store: &Store,
    lease: &StartupPublicationLease,
) -> Result<bool, StartupPublicationError> {
    lease.validate()?;
    sqlx::query_scalar("select control.renew_route_set_startup_publication($1,$2,$3,$4,$5,$6,$7)")
        .bind(lease.publication_id)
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

/// Records the authenticated selector state preceding startup publication.
#[allow(clippy::too_many_arguments)]
pub async fn record_prior(
    store: &Store,
    lease: &StartupPublicationLease,
    selector: &str,
    directory_device: i64,
    directory_inode: i64,
    loaded_identity: Option<&Value>,
) -> Result<String, StartupPublicationError> {
    lease.validate()?;
    if !safe_selector(selector)
        || (selector == "generations/boot-live") != loaded_identity.is_none()
    {
        return Err(StartupPublicationError::InvalidRequest);
    }
    let outcome: String = sqlx::query_scalar(
        "select control.record_route_set_startup_prior($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(lease.publication_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(selector)
    .bind(directory_device)
    .bind(directory_inode)
    .bind(loaded_identity)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    validate_transition(outcome)
}

/// Reads a bounded page from the immutable startup snapshot.
pub async fn read_snapshot_batch(
    store: &Store,
    lease: &StartupPublicationLease,
    after: Option<Uuid>,
    limit: i32,
) -> Result<Vec<StartupSnapshotRow>, StartupPublicationError> {
    lease.validate()?;
    if !(1..=MAX_ROUTES).contains(&limit) || after.is_some_and(|id| id.is_nil()) {
        return Err(StartupPublicationError::InvalidRequest);
    }
    let rows: Vec<StartupSnapshotRow> = sqlx::query_as(
        "select workshop_id,generation,projection_digest,disposition,canonical_projection,
                baseline_applied_generation,baseline_applied_digest,baseline_applied_disposition,
                baseline_applied_rendered_digest,baseline_applied_driver_operation_id,
                baseline_applied_effect_run_id,baseline_applied_fence_token,route_fence_token,
                database_id,database_ref,public_hostname,action,paperless_mode,paperless_hostname,
                paperless_service_id,paperless_service_health,paperless_service_base_url,
                paperless_service_desired_epoch,paperless_service_applied_epoch,
                paperless_runtime_spec,unresolved_operation
           from control.read_route_set_startup_snapshot_batch($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(lease.publication_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(after)
    .bind(limit)
    .fetch_all(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    if rows.len() > usize::try_from(limit).unwrap_or(usize::MAX)
        || rows.iter().any(|row| {
            row.workshop_id.is_nil()
                || row.generation <= 0
                || !matches!(row.disposition.as_str(), "present" | "absent")
                || !matches!(row.action.as_str(), "render" | "remove-absent")
                || !matches!(
                    row.paperless_mode.as_str(),
                    "absent" | "read_only" | "read_write"
                )
                || row.route_fence_token <= 0
        })
    {
        return Err(StartupPublicationError::InvalidOutcome);
    }
    Ok(rows)
}

/// Records one validated projection and runtime observation in the snapshot.
pub async fn record_entry(
    store: &Store,
    lease: &StartupPublicationLease,
    entry: &StartupRecordEntry<'_>,
) -> Result<String, StartupPublicationError> {
    lease.validate()?;
    if entry.workshop_id.is_nil()
        || entry.route_fence_token <= 0
        || !matches!(entry.disposition, "present" | "absent")
        || !matches!(entry.runtime_outcome, "ready" | "absent")
    {
        return Err(StartupPublicationError::InvalidRequest);
    }
    let outcome: String = sqlx::query_scalar(
        "select control.record_route_set_startup_entry(
          $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
    )
    .bind(lease.publication_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(entry.workshop_id)
    .bind(entry.generation)
    .bind(entry.projection_digest)
    .bind(entry.disposition)
    .bind(entry.baseline_applied_rendered_digest)
    .bind(entry.route_fence_token)
    .bind(entry.runtime_outcome)
    .bind(entry.runtime_evidence)
    .bind(entry.rendered_digest)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    validate_transition(outcome)
}

/// Seals the complete startup snapshot before publication begins.
#[allow(clippy::too_many_arguments)]
pub async fn seal(
    store: &Store,
    lease: &StartupPublicationLease,
    candidate_count: i32,
    present_count: i32,
    route_set_digest: &str,
    directory_device: i64,
    directory_inode: i64,
) -> Result<String, StartupPublicationError> {
    lease.validate()?;
    if candidate_count != lease.snapshot_count
        || !(0..=candidate_count).contains(&present_count)
        || !prefixed_sha256(route_set_digest)
        || directory_device <= 0
        || directory_inode <= 0
    {
        return Err(StartupPublicationError::InvalidRequest);
    }
    let outcome: String = sqlx::query_scalar(
        "select control.seal_route_set_startup_publication($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(lease.publication_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(candidate_count)
    .bind(present_count)
    .bind(route_set_digest)
    .bind(directory_device)
    .bind(directory_inode)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    validate_transition(outcome)
}

/// Records the durable publication-start linearization point.
pub async fn start(
    store: &Store,
    lease: &StartupPublicationLease,
) -> Result<String, StartupPublicationError> {
    transition_six(
        store,
        lease,
        "select control.start_route_set_startup_publication($1,$2,$3,$4,$5,$6)",
    )
    .await
}

/// Records the observed selector and loaded identity after publication.
pub async fn observe(
    store: &Store,
    lease: &StartupPublicationLease,
    selector: &str,
    loaded_identity: &Value,
) -> Result<String, StartupPublicationError> {
    lease.validate()?;
    if !safe_selector(selector) {
        return Err(StartupPublicationError::InvalidRequest);
    }
    let outcome: String = sqlx::query_scalar(
        "select control.observe_route_set_startup_publication($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(lease.publication_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(selector)
    .bind(loaded_identity)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    validate_transition(outcome)
}

/// Finishes a fully observed startup publication.
pub async fn finish(
    store: &Store,
    lease: &StartupPublicationLease,
) -> Result<OutcomeResponse, StartupPublicationError> {
    lease.validate()?;
    let result: OutcomeResponse = sqlx::query_as(
        "select outcome,response from control.finish_route_set_startup_publication($1,$2,$3,$4,$5,$6)",
    )
    .bind(lease.publication_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    if !matches!(
        result.outcome.as_str(),
        "applied" | "replay" | "authority_lost" | "snapshot_drift" | "wrong_phase" | "not_found"
    ) {
        return Err(StartupPublicationError::InvalidOutcome);
    }
    Ok(result)
}

/// Reads a terminal or pending result without mutating publication authority.
pub async fn read_result(
    store: &Store,
    lease: &StartupPublicationLease,
) -> Result<Option<StartupResultRow>, StartupPublicationError> {
    lease.validate()?;
    let result: Option<StartupResultRow> = sqlx::query_as(
        "select outcome,publication_id,effect_run_id,response
           from control.read_route_set_startup_publication_result($1,$2,$3)",
    )
    .bind(lease.publication_id)
    .bind(lease.effect_run_id)
    .bind(lease.boot_id)
    .fetch_optional(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    if result.as_ref().is_some_and(|row| {
        !matches!(
            row.outcome.as_str(),
            "replay" | "applied_recovered" | "not_applied" | "busy" | "fleet_quarantined"
        )
    }) {
        return Err(StartupPublicationError::InvalidOutcome);
    }
    Ok(result)
}

/// Quarantines startup publication after an ambiguous effect.
pub async fn quarantine(
    store: &Store,
    lease: &StartupPublicationLease,
) -> Result<bool, StartupPublicationError> {
    lease.validate()?;
    sqlx::query_scalar(
        "select control.quarantine_route_set_startup_publication($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(lease.publication_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind("route_set_publication_outcome_unknown")
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)
}

/// Aborts a startup publication that never began, recording the exact prior
/// gateway state the driver re-observed.
///
/// Returns `false` when the fenced authority no longer matches.
pub async fn abort_prepublication(
    store: &Store,
    lease: &StartupPublicationLease,
    observed_prior: &Value,
) -> Result<bool, StartupPublicationError> {
    lease.validate()?;
    sqlx::query_scalar(
        "select control.abort_route_set_startup_prepublication($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(lease.publication_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(observed_prior)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)
}

/// Discovers a bounded set of startup publications whose authority was lost
/// before they could quarantine themselves.
pub async fn discover_abandoned(
    store: &Store,
    limit: i32,
) -> Result<Vec<Uuid>, StartupPublicationError> {
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(StartupPublicationError::InvalidRequest);
    }
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "select publication_id
           from control.discover_abandoned_route_set_startup_publications($1)",
    )
    .bind(limit)
    .fetch_all(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    if ids.len() > usize::try_from(limit).unwrap_or(usize::MAX) || ids.iter().any(Uuid::is_nil) {
        return Err(StartupPublicationError::InvalidOutcome);
    }
    Ok(ids)
}

/// Quarantines one abandoned startup publication so ordinary recovery can claim it.
///
/// A publication whose authority is still live is refused by the database
/// function and reported through the returned closed label.
pub async fn abandon(
    store: &Store,
    publication_id: Uuid,
) -> Result<String, StartupPublicationError> {
    if publication_id.is_nil() {
        return Err(StartupPublicationError::InvalidRequest);
    }
    let outcome: String =
        sqlx::query_scalar("select control.abandon_route_set_startup_publication($1)")
            .bind(publication_id)
            .fetch_one(store.pool())
            .await
            .map_err(mutation_error)?;
    if matches!(
        outcome.as_str(),
        "quarantined"
            | "already_quarantined"
            | "authority_live"
            | "authority_reassigned"
            | "not_found"
    ) {
        Ok(outcome)
    } else {
        Err(StartupPublicationError::InvalidOutcome)
    }
}

/// Whether the route-set publication protocol is active for the startup surface.
///
/// An unknown surface answer fails closed as an invalid outcome.
pub async fn startup_protocol_ready(store: &Store) -> Result<bool, StartupPublicationError> {
    let ready: Option<bool> =
        sqlx::query_scalar("select control.route_set_publication_protocol_ready('startup')")
            .fetch_one(store.pool())
            .await
            .map_err(PersistenceError::from)?;
    ready.ok_or(StartupPublicationError::InvalidOutcome)
}

async fn transition_six(
    store: &Store,
    lease: &StartupPublicationLease,
    query: &'static str,
) -> Result<String, StartupPublicationError> {
    lease.validate()?;
    let outcome: String = sqlx::query_scalar(query)
        .bind(lease.publication_id)
        .bind(lease.instance_owner)
        .bind(lease.execution_token)
        .bind(lease.global_lease_token)
        .bind(lease.route_lease_token)
        .bind(lease.global_fence_token)
        .fetch_one(store.pool())
        .await
        .map_err(mutation_error)?;
    validate_transition(outcome)
}

fn mutation_error(error: sqlx::Error) -> StartupPublicationError {
    match error {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            StartupPublicationError::Persistence(PersistenceError::from(error))
        }
        _ => StartupPublicationError::OutcomeUnknown,
    }
}

fn validate_transition(outcome: String) -> Result<String, StartupPublicationError> {
    if matches!(
        outcome.as_str(),
        "recorded"
            | "sealed"
            | "started"
            | "observed"
            | "replay"
            | "authority_lost"
            | "conflict"
            | "invalid"
            | "wrong_phase"
            | "out_of_order"
            | "snapshot_drift"
            | "runtime_drift"
            | "runtime_mismatch"
            | "render_invariant_mismatch"
            | "observation_mismatch"
    ) {
        Ok(outcome)
    } else {
        Err(StartupPublicationError::InvalidOutcome)
    }
}

fn validate_admission(
    row: AdmissionRow,
    allow_acquired: bool,
) -> Result<AdmissionRow, StartupPublicationError> {
    let valid = matches!(
        row.outcome.as_str(),
        "absent"
            | "replay"
            | "not_applied"
            | "invalid"
            | "protocol_inactive"
            | "fleet_too_large"
            | "busy"
            | "conflict"
            | "fleet_busy"
            | "fleet_quarantined"
            | "route_busy"
            | "route_quarantined"
            | "initialization_required"
            | "runtime_ambiguous"
            | "runtime_identity_missing"
            | "authority_lost"
    ) || (allow_acquired && row.outcome == "acquired");
    if !valid
        || row
            .selector
            .as_deref()
            .is_some_and(|selector| !safe_selector(selector))
    {
        return Err(StartupPublicationError::InvalidOutcome);
    }
    Ok(row)
}

fn validate_recovery_finish(
    result: OutcomeResponse,
) -> Result<OutcomeResponse, StartupPublicationError> {
    if matches!(
        result.outcome.as_str(),
        "invalid"
            | "not_found"
            | "claim_lost"
            | "observation_absent"
            | "replay"
            | "authority_inconsistent"
            | "snapshot_drift"
            | "observation_mismatch"
            | "applied_recovered"
            | "not_applied"
    ) {
        Ok(result)
    } else {
        Err(StartupPublicationError::InvalidOutcome)
    }
}

fn safe_selector(value: &str) -> bool {
    let Some(child) = value.strip_prefix("generations/") else {
        return false;
    };
    !child.is_empty()
        && child.len() <= 128
        && !child.contains('/')
        && child != "."
        && child != ".."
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

fn prefixed_sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(bare_sha256)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct RecordingRecoveryFinish {
        effects: Mutex<Vec<&'static str>>,
    }

    #[async_trait::async_trait]
    impl RecoveryFinishPort for RecordingRecoveryFinish {
        async fn decision_digest(
            &self,
            _: &StartupRecoveryClaim,
            _: &str,
            _: &str,
        ) -> Result<String, StartupPublicationError> {
            self.effects.lock().unwrap().push("digest");
            Ok("a".repeat(64))
        }

        async fn finish(
            &self,
            _: &StartupRecoveryClaim,
            _: &str,
            _: &str,
            decision_digest: &str,
        ) -> Result<OutcomeResponse, StartupPublicationError> {
            assert_eq!(decision_digest, "a".repeat(64));
            self.effects.lock().unwrap().push("finish");
            Ok(OutcomeResponse {
                outcome: "not_applied".to_owned(),
                response: Some(Value::Null),
            })
        }
    }

    fn lease() -> StartupPublicationLease {
        StartupPublicationLease {
            publication_id: Uuid::new_v4(),
            effect_run_id: Uuid::new_v4(),
            boot_id: Uuid::new_v4(),
            instance_owner: Uuid::new_v4(),
            execution_token: Uuid::new_v4(),
            global_lease_token: Uuid::new_v4(),
            route_lease_token: Uuid::new_v4(),
            global_fence_token: 1,
            snapshot_count: 2,
            ttl_seconds: 60,
        }
    }

    #[test]
    fn startup_authority_is_complete_fenced_and_bounded_before_sql() {
        let mut value = lease();
        assert_eq!(value.validate(), Ok(()));
        value.global_fence_token = 0;
        assert_eq!(
            value.validate(),
            Err(StartupPublicationError::InvalidRequest)
        );
    }

    #[test]
    fn admission_rejects_noncanonical_digest_and_partial_authority() {
        let request = StartupAdmission {
            boot_id: Uuid::new_v4(),
            idempotency_key: "boot/1",
            request_digest: "sha256:not-bare",
            instance_owner: Uuid::new_v4(),
            execution_token: Uuid::new_v4(),
            global_lease_token: Uuid::new_v4(),
            route_lease_token: Uuid::new_v4(),
            ttl_seconds: 60,
        };
        assert_eq!(
            request.validate(),
            Err(StartupPublicationError::InvalidRequest)
        );
    }

    #[test]
    fn lost_claim_transition_or_finish_response_is_unknown() {
        assert_eq!(
            mutation_error(sqlx::Error::PoolClosed),
            StartupPublicationError::OutcomeUnknown
        );
    }

    #[test]
    fn digest_contracts_distinguish_request_and_generation_forms() {
        let digest = "a".repeat(64);
        assert!(bare_sha256(&digest));
        assert!(prefixed_sha256(&format!("sha256:{digest}")));
        assert!(!bare_sha256(&format!("sha256:{digest}")));
    }

    #[test]
    fn selector_and_transition_vocabularies_are_closed() {
        assert!(safe_selector("generations/boot-live"));
        assert!(safe_selector("generations/route-set-startup-123"));
        for invalid in [
            "current",
            "generations/../current",
            "generations/nested/value",
            "generations/Uppercase",
        ] {
            assert!(!safe_selector(invalid), "accepted {invalid:?}");
        }
        assert_eq!(validate_transition("sealed".to_owned()).unwrap(), "sealed");
        assert_eq!(
            validate_transition("future_state".to_owned()),
            Err(StartupPublicationError::InvalidOutcome)
        );
    }

    #[tokio::test]
    async fn recovery_digest_is_computed_before_the_terminal_write() {
        let port = RecordingRecoveryFinish {
            effects: Mutex::new(Vec::new()),
        };
        let claim = StartupRecoveryClaim {
            publication_id: Uuid::new_v4(),
            owner: Uuid::new_v4(),
            token: Uuid::new_v4(),
            claim_fence: 1,
        };
        let result = finish_recovery_with_port(&port, &claim, "prior", "cancel_unstarted")
            .await
            .unwrap();
        assert_eq!(result.outcome, "not_applied");
        assert_eq!(*port.effects.lock().unwrap(), ["digest", "finish"]);
    }
}
