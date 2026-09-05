//! Durable protocol-v1 staged startup route publication.
//!
//! Owns the complete migration-0024 SQL boundary; filesystem, gateway, and
//! response-document validation remain in the deployment driver.

use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::FromRow;
use thiserror::Error;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use url::Url;
use uuid::Uuid;

use crate::{PersistenceError, Store};

const PROTOCOL_VERSION: i16 = 1;
const MAX_BATCH: i32 = 500;
const MAX_EVIDENCE_BYTES: usize = 15_000;
const MAX_PROJECTION_BYTES: usize = 65_536;

/// Admission result returned by PostgreSQL.
#[derive(Debug, FromRow)]
pub struct AdmissionRow {
    /// Closed admission outcome.
    pub outcome: String,
    /// Durable effect run when present.
    pub effect_run_id: Option<Uuid>,
    /// Positive global fence when present.
    pub global_fence_token: Option<i64>,
    /// Frozen route count when present.
    pub reserved_count: Option<i32>,
    /// Candidate generation selector.
    pub staging_selector: Option<String>,
    /// Previously selected generation.
    pub prior_selector: Option<String>,
    /// Active blue/green slot.
    pub active_runtime_slot: Option<String>,
    /// Active release identifier.
    pub active_runtime_release_id: Option<String>,
    /// Active subject digest.
    pub active_runtime_subject_digest: Option<String>,
    /// Active deployment reference.
    pub active_runtime_deployment_ref: Option<String>,
    /// Active configuration digest.
    pub active_runtime_config_digest: Option<String>,
    /// Positive active slot version.
    pub active_runtime_slot_version: Option<i64>,
    /// Whether release identity remains unresolved.
    pub fleet_release_unresolved: Option<bool>,
    /// Stored replay response.
    pub stored_response: Option<Value>,
}

/// One immutable staged route.
#[derive(Debug, FromRow)]
pub struct RouteRow {
    /// Workshop identity.
    pub workshop_id: Uuid,
    /// Database identity for present routes.
    pub database_id: Option<Uuid>,
    /// Database name for present routes.
    pub database_ref: Option<String>,
    /// Public hostname for present routes.
    pub public_hostname: Option<String>,
    /// Positive projection generation.
    pub generation: i64,
    /// Canonical projection digest.
    pub projection_digest: String,
    /// Closed present/absent disposition.
    pub disposition: String,
    /// Closed render/remove action.
    pub action: String,
    /// Closed Paperless route mode.
    pub paperless_mode: String,
    /// Paperless hostname when enabled.
    pub paperless_hostname: Option<String>,
    /// Paperless service identity when enabled.
    pub paperless_service_id: Option<Uuid>,
    /// Paperless health when enabled.
    pub paperless_service_health: Option<String>,
    /// Paperless base URL when enabled.
    pub paperless_service_base_url: Option<String>,
    /// Desired Paperless epoch when enabled.
    pub paperless_service_desired_epoch: Option<i32>,
    /// Applied Paperless epoch when enabled.
    pub paperless_service_applied_epoch: Option<i32>,
    /// Frozen Paperless runtime specification.
    pub paperless_runtime_spec: Option<Value>,
    /// Whether an operation remains unresolved.
    pub unresolved_operation: bool,
    /// Positive route fence.
    pub route_fence_token: i64,
    /// Frozen canonical route projection.
    pub projection: Value,
}

/// Claim result for an interrupted startup publication.
#[derive(Debug, FromRow)]
pub struct ClaimRow {
    /// Closed claim outcome.
    pub outcome: String,
    /// Interrupted effect run.
    pub effect_run_id: Option<Uuid>,
    /// Closed interrupted phase.
    pub interrupted_phase: Option<String>,
    /// Original driver owner.
    pub original_instance_owner: Option<Uuid>,
    /// Original positive global fence.
    pub original_global_fence_token: Option<i64>,
    /// Prior selector.
    pub prior_selector: Option<String>,
    /// Prior directory device.
    pub prior_directory_device: Option<i64>,
    /// Prior directory inode.
    pub prior_directory_inode: Option<i64>,
    /// Candidate selector.
    pub staging_selector: Option<String>,
    /// Prior gateway effect run.
    pub prior_gateway_effect_run_id: Option<Uuid>,
    /// Prior gateway set digest.
    pub prior_gateway_set_digest: Option<String>,
    /// Sealed route count.
    pub sealed_count: Option<i32>,
    /// Sealed present-route count.
    pub sealed_present_count: Option<i32>,
    /// Sealed projection-set digest.
    pub projection_set_digest: Option<String>,
}

/// Validated interrupted-claim result bound to the exact authority sent to PostgreSQL.
pub struct InterruptedClaimResult {
    row: ClaimRow,
    reconciliation_owner: Uuid,
    reconciliation_token: Uuid,
}

impl InterruptedClaimResult {
    /// Returns the closed claim outcome.
    pub fn outcome(&self) -> &str {
        &self.row.outcome
    }

    /// Returns the validated database claim row.
    pub fn row(&self) -> &ClaimRow {
        &self.row
    }

    /// Promotes an acquired result using only the authority originally sent to PostgreSQL.
    pub fn acquired_claim(&self) -> Result<InterruptedClaim, StartupPublicationError> {
        require(self.row.outcome == "acquired")?;
        let claim = InterruptedClaim {
            effect_run_id: self.row.effect_run_id.unwrap_or_default(),
            reconciliation_owner: self.reconciliation_owner,
            reconciliation_token: self.reconciliation_token,
            interrupted_phase: self.row.interrupted_phase.clone().unwrap_or_default(),
            original_instance_owner: self.row.original_instance_owner.unwrap_or_default(),
            original_global_fence_token: self.row.original_global_fence_token.unwrap_or_default(),
            prior_selector: self.row.prior_selector.clone(),
            prior_directory_device: self.row.prior_directory_device,
            prior_directory_inode: self.row.prior_directory_inode,
            prior_gateway_effect_run_id: self.row.prior_gateway_effect_run_id,
            prior_gateway_set_digest: self.row.prior_gateway_set_digest.clone(),
            staging_selector: self.row.staging_selector.clone().unwrap_or_default(),
            sealed_count: self.row.sealed_count,
            sealed_present_count: self.row.sealed_present_count,
            projection_set_digest: self.row.projection_set_digest.clone(),
        };
        require(claim.valid())?;
        Ok(claim)
    }
}

/// Bounded persistence or protocol failure.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum StartupPublicationError {
    /// Input authority or evidence is invalid.
    #[error("startup publication request is invalid")]
    InvalidRequest,
    /// PostgreSQL returned an invalid closed outcome or row shape.
    #[error("startup publication outcome is invalid")]
    InvalidOutcome,
    /// PostgreSQL deterministically rejected the operation.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// A mutation may have committed before its response was lost.
    #[error("startup publication outcome is unknown")]
    OutcomeUnknown,
}

/// Exact admission identity and newly minted capabilities.
pub struct Admission<'a> {
    /// Current boot identifier.
    pub boot_id: Uuid,
    /// Idempotency key.
    pub idempotency_key: &'a str,
    /// Bare SHA-256 request digest.
    pub request_digest: &'a str,
    /// Driver instance.
    pub instance_owner: Uuid,
    /// Execution capability.
    pub execution_token: Uuid,
    /// Global lease capability.
    pub global_lease_token: Uuid,
    /// Route lease capability.
    pub route_lease_token: Uuid,
    /// Lease duration.
    pub ttl_seconds: i32,
}

/// Exact fenced startup-publication authority.
pub struct Lease {
    /// Effect run.
    pub effect_run_id: Uuid,
    /// Driver instance.
    pub instance_owner: Uuid,
    /// Execution capability.
    pub execution_token: Uuid,
    /// Global lease capability.
    pub global_lease_token: Uuid,
    /// Route lease capability.
    pub route_lease_token: Uuid,
    /// Positive global fence.
    pub global_fence_token: i64,
    /// Exact frozen route count reserved at admission.
    pub reserved_count: i32,
    /// Canonical candidate selector minted at admission.
    pub staging_selector: String,
    /// Frozen active runtime identity, when present.
    pub active_runtime: Option<ActiveRuntimeIdentity>,
    /// Whether the fleet release identity remains unresolved.
    pub fleet_release_unresolved: bool,
}

/// Frozen active Odoo runtime identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveRuntimeIdentity {
    /// Blue or green runtime slot.
    pub slot: String,
    /// Immutable release identifier.
    pub release_id: String,
    /// Runtime subject digest.
    pub subject_digest: String,
    /// Immutable deployment reference.
    pub deployment_ref: String,
    /// Runtime configuration digest.
    pub config_digest: String,
    /// Positive slot version.
    pub slot_version: i64,
}

/// Authenticated gateway selector observation.
#[derive(Clone, Copy)]
pub struct Observation<'a> {
    /// Generation selector.
    pub selector: &'a str,
    /// Directory device.
    pub directory_device: i64,
    /// Directory inode.
    pub directory_inode: i64,
    /// Selected startup run when applicable.
    pub effect_run_id: Option<Uuid>,
    /// Selected projection-set digest when applicable.
    pub projection_set_digest: Option<&'a str>,
}

/// Lease promoted only after the prior selector was durably recorded.
pub struct PriorRecordedLease<'a> {
    lease: &'a Lease,
    prior: Observation<'a>,
}

impl PriorRecordedLease<'_> {
    fn valid(&self) -> bool {
        self.lease.valid() && self.prior.valid()
    }
}

/// One fully validated staged candidate.
pub struct Candidate<'a> {
    /// Expected cursor.
    pub expected_after: Option<Uuid>,
    /// Workshop.
    pub workshop_id: Uuid,
    /// Projection generation.
    pub generation: i64,
    /// Projection digest.
    pub projection_digest: &'a str,
    /// Closed disposition.
    pub disposition: &'a str,
    /// Closed action.
    pub action: &'a str,
    /// Route fence.
    pub route_fence_token: i64,
    /// Closed runtime outcome.
    pub runtime_outcome: &'a str,
    /// Runtime evidence.
    pub runtime_evidence: &'a Value,
    /// Rendered digest.
    pub rendered_digest: &'a str,
    /// Candidate evidence.
    pub candidate_evidence: &'a Value,
}

/// Authority for an interrupted startup publication.
pub struct InterruptedClaim {
    /// Interrupted effect run.
    pub effect_run_id: Uuid,
    /// Reconciliation owner.
    pub reconciliation_owner: Uuid,
    /// Reconciliation capability.
    pub reconciliation_token: Uuid,
    /// Closed phase captured before quarantine.
    pub interrupted_phase: String,
    /// Original driver owner whose expired authority was quarantined.
    pub original_instance_owner: Uuid,
    /// Original global fence which must be reflected by candidate completion.
    pub original_global_fence_token: i64,
    /// Prior selector, absent only when staging had not recorded prior evidence.
    pub prior_selector: Option<String>,
    /// Prior directory device paired with `prior_selector`.
    pub prior_directory_device: Option<i64>,
    /// Prior directory inode paired with `prior_selector`.
    pub prior_directory_inode: Option<i64>,
    /// Prior selected startup run, when the prior generation was startup-owned.
    pub prior_gateway_effect_run_id: Option<Uuid>,
    /// Prior selected projection-set digest paired with the prior startup run.
    pub prior_gateway_set_digest: Option<String>,
    /// Exact candidate selector minted for the interrupted run.
    pub staging_selector: String,
    /// Sealed route count, present only after staging was sealed.
    pub sealed_count: Option<i32>,
    /// Sealed present-route count paired with `sealed_count`.
    pub sealed_present_count: Option<i32>,
    /// Sealed projection-set digest paired with `sealed_count`.
    pub projection_set_digest: Option<String>,
}

/// Closed resolution and optional observation/response.
pub struct Resolution<'a> {
    /// Candidate, prior, unstarted, or inconclusive.
    pub outcome: &'a str,
    /// Required for candidate and prior.
    pub observation: Option<Observation<'a>>,
    /// Required only for candidate.
    pub response: Option<&'a Value>,
}

impl Admission<'_> {
    fn valid(&self) -> bool {
        !self.boot_id.is_nil()
            && nonempty(self.idempotency_key)
            && self.idempotency_key.len() <= 180
            && bare_sha(self.request_digest)
            && !self.instance_owner.is_nil()
            && !self.execution_token.is_nil()
            && !self.global_lease_token.is_nil()
            && !self.route_lease_token.is_nil()
            && ttl(self.ttl_seconds)
    }
}
impl Lease {
    fn valid(&self) -> bool {
        !self.effect_run_id.is_nil()
            && !self.instance_owner.is_nil()
            && !self.execution_token.is_nil()
            && !self.global_lease_token.is_nil()
            && !self.route_lease_token.is_nil()
            && self.global_fence_token > 0
            && (0..=MAX_BATCH).contains(&self.reserved_count)
            && self.staging_selector == format!("generations/startup-{}", self.effect_run_id)
            && self
                .active_runtime
                .as_ref()
                .is_none_or(ActiveRuntimeIdentity::valid)
    }
}
impl ActiveRuntimeIdentity {
    fn valid(&self) -> bool {
        matches!(self.slot.as_str(), "blue" | "green")
            && nonempty(&self.release_id)
            && self.release_id.len() <= 180
            && prefixed_sha(&self.subject_digest)
            && nonempty(&self.deployment_ref)
            && self.deployment_ref.len() <= 512
            && prefixed_sha(&self.config_digest)
            && self.slot_version > 0
    }
}
impl Observation<'_> {
    fn valid(&self) -> bool {
        selector(self.selector)
            && self.directory_device > 0
            && self.directory_inode > 0
            && self.effect_run_id.is_none_or(|id| !id.is_nil())
            && self.effect_run_id.is_some() == self.projection_set_digest.is_some()
            && self.projection_set_digest.is_none_or(prefixed_sha)
    }
}
impl Candidate<'_> {
    fn valid(&self, lease: &Lease) -> bool {
        self.expected_after.is_none_or(|id| !id.is_nil())
            && !self.workshop_id.is_nil()
            && self.generation > 0
            && prefixed_sha(self.projection_digest)
            && matches!(self.disposition, "present" | "absent")
            && matches!(self.action, "render" | "remove-absent")
            && matches!(self.runtime_outcome, "ready" | "absent")
            && matches!(
                (self.disposition, self.action, self.runtime_outcome),
                ("present", "render", "ready") | ("absent", "remove-absent", "absent")
            )
            && self.route_fence_token > 0
            && prefixed_sha(self.rendered_digest)
            && self.runtime_evidence.is_object()
            && self.candidate_evidence.is_object()
            && valid_runtime_evidence(lease, self)
            && valid_candidate_evidence(lease, self)
    }
}
impl InterruptedClaim {
    fn valid(&self) -> bool {
        let prior_absent = self.prior_selector.is_none()
            && self.prior_directory_device.is_none()
            && self.prior_directory_inode.is_none()
            && self.prior_gateway_effect_run_id.is_none()
            && self.prior_gateway_set_digest.is_none();
        let prior_complete = self.prior_selector.as_deref().is_some_and(selector)
            && self.prior_directory_device.is_some_and(|value| value > 0)
            && self.prior_directory_inode.is_some_and(|value| value > 0)
            && self.prior_gateway_effect_run_id.is_some()
                == self.prior_gateway_set_digest.is_some()
            && self
                .prior_gateway_effect_run_id
                .is_none_or(|value| !value.is_nil())
            && self
                .prior_gateway_set_digest
                .as_deref()
                .is_none_or(prefixed_sha);
        let seal_absent = self.sealed_count.is_none()
            && self.sealed_present_count.is_none()
            && self.projection_set_digest.is_none();
        let seal_complete = self
            .sealed_count
            .is_some_and(|value| (0..=MAX_BATCH).contains(&value))
            && self
                .sealed_present_count
                .zip(self.sealed_count)
                .is_some_and(|(present, total)| (0..=total).contains(&present))
            && self
                .projection_set_digest
                .as_deref()
                .is_some_and(prefixed_sha);
        !self.effect_run_id.is_nil()
            && !self.reconciliation_owner.is_nil()
            && !self.reconciliation_token.is_nil()
            && !self.original_instance_owner.is_nil()
            && self.original_global_fence_token > 0
            && matches!(
                self.interrupted_phase.as_str(),
                "staging" | "sealed" | "publication_started" | "observed"
            )
            && self.staging_selector == format!("generations/startup-{}", self.effect_run_id)
            && (prior_absent || prior_complete)
            && match self.interrupted_phase.as_str() {
                "staging" => seal_absent,
                "sealed" | "publication_started" | "observed" => prior_complete && seal_complete,
                _ => false,
            }
    }
}

/// Admits and freezes one staged publication.
pub async fn admit(
    store: &Store,
    r: &Admission<'_>,
) -> Result<AdmissionRow, StartupPublicationError> {
    require(r.valid())?;
    let rows = sqlx::query_as("select outcome,effect_run_id,global_fence_token,reserved_count,staging_selector,prior_selector,active_runtime_slot,active_runtime_release_id,active_runtime_subject_digest,active_runtime_deployment_ref,active_runtime_config_digest,active_runtime_slot_version,fleet_release_unresolved,stored_response from control.admit_staged_startup_route_publication($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(r.boot_id).bind(r.idempotency_key).bind(r.request_digest).bind(r.instance_owner)
        .bind(r.execution_token).bind(r.global_lease_token).bind(r.route_lease_token)
        .bind(r.ttl_seconds).bind(PROTOCOL_VERSION).fetch_all(store.pool()).await.map_err(unknown)?;
    validate_admission(one(rows)?)
}

/// Records the prior gateway selector.
pub async fn record_prior<'a>(
    store: &Store,
    l: &'a Lease,
    o: &Observation<'a>,
) -> Result<Option<PriorRecordedLease<'a>>, StartupPublicationError> {
    require(l.valid() && o.valid())?;
    let recorded: bool = sqlx::query_scalar(
        "select control.record_staged_startup_route_prior($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(l.effect_run_id)
    .bind(l.instance_owner)
    .bind(l.execution_token)
    .bind(l.global_lease_token)
    .bind(l.route_lease_token)
    .bind(l.global_fence_token)
    .bind(o.selector)
    .bind(o.directory_device)
    .bind(o.directory_inode)
    .bind(o.effect_run_id)
    .bind(o.projection_set_digest)
    .fetch_one(store.pool())
    .await
    .map_err(unknown)?;
    Ok(recorded.then_some(PriorRecordedLease {
        lease: l,
        prior: *o,
    }))
}

/// Begins candidate staging.
pub async fn begin(
    store: &Store,
    p: &PriorRecordedLease<'_>,
) -> Result<bool, StartupPublicationError> {
    require(p.valid())?;
    let l = p.lease;
    sqlx::query_scalar("select control.begin_staged_startup_route_publication($1,$2,$3,$4,$5,$6)")
        .bind(l.effect_run_id)
        .bind(l.instance_owner)
        .bind(l.execution_token)
        .bind(l.global_lease_token)
        .bind(l.route_lease_token)
        .bind(l.global_fence_token)
        .fetch_one(store.pool())
        .await
        .map_err(unknown)
}

/// Renews the compatibility lease.
pub async fn renew(
    store: &Store,
    l: &Lease,
    seconds: i32,
) -> Result<bool, StartupPublicationError> {
    require(l.valid() && ttl(seconds))?;
    sqlx::query_scalar("select control.renew_startup_route_rebuild($1,$2,$3,$4,$5,$6,$7)")
        .bind(l.effect_run_id)
        .bind(l.instance_owner)
        .bind(l.execution_token)
        .bind(l.global_lease_token)
        .bind(l.route_lease_token)
        .bind(l.global_fence_token)
        .bind(seconds)
        .fetch_one(store.pool())
        .await
        .map_err(unknown)
}

/// Reads a bounded ordered snapshot page.
pub async fn read_batch(
    store: &Store,
    p: &PriorRecordedLease<'_>,
    after: Option<Uuid>,
    limit: i32,
) -> Result<Vec<RouteRow>, StartupPublicationError> {
    require(p.valid() && after.is_none_or(|id| !id.is_nil()) && (1..=MAX_BATCH).contains(&limit))?;
    let l = p.lease;
    let rows = sqlx::query_as("select workshop_id,database_id,database_ref,public_hostname,generation,projection_digest,disposition,action,paperless_mode,paperless_hostname,paperless_service_id,paperless_service_health,paperless_service_base_url,paperless_service_desired_epoch,paperless_service_applied_epoch,paperless_runtime_spec,unresolved_operation,route_fence_token,projection from control.read_staged_startup_route_batch($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(l.effect_run_id).bind(l.instance_owner).bind(l.execution_token).bind(l.global_lease_token)
        .bind(l.route_lease_token).bind(l.global_fence_token).bind(after).bind(limit)
        .fetch_all(store.pool()).await.map_err(PersistenceError::from)?;
    validate_routes(after, limit, rows)
}

/// Records one staged candidate.
pub async fn record_candidate(
    store: &Store,
    p: &PriorRecordedLease<'_>,
    c: &Candidate<'_>,
) -> Result<bool, StartupPublicationError> {
    require(p.valid() && c.valid(p.lease))?;
    let l = p.lease;
    sqlx::query_scalar("select control.record_staged_startup_route_candidate($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)")
        .bind(l.effect_run_id).bind(l.instance_owner).bind(l.execution_token).bind(l.global_lease_token)
        .bind(l.route_lease_token).bind(l.global_fence_token).bind(c.expected_after).bind(c.workshop_id)
        .bind(c.generation).bind(c.projection_digest).bind(c.disposition).bind(c.action)
        .bind(c.route_fence_token).bind(c.runtime_outcome).bind(c.runtime_evidence)
        .bind(c.rendered_digest).bind(c.candidate_evidence).fetch_one(store.pool()).await.map_err(unknown)
}

/// Seals the staged generation.
pub async fn seal(
    store: &Store,
    p: &PriorRecordedLease<'_>,
    count: i32,
    digest: &str,
) -> Result<bool, StartupPublicationError> {
    require(p.valid() && count == p.lease.reserved_count && prefixed_sha(digest))?;
    let l = p.lease;
    sqlx::query_scalar(
        "select control.seal_staged_startup_route_publication($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(l.effect_run_id)
    .bind(l.instance_owner)
    .bind(l.execution_token)
    .bind(l.global_lease_token)
    .bind(l.route_lease_token)
    .bind(l.global_fence_token)
    .bind(count)
    .bind(digest)
    .fetch_one(store.pool())
    .await
    .map_err(unknown)
}

/// Records the publication-start linearization point.
pub async fn start(
    store: &Store,
    p: &PriorRecordedLease<'_>,
    digest: &str,
) -> Result<bool, StartupPublicationError> {
    require(p.valid() && prefixed_sha(digest))?;
    let l = p.lease;
    sqlx::query_scalar(
        "select control.start_staged_startup_route_publication($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(l.effect_run_id)
    .bind(l.instance_owner)
    .bind(l.execution_token)
    .bind(l.global_lease_token)
    .bind(l.route_lease_token)
    .bind(l.global_fence_token)
    .bind(digest)
    .fetch_one(store.pool())
    .await
    .map_err(unknown)
}

/// Records the observed candidate selector.
pub async fn observe(
    store: &Store,
    p: &PriorRecordedLease<'_>,
    o: &Observation<'_>,
) -> Result<bool, StartupPublicationError> {
    let l = p.lease;
    require(
        p.valid()
            && o.valid()
            && o.selector == l.staging_selector
            && o.effect_run_id == Some(l.effect_run_id),
    )?;
    sqlx::query_scalar(
        "select control.observe_staged_startup_route_publication($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(l.effect_run_id)
    .bind(l.instance_owner)
    .bind(l.execution_token)
    .bind(l.global_lease_token)
    .bind(l.route_lease_token)
    .bind(l.global_fence_token)
    .bind(o.selector)
    .bind(o.effect_run_id)
    .bind(o.projection_set_digest)
    .fetch_one(store.pool())
    .await
    .map_err(unknown)
}

/// Finishes an observed publication.
pub async fn finish(
    store: &Store,
    p: &PriorRecordedLease<'_>,
    response: &Value,
    expected_set_digest: &str,
) -> Result<bool, StartupPublicationError> {
    let l = p.lease;
    require(
        p.valid()
            && prefixed_sha(expected_set_digest)
            && valid_completion_parts(
                response,
                l.effect_run_id,
                l.global_fence_token,
                l.reserved_count,
                Some(expected_set_digest),
            ),
    )?;
    sqlx::query_scalar(
        "select control.finish_staged_startup_route_publication($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(l.effect_run_id)
    .bind(l.instance_owner)
    .bind(l.execution_token)
    .bind(l.global_lease_token)
    .bind(l.route_lease_token)
    .bind(l.global_fence_token)
    .bind(response)
    .fetch_one(store.pool())
    .await
    .map_err(unknown)
}

/// Aborts after observing the prior selector.
pub async fn abort(
    store: &Store,
    p: &PriorRecordedLease<'_>,
) -> Result<bool, StartupPublicationError> {
    require(p.valid())?;
    let l = p.lease;
    let o = &p.prior;
    sqlx::query_scalar(
        "select control.abort_staged_startup_route_publication($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(l.effect_run_id)
    .bind(l.instance_owner)
    .bind(l.execution_token)
    .bind(l.global_lease_token)
    .bind(l.route_lease_token)
    .bind(l.global_fence_token)
    .bind(o.selector)
    .bind(o.directory_device)
    .bind(o.directory_inode)
    .bind(o.effect_run_id)
    .bind(o.projection_set_digest)
    .fetch_one(store.pool())
    .await
    .map_err(unknown)
}

/// Claims the single interrupted startup publication.
pub async fn claim_interrupted(
    store: &Store,
    owner: Uuid,
    token: Uuid,
    seconds: i32,
) -> Result<InterruptedClaimResult, StartupPublicationError> {
    require(!owner.is_nil() && !token.is_nil() && ttl(seconds))?;
    let rows = sqlx::query_as("select outcome,effect_run_id,interrupted_phase,original_instance_owner,original_global_fence_token,prior_selector,prior_directory_device,prior_directory_inode,staging_selector,prior_gateway_effect_run_id,prior_gateway_set_digest,sealed_count,sealed_present_count,projection_set_digest from control.claim_interrupted_startup_route_publication($1,$2,$3)")
        .bind(owner).bind(token).bind(seconds).fetch_all(store.pool()).await.map_err(unknown)?;
    let row = validate_claim(one(rows)?)?;
    Ok(InterruptedClaimResult {
        row,
        reconciliation_owner: owner,
        reconciliation_token: token,
    })
}

/// Finishes an interrupted publication under its exact claim.
pub async fn finish_interrupted(
    store: &Store,
    claim: &InterruptedClaim,
    r: &Resolution<'_>,
) -> Result<bool, StartupPublicationError> {
    let resolution_valid = match r.outcome {
        "candidate" => valid_candidate_resolution(claim, r),
        "prior" => valid_prior_resolution(claim, r),
        "unstarted" => valid_unstarted_resolution(claim, r),
        "inconclusive" => r.observation.is_none() && r.response.is_none(),
        _ => false,
    };
    require(
        claim.valid() && resolution_valid && r.observation.as_ref().is_none_or(Observation::valid),
    )?;
    let o = r.observation.as_ref();
    sqlx::query_scalar("select control.finish_interrupted_startup_route_publication($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
        .bind(claim.effect_run_id).bind(claim.reconciliation_owner).bind(claim.reconciliation_token)
        .bind(r.outcome).bind(o.map(|v| v.selector)).bind(o.map(|v| v.directory_device))
        .bind(o.map(|v| v.directory_inode)).bind(o.and_then(|v| v.effect_run_id))
        .bind(o.and_then(|v| v.projection_set_digest)).bind(r.response)
        .fetch_one(store.pool()).await.map_err(unknown)
}

fn valid_candidate_resolution(claim: &InterruptedClaim, resolution: &Resolution<'_>) -> bool {
    let Some(observation) = resolution.observation.as_ref() else {
        return false;
    };
    let Some(response) = resolution.response else {
        return false;
    };
    matches!(
        claim.interrupted_phase.as_str(),
        "publication_started" | "observed"
    ) && observation.selector == claim.staging_selector
        && observation.effect_run_id == Some(claim.effect_run_id)
        && observation.projection_set_digest == claim.projection_set_digest.as_deref()
        && claim.sealed_count.is_some_and(|count| {
            valid_completion_parts(
                response,
                claim.effect_run_id,
                claim.original_global_fence_token,
                count,
                claim.projection_set_digest.as_deref(),
            )
        })
}

fn valid_prior_resolution(claim: &InterruptedClaim, resolution: &Resolution<'_>) -> bool {
    let Some(observation) = resolution.observation.as_ref() else {
        return false;
    };
    matches!(
        claim.interrupted_phase.as_str(),
        "staging" | "sealed" | "publication_started"
    ) && resolution.response.is_none()
        && Some(observation.selector) == claim.prior_selector.as_deref()
        && Some(observation.directory_device) == claim.prior_directory_device
        && Some(observation.directory_inode) == claim.prior_directory_inode
        && observation.effect_run_id == claim.prior_gateway_effect_run_id
        && observation.projection_set_digest == claim.prior_gateway_set_digest.as_deref()
}

fn valid_unstarted_resolution(claim: &InterruptedClaim, resolution: &Resolution<'_>) -> bool {
    claim.interrupted_phase == "staging"
        && claim.prior_selector.is_none()
        && claim.prior_directory_device.is_none()
        && claim.prior_directory_inode.is_none()
        && claim.prior_gateway_effect_run_id.is_none()
        && claim.prior_gateway_set_digest.is_none()
        && claim.sealed_count.is_none()
        && claim.sealed_present_count.is_none()
        && claim.projection_set_digest.is_none()
        && resolution.observation.is_none()
        && resolution.response.is_none()
}

fn validate_admission(row: AdmissionRow) -> Result<AdmissionRow, StartupPublicationError> {
    let runtime_absent = row.active_runtime_slot.is_none()
        && row.active_runtime_release_id.is_none()
        && row.active_runtime_subject_digest.is_none()
        && row.active_runtime_deployment_ref.is_none()
        && row.active_runtime_config_digest.is_none()
        && row.active_runtime_slot_version.is_none();
    let runtime_complete = matches!(row.active_runtime_slot.as_deref(), Some("blue" | "green"))
        && row
            .active_runtime_release_id
            .as_deref()
            .is_some_and(nonempty)
        && row
            .active_runtime_subject_digest
            .as_deref()
            .is_some_and(prefixed_sha)
        && row
            .active_runtime_deployment_ref
            .as_deref()
            .is_some_and(nonempty)
        && row
            .active_runtime_config_digest
            .as_deref()
            .is_some_and(prefixed_sha)
        && row.active_runtime_slot_version.is_some_and(|v| v > 0);
    let acquired = row.effect_run_id.is_some_and(|id| !id.is_nil())
        && row.global_fence_token.is_some_and(|v| v > 0)
        && row
            .reserved_count
            .is_some_and(|v| (0..=MAX_BATCH).contains(&v))
        && row.effect_run_id.is_some_and(|id| {
            row.staging_selector.as_deref() == Some(format!("generations/startup-{id}").as_str())
        })
        && row.prior_selector.is_none()
        && row.fleet_release_unresolved.is_some()
        && row.stored_response.is_none()
        && (runtime_absent || runtime_complete);
    let replay = row.effect_run_id.is_some_and(|id| !id.is_nil())
        && row.global_fence_token.is_some_and(|v| v > 0)
        && row
            .reserved_count
            .is_some_and(|v| (0..=MAX_BATCH).contains(&v))
        && row.stored_response.as_ref().is_some_and(|response| {
            valid_completion_parts(
                response,
                row.effect_run_id.unwrap_or_default(),
                row.global_fence_token.unwrap_or_default(),
                row.reserved_count.unwrap_or_default(),
                None,
            )
        });
    let optional_identity = row.effect_run_id.is_none_or(|id| !id.is_nil())
        && row.global_fence_token.is_none_or(|v| v > 0)
        && row
            .reserved_count
            .is_none_or(|v| (0..=MAX_BATCH).contains(&v))
        && row.prior_selector.as_deref().is_none_or(selector)
        && match (row.effect_run_id, row.staging_selector.as_deref()) {
            (Some(id), Some(value)) => value == format!("generations/startup-{id}"),
            (_, None) => true,
            _ => false,
        }
        && (row.staging_selector.is_none() || row.fleet_release_unresolved.is_some());
    let unavailable = row.stored_response.is_none()
        && (runtime_absent || runtime_complete)
        && optional_identity
        && matches!(
            row.outcome.as_str(),
            "busy"
                | "route_busy"
                | "quarantined"
                | "route_quarantined"
                | "digest_conflict"
                | "initialization_required"
                | "runtime_ambiguous"
                | "runtime_identity_missing"
        );
    if row.outcome == "acquired" && acquired
        || row.outcome == "replay" && replay
        || unavailable
        || row.outcome == "invalid" && admission_empty(&row)
    {
        Ok(row)
    } else {
        Err(StartupPublicationError::InvalidOutcome)
    }
}
fn validate_routes(
    after: Option<Uuid>,
    limit: i32,
    rows: Vec<RouteRow>,
) -> Result<Vec<RouteRow>, StartupPublicationError> {
    let mut prior = after;
    if rows.len() > limit as usize {
        return Err(StartupPublicationError::InvalidOutcome);
    }
    for row in &rows {
        require_outcome(
            !row.workshop_id.is_nil()
                && prior.is_none_or(|id| id < row.workshop_id)
                && row.generation > 0
                && row.route_fence_token > 0
                && prefixed_sha(&row.projection_digest)
                && matches!(row.disposition.as_str(), "present" | "absent")
                && matches!(row.action.as_str(), "render" | "remove-absent")
                && matches!(
                    (row.disposition.as_str(), row.action.as_str()),
                    ("present", "render") | ("absent", "remove-absent")
                )
                && matches!(
                    row.paperless_mode.as_str(),
                    "absent" | "read_write" | "read_only"
                )
                && valid_route(row),
        )?;
        prior = Some(row.workshop_id);
    }
    Ok(rows)
}
fn validate_claim(row: ClaimRow) -> Result<ClaimRow, StartupPublicationError> {
    if matches!(row.outcome.as_str(), "none" | "invalid") {
        return if claim_empty(&row) {
            Ok(row)
        } else {
            Err(StartupPublicationError::InvalidOutcome)
        };
    }
    let phase = row.interrupted_phase.as_deref();
    let sealed = row
        .sealed_count
        .is_some_and(|v| (0..=MAX_BATCH).contains(&v))
        && row
            .sealed_present_count
            .is_some_and(|v| (0..=MAX_BATCH).contains(&v))
        && row
            .projection_set_digest
            .as_deref()
            .is_some_and(prefixed_sha);
    let sealed_counts_match = row
        .sealed_count
        .zip(row.sealed_present_count)
        .is_some_and(|(total, present)| present <= total);
    let prior_complete = row.prior_selector.as_deref().is_some_and(selector)
        && row.prior_directory_device.is_some_and(|v| v > 0)
        && row.prior_directory_inode.is_some_and(|v| v > 0)
        && row.prior_gateway_effect_run_id.is_some() == row.prior_gateway_set_digest.is_some()
        && row
            .prior_gateway_set_digest
            .as_deref()
            .is_none_or(prefixed_sha);
    let prior_absent = row.prior_selector.is_none()
        && row.prior_directory_device.is_none()
        && row.prior_directory_inode.is_none()
        && row.prior_gateway_effect_run_id.is_none()
        && row.prior_gateway_set_digest.is_none();
    let seal_absent = row.sealed_count.is_none()
        && row.sealed_present_count.is_none()
        && row.projection_set_digest.is_none();
    require_outcome(
        row.outcome == "acquired"
            && row.effect_run_id.is_some_and(|id| !id.is_nil())
            && matches!(
                phase,
                Some("staging" | "sealed" | "publication_started" | "observed")
            )
            && row.original_instance_owner.is_some_and(|id| !id.is_nil())
            && row.original_global_fence_token.is_some_and(|v| v > 0)
            && row.staging_selector.as_deref().is_some_and(|value| {
                row.effect_run_id
                    .is_some_and(|id| value == format!("generations/startup-{id}"))
            })
            && (phase == Some("staging") && seal_absent && (prior_absent || prior_complete)
                || phase != Some("staging") && sealed && sealed_counts_match && prior_complete),
    )?;
    Ok(row)
}
fn one<T>(mut rows: Vec<T>) -> Result<T, StartupPublicationError> {
    if rows.len() == 1 {
        rows.pop().ok_or(StartupPublicationError::InvalidOutcome)
    } else {
        Err(StartupPublicationError::InvalidOutcome)
    }
}
fn require(valid: bool) -> Result<(), StartupPublicationError> {
    if valid {
        Ok(())
    } else {
        Err(StartupPublicationError::InvalidRequest)
    }
}
fn require_outcome(valid: bool) -> Result<(), StartupPublicationError> {
    if valid {
        Ok(())
    } else {
        Err(StartupPublicationError::InvalidOutcome)
    }
}
fn ttl(v: i32) -> bool {
    (60..=1200).contains(&v)
}
fn nonempty(v: &str) -> bool {
    !v.trim().is_empty()
}
fn bare_sha(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn prefixed_sha(v: &str) -> bool {
    v.strip_prefix("sha256:").is_some_and(bare_sha)
}
fn selector(v: &str) -> bool {
    v.strip_prefix("generations/").is_some_and(|n| {
        !n.is_empty()
            && n.len() <= 64
            && n.as_bytes()[0].is_ascii_alphanumeric()
            && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}
fn valid_route(row: &RouteRow) -> bool {
    if !valid_projection(&row.projection, &row.projection_digest, &row.disposition) {
        return false;
    }
    let projection = &row.projection;
    let projected_database_id = projection
        .get("database_id")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok());
    let projected_database_ref = projection.get("database_ref").and_then(Value::as_str);
    let projected_public_hostname = projection.get("public_hostname").and_then(Value::as_str);
    let projected_paperless_mode = projection.get("paperless_mode").and_then(Value::as_str);
    let projected_paperless_hostname = projection.get("paperless_hostname").and_then(Value::as_str);
    match row.disposition.as_str() {
        "absent" => {
            row.database_id.is_none()
                && row.database_ref.is_none()
                && row.public_hostname.is_none()
                && row.paperless_mode == "absent"
                && row.paperless_hostname.is_none()
                && frozen_paperless_absent(row)
        }
        "present" => {
            row.database_id.is_some_and(|id| !id.is_nil())
                && projected_database_id == row.database_id
                && row.database_ref.as_deref().is_some_and(pg_identifier)
                && row.database_id.is_some_and(|id| {
                    row.database_ref.as_deref()
                        == Some(control_domain::opaque_database_ref(id).as_str())
                })
                && projected_database_ref == row.database_ref.as_deref()
                && row.public_hostname.as_deref().is_some_and(hostname)
                && projected_public_hostname == row.public_hostname.as_deref()
                && projected_paperless_mode == Some(row.paperless_mode.as_str())
                && projected_paperless_hostname == row.paperless_hostname.as_deref()
                && match row.paperless_mode.as_str() {
                    "absent" => row.paperless_hostname.is_none() && frozen_paperless_absent(row),
                    "read_only" | "read_write" => {
                        row.paperless_hostname.as_deref().is_some_and(hostname)
                            && valid_frozen_paperless(row)
                    }
                    _ => false,
                }
        }
        _ => false,
    }
}
fn valid_projection(value: &Value, expected_digest: &str, disposition: &str) -> bool {
    let Some(object) = value.as_object().filter(|object| object.len() == 6) else {
        return false;
    };
    if [
        "database_id",
        "database_ref",
        "public_hostname",
        "paperless_mode",
        "paperless_hostname",
        "custom_hostnames",
    ]
    .iter()
    .any(|key| !object.contains_key(*key))
        || serde_json::to_vec(value).map_or(true, |bytes| bytes.len() > MAX_PROJECTION_BYTES)
        || serde_jcs::to_vec(value)
            .ok()
            .is_none_or(|bytes| format!("sha256:{:x}", Sha256::digest(bytes)) != expected_digest)
    {
        return false;
    }
    if disposition == "absent" {
        return object.get("database_id").is_some_and(Value::is_null)
            && object.get("database_ref").is_some_and(Value::is_null)
            && object.get("public_hostname").is_some_and(Value::is_null)
            && object.get("paperless_mode").and_then(Value::as_str) == Some("absent")
            && object.get("paperless_hostname").is_some_and(Value::is_null)
            && object
                .get("custom_hostnames")
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty);
    }
    object
        .get("custom_hostnames")
        .and_then(Value::as_array)
        .is_some_and(|values| {
            values.len() <= 64
                && values.iter().all(|value| {
                    value.as_object().is_some_and(|entry| entry.len() == 2)
                        && value
                            .get("hostname")
                            .and_then(Value::as_str)
                            .is_some_and(hostname)
                        && value.get("canonical").and_then(Value::as_bool).is_some()
                })
        })
}
fn frozen_paperless_absent(row: &RouteRow) -> bool {
    row.paperless_service_id.is_none()
        && row.paperless_service_health.is_none()
        && row.paperless_service_base_url.is_none()
        && row.paperless_service_desired_epoch.is_none()
        && row.paperless_service_applied_epoch.is_none()
        && row.paperless_runtime_spec.is_none()
}
fn valid_frozen_paperless(row: &RouteRow) -> bool {
    let Some(spec) = row.paperless_runtime_spec.as_ref() else {
        return false;
    };
    let Some(object) = spec.as_object().filter(|object| object.len() == 9) else {
        return false;
    };
    let desired = row.paperless_service_desired_epoch.unwrap_or_default();
    let applied = row.paperless_service_applied_epoch.unwrap_or(-1);
    !row.paperless_service_id.is_none_or(|id| id.is_nil())
        && row.paperless_service_health.as_deref() == Some("ready")
        && row
            .paperless_service_base_url
            .as_deref()
            .is_some_and(http_url)
        && desired > 0
        && (0..=desired).contains(&applied)
        && serde_json::to_vec(spec).is_ok_and(|bytes| bytes.len() <= MAX_EVIDENCE_BYTES)
        && [
            "version",
            "image",
            "config_digest",
            "container_name",
            "database_ref",
            "database_role",
            "redis_identity",
            "public_hostname",
            "volumes",
        ]
        .iter()
        .all(|key| object.contains_key(*key))
        && object.get("version").and_then(Value::as_i64) == Some(1)
        && object
            .get("image")
            .and_then(Value::as_str)
            .is_some_and(nonempty)
        && object
            .get("config_digest")
            .and_then(Value::as_str)
            .is_some_and(bare_sha)
        && object
            .get("container_name")
            .and_then(Value::as_str)
            .is_some_and(runtime_name)
        && object.get("database_ref").and_then(Value::as_str) == row.database_ref.as_deref()
        && object
            .get("database_role")
            .and_then(Value::as_str)
            .is_some_and(pg_identifier)
        && object
            .get("redis_identity")
            .and_then(Value::as_str)
            .is_some_and(nonempty)
        && object.get("public_hostname").and_then(Value::as_str)
            == row.paperless_hostname.as_deref()
        && object
            .get("volumes")
            .and_then(Value::as_array)
            .is_some_and(|values| {
                values.len() == 3
                    && values
                        .iter()
                        .all(|value| value.as_str().is_some_and(nonempty))
                    && values
                        .iter()
                        .enumerate()
                        .all(|(index, value)| values[..index].iter().all(|prior| prior != value))
            })
}
fn valid_runtime_evidence(lease: &Lease, candidate: &Candidate<'_>) -> bool {
    let value = candidate.runtime_evidence;
    let Some(object) = value.as_object().filter(|object| object.len() == 9) else {
        return false;
    };
    serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() <= MAX_EVIDENCE_BYTES)
        && object.get("effect_run_id") == Some(&Value::String(lease.effect_run_id.to_string()))
        && object.get("workshop_id") == Some(&Value::String(candidate.workshop_id.to_string()))
        && object.get("outcome").and_then(Value::as_str) == Some(candidate.runtime_outcome)
        && object
            .get("verified_at")
            .and_then(Value::as_str)
            .is_some_and(|value| {
                value.len() <= 64 && OffsetDateTime::parse(value, &Rfc3339).is_ok()
            })
        && object.contains_key("database_id")
        && object.contains_key("database_ref")
        && object.contains_key("unresolved_operation")
        && object.contains_key("odoo_runtime")
        && object.contains_key("paperless_runtime")
        && match candidate.runtime_outcome {
            "ready" => lease
                .active_runtime
                .as_ref()
                .is_some_and(|runtime| valid_odoo_runtime(object.get("odoo_runtime"), runtime)),
            "absent" => {
                object.get("odoo_runtime").is_some_and(Value::is_null)
                    && object.get("paperless_runtime").is_some_and(Value::is_null)
            }
            _ => false,
        }
}
fn valid_odoo_runtime(value: Option<&Value>, expected: &ActiveRuntimeIdentity) -> bool {
    let Some(value) = value else {
        return false;
    };
    let Some(object) = value.as_object().filter(|object| object.len() == 6) else {
        return false;
    };
    object.get("slot").and_then(Value::as_str) == Some(expected.slot.as_str())
        && object.get("release_id").and_then(Value::as_str) == Some(expected.release_id.as_str())
        && object.get("subject_digest").and_then(Value::as_str)
            == Some(expected.subject_digest.as_str())
        && object.get("deployment_ref").and_then(Value::as_str)
            == Some(expected.deployment_ref.as_str())
        && object.get("config_digest").and_then(Value::as_str)
            == Some(expected.config_digest.as_str())
        && object.get("slot_version").and_then(Value::as_i64) == Some(expected.slot_version)
}
fn valid_candidate_evidence(lease: &Lease, candidate: &Candidate<'_>) -> bool {
    let value = candidate.candidate_evidence;
    let Some(object) = value.as_object().filter(|object| object.len() == 9) else {
        return false;
    };
    serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() <= MAX_EVIDENCE_BYTES)
        && object.get("effect_run_id") == Some(&Value::String(lease.effect_run_id.to_string()))
        && object.get("workshop_id") == Some(&Value::String(candidate.workshop_id.to_string()))
        && object.get("generation").and_then(Value::as_i64) == Some(candidate.generation)
        && object.get("projection_digest").and_then(Value::as_str)
            == Some(candidate.projection_digest)
        && object.get("disposition").and_then(Value::as_str) == Some(candidate.disposition)
        && object.get("action").and_then(Value::as_str) == Some(candidate.action)
        && object.get("route_fence_token").and_then(Value::as_i64)
            == Some(candidate.route_fence_token)
        && object.get("rendered_digest").and_then(Value::as_str) == Some(candidate.rendered_digest)
        && object.get("runtime_evidence") == Some(candidate.runtime_evidence)
}
fn valid_completion_parts(
    value: &Value,
    effect_run_id: Uuid,
    global_fence_token: i64,
    workshop_count: i32,
    expected_set_digest: Option<&str>,
) -> bool {
    let Some(object) = value.as_object().filter(|object| object.len() == 5) else {
        return false;
    };
    object.get("effect_run_id") == Some(&Value::String(effect_run_id.to_string()))
        && object.get("global_fence_token").and_then(Value::as_i64) == Some(global_fence_token)
        && object.get("workshop_count").and_then(Value::as_i64) == Some(i64::from(workshop_count))
        && object
            .get("projection_set_digest")
            .and_then(Value::as_str)
            .is_some_and(|digest| {
                prefixed_sha(digest)
                    && expected_set_digest.is_none_or(|expected| digest == expected)
            })
        && object
            .get("gateway_reload_digest")
            .and_then(Value::as_str)
            .is_some_and(prefixed_sha)
}
fn pg_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value.as_bytes()[0].is_ascii_lowercase()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}
fn hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}
fn http_url(value: &str) -> bool {
    Url::parse(value).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
    })
}
fn runtime_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 127
        && value.as_bytes()[0].is_ascii_lowercase()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
}
fn admission_empty(r: &AdmissionRow) -> bool {
    r.effect_run_id.is_none()
        && r.global_fence_token.is_none()
        && r.reserved_count.is_none()
        && r.staging_selector.is_none()
        && r.prior_selector.is_none()
        && r.active_runtime_slot.is_none()
        && r.active_runtime_release_id.is_none()
        && r.active_runtime_subject_digest.is_none()
        && r.active_runtime_deployment_ref.is_none()
        && r.active_runtime_config_digest.is_none()
        && r.active_runtime_slot_version.is_none()
        && r.fleet_release_unresolved.is_none()
        && r.stored_response.is_none()
}
fn claim_empty(r: &ClaimRow) -> bool {
    r.effect_run_id.is_none()
        && r.interrupted_phase.is_none()
        && r.original_instance_owner.is_none()
        && r.original_global_fence_token.is_none()
        && r.prior_selector.is_none()
        && r.prior_directory_device.is_none()
        && r.prior_directory_inode.is_none()
        && r.staging_selector.is_none()
        && r.prior_gateway_effect_run_id.is_none()
        && r.prior_gateway_set_digest.is_none()
        && r.sealed_count.is_none()
        && r.sealed_present_count.is_none()
        && r.projection_set_digest.is_none()
}
fn unknown(e: sqlx::Error) -> StartupPublicationError {
    match e {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            StartupPublicationError::Persistence(PersistenceError::from(e))
        }
        _ => StartupPublicationError::OutcomeUnknown,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn lease() -> Lease {
        let effect_run_id = Uuid::new_v4();
        Lease {
            effect_run_id,
            instance_owner: Uuid::new_v4(),
            execution_token: Uuid::new_v4(),
            global_lease_token: Uuid::new_v4(),
            route_lease_token: Uuid::new_v4(),
            global_fence_token: 1,
            reserved_count: 1,
            staging_selector: format!("generations/startup-{effect_run_id}"),
            active_runtime: Some(ActiveRuntimeIdentity {
                slot: "blue".into(),
                release_id: "odoo-2026.01.01-abcdef0".into(),
                subject_digest: "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
                deployment_ref: "registry.example/odoo@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
                config_digest: "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
                slot_version: 1,
            }),
            fleet_release_unresolved: false,
        }
    }

    #[test]
    fn authority_is_fenced() {
        let l = lease();
        assert!(l.valid());
    }

    #[test]
    fn interrupted_claim_promotion_preserves_bound_database_authority() {
        let effect_run_id = Uuid::new_v4();
        let owner = Uuid::new_v4();
        let token = Uuid::new_v4();
        let result = InterruptedClaimResult {
            row: ClaimRow {
                outcome: "acquired".into(),
                effect_run_id: Some(effect_run_id),
                interrupted_phase: Some("staging".into()),
                original_instance_owner: Some(Uuid::new_v4()),
                original_global_fence_token: Some(1),
                prior_selector: None,
                prior_directory_device: None,
                prior_directory_inode: None,
                staging_selector: Some(format!("generations/startup-{effect_run_id}")),
                prior_gateway_effect_run_id: None,
                prior_gateway_set_digest: None,
                sealed_count: None,
                sealed_present_count: None,
                projection_set_digest: None,
            },
            reconciliation_owner: owner,
            reconciliation_token: token,
        };

        let claim = result.acquired_claim().unwrap();

        assert_eq!(
            (claim.reconciliation_owner, claim.reconciliation_token),
            (owner, token)
        );
    }
    #[test]
    fn vocabularies_are_closed() {
        let l = lease();
        let workshop_id = Uuid::new_v4();
        let projection_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let rendered_digest =
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let runtime = json!({
            "effect_run_id": l.effect_run_id,
            "workshop_id": workshop_id,
            "database_id": null,
            "database_ref": null,
            "unresolved_operation": false,
            "outcome": "ready",
            "odoo_runtime": {
                "slot":"blue",
                "release_id":"odoo-2026.01.01-abcdef0",
                "subject_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                "deployment_ref":"registry.example/odoo@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                "config_digest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                "slot_version":1
            },
            "paperless_runtime": null,
            "verified_at": "2026-01-01T00:00:00Z"
        });
        let evidence = json!({
            "effect_run_id": l.effect_run_id,
            "workshop_id": workshop_id,
            "generation": 1,
            "projection_digest": projection_digest,
            "disposition": "present",
            "action": "render",
            "route_fence_token": 1,
            "rendered_digest": rendered_digest,
            "runtime_evidence": runtime
        });
        let c = Candidate {
            expected_after: None,
            workshop_id,
            generation: 1,
            projection_digest,
            disposition: "present",
            action: "render",
            route_fence_token: 1,
            runtime_outcome: "ready",
            runtime_evidence: &runtime,
            rendered_digest,
            candidate_evidence: &evidence,
        };
        assert!(c.valid(&l));
        assert!(
            !Candidate {
                action: "future",
                ..c
            }
            .valid(&l)
        );
    }

    #[test]
    fn interrupted_resolution_is_bound_to_claimed_phase_and_evidence() {
        let effect_run_id = Uuid::new_v4();
        let digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let claim = InterruptedClaim {
            effect_run_id,
            reconciliation_owner: Uuid::new_v4(),
            reconciliation_token: Uuid::new_v4(),
            interrupted_phase: "publication_started".into(),
            original_instance_owner: Uuid::new_v4(),
            original_global_fence_token: 7,
            prior_selector: Some("generations/boot-live".into()),
            prior_directory_device: Some(1),
            prior_directory_inode: Some(2),
            prior_gateway_effect_run_id: None,
            prior_gateway_set_digest: None,
            staging_selector: format!("generations/startup-{effect_run_id}"),
            sealed_count: Some(2),
            sealed_present_count: Some(1),
            projection_set_digest: Some(digest.into()),
        };
        let candidate = Observation {
            selector: &claim.staging_selector,
            directory_device: 3,
            directory_inode: 4,
            effect_run_id: Some(effect_run_id),
            projection_set_digest: Some(digest),
        };
        let response = json!({
            "effect_run_id": effect_run_id,
            "global_fence_token": 7,
            "workshop_count": 2,
            "projection_set_digest": digest,
            "gateway_reload_digest": digest
        });
        let resolution = Resolution {
            outcome: "candidate",
            observation: Some(candidate),
            response: Some(&response),
        };
        assert!(claim.valid());
        assert!(valid_candidate_resolution(&claim, &resolution));

        let wrong_prior = Observation {
            selector: "generations/boot-live",
            directory_device: 1,
            directory_inode: 99,
            effect_run_id: None,
            projection_set_digest: None,
        };
        assert!(!valid_prior_resolution(
            &claim,
            &Resolution {
                outcome: "prior",
                observation: Some(wrong_prior),
                response: None,
            }
        ));
    }

    #[test]
    fn unstarted_resolution_requires_an_evidence_free_staging_claim() {
        let effect_run_id = Uuid::new_v4();
        let claim = InterruptedClaim {
            effect_run_id,
            reconciliation_owner: Uuid::new_v4(),
            reconciliation_token: Uuid::new_v4(),
            interrupted_phase: "staging".into(),
            original_instance_owner: Uuid::new_v4(),
            original_global_fence_token: 1,
            prior_selector: None,
            prior_directory_device: None,
            prior_directory_inode: None,
            prior_gateway_effect_run_id: None,
            prior_gateway_set_digest: None,
            staging_selector: format!("generations/startup-{effect_run_id}"),
            sealed_count: None,
            sealed_present_count: None,
            projection_set_digest: None,
        };
        let resolution = Resolution {
            outcome: "unstarted",
            observation: None,
            response: None,
        };
        assert!(claim.valid());
        assert!(valid_unstarted_resolution(&claim, &resolution));
    }

    #[test]
    fn projection_size_is_bounded_before_canonicalization() {
        let value = json!({
            "database_id": null,
            "database_ref": null,
            "public_hostname": null,
            "paperless_mode": "absent",
            "paperless_hostname": null,
            "custom_hostnames": [{"hostname": "a.example", "canonical": "x".repeat(MAX_PROJECTION_BYTES)}]
        });
        assert!(!valid_projection(&value, "sha256:invalid", "present"));
    }

    #[test]
    fn mutation_loss_is_unknown() {
        assert_eq!(
            unknown(sqlx::Error::PoolClosed),
            StartupPublicationError::OutcomeUnknown
        );
    }
}
