//! Durable normal route-set publication workflow.
//!
//! This module owns admission, fencing, immutable snapshot reads, staging
//! receipts, publication linearization, observation, completion, and
//! quarantine. Filesystem typestate and JSON identity validation remain in the
//! deployment driver.

use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::FromRow;
use thiserror::Error;
use uuid::Uuid;

use crate::{PersistenceError, Store};

const MIN_LEASE_SECONDS: i32 = 60;
const MAX_LEASE_SECONDS: i32 = 1_200;
const MAX_ROUTES: i32 = 500;
const MAX_IDENTITY_BYTES: usize = 4_096;
const MAX_PROJECTION_BYTES: usize = 65_536;
const EMPTY_RENDERED_DIGEST: &str =
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Admission facts returned by the route-set publication protocol.
#[derive(Clone, Debug, FromRow)]
pub struct AdmissionRow {
    /// Closed admission outcome.
    pub outcome: String,
    /// Durable publication identifier, when authority exists.
    pub publication_id: Option<Uuid>,
    /// Durable driver-operation identifier, when authority exists.
    pub driver_operation_id: Option<Uuid>,
    /// Global fleet fencing token.
    pub global_fence_token: Option<i64>,
    /// Target route fencing token.
    pub target_route_fence_token: Option<i64>,
    /// Immutable generation selector.
    pub selector: Option<String>,
    /// Number of rows frozen in the immutable snapshot.
    pub snapshot_count: Option<i32>,
}

/// One projection row from the immutable publication snapshot.
#[derive(Clone, Debug, FromRow)]
pub struct SnapshotRow {
    /// Workshop owning the projection.
    pub workshop_id: Uuid,
    /// Frozen projection generation.
    pub generation: i64,
    /// Frozen canonical projection digest.
    pub projection_digest: String,
    /// Closed present or absent disposition.
    pub disposition: String,
    /// Frozen canonical projection document.
    pub canonical_projection: Value,
    /// Previously applied rendered digest.
    pub applied_rendered_digest: Option<String>,
    /// Whether this row is the publication target.
    pub is_target: bool,
}

/// Durable result of a prior route-set publication request.
#[derive(Clone, Debug, FromRow)]
pub struct PublicationResultRow {
    /// Closed result outcome.
    pub outcome: String,
    /// Durable publication identifier, when one exists.
    pub publication_id: Option<Uuid>,
    /// Durable driver operation identifier, when one exists.
    pub driver_operation_id: Option<Uuid>,
    /// Stored terminal response, when required by the outcome.
    pub response: Option<Value>,
}

/// Completion result paired with its optional stored response.
#[derive(Clone, Debug, FromRow)]
pub struct FinishRow {
    /// Closed completion outcome.
    pub outcome: String,
    /// Stored completion response for completed or replayed outcomes.
    pub response: Option<Value>,
}

/// A bounded request, protocol, persistence, or ambiguous write failure.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RouteSetPublicationError {
    /// Supplied authority, evidence, or bound was invalid.
    #[error("route-set publication request is invalid")]
    InvalidRequest,
    /// PostgreSQL returned data outside the closed publication protocol.
    #[error("route-set publication outcome is invalid")]
    InvalidOutcome,
    /// PostgreSQL deterministically rejected the operation.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// A mutating function may have committed before its response was lost.
    #[error("route-set publication outcome is unknown")]
    OutcomeUnknown,
}

/// Exact control-operation and tenant authority used for admission.
pub struct AdmissionRequest<'a> {
    /// Durable control operation identifier.
    pub control_operation_id: Uuid,
    /// Positive control-operation attempt.
    pub control_operation_attempt: i32,
    /// Control-operation lease owner.
    pub control_operation_owner: &'a str,
    /// Target workshop.
    pub workshop_id: Uuid,
    /// Closed route-set publication kind; admission currently accepts projection only.
    pub publication_kind: &'a str,
    /// Bounded idempotency key.
    pub idempotency_key: &'a str,
    /// Bare lower-case SHA-256 request digest.
    pub request_digest: &'a str,
    /// Desired projection generation.
    pub projection_generation: i64,
    /// Prefixed canonical projection digest.
    pub projection_digest: &'a str,
    /// Driver instance owner.
    pub instance_owner: Uuid,
    /// Unforgeable execution token.
    pub execution_token: Uuid,
    /// Global fleet lease token.
    pub global_lease_token: Uuid,
    /// Target route lease token.
    pub route_lease_token: Uuid,
    /// Bounded lease duration.
    pub ttl_seconds: i32,
}

impl AdmissionRequest<'_> {
    fn validate(&self) -> Result<(), RouteSetPublicationError> {
        if self.control_operation_id.is_nil()
            || self.control_operation_attempt <= 0
            || self.control_operation_owner.trim().is_empty()
            || self.workshop_id.is_nil()
            || self.publication_kind != "projection"
            || self.idempotency_key.is_empty()
            || self.idempotency_key.len() > 180
            || !bare_sha256(self.request_digest)
            || self.projection_generation <= 0
            || !prefixed_sha256(self.projection_digest)
            || self.instance_owner.is_nil()
            || self.execution_token.is_nil()
            || self.global_lease_token.is_nil()
            || self.route_lease_token.is_nil()
            || !(MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&self.ttl_seconds)
        {
            return Err(RouteSetPublicationError::InvalidRequest);
        }
        Ok(())
    }
}

/// Exact fenced authority required by every post-admission transition.
pub struct PublicationLease<'a> {
    /// Durable publication identifier.
    pub publication_id: Uuid,
    /// Durable driver-operation identifier.
    pub driver_operation_id: Uuid,
    /// Closed publication kind.
    pub publication_kind: &'a str,
    /// Target workshop.
    pub target_workshop_id: Uuid,
    /// Target projection generation.
    pub target_projection_generation: i64,
    /// Target canonical projection digest.
    pub target_projection_digest: &'a str,
    /// Driver instance holding authority.
    pub instance_owner: Uuid,
    /// Unforgeable execution token.
    pub execution_token: Uuid,
    /// Global fleet lease token.
    pub global_lease_token: Uuid,
    /// Target route lease token.
    pub route_lease_token: Uuid,
    /// Positive global fence.
    pub global_fence_token: i64,
    /// Positive target route fence.
    pub target_route_fence_token: i64,
    /// Exact immutable generation selector.
    pub selector: &'a str,
    /// Frozen snapshot size.
    pub snapshot_count: i32,
    /// Bounded lease duration.
    pub ttl_seconds: i32,
}

impl PublicationLease<'_> {
    fn validate(&self) -> Result<(), RouteSetPublicationError> {
        if self.publication_id.is_nil()
            || self.driver_operation_id.is_nil()
            || !matches!(
                self.publication_kind,
                "projection" | "recovery_maintenance" | "recovery_restore"
            )
            || self.target_workshop_id.is_nil()
            || self.target_projection_generation <= 0
            || !prefixed_sha256(self.target_projection_digest)
            || self.instance_owner.is_nil()
            || self.execution_token.is_nil()
            || self.global_lease_token.is_nil()
            || self.route_lease_token.is_nil()
            || self.global_fence_token <= 0
            || self.target_route_fence_token <= 0
            || self.selector != expected_selector(self.publication_id, self.publication_kind)
            || !(1..=MAX_ROUTES).contains(&self.snapshot_count)
            || !(MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&self.ttl_seconds)
        {
            return Err(RouteSetPublicationError::InvalidRequest);
        }
        Ok(())
    }
}

/// Immutable evidence for one staged snapshot entry.
pub struct EntryEvidence<'a> {
    /// Workshop owning the entry.
    pub workshop_id: Uuid,
    /// Frozen projection generation.
    pub projection_generation: i64,
    /// Canonical projection digest.
    pub projection_digest: &'a str,
    /// Closed present or absent disposition.
    pub disposition: &'a str,
    /// Previously applied rendered digest, when any.
    pub applied_rendered_digest: Option<&'a str>,
    /// Digest of the candidate rendered bytes.
    pub rendered_digest: &'a str,
}

/// Authenticated filesystem evidence for the selector preceding publication.
pub struct PriorEvidence<'a> {
    /// Prior generation selector.
    pub selector: &'a str,
    /// Positive prior directory device.
    pub directory_device: i64,
    /// Positive prior directory inode.
    pub directory_inode: i64,
    /// Loaded prior identity, absent only for `boot-live`.
    pub loaded_identity: Option<&'a Value>,
}

/// Immutable filesystem evidence produced while sealing a generation.
pub struct SealEvidence<'a> {
    /// Candidate selector; must equal the lease selector.
    pub selector: &'a str,
    /// Positive candidate directory device.
    pub directory_device: i64,
    /// Positive candidate directory inode.
    pub directory_inode: i64,
    /// Exact frozen snapshot count.
    pub record_count: i32,
    /// Number of present routes.
    pub present_count: i32,
    /// Canonical route-set digest.
    pub route_set_digest: &'a str,
}

/// Authenticated selected-generation observation.
pub struct SelectedGeneration<'a> {
    /// Observed selector; must equal the lease selector.
    pub selector: &'a str,
    /// Positive selected directory device.
    pub directory_device: i64,
    /// Positive selected directory inode.
    pub directory_inode: i64,
    /// Loaded selected-generation identity.
    pub loaded_identity: &'a Value,
}

/// Frozen generation and target evidence required to validate completion.
pub struct CompletionEvidence<'a> {
    /// Sealed route-set digest.
    pub route_set_digest: &'a str,
    /// Exact sealed route count.
    pub route_count: i32,
    /// Exact sealed present-route count.
    pub present_count: i32,
    /// Sealed directory device.
    pub directory_device: u64,
    /// Sealed directory inode.
    pub directory_inode: u64,
    /// Target entry evidence.
    pub target: EntryEvidence<'a>,
}

impl CompletionEvidence<'_> {
    fn validate(&self, lease: &PublicationLease<'_>) -> Result<(), RouteSetPublicationError> {
        validate_entry_evidence(&self.target)?;
        if self.target.workshop_id != lease.target_workshop_id
            || self.target.projection_generation != lease.target_projection_generation
            || self.target.projection_digest != lease.target_projection_digest
            || !prefixed_sha256(self.route_set_digest)
            || self.route_count != lease.snapshot_count
            || !(0..=self.route_count).contains(&self.present_count)
            || self.directory_device == 0
            || i64::try_from(self.directory_device).is_err()
            || self.directory_inode == 0
            || i64::try_from(self.directory_inode).is_err()
        {
            return Err(RouteSetPublicationError::InvalidRequest);
        }
        Ok(())
    }
}

/// Identity used to read a prior publication result.
pub struct ResultRequest<'a> {
    /// Control operation that requested publication.
    pub control_operation_id: Uuid,
    /// Target workshop.
    pub workshop_id: Uuid,
    /// Original idempotency key.
    pub idempotency_key: &'a str,
    /// Original bare request digest.
    pub request_digest: &'a str,
    /// Expected target projection generation.
    pub expected_generation: i64,
    /// Expected target projection digest.
    pub expected_projection_digest: &'a str,
    /// Expected closed target disposition.
    pub expected_disposition: &'a str,
}

impl ResultRequest<'_> {
    fn validate(&self) -> Result<(), RouteSetPublicationError> {
        if self.control_operation_id.is_nil()
            || self.workshop_id.is_nil()
            || self.idempotency_key.is_empty()
            || self.idempotency_key.len() > 180
            || !bare_sha256(self.request_digest)
            || self.expected_generation <= 0
            || !prefixed_sha256(self.expected_projection_digest)
            || !matches!(self.expected_disposition, "present" | "absent")
        {
            return Err(RouteSetPublicationError::InvalidRequest);
        }
        Ok(())
    }
}

/// Admits a projection publication and freezes its fleet snapshot.
pub async fn admit(
    store: &Store,
    request: &AdmissionRequest<'_>,
) -> Result<AdmissionRow, RouteSetPublicationError> {
    request.validate()?;
    let row: AdmissionRow = sqlx::query_as(
        "select outcome,publication_id,driver_operation_id,global_fence_token,
                target_route_fence_token,selector,snapshot_count
           from control.admit_route_set_publication(
             $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
    )
    .bind(request.control_operation_id)
    .bind(request.control_operation_attempt)
    .bind(request.control_operation_owner)
    .bind(request.workshop_id)
    .bind(request.publication_kind)
    .bind(request.idempotency_key)
    .bind(request.request_digest)
    .bind(request.projection_generation)
    .bind(request.projection_digest)
    .bind(request.instance_owner)
    .bind(request.execution_token)
    .bind(request.global_lease_token)
    .bind(request.route_lease_token)
    .bind(request.ttl_seconds)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    validate_admission(row)
}

/// Reads a real completed receipt for an unchanged projection under the caller's
/// current operation authority. It creates no publication or driver operation.
pub async fn read_current_receipt(
    store: &Store,
    request: &AdmissionRequest<'_>,
    disposition: &str,
) -> Result<Option<Value>, RouteSetPublicationError> {
    request.validate()?;
    if !matches!(disposition, "present" | "absent") {
        return Err(RouteSetPublicationError::InvalidRequest);
    }
    let row: PublicationResultRow = sqlx::query_as(
        "select outcome,publication_id,driver_operation_id,response
         from control.read_current_route_projection_receipt($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(request.control_operation_id)
    .bind(request.control_operation_attempt)
    .bind(request.control_operation_owner)
    .bind(request.workshop_id)
    .bind(request.projection_generation)
    .bind(request.projection_digest)
    .bind(disposition)
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    let result_request = ResultRequest {
        control_operation_id: request.control_operation_id,
        workshop_id: request.workshop_id,
        idempotency_key: request.idempotency_key,
        request_digest: request.request_digest,
        expected_generation: request.projection_generation,
        expected_projection_digest: request.projection_digest,
        expected_disposition: disposition,
    };
    if row.outcome == "release_completed" {
        if row.publication_id.is_some()
            || row.driver_operation_id.is_none_or(|id| id.is_nil())
            || !row.response.as_ref().is_some_and(|value| {
                valid_release_receipt(value, row.driver_operation_id.unwrap(), &result_request)
            })
        {
            return Err(RouteSetPublicationError::InvalidOutcome);
        }
        return Ok(row.response);
    }
    if row.outcome == "completed" && row.driver_operation_id.is_none() {
        if row.publication_id.is_none_or(|id| id.is_nil())
            || !row.response.as_ref().is_some_and(|value| {
                valid_startup_receipt(value, row.publication_id.unwrap(), &result_request)
            })
        {
            return Err(RouteSetPublicationError::InvalidOutcome);
        }
        return Ok(row.response);
    }
    Ok(validate_result(row, &result_request)?.response)
}

fn valid_release_receipt(value: &Value, driver: Uuid, request: &ResultRequest<'_>) -> bool {
    let route = &value["route_evidence"];
    let release = &value["release_route_evidence"];
    let fleet = release["fleet_run_id"]
        .as_str()
        .and_then(|value| Uuid::parse_str(value).ok());
    exact_keys(
        value,
        &[
            "outcome",
            "workshop_id",
            "route_evidence",
            "release_route_evidence",
        ],
    ) && exact_keys(
        route,
        &[
            "driver_operation_id",
            "workshop_id",
            "route_generation",
            "projection_digest",
            "disposition",
            "rendered_digest",
            "route_fence_token",
        ],
    ) && exact_keys(
        release,
        &[
            "protocol_version",
            "driver_operation_id",
            "fleet_run_id",
            "overlay_kind",
            "selector",
            "route_set_digest",
            "global_fence_token",
            "target_slot",
        ],
    ) && value["outcome"] == "replayed"
        && value["workshop_id"] == request.workshop_id.to_string()
        && route["workshop_id"] == request.workshop_id.to_string()
        && route["driver_operation_id"] == driver.to_string()
        && route["route_generation"].as_i64() == Some(request.expected_generation)
        && route["projection_digest"] == request.expected_projection_digest
        && request.expected_disposition == "present"
        && route["disposition"] == "present"
        && route["rendered_digest"]
            .as_str()
            .is_some_and(prefixed_sha256)
        && route["route_fence_token"]
            .as_i64()
            .is_some_and(|value| value > 0)
        && release["protocol_version"] == 1
        && release["driver_operation_id"] == driver.to_string()
        && release["overlay_kind"] == "candidate"
        && fleet.is_some_and(|id| {
            !id.is_nil()
                && release["selector"] == format!("generations/release-{}-candidate", id.simple())
        })
        && release["route_set_digest"]
            .as_str()
            .is_some_and(prefixed_sha256)
        && release["global_fence_token"]
            .as_i64()
            .is_some_and(|value| value > 0)
        && matches!(release["target_slot"].as_str(), Some("blue" | "green"))
}

fn valid_startup_receipt(value: &Value, publication: Uuid, request: &ResultRequest<'_>) -> bool {
    let route = &value["route_evidence"];
    let set = &value["route_set_evidence"];
    let positive = |value: &Value| value.as_i64().is_some_and(|number| number > 0);
    let uuid = |value: &Value| {
        value
            .as_str()
            .and_then(|text| Uuid::parse_str(text).ok())
            .is_some_and(|id| !id.is_nil())
    };
    exact_keys(
        value,
        &[
            "outcome",
            "workshop_id",
            "route_evidence",
            "route_set_evidence",
        ],
    ) && exact_keys(
        route,
        &[
            "effect_run_id",
            "workshop_id",
            "route_generation",
            "projection_digest",
            "disposition",
            "rendered_digest",
            "route_fence_token",
        ],
    ) && exact_keys(
        set,
        &[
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
        ],
    ) && value["outcome"] == "replayed"
        && value["workshop_id"] == request.workshop_id.to_string()
        && route["workshop_id"] == request.workshop_id.to_string()
        && uuid(&route["effect_run_id"])
        && route["route_generation"].as_i64() == Some(request.expected_generation)
        && route["projection_digest"] == request.expected_projection_digest
        && route["disposition"] == request.expected_disposition
        && route["rendered_digest"]
            .as_str()
            .is_some_and(prefixed_sha256)
        && (request.expected_disposition != "absent"
            || route["rendered_digest"] == EMPTY_RENDERED_DIGEST)
        && positive(&route["route_fence_token"])
        && set["protocol_version"] == 1
        && set["publication_kind"] == "startup"
        && set["publication_id"] == publication.to_string()
        && set["selector"] == format!("generations/route-{}-startup", publication.simple())
        && set["route_set_digest"]
            .as_str()
            .is_some_and(prefixed_sha256)
        && set["snapshot_count"]
            .as_i64()
            .is_some_and(|count| (1..=i64::from(MAX_ROUTES)).contains(&count))
        && set["present_count"]
            .as_i64()
            .zip(set["snapshot_count"].as_i64())
            .is_some_and(|(present, total)| (0..=total).contains(&present))
        && positive(&set["global_fence_token"])
        && positive(&set["directory_device"])
        && positive(&set["directory_inode"])
}

/// Renews an exact fenced publication lease.
pub async fn renew(
    store: &Store,
    lease: &PublicationLease<'_>,
) -> Result<bool, RouteSetPublicationError> {
    lease.validate()?;
    sqlx::query_scalar("select control.renew_route_set_publication($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(lease.publication_id)
        .bind(lease.instance_owner)
        .bind(lease.execution_token)
        .bind(lease.global_lease_token)
        .bind(lease.route_lease_token)
        .bind(lease.global_fence_token)
        .bind(lease.target_route_fence_token)
        .bind(lease.ttl_seconds)
        .fetch_one(store.pool())
        .await
        .map_err(mutation_error)
}

/// Reads a bounded ordered page from the immutable fleet snapshot.
pub async fn read_snapshot(
    store: &Store,
    lease: &PublicationLease<'_>,
    after_workshop_id: Option<Uuid>,
    limit: i32,
) -> Result<Vec<SnapshotRow>, RouteSetPublicationError> {
    lease.validate()?;
    if after_workshop_id.is_some_and(|id| id.is_nil()) || !(1..=MAX_ROUTES).contains(&limit) {
        return Err(RouteSetPublicationError::InvalidRequest);
    }
    let rows: Vec<SnapshotRow> = sqlx::query_as(
        "select workshop_id,generation,projection_digest,disposition,
                canonical_projection,applied_rendered_digest,is_target
           from control.read_route_set_publication_snapshot_batch(
             $1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(lease.publication_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(lease.target_route_fence_token)
    .bind(after_workshop_id)
    .bind(limit)
    .fetch_all(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    if rows.len() > usize::try_from(limit).unwrap_or(usize::MAX)
        || rows
            .windows(2)
            .any(|pair| pair[0].workshop_id >= pair[1].workshop_id)
        || rows
            .first()
            .is_some_and(|row| after_workshop_id.is_some_and(|prior| prior >= row.workshop_id))
        || rows.iter().any(|row| !valid_snapshot_row(row, lease))
    {
        return Err(RouteSetPublicationError::InvalidOutcome);
    }
    Ok(rows)
}

/// Records the authenticated selector state preceding publication.
pub async fn record_prior(
    store: &Store,
    lease: &PublicationLease<'_>,
    evidence: &PriorEvidence<'_>,
) -> Result<String, RouteSetPublicationError> {
    lease.validate()?;
    if !safe_selector(evidence.selector)
        || evidence.directory_device <= 0
        || evidence.directory_inode <= 0
        || (evidence.selector == "generations/boot-live") != evidence.loaded_identity.is_none()
        || evidence.loaded_identity.is_some_and(|value| {
            !value.is_object()
                || serde_json::to_vec(value).map_or(true, |bytes| bytes.len() > MAX_IDENTITY_BYTES)
        })
    {
        return Err(RouteSetPublicationError::InvalidRequest);
    }
    let outcome: String = sqlx::query_scalar(
        "select control.record_route_set_publication_prior(
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(lease.publication_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(lease.target_route_fence_token)
    .bind(evidence.selector)
    .bind(evidence.directory_device)
    .bind(evidence.directory_inode)
    .bind(evidence.loaded_identity)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    validate_prior_outcome(outcome)
}

/// Records one validated snapshot entry and its rendered evidence.
pub async fn record_entry(
    store: &Store,
    lease: &PublicationLease<'_>,
    evidence: &EntryEvidence<'_>,
) -> Result<String, RouteSetPublicationError> {
    lease.validate()?;
    validate_entry_evidence(evidence)?;
    let outcome: String = sqlx::query_scalar(
        "select control.record_route_set_publication_entry(
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(lease.publication_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(lease.target_route_fence_token)
    .bind(evidence.workshop_id)
    .bind(evidence.projection_generation)
    .bind(evidence.projection_digest)
    .bind(evidence.disposition)
    .bind(evidence.applied_rendered_digest)
    .bind(evidence.rendered_digest)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    validate_entry_outcome(outcome)
}

fn validate_entry_evidence(evidence: &EntryEvidence<'_>) -> Result<(), RouteSetPublicationError> {
    if evidence.workshop_id.is_nil()
        || evidence.projection_generation <= 0
        || !prefixed_sha256(evidence.projection_digest)
        || evidence
            .applied_rendered_digest
            .is_some_and(|digest| !prefixed_sha256(digest))
        || !prefixed_sha256(evidence.rendered_digest)
        || !matches!(evidence.disposition, "present" | "absent")
        || (evidence.disposition == "absent" && evidence.rendered_digest != EMPTY_RENDERED_DIGEST)
    {
        return Err(RouteSetPublicationError::InvalidRequest);
    }
    Ok(())
}

/// Seals the complete immutable generation before selector publication.
pub async fn seal(
    store: &Store,
    lease: &PublicationLease<'_>,
    evidence: &SealEvidence<'_>,
) -> Result<String, RouteSetPublicationError> {
    lease.validate()?;
    if evidence.selector != lease.selector
        || evidence.directory_device <= 0
        || evidence.directory_inode <= 0
        || evidence.record_count != lease.snapshot_count
        || !(0..=evidence.record_count).contains(&evidence.present_count)
        || !prefixed_sha256(evidence.route_set_digest)
    {
        return Err(RouteSetPublicationError::InvalidRequest);
    }
    let outcome: String = sqlx::query_scalar(
        "select control.seal_route_set_publication(
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(lease.publication_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(lease.target_route_fence_token)
    .bind(evidence.selector)
    .bind(evidence.directory_device)
    .bind(evidence.directory_inode)
    .bind(evidence.record_count)
    .bind(evidence.present_count)
    .bind(evidence.route_set_digest)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    validate_seal_outcome(outcome)
}

/// Records the durable publication-start linearization point.
pub async fn start(
    store: &Store,
    lease: &PublicationLease<'_>,
) -> Result<String, RouteSetPublicationError> {
    lease.validate()?;
    let outcome: String =
        sqlx::query_scalar("select control.start_route_set_publication($1,$2,$3,$4,$5,$6,$7)")
            .bind(lease.publication_id)
            .bind(lease.instance_owner)
            .bind(lease.execution_token)
            .bind(lease.global_lease_token)
            .bind(lease.route_lease_token)
            .bind(lease.global_fence_token)
            .bind(lease.target_route_fence_token)
            .fetch_one(store.pool())
            .await
            .map_err(mutation_error)?;
    validate_start_outcome(outcome)
}

/// Records the observed selected generation identity after publication.
pub async fn observe(
    store: &Store,
    lease: &PublicationLease<'_>,
    observed: &SelectedGeneration<'_>,
) -> Result<String, RouteSetPublicationError> {
    lease.validate()?;
    if observed.selector != lease.selector
        || observed.directory_device <= 0
        || observed.directory_inode <= 0
        || !identity_matches_lease(observed.loaded_identity, lease)
        || serde_json::to_vec(observed.loaded_identity)
            .map_or(true, |bytes| bytes.len() > MAX_IDENTITY_BYTES)
    {
        return Err(RouteSetPublicationError::InvalidRequest);
    }
    let outcome: String = sqlx::query_scalar(
        "select control.observe_route_set_publication(
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(lease.publication_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(lease.target_route_fence_token)
    .bind(observed.selector)
    .bind(observed.directory_device)
    .bind(observed.directory_inode)
    .bind(observed.loaded_identity)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    validate_observe_outcome(outcome)
}

/// Finishes a fully observed route-set publication.
pub async fn finish(
    store: &Store,
    lease: &PublicationLease<'_>,
    evidence: &CompletionEvidence<'_>,
) -> Result<FinishRow, RouteSetPublicationError> {
    lease.validate()?;
    evidence.validate(lease)?;
    let row: FinishRow = sqlx::query_as(
        "select outcome,response from control.finish_route_set_publication(
           $1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(lease.publication_id)
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(lease.target_route_fence_token)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    validate_finish(row, lease, evidence)
}

/// Reads an earlier publication result without acquiring authority.
pub async fn read_result(
    store: &Store,
    request: &ResultRequest<'_>,
) -> Result<PublicationResultRow, RouteSetPublicationError> {
    request.validate()?;
    let row: PublicationResultRow = sqlx::query_as(
        "select outcome,publication_id,driver_operation_id,response
           from control.read_route_set_publication_result($1,$2,$3,$4)",
    )
    .bind(request.control_operation_id)
    .bind(request.workshop_id)
    .bind(request.idempotency_key)
    .bind(request.request_digest)
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    validate_result(row, request)
}

/// Quarantines a publication after an ambiguous external or durable effect.
pub async fn quarantine(
    store: &Store,
    lease: &PublicationLease<'_>,
) -> Result<bool, RouteSetPublicationError> {
    lease.validate()?;
    sqlx::query_scalar("select control.quarantine_route_set_publication($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(lease.publication_id)
        .bind(lease.instance_owner)
        .bind(lease.execution_token)
        .bind(lease.global_lease_token)
        .bind(lease.route_lease_token)
        .bind(lease.global_fence_token)
        .bind(lease.target_route_fence_token)
        .bind("route_set_publication_outcome_unknown")
        .fetch_one(store.pool())
        .await
        .map_err(mutation_error)
}

fn validate_admission(row: AdmissionRow) -> Result<AdmissionRow, RouteSetPublicationError> {
    let acquired = matches!(row.outcome.as_str(), "acquired" | "replay");
    let acquired_shape = row.publication_id.is_some_and(|id| !id.is_nil())
        && row.driver_operation_id.is_some_and(|id| !id.is_nil())
        && row.global_fence_token.is_some_and(|token| token > 0)
        && row.target_route_fence_token.is_some_and(|token| token > 0)
        && row.selector.as_deref().is_some_and(|selector| {
            row.publication_id
                .is_some_and(|id| selector == expected_selector(id, "projection"))
        })
        && row
            .snapshot_count
            .is_some_and(|count| (1..=MAX_ROUTES).contains(&count));
    let refusal_shape = row.publication_id.is_none_or(|id| !id.is_nil())
        && row.driver_operation_id.is_none_or(|id| !id.is_nil())
        && row.global_fence_token.is_none_or(|token| token > 0)
        && row.target_route_fence_token.is_none_or(|token| token > 0)
        && row
            .snapshot_count
            .is_none_or(|count| (0..=MAX_ROUTES).contains(&count))
        && match (row.publication_id, row.selector.as_deref()) {
            (Some(id), Some(selector)) => selector == expected_selector(id, "projection"),
            (_, None) => true,
            _ => false,
        };
    if !matches!(
        row.outcome.as_str(),
        "acquired"
            | "replay"
            | "invalid"
            | "upstream_lease_lost"
            | "protocol_inactive"
            | "legacy_receipt"
            | "conflict"
            | "authority_lost"
            | "fleet_quarantined"
            | "fleet_busy"
            | "fleet_not_ready"
    ) || (acquired && !acquired_shape)
        || (!acquired && !refusal_shape)
    {
        return Err(RouteSetPublicationError::InvalidOutcome);
    }
    Ok(row)
}

fn validate_finish(
    row: FinishRow,
    lease: &PublicationLease<'_>,
    evidence: &CompletionEvidence<'_>,
) -> Result<FinishRow, RouteSetPublicationError> {
    let valid = match row.outcome.as_str() {
        "completed" | "replay" => row
            .response
            .as_ref()
            .is_some_and(|response| valid_response(response, lease, Some(evidence))),
        "authority_lost" | "conflict" | "wrong_phase" | "invalid" => row.response.is_none(),
        _ => false,
    };
    if valid {
        Ok(row)
    } else {
        Err(RouteSetPublicationError::InvalidOutcome)
    }
}

fn validate_result(
    row: PublicationResultRow,
    request: &ResultRequest<'_>,
) -> Result<PublicationResultRow, RouteSetPublicationError> {
    let has_ids = row.publication_id.is_some_and(|id| !id.is_nil())
        && row.driver_operation_id.is_some_and(|id| !id.is_nil());
    let no_ids = row.publication_id.is_none() && row.driver_operation_id.is_none();
    let valid = match row.outcome.as_str() {
        "absent" | "conflict" => no_ids && row.response.is_none(),
        "pending" => has_ids && row.response.is_none(),
        "completed" => {
            has_ids
                && row.response.as_ref().is_some_and(|response| {
                    valid_result_response(
                        response,
                        row.publication_id.unwrap_or_default(),
                        row.driver_operation_id.unwrap_or_default(),
                        request,
                    )
                })
        }
        "not_applied" => {
            has_ids
                && row.response.as_ref().is_some_and(|response| {
                    exact_keys(
                        response,
                        &[
                            "outcome",
                            "publication_id",
                            "driver_operation_id",
                            "resolution_kind",
                            "safe_error",
                        ],
                    ) && response.get("outcome").and_then(Value::as_str) == Some("not_applied")
                        && response.get("publication_id").and_then(Value::as_str)
                            == row.publication_id.map(|id| id.to_string()).as_deref()
                        && response.get("driver_operation_id").and_then(Value::as_str)
                            == row.driver_operation_id.map(|id| id.to_string()).as_deref()
                        && response
                            .get("resolution_kind")
                            .and_then(Value::as_str)
                            .is_some_and(|value| matches!(value, "prior" | "unstarted"))
                        && response.get("safe_error").and_then(Value::as_str)
                            == Some("route_set_publication_not_applied")
                })
        }
        _ => false,
    };
    if valid {
        Ok(row)
    } else {
        Err(RouteSetPublicationError::InvalidOutcome)
    }
}

fn valid_result_response(
    response: &Value,
    publication_id: Uuid,
    driver_operation_id: Uuid,
    request: &ResultRequest<'_>,
) -> bool {
    let Some(route) = response.get("route_evidence") else {
        return false;
    };
    let Some(set) = response.get("route_set_evidence") else {
        return false;
    };
    let Some(publication_kind) = set.get("publication_kind").and_then(Value::as_str) else {
        return false;
    };
    if publication_kind != "projection" {
        return false;
    }
    let Some(selector) = set.get("selector").and_then(Value::as_str) else {
        return false;
    };
    let Some(route_set_digest) = set.get("route_set_digest").and_then(Value::as_str) else {
        return false;
    };
    let Some(rendered_digest) = route.get("rendered_digest").and_then(Value::as_str) else {
        return false;
    };
    let Some(route_fence_token) = route.get("route_fence_token").and_then(Value::as_i64) else {
        return false;
    };
    let Some(snapshot_count) = set
        .get("snapshot_count")
        .and_then(Value::as_i64)
        .and_then(|value| i32::try_from(value).ok())
    else {
        return false;
    };
    let Some(present_count) = set
        .get("present_count")
        .and_then(Value::as_i64)
        .and_then(|value| i32::try_from(value).ok())
    else {
        return false;
    };
    let Some(global_fence_token) = set.get("global_fence_token").and_then(Value::as_i64) else {
        return false;
    };
    let Some(directory_device) = set.get("directory_device").and_then(Value::as_u64) else {
        return false;
    };
    let Some(directory_inode) = set.get("directory_inode").and_then(Value::as_u64) else {
        return false;
    };
    let lease = PublicationLease {
        publication_id,
        driver_operation_id,
        publication_kind,
        target_workshop_id: request.workshop_id,
        target_projection_generation: request.expected_generation,
        target_projection_digest: request.expected_projection_digest,
        instance_owner: Uuid::from_u128(u128::MAX),
        execution_token: Uuid::from_u128(u128::MAX),
        global_lease_token: Uuid::from_u128(u128::MAX),
        route_lease_token: Uuid::from_u128(u128::MAX),
        global_fence_token,
        target_route_fence_token: route_fence_token,
        selector,
        snapshot_count,
        ttl_seconds: MIN_LEASE_SECONDS,
    };
    let completion = CompletionEvidence {
        route_set_digest,
        route_count: snapshot_count,
        present_count,
        directory_device,
        directory_inode,
        target: EntryEvidence {
            workshop_id: request.workshop_id,
            projection_generation: request.expected_generation,
            projection_digest: request.expected_projection_digest,
            disposition: request.expected_disposition,
            applied_rendered_digest: None,
            rendered_digest,
        },
    };
    lease.validate().is_ok()
        && completion.validate(&lease).is_ok()
        && valid_response(response, &lease, Some(&completion))
}

fn valid_response(
    value: &Value,
    lease: &PublicationLease<'_>,
    completion: Option<&CompletionEvidence<'_>>,
) -> bool {
    let Some(object) = value.as_object().filter(|object| object.len() == 4) else {
        return false;
    };
    let route = value.get("route_evidence");
    let set = value.get("route_set_evidence");
    if !exact_keys(
        value,
        &[
            "outcome",
            "workshop_id",
            "route_evidence",
            "route_set_evidence",
        ],
    ) || !route.is_some_and(|v| {
        exact_keys(
            v,
            &[
                "driver_operation_id",
                "workshop_id",
                "route_generation",
                "projection_digest",
                "disposition",
                "rendered_digest",
                "route_fence_token",
            ],
        )
    }) || !set.is_some_and(|v| {
        exact_keys(
            v,
            &[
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
            ],
        )
    }) {
        return false;
    }
    let disposition = route
        .and_then(|value| value.get("disposition"))
        .and_then(Value::as_str);
    let rendered_digest = route
        .and_then(|value| value.get("rendered_digest"))
        .and_then(Value::as_str);
    object.get("outcome").and_then(Value::as_str) == Some("applied")
        && object.get("workshop_id").and_then(Value::as_str)
            == Some(lease.target_workshop_id.to_string().as_str())
        && route
            .and_then(|v| v.get("driver_operation_id"))
            .and_then(Value::as_str)
            == Some(lease.driver_operation_id.to_string().as_str())
        && route
            .and_then(|v| v.get("workshop_id"))
            .and_then(Value::as_str)
            == Some(lease.target_workshop_id.to_string().as_str())
        && route
            .and_then(|v| v.get("route_generation"))
            .and_then(Value::as_i64)
            == Some(lease.target_projection_generation)
        && route
            .and_then(|v| v.get("projection_digest"))
            .and_then(Value::as_str)
            == Some(lease.target_projection_digest)
        && route
            .and_then(|v| v.get("rendered_digest"))
            .and_then(Value::as_str)
            .is_some_and(prefixed_sha256)
        && !(disposition == Some("absent") && rendered_digest != Some(EMPTY_RENDERED_DIGEST))
        && route
            .and_then(|v| v.get("route_fence_token"))
            .and_then(Value::as_i64)
            == Some(lease.target_route_fence_token)
        && set
            .and_then(|v| v.get("protocol_version"))
            .and_then(Value::as_u64)
            == Some(1)
        && set
            .and_then(|v| v.get("publication_id"))
            .and_then(Value::as_str)
            == Some(lease.publication_id.to_string().as_str())
        && set
            .and_then(|v| v.get("publication_kind"))
            .and_then(Value::as_str)
            == Some(lease.publication_kind)
        && set.and_then(|v| v.get("selector")).and_then(Value::as_str) == Some(lease.selector)
        && set
            .and_then(|v| v.get("route_set_digest"))
            .and_then(Value::as_str)
            .is_some_and(prefixed_sha256)
        && set
            .and_then(|v| v.get("snapshot_count"))
            .and_then(Value::as_i64)
            == Some(i64::from(lease.snapshot_count))
        && set
            .and_then(|v| v.get("present_count"))
            .and_then(Value::as_i64)
            .is_some_and(|count| (0..=i64::from(lease.snapshot_count)).contains(&count))
        && set
            .and_then(|v| v.get("global_fence_token"))
            .and_then(Value::as_i64)
            == Some(lease.global_fence_token)
        && set
            .and_then(|v| v.get("directory_device"))
            .and_then(Value::as_u64)
            .is_some_and(|v| v > 0)
        && set
            .and_then(|v| v.get("directory_inode"))
            .and_then(Value::as_u64)
            .is_some_and(|v| v > 0)
        && completion.is_none_or(|expected| {
            disposition == Some(expected.target.disposition)
                && rendered_digest == Some(expected.target.rendered_digest)
                && set
                    .and_then(|v| v.get("route_set_digest"))
                    .and_then(Value::as_str)
                    == Some(expected.route_set_digest)
                && set
                    .and_then(|v| v.get("snapshot_count"))
                    .and_then(Value::as_i64)
                    == Some(i64::from(expected.route_count))
                && set
                    .and_then(|v| v.get("present_count"))
                    .and_then(Value::as_i64)
                    == Some(i64::from(expected.present_count))
                && set
                    .and_then(|v| v.get("directory_device"))
                    .and_then(Value::as_u64)
                    == Some(expected.directory_device)
                && set
                    .and_then(|v| v.get("directory_inode"))
                    .and_then(Value::as_u64)
                    == Some(expected.directory_inode)
        })
}

fn exact_keys(value: &Value, keys: &[&str]) -> bool {
    value.as_object().is_some_and(|object| {
        object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
    })
}

fn valid_snapshot_row(row: &SnapshotRow, lease: &PublicationLease<'_>) -> bool {
    !row.workshop_id.is_nil()
        && row.generation > 0
        && prefixed_sha256(&row.projection_digest)
        && matches!(row.disposition.as_str(), "present" | "absent")
        && valid_projection(
            &row.canonical_projection,
            &row.projection_digest,
            &row.disposition,
        )
        && row.applied_rendered_digest.as_deref().map_or(
            row.is_target && row.generation == 1 && row.disposition == "present",
            prefixed_sha256,
        )
        && row.is_target == (row.workshop_id == lease.target_workshop_id)
        && (!row.is_target
            || row.generation == lease.target_projection_generation
                && row.projection_digest == lease.target_projection_digest)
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
    {
        return false;
    }
    if serde_json::to_vec(value).map_or(true, |bytes| bytes.len() > MAX_PROJECTION_BYTES) {
        return false;
    }
    let Some(canonical) = serde_jcs::to_vec(value)
        .ok()
        .filter(|bytes| bytes.len() <= MAX_PROJECTION_BYTES)
    else {
        return false;
    };
    if format!("sha256:{:x}", Sha256::digest(canonical)) != expected_digest {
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
    let database_id = object
        .get("database_id")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok());
    database_id.is_some_and(|id| {
        !id.is_nil()
            && object.get("database_ref").and_then(Value::as_str)
                == Some(control_domain::opaque_database_ref(id).as_str())
    }) && object
        .get("public_hostname")
        .and_then(Value::as_str)
        .is_some_and(valid_hostname)
        && object
            .get("paperless_mode")
            .and_then(Value::as_str)
            .is_some_and(|mode| matches!(mode, "absent" | "read_only" | "read_write"))
        && match object.get("paperless_mode").and_then(Value::as_str) {
            Some("absent") => object.get("paperless_hostname").is_some_and(Value::is_null),
            Some("read_only" | "read_write") => object
                .get("paperless_hostname")
                .and_then(Value::as_str)
                .is_some_and(valid_hostname),
            _ => false,
        }
        && object
            .get("custom_hostnames")
            .and_then(Value::as_array)
            .is_some_and(|values| {
                values.len() <= 64
                    && values.iter().all(|entry| {
                        entry.as_object().is_some_and(|object| object.len() == 2)
                            && entry
                                .get("hostname")
                                .and_then(Value::as_str)
                                .is_some_and(valid_hostname)
                            && entry.get("canonical").and_then(Value::as_bool).is_some()
                    })
            })
}

fn valid_hostname(value: &str) -> bool {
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

fn identity_matches_lease(value: &Value, lease: &PublicationLease<'_>) -> bool {
    value.as_object().is_some_and(|object| !object.is_empty())
        && value.get("protocol_version").and_then(Value::as_u64) == Some(1)
        && value.get("publication_id").and_then(Value::as_str)
            == Some(lease.publication_id.to_string().as_str())
        && value.get("publication_kind").and_then(Value::as_str) == Some(lease.publication_kind)
        && value.get("global_fence_token").and_then(Value::as_i64) == Some(lease.global_fence_token)
        && value.get("target_workshop_id").and_then(Value::as_str)
            == Some(lease.target_workshop_id.to_string().as_str())
        && value
            .get("target_route_fence_token")
            .and_then(Value::as_i64)
            == Some(lease.target_route_fence_token)
}

fn validate_prior_outcome(value: String) -> Result<String, RouteSetPublicationError> {
    closed(
        value,
        &[
            "recorded",
            "replay",
            "authority_lost",
            "conflict",
            "wrong_phase",
            "invalid",
        ],
    )
}
fn validate_entry_outcome(value: String) -> Result<String, RouteSetPublicationError> {
    closed(
        value,
        &[
            "recorded",
            "replay",
            "authority_lost",
            "invalid",
            "conflict",
            "wrong_phase",
            "prior_absent",
            "out_of_order",
            "snapshot_drift",
            "render_invariant_mismatch",
        ],
    )
}
fn validate_seal_outcome(value: String) -> Result<String, RouteSetPublicationError> {
    closed(
        value,
        &[
            "sealed",
            "replay",
            "authority_lost",
            "wrong_phase",
            "prior_absent",
            "invalid",
            "prior_directory_reused",
            "count_mismatch",
            "present_count_mismatch",
            "digest_mismatch",
        ],
    )
}
fn validate_start_outcome(value: String) -> Result<String, RouteSetPublicationError> {
    closed(
        value,
        &["started", "replay", "authority_lost", "wrong_phase"],
    )
}
fn validate_observe_outcome(value: String) -> Result<String, RouteSetPublicationError> {
    closed(
        value,
        &[
            "observed",
            "replay",
            "authority_lost",
            "observation_mismatch",
            "wrong_phase",
        ],
    )
}
fn closed(value: String, allowed: &[&str]) -> Result<String, RouteSetPublicationError> {
    if allowed.contains(&value.as_str()) {
        Ok(value)
    } else {
        Err(RouteSetPublicationError::InvalidOutcome)
    }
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
fn prefixed_sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(bare_sha256)
}
fn mutation_error(error: sqlx::Error) -> RouteSetPublicationError {
    match error {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            RouteSetPublicationError::Persistence(PersistenceError::from(error))
        }
        _ => RouteSetPublicationError::OutcomeUnknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_lease_binds_exact_generation_selector_and_fences() {
        let id = Uuid::new_v4();
        let selector = expected_selector(id, "projection");
        let digest = format!("sha256:{}", "a".repeat(64));
        let value = PublicationLease {
            publication_id: id,
            driver_operation_id: Uuid::new_v4(),
            publication_kind: "projection",
            target_workshop_id: Uuid::new_v4(),
            target_projection_generation: 1,
            target_projection_digest: &digest,
            instance_owner: Uuid::new_v4(),
            execution_token: Uuid::new_v4(),
            global_lease_token: Uuid::new_v4(),
            route_lease_token: Uuid::new_v4(),
            global_fence_token: 1,
            target_route_fence_token: 2,
            selector: &selector,
            snapshot_count: 1,
            ttl_seconds: 60,
        };
        assert_eq!(value.validate(), Ok(()));
    }

    #[test]
    fn transition_and_input_vocabularies_are_closed() {
        assert_eq!(
            validate_entry_outcome("recorded".to_owned()).unwrap(),
            "recorded"
        );
        assert_eq!(
            validate_entry_outcome("future".to_owned()),
            Err(RouteSetPublicationError::InvalidOutcome)
        );
        assert!(safe_selector("generations/boot-live"));
        assert!(!safe_selector("generations/../current"));
    }

    #[test]
    fn structured_outcomes_require_their_protocol_evidence() {
        let publication_id = Uuid::new_v4();
        let malformed_admission = AdmissionRow {
            outcome: "acquired".to_owned(),
            publication_id: Some(publication_id),
            driver_operation_id: Some(Uuid::new_v4()),
            global_fence_token: Some(1),
            target_route_fence_token: Some(2),
            selector: None,
            snapshot_count: Some(1),
        };
        assert_eq!(
            validate_admission(malformed_admission).unwrap_err(),
            RouteSetPublicationError::InvalidOutcome
        );

        let malformed_finish = FinishRow {
            outcome: "completed".to_owned(),
            response: None,
        };
        let selector = expected_selector(publication_id, "projection");
        let digest = format!("sha256:{}", "a".repeat(64));
        let lease = PublicationLease {
            publication_id,
            driver_operation_id: Uuid::new_v4(),
            publication_kind: "projection",
            target_workshop_id: Uuid::new_v4(),
            target_projection_generation: 1,
            target_projection_digest: &digest,
            instance_owner: Uuid::new_v4(),
            execution_token: Uuid::new_v4(),
            global_lease_token: Uuid::new_v4(),
            route_lease_token: Uuid::new_v4(),
            global_fence_token: 1,
            target_route_fence_token: 1,
            selector: &selector,
            snapshot_count: 1,
            ttl_seconds: 60,
        };
        let completion = CompletionEvidence {
            route_set_digest: &digest,
            route_count: 1,
            present_count: 1,
            directory_device: 1,
            directory_inode: 1,
            target: EntryEvidence {
                workshop_id: lease.target_workshop_id,
                projection_generation: 1,
                projection_digest: &digest,
                disposition: "present",
                applied_rendered_digest: None,
                rendered_digest: &digest,
            },
        };
        assert_eq!(
            validate_finish(malformed_finish, &lease, &completion).unwrap_err(),
            RouteSetPublicationError::InvalidOutcome
        );

        let malformed_result = PublicationResultRow {
            outcome: "pending".to_owned(),
            publication_id: Some(publication_id),
            driver_operation_id: None,
            response: None,
        };
        let request = ResultRequest {
            control_operation_id: Uuid::new_v4(),
            workshop_id: lease.target_workshop_id,
            idempotency_key: "operation/1",
            request_digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            expected_generation: 1,
            expected_projection_digest: &digest,
            expected_disposition: "present",
        };
        assert_eq!(
            validate_result(malformed_result, &request).unwrap_err(),
            RouteSetPublicationError::InvalidOutcome
        );

        let response = serde_json::json!({
            "outcome": "applied",
            "workshop_id": lease.target_workshop_id,
            "route_evidence": {
                "driver_operation_id": lease.driver_operation_id,
                "workshop_id": lease.target_workshop_id,
                "route_generation": 1,
                "projection_digest": digest,
                "disposition": "present",
                "rendered_digest": digest,
                "route_fence_token": 1
            },
            "route_set_evidence": {
                "protocol_version": 1,
                "publication_id": publication_id,
                "publication_kind": "projection",
                "selector": selector,
                "route_set_digest": digest,
                "snapshot_count": 1,
                "present_count": 1,
                "global_fence_token": 1,
                "directory_device": 1,
                "directory_inode": 1
            }
        });
        assert!(
            validate_result(
                PublicationResultRow {
                    outcome: "completed".to_owned(),
                    publication_id: Some(publication_id),
                    driver_operation_id: Some(lease.driver_operation_id),
                    response: Some(response.clone()),
                },
                &request,
            )
            .is_ok()
        );
        let mut recovery_kind = response.clone();
        recovery_kind["route_set_evidence"]["publication_kind"] =
            Value::String("recovery_restore".to_owned());
        recovery_kind["route_set_evidence"]["selector"] =
            Value::String(expected_selector(publication_id, "recovery_restore"));
        assert_eq!(
            validate_result(
                PublicationResultRow {
                    outcome: "completed".to_owned(),
                    publication_id: Some(publication_id),
                    driver_operation_id: Some(lease.driver_operation_id),
                    response: Some(recovery_kind),
                },
                &request,
            )
            .unwrap_err(),
            RouteSetPublicationError::InvalidOutcome
        );
        let mut malformed_nested = response;
        malformed_nested["route_evidence"]["unexpected"] = Value::Bool(true);
        assert_eq!(
            validate_result(
                PublicationResultRow {
                    outcome: "completed".to_owned(),
                    publication_id: Some(publication_id),
                    driver_operation_id: Some(lease.driver_operation_id),
                    response: Some(malformed_nested),
                },
                &request,
            )
            .unwrap_err(),
            RouteSetPublicationError::InvalidOutcome
        );
    }

    #[test]
    fn absent_entry_requires_the_canonical_empty_render_digest() {
        let valid = EntryEvidence {
            workshop_id: Uuid::new_v4(),
            projection_generation: 1,
            projection_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            disposition: "absent",
            applied_rendered_digest: None,
            rendered_digest: EMPTY_RENDERED_DIGEST,
        };
        assert_eq!(validate_entry_evidence(&valid), Ok(()));

        let invalid = EntryEvidence {
            rendered_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ..valid
        };
        assert_eq!(
            validate_entry_evidence(&invalid),
            Err(RouteSetPublicationError::InvalidRequest)
        );
    }

    #[test]
    fn lost_mutation_response_is_unknown() {
        assert_eq!(
            mutation_error(sqlx::Error::PoolClosed),
            RouteSetPublicationError::OutcomeUnknown
        );
    }
}
