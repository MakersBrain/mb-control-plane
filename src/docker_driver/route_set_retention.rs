//! Dormant coordinator for database-authorized immutable generation retention.
//!
//! This module is intentionally not called by the active driver. The spawned
//! operation owns the host guard and database claim independently of its
//! waiter so cancellation cannot abandon an in-flight filesystem deletion.
#![allow(dead_code)]

use std::path::PathBuf;
use std::time::Duration;

use control_persistence::Store;
use control_persistence::driver_route_set_retention::{
    RetentionClaimLease, RetentionClaimRequest, RetentionClaimRow,
};
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::DriverError;
use super::gateway::{RouteSetGenerationIdentity, RouteSetPublicationKind};
use super::host_guard::SharedOdooHostGuard;
use super::route_generation_fs::{observe_current_selector, validate_selector_target};
use super::route_set_generation_fs::{
    MAX_ROUTES, RouteSetGenerationIntent, RouteSetGenerationName, RouteSetRetentionDeletion,
    RouteSetRetentionMismatch, RouteSetRetentionStep, step_retained_route_set_generation_deletion,
    validate_retention_generation_authority,
};
use super::route_set_prior::observe_prior_loaded_identity;
use super::task_supervisor::{
    DriverTaskFailure, DriverTaskKind, DriverTaskMetadata, DriverTaskSupervisorHandle,
    DriverTaskWaitError, TryAdmitError,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RouteSetRetentionCandidate {
    pub publication_id: Uuid,
    pub publication_kind: RouteSetPublicationKind,
    pub selector: String,
    pub retention_not_before: OffsetDateTime,
}

#[derive(Clone)]
pub(super) struct RouteSetRetentionClaimRequest {
    pub publication_id: Uuid,
    pub instance_owner: Uuid,
    pub claim_token: Uuid,
    pub ttl_seconds: i32,
}

#[derive(Clone)]
pub(super) struct RouteSetRetentionClaim {
    pub publication_id: Uuid,
    pub instance_owner: Uuid,
    pub claim_token: Uuid,
    pub ttl_seconds: i32,
    pub claim_fence: i64,
    pub publication_kind: RouteSetPublicationKind,
    pub selector: String,
    pub directory_device: u64,
    pub directory_inode: u64,
    pub expected_intent: Value,
    pub expected_identity: Value,
    pub intent: RouteSetGenerationIntent,
    pub identity: RouteSetGenerationIdentity,
    pub route_count: usize,
    pub present_count: usize,
}

impl RouteSetRetentionClaim {
    pub(super) fn filesystem_intent(&self) -> RouteSetGenerationIntent {
        self.intent.clone()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClaimRouteSetRetentionOutcome {
    Acquired,
    Replay,
    Busy,
    Ineligible,
    NotFound,
    Invalid,
}

pub(super) struct ClaimRouteSetRetention {
    pub outcome: ClaimRouteSetRetentionOutcome,
    pub claim: Option<RouteSetRetentionClaim>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum RouteSetRetentionResolution {
    Deleted,
    AlreadyAbsent,
    ProtectedCurrent,
    IdentityMismatch,
}

impl RouteSetRetentionResolution {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Deleted => "deleted",
            Self::AlreadyAbsent => "already_absent",
            Self::ProtectedCurrent => "protected_current",
            Self::IdentityMismatch => "identity_mismatch",
        }
    }
}

#[derive(Serialize)]
pub(super) struct RouteSetRetentionEvidence<'a> {
    pub protocol_version: u8,
    pub publication_id: Uuid,
    pub claim_fence: i64,
    pub resolution: &'a str,
    pub selector: &'a str,
    pub expected_intent: &'a Value,
    pub expected_identity: &'a Value,
    pub observed_current_selector: &'a str,
    pub observed_current_identity: &'a Value,
    pub target_present: bool,
    pub observed_target_device: Option<u64>,
    pub observed_target_inode: Option<u64>,
    pub mismatch_kind: Option<&'a str>,
    pub observed_target_identity: &'a Value,
}

pub(super) async fn discover_retention_candidates(
    store: &Store,
    after: Option<Uuid>,
    limit: i32,
) -> Result<Vec<RouteSetRetentionCandidate>, DriverError> {
    let rows = control_persistence::driver_route_set_retention::discover(store, after, limit)
        .await
        .map_err(DriverError::internal)?;
    let mut previous = after;
    rows.into_iter()
        .map(|row| {
            let publication_kind = parse_kind(&row.publication_kind)?;
            if row.publication_id.is_nil()
                || previous.is_some_and(|prior| prior >= row.publication_id)
                || validate_selector_target(&row.selector).is_err()
                || row.selector
                    != RouteSetGenerationName::new(row.publication_id, publication_kind)
                        .selector_target()
            {
                return Err(invalid("retention discovery row is malformed"));
            }
            previous = Some(row.publication_id);
            Ok(RouteSetRetentionCandidate {
                publication_id: row.publication_id,
                publication_kind,
                selector: row.selector,
                retention_not_before: row.retention_not_before,
            })
        })
        .collect()
}

async fn claim_retention(
    store: &Store,
    request: &RouteSetRetentionClaimRequest,
) -> Result<ClaimRouteSetRetention, DriverError> {
    let row = control_persistence::driver_route_set_retention::claim(
        store,
        &RetentionClaimRequest {
            publication_id: request.publication_id,
            instance_owner: request.instance_owner,
            claim_token: request.claim_token,
            ttl_seconds: request.ttl_seconds,
        },
    )
    .await
    .map_err(DriverError::internal)?;
    tracing::Span::current().record("retention.outcome", row.outcome.as_str());
    parse_claim(request, row)
}

async fn renew_retention_claim(
    store: &Store,
    claim: &RouteSetRetentionClaim,
) -> Result<bool, DriverError> {
    control_persistence::driver_route_set_retention::renew(store, &claim_lease(claim))
        .await
        .map_err(DriverError::internal)
}

async fn finish_retention(
    store: &Store,
    claim: &RouteSetRetentionClaim,
    resolution: RouteSetRetentionResolution,
    evidence: &RouteSetRetentionEvidence<'_>,
) -> Result<String, DriverError> {
    let evidence = serde_json::to_value(evidence).map_err(DriverError::internal)?;
    let outcome = control_persistence::driver_route_set_retention::finish(
        store,
        &claim_lease(claim),
        resolution.as_str(),
        &evidence,
    )
    .await
    .map_err(DriverError::internal)?;
    tracing::Span::current().record("retention.outcome", outcome.as_str());
    Ok(outcome)
}

fn claim_lease(claim: &RouteSetRetentionClaim) -> RetentionClaimLease {
    RetentionClaimLease {
        publication_id: claim.publication_id,
        instance_owner: claim.instance_owner,
        claim_token: claim.claim_token,
        claim_fence: claim.claim_fence,
        ttl_seconds: claim.ttl_seconds,
    }
}

fn parse_claim(
    request: &RouteSetRetentionClaimRequest,
    row: RetentionClaimRow,
) -> Result<ClaimRouteSetRetention, DriverError> {
    let outcome = match row.outcome.as_str() {
        "acquired" => ClaimRouteSetRetentionOutcome::Acquired,
        "replay" => ClaimRouteSetRetentionOutcome::Replay,
        "busy" => ClaimRouteSetRetentionOutcome::Busy,
        "ineligible" => ClaimRouteSetRetentionOutcome::Ineligible,
        "not_found" => ClaimRouteSetRetentionOutcome::NotFound,
        "invalid" => ClaimRouteSetRetentionOutcome::Invalid,
        _ => return Err(invalid("retention claim outcome is invalid")),
    };
    if matches!(
        outcome,
        ClaimRouteSetRetentionOutcome::Acquired | ClaimRouteSetRetentionOutcome::Replay
    ) {
        return Ok(ClaimRouteSetRetention {
            outcome,
            claim: Some(parse_acquired_claim(request, &row)?),
        });
    }
    let empty = row.claim_fence.is_none()
        && row.publication_kind.is_none()
        && row.selector.is_none()
        && row.directory_device.is_none()
        && row.directory_inode.is_none()
        && row.expected_intent.is_none()
        && row.expected_identity.is_none()
        && row.route_count.is_none()
        && row.present_count.is_none();
    match outcome {
        ClaimRouteSetRetentionOutcome::Invalid | ClaimRouteSetRetentionOutcome::NotFound
            if !empty =>
        {
            return Err(invalid("retention refusal row shape is invalid"));
        }
        ClaimRouteSetRetentionOutcome::Busy => validate_refusal_summary(request, &row, false)?,
        ClaimRouteSetRetentionOutcome::Ineligible => {
            validate_refusal_summary(request, &row, true)?;
        }
        ClaimRouteSetRetentionOutcome::Acquired | ClaimRouteSetRetentionOutcome::Replay => {
            unreachable!()
        }
        ClaimRouteSetRetentionOutcome::Invalid | ClaimRouteSetRetentionOutcome::NotFound => {}
    }
    Ok(ClaimRouteSetRetention {
        outcome,
        claim: None,
    })
}

fn validate_refusal_summary(
    request: &RouteSetRetentionClaimRequest,
    row: &RetentionClaimRow,
    include_evidence: bool,
) -> Result<(), DriverError> {
    let publication_kind = row
        .publication_kind
        .as_deref()
        .map(parse_kind)
        .transpose()?
        .ok_or_else(|| invalid("retention refusal kind is absent"))?;
    let selector = row
        .selector
        .as_deref()
        .ok_or_else(|| invalid("retention refusal selector is absent"))?;
    positive_u64(row.directory_device, "refusal directory device")?;
    positive_u64(row.directory_inode, "refusal directory inode")?;
    let route_count = bounded_count(row.route_count, "refusal route count")?;
    let present_count = bounded_count(row.present_count, "refusal present count")?;
    if row.claim_fence.is_some()
        || present_count > route_count
        || selector
            != RouteSetGenerationName::new(request.publication_id, publication_kind)
                .selector_target()
        || include_evidence != (row.expected_intent.is_some() && row.expected_identity.is_some())
        || (!include_evidence && (row.expected_intent.is_some() || row.expected_identity.is_some()))
    {
        return Err(invalid("retention refusal summary differs"));
    }
    if include_evidence {
        let authenticated = RetentionClaimRow {
            outcome: "acquired".into(),
            claim_fence: Some(1),
            publication_kind: row.publication_kind.clone(),
            selector: row.selector.clone(),
            directory_device: row.directory_device,
            directory_inode: row.directory_inode,
            expected_intent: row.expected_intent.clone(),
            expected_identity: row.expected_identity.clone(),
            route_count: row.route_count,
            present_count: row.present_count,
        };
        parse_acquired_claim(request, &authenticated)?;
    }
    Ok(())
}

fn parse_acquired_claim(
    request: &RouteSetRetentionClaimRequest,
    row: &RetentionClaimRow,
) -> Result<RouteSetRetentionClaim, DriverError> {
    let claim_fence = row
        .claim_fence
        .filter(|value| *value > 0)
        .ok_or_else(|| invalid("retention claim fence is invalid"))?;
    let publication_kind = row
        .publication_kind
        .as_deref()
        .map(parse_kind)
        .transpose()?
        .ok_or_else(|| invalid("retention kind is absent"))?;
    let selector = row
        .selector
        .clone()
        .ok_or_else(|| invalid("retention selector is absent"))?;
    let directory_device = positive_u64(row.directory_device, "directory device")?;
    let directory_inode = positive_u64(row.directory_inode, "directory inode")?;
    let expected_intent = row
        .expected_intent
        .clone()
        .ok_or_else(|| invalid("retention expected intent is absent"))?;
    let intent: RouteSetGenerationIntent = serde_json::from_value(expected_intent.clone())
        .map_err(|_| invalid("retention expected intent is malformed"))?;
    let expected_identity = row
        .expected_identity
        .clone()
        .ok_or_else(|| invalid("retention expected identity is absent"))?;
    let identity: RouteSetGenerationIdentity = serde_json::from_value(expected_identity.clone())
        .map_err(|_| invalid("retention expected identity is malformed"))?;
    let route_count = bounded_count(row.route_count, "route count")?;
    let present_count = bounded_count(row.present_count, "present count")?;
    validate_retention_generation_authority(&intent, &identity).map_err(DriverError::internal)?;
    if present_count > route_count
        || intent.publication_id != request.publication_id
        || intent.publication_kind != publication_kind
        || identity.publication_id != request.publication_id
        || identity.publication_kind != publication_kind
        || selector
            != RouteSetGenerationName::new(request.publication_id, publication_kind)
                .selector_target()
    {
        return Err(invalid("retention claim identity differs"));
    }
    Ok(RouteSetRetentionClaim {
        publication_id: request.publication_id,
        instance_owner: request.instance_owner,
        claim_token: request.claim_token,
        ttl_seconds: request.ttl_seconds,
        claim_fence,
        publication_kind,
        selector,
        directory_device,
        directory_inode,
        expected_intent,
        expected_identity,
        intent,
        identity,
        route_count,
        present_count,
    })
}

fn parse_kind(value: &str) -> Result<RouteSetPublicationKind, DriverError> {
    serde_json::from_value(Value::String(value.to_owned()))
        .map_err(|_| invalid("retention publication kind is invalid"))
}

fn positive_u64(value: Option<i64>, description: &str) -> Result<u64, DriverError> {
    value
        .and_then(|value| u64::try_from(value).ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| invalid(format!("retention {description} is invalid")))
}

fn bounded_count(value: Option<i32>, description: &str) -> Result<usize, DriverError> {
    value
        .and_then(|value| usize::try_from(value).ok())
        .filter(|value| *value <= MAX_ROUTES)
        .ok_or_else(|| invalid(format!("retention {description} is invalid")))
}

fn invalid(message: impl Into<String>) -> DriverError {
    DriverError::internal(message.into())
}

struct LifecycleTraceOutcome {
    span: tracing::Span,
    closed: bool,
}

impl Drop for LifecycleTraceOutcome {
    fn drop(&mut self) {
        if !self.closed {
            self.span.record("retention.outcome", "error");
        }
    }
}

#[derive(Clone)]
pub(super) struct DormantRouteSetRetentionCoordinator {
    store: Store,
    route_root: PathBuf,
    supervisor: DriverTaskSupervisorHandle,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum DormantRouteSetRetentionResult {
    Finished {
        resolution: RouteSetRetentionResolution,
        database_outcome: String,
    },
    Refused(ClaimRouteSetRetentionOutcome),
}

pub(super) enum DormantRouteSetRetentionError {
    Admission(TryAdmitError),
    Supervisor(DriverTaskWaitError),
    Effect(DriverError),
}

impl DormantRouteSetRetentionCoordinator {
    pub(super) fn new(
        store: Store,
        route_root: PathBuf,
        supervisor: DriverTaskSupervisorHandle,
    ) -> Self {
        Self {
            store,
            route_root,
            supervisor,
        }
    }

    /// Admission transfers ownership to the process supervisor before this
    /// waiter observes the result. Dropping the waiter cannot cancel the task.
    pub(super) async fn execute(
        &self,
        request: RouteSetRetentionClaimRequest,
    ) -> Result<DormantRouteSetRetentionResult, DormantRouteSetRetentionError> {
        let coordinator = self.clone();
        let publication_id = request.publication_id;
        let receipt = self
            .supervisor
            .try_spawn_admitted(
                DriverTaskMetadata::new(DriverTaskKind::RouteSetRetention, Some(publication_id)),
                move |_| async move {
                    Ok::<_, DriverTaskFailure>(coordinator.execute_owned(request).await)
                },
            )
            .map_err(DormantRouteSetRetentionError::Admission)?;
        receipt
            .wait()
            .await
            .map_err(DormantRouteSetRetentionError::Supervisor)?
            .map_err(DormantRouteSetRetentionError::Effect)
    }

    #[tracing::instrument(
        name = "deployment_driver.route_set_retention.lifecycle_dormant",
        skip_all,
        fields(
            publication.id = %request.publication_id,
            retention.phase = "host_guard",
            retention.kind = tracing::field::Empty,
            retention.resolution = tracing::field::Empty,
            retention.outcome = "in_progress"
        )
    )]
    async fn execute_owned(
        self,
        request: RouteSetRetentionClaimRequest,
    ) -> Result<DormantRouteSetRetentionResult, DriverError> {
        let mut trace = LifecycleTraceOutcome {
            span: tracing::Span::current(),
            closed: false,
        };
        let result = self.execute_guarded(request).await;
        if result.is_err() {
            tracing::Span::current().record("retention.outcome", "error");
        }
        trace.closed = true;
        result
    }

    async fn execute_guarded(
        &self,
        request: RouteSetRetentionClaimRequest,
    ) -> Result<DormantRouteSetRetentionResult, DriverError> {
        let host_guard = SharedOdooHostGuard::acquire(&self.route_root)
            .await
            .map_err(DriverError::internal)?;
        tracing::Span::current().record("retention.phase", "claim");
        let admitted = claim_retention(&self.store, &request).await?;
        let Some(claim) = admitted.claim else {
            tracing::Span::current()
                .record("retention.outcome", admitted_outcome(admitted.outcome));
            return Ok(DormantRouteSetRetentionResult::Refused(admitted.outcome));
        };
        tracing::Span::current().record("retention.kind", claim.publication_kind.as_str());
        tracing::Span::current().record("retention.phase", "observation");
        // The host guard excludes every local selector writer while the global
        // database claim excludes other replicas. The deletion primitive also
        // repeats the selector proof before each destructive transition.
        let current = observe_current_selector(&self.route_root).map_err(DriverError::internal)?;
        let current_identity = observe_prior_loaded_identity(&self.route_root, &current)
            .map_err(DriverError::internal)?
            .as_database_json()?
            .unwrap_or(Value::Null);

        tracing::Span::current().record("retention.phase", "deletion");
        let deletion = self.delete_with_fenced_steps(&claim, &host_guard).await?;
        let observed_identity_json;
        let (resolution, target_present, device, inode, mismatch_kind, target_identity) =
            match &deletion {
                RouteSetRetentionDeletion::Deleted {
                    directory_device,
                    directory_inode,
                } => (
                    RouteSetRetentionResolution::Deleted,
                    true,
                    Some(*directory_device),
                    Some(*directory_inode),
                    None,
                    &Value::Null,
                ),
                RouteSetRetentionDeletion::AlreadyAbsent => (
                    RouteSetRetentionResolution::AlreadyAbsent,
                    false,
                    None,
                    None,
                    None,
                    &Value::Null,
                ),
                RouteSetRetentionDeletion::ProtectedCurrent {
                    directory_device,
                    directory_inode,
                } => (
                    RouteSetRetentionResolution::ProtectedCurrent,
                    true,
                    Some(*directory_device),
                    Some(*directory_inode),
                    None,
                    &Value::Null,
                ),
                RouteSetRetentionDeletion::IdentityMismatch {
                    directory_device,
                    directory_inode,
                    mismatch,
                    observed_identity,
                } => {
                    observed_identity_json = observed_identity
                        .as_ref()
                        .map(serde_json::to_value)
                        .transpose()
                        .map_err(DriverError::internal)?
                        .unwrap_or(Value::Null);
                    (
                        RouteSetRetentionResolution::IdentityMismatch,
                        true,
                        Some(*directory_device),
                        Some(*directory_inode),
                        Some(match mismatch {
                            RouteSetRetentionMismatch::DirectoryIdentity => "directory_identity",
                            RouteSetRetentionMismatch::ContentIdentity => "content_identity",
                            RouteSetRetentionMismatch::ContentIntegrity => "content_identity",
                        }),
                        &observed_identity_json,
                    )
                }
            };
        tracing::Span::current().record("retention.resolution", resolution.as_str());
        let evidence = RouteSetRetentionEvidence {
            protocol_version: 1,
            publication_id: claim.publication_id,
            claim_fence: claim.claim_fence,
            resolution: resolution.as_str(),
            selector: &claim.selector,
            expected_intent: &claim.expected_intent,
            expected_identity: &claim.expected_identity,
            observed_current_selector: current.target(),
            observed_current_identity: &current_identity,
            target_present,
            observed_target_device: device,
            observed_target_inode: inode,
            mismatch_kind,
            observed_target_identity: target_identity,
        };
        tracing::Span::current().record("retention.phase", "finish");
        let database_outcome = finish_retention(&self.store, &claim, resolution, &evidence).await?;
        if database_outcome != resolution.as_str() && database_outcome != "replay" {
            drop(host_guard);
            return Err(DriverError::internal(format!(
                "route-set retention finish refused with {database_outcome}"
            )));
        }
        tracing::Span::current().record("retention.outcome", database_outcome.as_str());
        drop(host_guard);
        Ok(DormantRouteSetRetentionResult::Finished {
            resolution,
            database_outcome,
        })
    }

    async fn delete_with_fenced_steps(
        &self,
        claim: &RouteSetRetentionClaim,
        host_guard: &SharedOdooHostGuard,
    ) -> Result<RouteSetRetentionDeletion, DriverError> {
        let period = Duration::from_secs((claim.ttl_seconds as u64 / 3).max(1));
        loop {
            match renew_retention_claim(&self.store, claim).await {
                Ok(true) => {}
                Ok(false) => {
                    return Err(DriverError::internal(
                        "route-set retention authority was lost before the next step",
                    ));
                }
                Err(error) => return Err(error),
            }
            let route_root = self.route_root.clone();
            let owned = claim.clone();
            let intent = claim.filesystem_intent();
            let retained_guard = host_guard.try_clone().map_err(DriverError::internal)?;
            let mut step: JoinHandle<_> = tokio::task::spawn_blocking(move || {
                let _retained_guard = retained_guard;
                step_retained_route_set_generation_deletion(
                    &route_root,
                    &intent,
                    &owned.identity,
                    owned.directory_device,
                    owned.directory_inode,
                    owned.route_count,
                    owned.present_count,
                )
            });
            let start = tokio::time::Instant::now() + period;
            let mut heartbeat = tokio::time::interval_at(start, period);
            heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let outcome = loop {
                tokio::select! {
                    result = &mut step => {
                        break result.map_err(DriverError::internal)?
                            .map_err(DriverError::internal)?;
                    }
                    _ = heartbeat.tick() => {
                        match renew_retention_claim(&self.store, claim).await {
                            Ok(true) => {}
                            Ok(false) => {
                                // Never start another unlink after lease loss. The
                                // cloned host guard remains in this single bounded
                                // step until it has stopped touching the filesystem.
                                step.await.map_err(DriverError::internal)?
                                    .map_err(DriverError::internal)?;
                                return Err(DriverError::internal(
                                    "route-set retention authority was lost",
                                ));
                            }
                            Err(error) => {
                                let step_result = step.await.map_err(DriverError::internal)?;
                                if let Err(filesystem_error) = step_result {
                                    return Err(DriverError::internal(filesystem_error));
                                }
                                return Err(error);
                            }
                        }
                    }
                }
            };
            match outcome {
                RouteSetRetentionStep::InProgress => {}
                RouteSetRetentionStep::Complete(deletion) => return Ok(deletion),
            }
        }
    }
}

const fn admitted_outcome(outcome: ClaimRouteSetRetentionOutcome) -> &'static str {
    match outcome {
        ClaimRouteSetRetentionOutcome::Acquired => "acquired",
        ClaimRouteSetRetentionOutcome::Replay => "replay",
        ClaimRouteSetRetentionOutcome::Busy => "busy",
        ClaimRouteSetRetentionOutcome::Ineligible => "ineligible",
        ClaimRouteSetRetentionOutcome::NotFound => "not_found",
        ClaimRouteSetRetentionOutcome::Invalid => "invalid",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(publication_id: Uuid) -> RouteSetRetentionClaimRequest {
        RouteSetRetentionClaimRequest {
            publication_id,
            instance_owner: Uuid::new_v4(),
            claim_token: Uuid::new_v4(),
            ttl_seconds: 90,
        }
    }

    fn acquired_row(request: &RouteSetRetentionClaimRequest) -> RetentionClaimRow {
        let workshop_id = Uuid::new_v4();
        let intent = RouteSetGenerationIntent::new(
            request.publication_id,
            RouteSetPublicationKind::Projection,
            17,
            workshop_id,
            19,
        )
        .unwrap();
        let identity = RouteSetGenerationIdentity::new(
            request.publication_id,
            RouteSetPublicationKind::Projection,
            17,
            workshop_id,
            19,
            format!("sha256:{}", "a".repeat(64)),
        )
        .unwrap();
        RetentionClaimRow {
            outcome: "acquired".into(),
            claim_fence: Some(23),
            publication_kind: Some("projection".into()),
            selector: Some(
                RouteSetGenerationName::new(
                    request.publication_id,
                    RouteSetPublicationKind::Projection,
                )
                .selector_target(),
            ),
            directory_device: Some(29),
            directory_inode: Some(31),
            expected_intent: Some(serde_json::to_value(intent).unwrap()),
            expected_identity: Some(serde_json::to_value(identity).unwrap()),
            route_count: Some(2),
            present_count: Some(1),
        }
    }

    #[test]
    fn claim_parser_accepts_only_exact_filesystem_intent_and_identity() {
        let request = request(Uuid::new_v4());
        let parsed = parse_claim(&request, acquired_row(&request)).unwrap();
        let claim = parsed.claim.unwrap();
        assert_eq!(claim.filesystem_intent(), claim.intent);

        let mut hostile = acquired_row(&request);
        hostile
            .expected_intent
            .as_mut()
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(
                "publication_id".into(),
                Value::String(Uuid::new_v4().to_string()),
            );
        assert!(parse_claim(&request, hostile).is_err());
    }

    #[test]
    fn refusal_rows_have_closed_outcome_specific_shapes() {
        let request = request(Uuid::new_v4());
        let empty = |outcome: &str| RetentionClaimRow {
            outcome: outcome.into(),
            claim_fence: None,
            publication_kind: None,
            selector: None,
            directory_device: None,
            directory_inode: None,
            expected_intent: None,
            expected_identity: None,
            route_count: None,
            present_count: None,
        };
        assert!(parse_claim(&request, empty("invalid")).is_ok());
        assert!(parse_claim(&request, empty("not_found")).is_ok());
        let mut busy = acquired_row(&request);
        busy.outcome = "busy".into();
        busy.claim_fence = None;
        busy.expected_intent = None;
        busy.expected_identity = None;
        assert!(parse_claim(&request, busy).is_ok());
        let mut ineligible = acquired_row(&request);
        ineligible.outcome = "ineligible".into();
        ineligible.claim_fence = None;
        assert!(parse_claim(&request, ineligible).is_ok());
    }

    #[test]
    fn retention_evidence_has_the_canonical_wire_shape() {
        let evidence = serde_json::to_value(RouteSetRetentionEvidence {
            protocol_version: 1,
            publication_id: Uuid::new_v4(),
            claim_fence: 7,
            resolution: "already_absent",
            selector: "generations/route-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-projection",
            expected_intent: &serde_json::json!({}),
            expected_identity: &serde_json::json!({}),
            observed_current_selector: "generations/boot-live",
            observed_current_identity: &Value::Null,
            target_present: false,
            observed_target_device: None,
            observed_target_inode: None,
            mismatch_kind: None,
            observed_target_identity: &Value::Null,
        })
        .unwrap();
        assert_eq!(evidence.as_object().unwrap().len(), 14);
    }

    #[test]
    fn dormant_coordinator_orders_authority_and_keeps_tracing_privacy_safe() {
        let source = include_str!("route_set_retention.rs");
        let guarded = source
            .split("async fn execute_guarded(")
            .nth(1)
            .unwrap()
            .split("async fn delete_with_fenced_steps(")
            .next()
            .unwrap();
        let guard = guarded.find("SharedOdooHostGuard::acquire").unwrap();
        let claim = guarded.find("claim_retention(&self.store").unwrap();
        let deletion = guarded.find("self.delete_with_fenced_steps").unwrap();
        let finish = guarded.find("finish_retention(&self.store").unwrap();
        assert!(guard < claim);
        assert!(claim < deletion);
        assert!(deletion < finish);
        assert!(source.contains("tokio::task::spawn_blocking"));
        assert!(source.contains("renew_retention_claim"));
        assert!(source.contains("finish_retention"));
        let steps = source.find("async fn delete_with_fenced_steps").unwrap();
        let step_source = &source[steps..];
        assert!(
            step_source.find("renew_retention_claim").unwrap()
                < step_source.find("tokio::task::spawn_blocking").unwrap()
        );
        assert!(step_source.contains("RouteSetRetentionStep::InProgress"));
        for field in [
            "retention.phase",
            "retention.kind",
            "retention.resolution",
            "retention.outcome",
        ] {
            assert!(source.contains(field));
        }
        for (left, right) in [
            ("retention.", "selector"),
            ("retention.", "token"),
            ("retention.", "digest"),
            ("retention.", "device"),
            ("retention.", "inode"),
            ("error", "=%"),
        ] {
            assert!(!source.contains(&format!("{left}{right}")));
        }
        let driver = include_str!("../docker_driver.rs");
        assert_eq!(driver.matches("mod route_set_retention;").count(), 1);
        assert!(!driver.contains("route_set_retention::"));
        assert!(!driver.contains("mod route_set_retention_db;"));
        for capability in [
            "driver_route_set_retention::claim(",
            "driver_route_set_retention::renew(",
            "driver_route_set_retention::finish(",
        ] {
            assert!(source.contains(capability), "missing {capability}");
        }
    }
}
