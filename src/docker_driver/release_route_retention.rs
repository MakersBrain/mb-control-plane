//! Dormant coordinator for database-authorized release-overlay retention.
//!
//! The spawned task owns both the shared host guard and the database claim so
//! cancellation of its waiter cannot abandon an in-flight filesystem step.
#![allow(dead_code)]

use std::path::PathBuf;
use std::time::Duration;

use control_persistence::Store;
use control_persistence::driver_release_retention::{
    RetentionClaimLease, RetentionClaimRequest, RetentionClaimRow, RetentionCursor,
};
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::DriverError;
use super::gateway::{ReleaseOverlayGenerationIdentity, ReleaseOverlayKind};
use super::host_guard::SharedOdooHostGuard;
use super::release_generation_fs::{
    ReleaseGenerationIntent, ReleaseGenerationName, ReleaseGenerationRetentionDeletion,
    ReleaseGenerationRetentionMismatch, ReleaseGenerationRetentionStep,
    step_retained_release_generation_deletion, validate_release_retention_generation_authority,
};
use super::route_generation_fs::{observe_current_selector, validate_selector_target};
use super::route_set_prior::observe_prior_loaded_identity;
use super::task_supervisor::{
    DriverTaskFailure, DriverTaskKind, DriverTaskMetadata, DriverTaskSupervisorHandle,
    DriverTaskWaitError, TryAdmitError,
};

const MAX_RELEASE_ROUTES: i32 = 500;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReleaseGenerationRetentionCursor {
    pub driver_operation_id: Uuid,
    pub overlay_kind: ReleaseOverlayKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReleaseGenerationRetentionCandidate {
    pub driver_operation_id: Uuid,
    pub overlay_kind: ReleaseOverlayKind,
    pub selector: String,
    pub retention_not_before: OffsetDateTime,
}

#[derive(Clone)]
pub(super) struct ReleaseGenerationRetentionClaimRequest {
    pub driver_operation_id: Uuid,
    pub overlay_kind: ReleaseOverlayKind,
    pub instance_owner: Uuid,
    pub claim_token: Uuid,
    pub ttl_seconds: i32,
}

#[derive(Clone)]
pub(super) struct ReleaseGenerationRetentionClaim {
    pub driver_operation_id: Uuid,
    pub overlay_kind: ReleaseOverlayKind,
    pub instance_owner: Uuid,
    pub claim_token: Uuid,
    pub ttl_seconds: i32,
    pub claim_fence: i64,
    pub fleet_run_id: Uuid,
    pub selector: String,
    pub directory_device: u64,
    pub directory_inode: u64,
    pub expected_intent: Value,
    pub expected_identity: Value,
    pub intent: ReleaseGenerationIntent,
    pub identity: ReleaseOverlayGenerationIdentity,
    pub route_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClaimReleaseGenerationRetentionOutcome {
    Acquired,
    Replay,
    Busy,
    Ineligible,
    NotFound,
    Invalid,
}

pub(super) struct ClaimReleaseGenerationRetention {
    pub outcome: ClaimReleaseGenerationRetentionOutcome,
    pub claim: Option<ReleaseGenerationRetentionClaim>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ReleaseGenerationRetentionResolution {
    Deleted,
    AlreadyAbsent,
    ProtectedCurrent,
    IdentityMismatch,
}

impl ReleaseGenerationRetentionResolution {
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
pub(super) struct ReleaseGenerationRetentionEvidence<'a> {
    pub protocol_version: u8,
    pub driver_operation_id: Uuid,
    pub overlay_kind: &'a str,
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

pub(super) async fn discover_release_retention_candidates(
    store: &Store,
    after: Option<ReleaseGenerationRetentionCursor>,
    limit: i32,
) -> Result<Vec<ReleaseGenerationRetentionCandidate>, DriverError> {
    let rows = control_persistence::driver_release_retention::discover(
        store,
        after.as_ref().map(|cursor| RetentionCursor {
            driver_operation_id: cursor.driver_operation_id,
            overlay_kind: cursor.overlay_kind.as_str(),
        }),
        limit,
    )
    .await
    .map_err(DriverError::internal)?;
    let mut previous = after;
    rows.into_iter()
        .map(|row| {
            let overlay_kind = parse_kind(&row.overlay_kind)?;
            let current = ReleaseGenerationRetentionCursor {
                driver_operation_id: row.driver_operation_id,
                overlay_kind,
            };
            if row.driver_operation_id.is_nil()
                || previous.as_ref().is_some_and(|prior| {
                    (
                        prior.driver_operation_id,
                        overlay_kind_rank(prior.overlay_kind),
                    ) >= (row.driver_operation_id, overlay_kind_rank(overlay_kind))
                })
                || validate_selector_target(&row.selector).is_err()
            {
                return Err(invalid("release retention discovery row is malformed"));
            }
            previous = Some(current);
            Ok(ReleaseGenerationRetentionCandidate {
                driver_operation_id: row.driver_operation_id,
                overlay_kind,
                selector: row.selector,
                retention_not_before: row.retention_not_before,
            })
        })
        .collect()
}

const fn overlay_kind_rank(kind: ReleaseOverlayKind) -> u8 {
    match kind {
        ReleaseOverlayKind::Candidate => 0,
        ReleaseOverlayKind::Maintenance => 1,
    }
}

async fn claim_release_retention(
    store: &Store,
    request: &ReleaseGenerationRetentionClaimRequest,
) -> Result<ClaimReleaseGenerationRetention, DriverError> {
    let row = control_persistence::driver_release_retention::claim(
        store,
        &RetentionClaimRequest {
            driver_operation_id: request.driver_operation_id,
            overlay_kind: request.overlay_kind.as_str(),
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

async fn renew_release_retention_claim(
    store: &Store,
    claim: &ReleaseGenerationRetentionClaim,
) -> Result<bool, DriverError> {
    control_persistence::driver_release_retention::renew(store, &claim_lease(claim))
        .await
        .map_err(DriverError::internal)
}

async fn finish_release_retention(
    store: &Store,
    claim: &ReleaseGenerationRetentionClaim,
    resolution: ReleaseGenerationRetentionResolution,
    evidence: &ReleaseGenerationRetentionEvidence<'_>,
) -> Result<String, DriverError> {
    let evidence = serde_json::to_value(evidence).map_err(DriverError::internal)?;
    let outcome = control_persistence::driver_release_retention::finish(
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

fn claim_lease(claim: &ReleaseGenerationRetentionClaim) -> RetentionClaimLease<'_> {
    RetentionClaimLease {
        driver_operation_id: claim.driver_operation_id,
        overlay_kind: claim.overlay_kind.as_str(),
        instance_owner: claim.instance_owner,
        claim_token: claim.claim_token,
        claim_fence: claim.claim_fence,
        ttl_seconds: claim.ttl_seconds,
    }
}

fn parse_claim(
    request: &ReleaseGenerationRetentionClaimRequest,
    row: RetentionClaimRow,
) -> Result<ClaimReleaseGenerationRetention, DriverError> {
    let outcome = match row.outcome.as_str() {
        "acquired" => ClaimReleaseGenerationRetentionOutcome::Acquired,
        "replay" => ClaimReleaseGenerationRetentionOutcome::Replay,
        "busy" => ClaimReleaseGenerationRetentionOutcome::Busy,
        "ineligible" => ClaimReleaseGenerationRetentionOutcome::Ineligible,
        "not_found" => ClaimReleaseGenerationRetentionOutcome::NotFound,
        "invalid" => ClaimReleaseGenerationRetentionOutcome::Invalid,
        _ => return Err(invalid("release retention claim outcome is invalid")),
    };
    if matches!(
        outcome,
        ClaimReleaseGenerationRetentionOutcome::Acquired
            | ClaimReleaseGenerationRetentionOutcome::Replay
    ) {
        return Ok(ClaimReleaseGenerationRetention {
            outcome,
            claim: Some(parse_acquired_claim(request, &row)?),
        });
    }
    let empty = row.claim_fence.is_none()
        && row.fleet_run_id.is_none()
        && row.selector.is_none()
        && row.directory_device.is_none()
        && row.directory_inode.is_none()
        && row.expected_intent.is_none()
        && row.expected_identity.is_none()
        && row.route_count.is_none();
    match outcome {
        ClaimReleaseGenerationRetentionOutcome::Invalid
        | ClaimReleaseGenerationRetentionOutcome::NotFound
            if !empty =>
        {
            return Err(invalid("release retention refusal row shape is invalid"));
        }
        ClaimReleaseGenerationRetentionOutcome::Busy => {
            validate_refusal_summary(request, &row, false)?;
        }
        ClaimReleaseGenerationRetentionOutcome::Ineligible => {
            validate_refusal_summary(request, &row, true)?;
        }
        ClaimReleaseGenerationRetentionOutcome::Acquired
        | ClaimReleaseGenerationRetentionOutcome::Replay => unreachable!(),
        ClaimReleaseGenerationRetentionOutcome::Invalid
        | ClaimReleaseGenerationRetentionOutcome::NotFound => {}
    }
    Ok(ClaimReleaseGenerationRetention {
        outcome,
        claim: None,
    })
}

fn validate_refusal_summary(
    request: &ReleaseGenerationRetentionClaimRequest,
    row: &RetentionClaimRow,
    include_evidence: bool,
) -> Result<(), DriverError> {
    if row.claim_fence.is_some()
        || row.fleet_run_id.is_none_or(|value| value.is_nil())
        || row
            .selector
            .as_deref()
            .is_none_or(|selector| validate_selector_target(selector).is_err())
        || positive_u64(row.directory_device, "refusal directory device").is_err()
        || positive_u64(row.directory_inode, "refusal directory inode").is_err()
        || row
            .route_count
            .is_none_or(|count| !(1..=MAX_RELEASE_ROUTES).contains(&count))
        || include_evidence != (row.expected_intent.is_some() && row.expected_identity.is_some())
        || (!include_evidence && (row.expected_intent.is_some() || row.expected_identity.is_some()))
    {
        return Err(invalid("release retention refusal summary is malformed"));
    }
    if include_evidence {
        let authenticated = RetentionClaimRow {
            outcome: "acquired".into(),
            claim_fence: Some(1),
            fleet_run_id: row.fleet_run_id,
            selector: row.selector.clone(),
            directory_device: row.directory_device,
            directory_inode: row.directory_inode,
            expected_intent: row.expected_intent.clone(),
            expected_identity: row.expected_identity.clone(),
            route_count: row.route_count,
        };
        parse_acquired_claim(request, &authenticated)?;
    } else {
        let fleet = row.fleet_run_id.expect("validated fleet run");
        let expected = ReleaseGenerationName::new(fleet, request.overlay_kind).selector_target();
        if row.selector.as_deref() != Some(expected.as_str()) {
            return Err(invalid("release retention refusal selector differs"));
        }
    }
    Ok(())
}

fn parse_acquired_claim(
    request: &ReleaseGenerationRetentionClaimRequest,
    row: &RetentionClaimRow,
) -> Result<ReleaseGenerationRetentionClaim, DriverError> {
    let claim_fence = row
        .claim_fence
        .filter(|value| *value > 0)
        .ok_or_else(|| invalid("release retention claim fence is invalid"))?;
    let fleet_run_id = row
        .fleet_run_id
        .filter(|value| !value.is_nil())
        .ok_or_else(|| invalid("release retention fleet run is invalid"))?;
    let selector = row
        .selector
        .clone()
        .ok_or_else(|| invalid("release retention selector is absent"))?;
    let directory_device = positive_u64(row.directory_device, "directory device")?;
    let directory_inode = positive_u64(row.directory_inode, "directory inode")?;
    let expected_intent = row
        .expected_intent
        .clone()
        .ok_or_else(|| invalid("release retention intent is absent"))?;
    let intent: ReleaseGenerationIntent = serde_json::from_value(expected_intent.clone())
        .map_err(|_| invalid("release retention intent is malformed"))?;
    let expected_identity = row
        .expected_identity
        .clone()
        .ok_or_else(|| invalid("release retention identity is absent"))?;
    let identity: ReleaseOverlayGenerationIdentity =
        serde_json::from_value(expected_identity.clone())
            .map_err(|_| invalid("release retention identity is malformed"))?;
    let route_count = row
        .route_count
        .and_then(|value| usize::try_from(value).ok())
        .filter(|value| (1..=MAX_RELEASE_ROUTES as usize).contains(value))
        .ok_or_else(|| invalid("release retention route count is invalid"))?;
    validate_release_retention_generation_authority(&intent, &identity)
        .map_err(DriverError::internal)?;
    if intent.fleet_run_id != fleet_run_id
        || intent.driver_operation_id != request.driver_operation_id
        || intent.overlay_kind != request.overlay_kind
        || identity.fleet_run_id != fleet_run_id
        || identity.driver_operation_id != request.driver_operation_id
        || identity.overlay_kind != request.overlay_kind
        || selector
            != ReleaseGenerationName::new(fleet_run_id, request.overlay_kind).selector_target()
    {
        return Err(invalid("release retention claim authority differs"));
    }
    Ok(ReleaseGenerationRetentionClaim {
        driver_operation_id: request.driver_operation_id,
        overlay_kind: request.overlay_kind,
        instance_owner: request.instance_owner,
        claim_token: request.claim_token,
        ttl_seconds: request.ttl_seconds,
        claim_fence,
        fleet_run_id,
        selector,
        directory_device,
        directory_inode,
        expected_intent,
        expected_identity,
        intent,
        identity,
        route_count,
    })
}

fn parse_kind(value: &str) -> Result<ReleaseOverlayKind, DriverError> {
    serde_json::from_value(Value::String(value.to_owned()))
        .map_err(|_| invalid("release retention overlay kind is invalid"))
}

fn positive_u64(value: Option<i64>, description: &str) -> Result<u64, DriverError> {
    value
        .and_then(|value| u64::try_from(value).ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| invalid(format!("release retention {description} is invalid")))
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
pub(super) struct DormantReleaseGenerationRetentionCoordinator {
    store: Store,
    route_root: PathBuf,
    supervisor: DriverTaskSupervisorHandle,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum DormantReleaseGenerationRetentionResult {
    Finished {
        resolution: ReleaseGenerationRetentionResolution,
        database_outcome: String,
    },
    Refused(ClaimReleaseGenerationRetentionOutcome),
}

pub(super) enum DormantReleaseGenerationRetentionError {
    Admission(TryAdmitError),
    Supervisor(DriverTaskWaitError),
    Effect(DriverError),
}

impl DormantReleaseGenerationRetentionCoordinator {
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

    /// Admission transfers ownership before awaiting; caller cancellation does
    /// not abandon the host guard, claim, or final database write.
    pub(super) async fn execute(
        &self,
        request: ReleaseGenerationRetentionClaimRequest,
    ) -> Result<DormantReleaseGenerationRetentionResult, DormantReleaseGenerationRetentionError>
    {
        let coordinator = self.clone();
        let operation_id = request.driver_operation_id;
        let receipt = self
            .supervisor
            .try_spawn_admitted(
                DriverTaskMetadata::new(
                    DriverTaskKind::ReleaseOverlayRetention,
                    Some(operation_id),
                ),
                move |_| async move {
                    Ok::<_, DriverTaskFailure>(coordinator.execute_owned(request).await)
                },
            )
            .map_err(DormantReleaseGenerationRetentionError::Admission)?;
        receipt
            .wait()
            .await
            .map_err(DormantReleaseGenerationRetentionError::Supervisor)?
            .map_err(DormantReleaseGenerationRetentionError::Effect)
    }

    #[tracing::instrument(
        name = "deployment_driver.release_route_retention.lifecycle_dormant",
        skip_all,
        fields(
            operation.id=%request.driver_operation_id,
            retention.kind=request.overlay_kind.as_str(),
            retention.phase="host_guard",
            retention.resolution=tracing::field::Empty,
            retention.outcome="in_progress"
        )
    )]
    async fn execute_owned(
        self,
        request: ReleaseGenerationRetentionClaimRequest,
    ) -> Result<DormantReleaseGenerationRetentionResult, DriverError> {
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
        request: ReleaseGenerationRetentionClaimRequest,
    ) -> Result<DormantReleaseGenerationRetentionResult, DriverError> {
        let host_guard = SharedOdooHostGuard::acquire(&self.route_root)
            .await
            .map_err(DriverError::internal)?;
        tracing::Span::current().record("retention.phase", "claim");
        let admitted = claim_release_retention(&self.store, &request).await?;
        let Some(claim) = admitted.claim else {
            tracing::Span::current()
                .record("retention.outcome", admitted_outcome(admitted.outcome));
            return Ok(DormantReleaseGenerationRetentionResult::Refused(
                admitted.outcome,
            ));
        };

        tracing::Span::current().record("retention.phase", "observation");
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
                ReleaseGenerationRetentionDeletion::Deleted {
                    directory_device,
                    directory_inode,
                } => (
                    ReleaseGenerationRetentionResolution::Deleted,
                    true,
                    Some(*directory_device),
                    Some(*directory_inode),
                    None,
                    &Value::Null,
                ),
                ReleaseGenerationRetentionDeletion::AlreadyAbsent => (
                    ReleaseGenerationRetentionResolution::AlreadyAbsent,
                    false,
                    None,
                    None,
                    None,
                    &Value::Null,
                ),
                ReleaseGenerationRetentionDeletion::ProtectedCurrent {
                    directory_device,
                    directory_inode,
                } => (
                    ReleaseGenerationRetentionResolution::ProtectedCurrent,
                    true,
                    Some(*directory_device),
                    Some(*directory_inode),
                    None,
                    &Value::Null,
                ),
                ReleaseGenerationRetentionDeletion::IdentityMismatch {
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
                        ReleaseGenerationRetentionResolution::IdentityMismatch,
                        true,
                        Some(*directory_device),
                        Some(*directory_inode),
                        Some(match mismatch {
                            ReleaseGenerationRetentionMismatch::DirectoryIdentity => {
                                "directory_identity"
                            }
                            ReleaseGenerationRetentionMismatch::ContentIdentity => {
                                "content_identity"
                            }
                            ReleaseGenerationRetentionMismatch::ContentIntegrity => {
                                "content_integrity"
                            }
                        }),
                        &observed_identity_json,
                    )
                }
            };
        tracing::Span::current().record("retention.resolution", resolution.as_str());
        let evidence = ReleaseGenerationRetentionEvidence {
            protocol_version: 1,
            driver_operation_id: claim.driver_operation_id,
            overlay_kind: claim.overlay_kind.as_str(),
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
        let database_outcome =
            finish_release_retention(&self.store, &claim, resolution, &evidence).await?;
        if database_outcome != resolution.as_str() && database_outcome != "replay" {
            return Err(DriverError::internal(format!(
                "release retention finish refused with {database_outcome}"
            )));
        }
        tracing::Span::current().record("retention.outcome", database_outcome.as_str());
        drop(host_guard);
        Ok(DormantReleaseGenerationRetentionResult::Finished {
            resolution,
            database_outcome,
        })
    }

    async fn delete_with_fenced_steps(
        &self,
        claim: &ReleaseGenerationRetentionClaim,
        host_guard: &SharedOdooHostGuard,
    ) -> Result<ReleaseGenerationRetentionDeletion, DriverError> {
        let period = Duration::from_secs((claim.ttl_seconds as u64 / 3).max(1));
        loop {
            match renew_release_retention_claim(&self.store, claim).await {
                Ok(true) => {}
                Ok(false) => {
                    return Err(DriverError::internal(
                        "release retention authority was lost before the next step",
                    ));
                }
                Err(error) => return Err(error),
            }
            let route_root = self.route_root.clone();
            let owned = claim.clone();
            let retained_guard = host_guard.try_clone().map_err(DriverError::internal)?;
            let mut step: JoinHandle<_> = tokio::task::spawn_blocking(move || {
                let _retained_guard = retained_guard;
                step_retained_release_generation_deletion(
                    &route_root,
                    &owned.intent,
                    &owned.identity,
                    owned.directory_device,
                    owned.directory_inode,
                    owned.route_count,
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
                        match renew_release_retention_claim(&self.store, claim).await {
                            Ok(true) => {}
                            Ok(false) => {
                                step.await.map_err(DriverError::internal)?
                                    .map_err(DriverError::internal)?;
                                return Err(DriverError::internal(
                                    "release retention authority was lost",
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
                ReleaseGenerationRetentionStep::InProgress => {}
                ReleaseGenerationRetentionStep::Complete(deletion) => return Ok(deletion),
            }
        }
    }
}

const fn admitted_outcome(outcome: ClaimReleaseGenerationRetentionOutcome) -> &'static str {
    match outcome {
        ClaimReleaseGenerationRetentionOutcome::Acquired => "acquired",
        ClaimReleaseGenerationRetentionOutcome::Replay => "replay",
        ClaimReleaseGenerationRetentionOutcome::Busy => "busy",
        ClaimReleaseGenerationRetentionOutcome::Ineligible => "ineligible",
        ClaimReleaseGenerationRetentionOutcome::NotFound => "not_found",
        ClaimReleaseGenerationRetentionOutcome::Invalid => "invalid",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> ReleaseGenerationRetentionClaimRequest {
        ReleaseGenerationRetentionClaimRequest {
            driver_operation_id: Uuid::new_v4(),
            overlay_kind: ReleaseOverlayKind::Candidate,
            instance_owner: Uuid::new_v4(),
            claim_token: Uuid::new_v4(),
            ttl_seconds: 90,
        }
    }

    fn acquired_row(request: &ReleaseGenerationRetentionClaimRequest) -> RetentionClaimRow {
        let fleet = Uuid::new_v4();
        let intent = ReleaseGenerationIntent::new(
            fleet,
            request.driver_operation_id,
            17,
            request.overlay_kind,
            "green",
        )
        .unwrap();
        let identity = ReleaseOverlayGenerationIdentity::new(
            fleet,
            request.driver_operation_id,
            17,
            request.overlay_kind,
            format!("sha256:{}", "a".repeat(64)),
            "green",
        )
        .unwrap();
        RetentionClaimRow {
            outcome: "acquired".into(),
            claim_fence: Some(3),
            fleet_run_id: Some(fleet),
            selector: Some(
                ReleaseGenerationName::new(fleet, request.overlay_kind).selector_target(),
            ),
            directory_device: Some(11),
            directory_inode: Some(13),
            expected_intent: Some(serde_json::to_value(intent).unwrap()),
            expected_identity: Some(serde_json::to_value(identity).unwrap()),
            route_count: Some(1),
        }
    }

    #[test]
    fn claim_parser_is_closed_and_binds_exact_intent() {
        let request = request();
        assert!(
            parse_claim(&request, acquired_row(&request))
                .unwrap()
                .claim
                .is_some()
        );
        let mut hostile = acquired_row(&request);
        hostile
            .expected_identity
            .as_mut()
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("overlay_kind".into(), Value::String("maintenance".into()));
        assert!(parse_claim(&request, hostile).is_err());
        let mut refusal = acquired_row(&request);
        refusal.outcome = "busy".into();
        refusal.claim_fence = None;
        refusal.expected_intent = None;
        refusal.expected_identity = None;
        assert!(parse_claim(&request, refusal).is_ok());
        let mut ineligible = acquired_row(&request);
        ineligible.outcome = "ineligible".into();
        ineligible.claim_fence = None;
        assert!(parse_claim(&request, ineligible).is_ok());
    }

    #[test]
    fn release_retention_cursor_order_is_explicit_and_matches_sql() {
        assert!(
            overlay_kind_rank(ReleaseOverlayKind::Candidate)
                < overlay_kind_rank(ReleaseOverlayKind::Maintenance)
        );
        let migration = include_str!("../../migrations/0038_release_generation_retention.sql");
        assert!(migration.contains("case s.overlay_kind when 'candidate' then 0 else 1 end"));
        assert!(migration.contains("case p_after_overlay_kind when 'candidate' then 0 else 1 end"));
    }

    #[test]
    fn retention_evidence_has_the_canonical_wire_shape() {
        let evidence = serde_json::to_value(ReleaseGenerationRetentionEvidence {
            protocol_version: 1,
            driver_operation_id: Uuid::new_v4(),
            overlay_kind: "candidate",
            claim_fence: 7,
            resolution: "already_absent",
            selector: "generations/release-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-candidate",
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
        assert_eq!(evidence.as_object().unwrap().len(), 15);
    }

    #[test]
    fn dormant_coordinator_orders_authority_and_has_privacy_safe_tracing() {
        let source = include_str!("release_route_retention.rs");
        let guarded = source
            .split("async fn execute_guarded(")
            .nth(1)
            .unwrap()
            .split("async fn delete_with_fenced_steps(")
            .next()
            .unwrap();
        let guard = guarded.find("SharedOdooHostGuard::acquire").unwrap();
        let claim = guarded.find("claim_release_retention(&self.store").unwrap();
        let deletion = guarded.find("self.delete_with_fenced_steps").unwrap();
        let finish = guarded
            .find("finish_release_retention(&self.store")
            .unwrap();
        assert!(guard < claim);
        assert!(claim < deletion);
        assert!(deletion < finish);
        let steps = source.find("async fn delete_with_fenced_steps").unwrap();
        let step_source = &source[steps..];
        assert!(
            step_source.find("renew_release_retention_claim").unwrap()
                < step_source.find("tokio::task::spawn_blocking").unwrap()
        );
        assert!(source.contains("ReleaseGenerationRetentionStep::InProgress"));
        for (field, value) in [
            ("claim_token", "=%"),
            ("selector", "=%"),
            ("digest", "=%"),
            ("device", "=%"),
            ("inode", "=%"),
        ] {
            assert!(!source.contains(&format!("{field}{value}")));
        }
        let driver = include_str!("../docker_driver.rs");
        assert_eq!(driver.matches("mod release_route_retention;").count(), 1);
        assert!(!driver.contains("release_route_retention::"));
        assert!(!driver.contains("mod release_route_retention_db;"));
        for capability in [
            "driver_release_retention::claim(",
            "driver_release_retention::renew(",
            "driver_release_retention::finish(",
        ] {
            assert!(source.contains(capability), "missing {capability}");
        }
    }
}
