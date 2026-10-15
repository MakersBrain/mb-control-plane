//! Tenant route application on the route-set publication protocol.
//!
//! A projection publication freezes the whole fleet snapshot, renders it into
//! one immutable generation directory, seals it, exchanges the selector, and
//! records the observation that proves the gateway loaded it. The target
//! workshop's new projection is one entry in that set, which is what makes the
//! published route set self-consistent rather than an in-place edit.
//!
//! The durable protocol lives in `control_persistence::driver_route_set_publication`
//! and the generation typestate in `crate::route_set_generation_fs`; this module
//! only sequences them.

use control_persistence::driver_route_set_publication as publication;
use serde_json::Value;
use sha2::Digest as _;
use uuid::Uuid;

use crate::application::DriverError;
use crate::route_generation_fs::{self, RouteSetPublicationKind};
use crate::route_set_generation_fs::{RouteSetGenerationDirectory, RouteSetGenerationIntent};

/// Page size for the frozen snapshot read.
const SNAPSHOT_PAGE: i32 = 200;

/// Authority over one admitted projection publication.
pub(super) struct ProjectionLease {
    /// Closed publication purpose; every route set is published the same way,
    /// and the kind only selects the generation name and durable label.
    pub(super) kind: RouteSetPublicationKind,
    pub(super) publication_id: Uuid,
    pub(super) driver_operation_id: Uuid,
    pub(super) workshop: Uuid,
    pub(super) generation: i64,
    pub(super) projection_digest: String,
    pub(super) disposition: String,
    pub(super) instance_owner: Uuid,
    pub(super) execution_token: Uuid,
    pub(super) global_lease_token: Uuid,
    pub(super) route_lease_token: Uuid,
    pub(super) global_fence_token: i64,
    pub(super) target_route_fence_token: i64,
    pub(super) selector: String,
    pub(super) snapshot_count: i32,
    pub(super) ttl_seconds: i32,
}

impl ProjectionLease {
    fn durable(&self) -> publication::PublicationLease<'_> {
        publication::PublicationLease {
            publication_id: self.publication_id,
            driver_operation_id: self.driver_operation_id,
            publication_kind: publication_kind(self.kind),
            target_workshop_id: self.workshop,
            target_projection_generation: self.generation,
            target_projection_digest: &self.projection_digest,
            instance_owner: self.instance_owner,
            execution_token: self.execution_token,
            global_lease_token: self.global_lease_token,
            route_lease_token: self.route_lease_token,
            global_fence_token: self.global_fence_token,
            target_route_fence_token: self.target_route_fence_token,
            selector: &self.selector,
            snapshot_count: self.snapshot_count,
            ttl_seconds: self.ttl_seconds,
        }
    }
}

/// Outcome of admitting a projection publication.
pub(super) enum ProjectionAdmission {
    Acquired(Box<ProjectionLease>),
    Replay(Value),
    Superseded(Value),
}

/// Durable label for one publication kind.
pub(super) const fn publication_kind(kind: RouteSetPublicationKind) -> &'static str {
    match kind {
        RouteSetPublicationKind::Projection => "projection",
        RouteSetPublicationKind::RecoveryMaintenance => "recovery-maintenance",
        RouteSetPublicationKind::RecoveryRestore => "recovery-restore",
        RouteSetPublicationKind::Startup => "startup",
    }
}

fn internal(error: impl std::fmt::Display) -> DriverError {
    DriverError::internal(error)
}

/// Admits one projection publication and freezes its fleet snapshot.
pub(super) async fn admit(
    store: &control_persistence::Store,
    request: &publication::AdmissionRequest<'_>,
    disposition: &str,
    ttl_seconds: i32,
) -> Result<ProjectionAdmission, DriverError> {
    if let Some(response) = publication::read_current_receipt(store, request, disposition)
        .await
        .map_err(internal)?
    {
        return Ok(ProjectionAdmission::Replay(response));
    }
    let kind = RouteSetPublicationKind::Projection;
    let row = publication::admit(store, request).await.map_err(internal)?;
    match row.outcome.as_str() {
        "acquired" => {
            let publication_id = row
                .publication_id
                .ok_or_else(|| internal("route-set publication identity is absent"))?;
            let driver_operation_id = row
                .driver_operation_id
                .ok_or_else(|| internal("route-set driver operation identity is absent"))?;
            let global_fence_token = row
                .global_fence_token
                .ok_or_else(|| internal("route-set global fence is absent"))?;
            let target_route_fence_token = row
                .target_route_fence_token
                .ok_or_else(|| internal("route-set route fence is absent"))?;
            let selector = row
                .selector
                .ok_or_else(|| internal("route-set selector is absent"))?;
            let snapshot_count = row
                .snapshot_count
                .ok_or_else(|| internal("route-set snapshot size is absent"))?;
            Ok(ProjectionAdmission::Acquired(Box::new(ProjectionLease {
                kind,
                publication_id,
                driver_operation_id,
                workshop: request.workshop_id,
                generation: request.projection_generation,
                projection_digest: request.projection_digest.to_owned(),
                disposition: disposition.to_owned(),
                instance_owner: request.instance_owner,
                execution_token: request.execution_token,
                global_lease_token: request.global_lease_token,
                route_lease_token: request.route_lease_token,
                global_fence_token,
                target_route_fence_token,
                selector,
                snapshot_count,
                ttl_seconds,
            })))
        }
        "replay" | "superseded" => {
            let response = publication::read_result(
                store,
                &publication::ResultRequest {
                    control_operation_id: request.control_operation_id,
                    workshop_id: request.workshop_id,
                    idempotency_key: request.idempotency_key,
                    request_digest: request.request_digest,
                    expected_generation: request.projection_generation,
                    expected_projection_digest: request.projection_digest,
                    expected_disposition: disposition,
                },
            )
            .await
            .map_err(internal)?
            .response
            .ok_or_else(|| internal("route-set publication result is absent"))?;
            if row.outcome == "replay" {
                Ok(ProjectionAdmission::Replay(response))
            } else {
                Ok(ProjectionAdmission::Superseded(response))
            }
        }
        "protocol_inactive" => Err(internal("route-set publication protocol is inactive")),
        _ => Err(DriverError::bad(
            "route-set publication admission was invalid",
        )),
    }
}

/// Renews the fenced publication lease.
pub(super) async fn renew(
    store: &control_persistence::Store,
    lease: &ProjectionLease,
) -> Result<(), DriverError> {
    if publication::renew(store, &lease.durable())
        .await
        .map_err(internal)?
    {
        return Ok(());
    }
    Err(internal("route-set publication lease was lost"))
}

/// Reads the same prior identity from disk and the running gateway worker.
pub(super) async fn observe_prior(
    route_root: &std::path::Path,
    observe_gateway: impl AsyncFnOnce() -> Result<
        crate::route_generation_fs::RunningRouteWorkerIdentity,
        DriverError,
    >,
) -> Result<(route_generation_fs::PriorSelector, Value), DriverError> {
    use crate::route_generation_fs::RunningRouteWorkerIdentity;
    let prior = route_generation_fs::observe_current_selector(route_root).map_err(internal)?;
    let identity =
        crate::startup_generation_fs::observe_prior_route_worker_identity(route_root, &prior)
            .map_err(internal)?
            .ok_or_else(|| {
                internal("route publication requires an initialized gateway identity")
            })?;
    if observe_gateway().await? != identity
        || route_generation_fs::observe_current_selector(route_root).map_err(internal)? != prior
    {
        return Err(internal("prior gateway identity or selector changed"));
    }
    let value = match identity {
        RunningRouteWorkerIdentity::Startup(value) => serde_json::to_value(value),
        RunningRouteWorkerIdentity::RouteSet(value) => serde_json::to_value(value),
        RunningRouteWorkerIdentity::ReleaseOverlay(value) => serde_json::to_value(value),
    }
    .map_err(internal)?;
    Ok((prior, value))
}

/// Publishes the frozen snapshot as one immutable generation and completes the
/// publication.
///
/// The caller supplies the rendered target routes; every other entry is
/// restaged from the snapshot exactly as it was applied, so the published set
/// differs from its predecessor only in the target workshop.
pub(super) async fn publish(
    store: &control_persistence::Store,
    route_root: &std::path::Path,
    lease: &ProjectionLease,
    target_rendered: &[u8],
    target_rendered_digest: &str,
    observe_gateway: impl AsyncFnOnce() -> Result<
        crate::route_generation_fs::RunningRouteWorkerIdentity,
        DriverError,
    >,
    reload_gateway: impl AsyncFnOnce(
        &crate::route_generation_fs::RouteSetGenerationIdentity,
    ) -> Result<(), DriverError>,
) -> Result<Value, DriverError> {
    let (prior, prior_identity) = observe_prior(route_root, observe_gateway).await?;
    publication::record_prior(
        store,
        &lease.durable(),
        &publication::PriorEvidence {
            selector: prior.target(),
            directory_device: i64::try_from(prior.directory_device()).map_err(internal)?,
            directory_inode: i64::try_from(prior.directory_inode()).map_err(internal)?,
            loaded_identity: Some(&prior_identity),
        },
    )
    .await
    .map_err(internal)?;

    let intent = RouteSetGenerationIntent::new(
        lease.publication_id,
        lease.kind,
        lease.global_fence_token,
        lease.workshop,
        lease.target_route_fence_token,
    )
    .map_err(internal)?;
    let mut directory =
        RouteSetGenerationDirectory::create_or_open(route_root, intent).map_err(internal)?;

    let plan = {
        let mut sealer = directory.begin_seal().map_err(internal)?;
        let mut after = None;
        let mut staged = 0_i32;
        loop {
            let rows = publication::read_snapshot(store, &lease.durable(), after, SNAPSHOT_PAGE)
                .await
                .map_err(internal)?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let carried;
                let contents = if row.is_target {
                    Some(target_rendered)
                } else if row.disposition == "present" {
                    carried = carry_forward(route_root, &prior, row)?;
                    Some(carried.as_slice())
                } else {
                    None
                };
                let rendered_digest = if row.is_target {
                    target_rendered_digest.to_owned()
                } else {
                    row.applied_rendered_digest
                        .clone()
                        .ok_or_else(|| internal("carried route baseline is absent"))?
                };
                stage_entry(&mut sealer, row, contents)?;
                publication::record_entry(
                    store,
                    &lease.durable(),
                    &publication::EntryEvidence {
                        workshop_id: row.workshop_id,
                        projection_generation: row.generation,
                        projection_digest: &row.projection_digest,
                        disposition: &row.disposition,
                        applied_rendered_digest: row.applied_rendered_digest.as_deref(),
                        rendered_digest: &rendered_digest,
                    },
                )
                .await
                .map_err(internal)?;
                staged += 1;
            }
            after = rows.last().map(|row| row.workshop_id);
        }
        if staged != lease.snapshot_count {
            return Err(internal(
                "snapshot page count did not match the frozen size",
            ));
        }
        sealer.finish().map_err(internal)?
    };

    let sealed = directory
        .seal(plan)
        .map_err(|failure| internal(failure.error))?;
    let evidence = sealed.evidence();
    publication::seal(
        store,
        &lease.durable(),
        &publication::SealEvidence {
            selector: &lease.selector,
            directory_device: i64::try_from(evidence.selector.directory_device())
                .map_err(internal)?,
            directory_inode: i64::try_from(evidence.selector.directory_inode())
                .map_err(internal)?,
            record_count: i32::try_from(evidence.route_count).map_err(internal)?,
            present_count: i32::try_from(evidence.present_route_count).map_err(internal)?,
            route_set_digest: &evidence.identity.route_set_digest,
        },
    )
    .await
    .map_err(internal)?;

    publication::start(store, &lease.durable())
        .await
        .map_err(internal)?;
    let (published, _prior) = sealed
        .publish(&prior)
        .map_err(|failure| internal(failure.error))?;
    let selected = published.observe_selected().map_err(internal)?;
    let loaded_identity = serde_json::to_value(&selected.identity).map_err(internal)?;
    reload_gateway(&selected.identity).await?;
    publication::observe(
        store,
        &lease.durable(),
        &publication::SelectedGeneration {
            selector: &lease.selector,
            directory_device: i64::try_from(selected.selector.directory_device())
                .map_err(internal)?,
            directory_inode: i64::try_from(selected.selector.directory_inode())
                .map_err(internal)?,
            loaded_identity: &loaded_identity,
        },
    )
    .await
    .map_err(internal)?;

    let finished = publication::finish(
        store,
        &lease.durable(),
        &publication::CompletionEvidence {
            route_set_digest: &selected.identity.route_set_digest,
            route_count: i32::try_from(selected.route_count).map_err(internal)?,
            present_count: i32::try_from(selected.present_route_count).map_err(internal)?,
            directory_device: selected.selector.directory_device(),
            directory_inode: selected.selector.directory_inode(),
            target: publication::EntryEvidence {
                workshop_id: lease.workshop,
                projection_generation: lease.generation,
                projection_digest: &lease.projection_digest,
                disposition: &lease.disposition,
                applied_rendered_digest: None,
                rendered_digest: target_rendered_digest,
            },
        },
    )
    .await
    .map_err(internal)?;
    finished
        .response
        .ok_or_else(|| internal("completed route-set publication has no response"))
}

/// Quarantines a publication whose effect outcome is unknown.
pub(super) async fn quarantine(
    store: &control_persistence::Store,
    lease: &ProjectionLease,
) -> Result<(), DriverError> {
    publication::quarantine(store, &lease.durable())
        .await
        .map_err(internal)?;
    Ok(())
}

fn stage_entry(
    sealer: &mut crate::route_set_generation_fs::RouteSetGenerationSealer<'_>,
    row: &publication::SnapshotRow,
    contents: Option<&[u8]>,
) -> Result<(), DriverError> {
    if row.applied_rendered_digest.is_none() {
        if !row.is_target || row.disposition != "present" {
            return Err(internal(
                "only the first publication target may lack a baseline",
            ));
        }
        return sealer
            .stage_initial_target_present(
                row.workshop_id,
                row.generation,
                &row.projection_digest,
                contents.ok_or_else(|| internal("target contents absent"))?,
            )
            .map(|_| ())
            .map_err(internal);
    }
    let applied = row
        .applied_rendered_digest
        .as_deref()
        .expect("checked baseline");
    match (row.disposition.as_str(), contents) {
        ("present", Some(contents)) => sealer
            .stage_present(
                row.workshop_id,
                row.generation,
                &row.projection_digest,
                applied,
                contents,
            )
            .map(|_| ())
            .map_err(internal),
        ("absent", None) => sealer
            .stage_absent(
                row.workshop_id,
                row.generation,
                &row.projection_digest,
                applied,
            )
            .map(|_| ())
            .map_err(internal),
        _ => Err(internal("snapshot entry disposition is invalid")),
    }
}

/// Reads one unchanged entry from the currently published generation.
///
/// An entry that is not the publication target must reappear byte for byte, so
/// it is carried forward from the generation the gateway is serving rather than
/// re-rendered. The applied digest recorded in the frozen snapshot is the
/// contract those bytes must satisfy.
fn carry_forward(
    route_root: &std::path::Path,
    prior: &route_generation_fs::PriorSelector,
    row: &publication::SnapshotRow,
) -> Result<Vec<u8>, DriverError> {
    let path = route_root
        .join(prior.target())
        .join(format!("{}.conf", row.workshop_id));
    let contents = std::fs::read(&path).map_err(|error| {
        internal(format!(
            "prior route set is missing an entry to carry forward: {error}"
        ))
    })?;
    let digest = format!("sha256:{:x}", sha2::Sha256::digest(&contents));
    if Some(digest.as_str()) != row.applied_rendered_digest.as_deref() {
        return Err(internal(
            "carried route entry does not match its applied digest",
        ));
    }
    Ok(contents)
}

#[cfg(test)]
#[path = "route_set_prior_tests.rs"]
mod prior_tests;

#[cfg(test)]
#[path = "route_set_initial_tests.rs"]
mod initial_tests;
