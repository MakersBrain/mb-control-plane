//! Whole-fleet immutable maintenance and candidate publication.
use super::*;
use crate::release_generation_fs::{ReleaseGenerationDirectory, ReleaseGenerationIntent, Sealed};
use crate::route_generation_fs::{
    PriorSelector, ReleaseOverlayKind, RunningRouteWorkerIdentity, observe_current_selector,
};
use crate::route_projection::{RouteDisposition, RouteProjection, RouteRuntime};
use control_persistence::driver_release_publication as ledger;

pub(super) struct Publication {
    candidate: Option<ReleaseGenerationDirectory<Sealed>>,
    maintenance: PriorSelector,
    fleet: Uuid,
    target: String,
    digest: String,
}
impl Publication {
    pub(super) fn candidate_digest(&self) -> &str {
        &self.digest
    }
}
fn device(value: u64) -> Result<i64, DriverError> {
    i64::try_from(value).map_err(DriverError::internal)
}
fn seal_args<'a>(
    kind: &'a str,
    e: &'a crate::release_generation_fs::SealedReleaseGeneration,
) -> Result<ledger::Sealed<'a>, DriverError> {
    Ok(ledger::Sealed {
        kind,
        selector: e.selector.target(),
        device: device(e.selector.directory_device())?,
        inode: device(e.selector.directory_inode())?,
        count: i32::try_from(e.route_count).map_err(DriverError::internal)?,
        digest: &e.identity.route_set_digest,
    })
}
async fn build(
    state: &DriverState,
    lease: &ReleaseDriverLease,
    fleet: Uuid,
    target: &str,
    kind: ReleaseOverlayKind,
    rows: &[ledger::Snapshot],
) -> Result<ReleaseGenerationDirectory<Sealed>, DriverError> {
    let intent = ReleaseGenerationIntent::new(
        fleet,
        lease.authority.driver_operation_id(),
        lease.authority.fence_token(),
        kind,
        target,
    )
    .map_err(DriverError::internal)?;
    let mut generation =
        ReleaseGenerationDirectory::create_or_open(&state.config.route_root, intent)
            .map_err(DriverError::internal)?;
    let mut sealer = generation.begin_seal().map_err(DriverError::internal)?;
    for row in rows {
        let projection = RouteProjection::parse(
            &row.canonical_projection,
            &row.projection_digest,
            RouteDisposition::Present,
        )?;
        let runtime = state.config.docker_resource(format!("odoo-{target}"));
        let paperless = state
            .config
            .docker_resource(format!("paperless-{}", tenant_key(row.workshop_id)));
        let rendered = match kind {
            ReleaseOverlayKind::Maintenance => projection.render_maintenance()?,
            ReleaseOverlayKind::Candidate => projection.render(Some(RouteRuntime {
                odoo_upstream: &runtime,
                paperless_upstream: row.paperless_enabled.then_some(paperless.as_str()),
            }))?,
        };
        let bytes = rendered
            .contents()
            .ok_or_else(|| DriverError::internal("release snapshot contains absent route"))?
            .as_bytes();
        let evidence = sealer
            .stage_route(
                row.workshop_id,
                row.generation,
                &row.projection_digest,
                &row.applied_rendered_digest,
                bytes,
            )
            .map_err(DriverError::internal)?;
        ledger::record(
            &state.persistence.store,
            &lease.authority,
            kind.as_str(),
            row,
            &evidence.rendered_digest,
        )
        .await
        .map_err(DriverError::internal)?;
    }
    let plan = sealer.finish().map_err(DriverError::internal)?;
    let sealed = generation
        .seal(plan)
        .map_err(|error| DriverError::internal(error.error))?;
    ledger::seal(
        &state.persistence.store,
        &lease.authority,
        &seal_args(kind.as_str(), sealed.sealed_evidence())?,
    )
    .await
    .map_err(DriverError::internal)?;
    Ok(sealed)
}
async fn publish(
    state: &DriverState,
    lease: &ReleaseDriverLease,
    fleet: Uuid,
    target: &str,
    kind: ReleaseOverlayKind,
    generation: ReleaseGenerationDirectory<Sealed>,
    prior: &PriorSelector,
) -> Result<PriorSelector, DriverError> {
    let evidence = generation.sealed_evidence().clone();
    ledger::start(&state.persistence.store, &lease.authority, kind.as_str())
        .await
        .map_err(DriverError::internal)?;
    let (_published, _previous) = generation
        .publish(prior)
        .map_err(|error| DriverError::internal(error.error))?;
    reload_gateway_runtime(state, &evidence.identity.route_set_digest).await?;
    observe_running_release_overlay_generation(state, &evidence.identity).await?;
    let observed =
        observe_current_selector(&state.config.route_root).map_err(DriverError::internal)?;
    if observed != evidence.selector {
        return Err(DriverError::internal(
            "release selector changed during gateway observation",
        ));
    }
    ledger::observe(
        &state.persistence.store,
        &lease.authority,
        fleet,
        target,
        &seal_args(kind.as_str(), &evidence)?,
    )
    .await
    .map_err(DriverError::internal)?;
    Ok(observed)
}
pub(super) async fn prepare(
    state: &DriverState,
    lease: &ReleaseDriverLease,
    fleet: Uuid,
    target: &str,
) -> Result<Publication, DriverError> {
    let rows = ledger::snapshot(&state.persistence.store, &lease.authority)
        .await
        .map_err(DriverError::internal)?;
    if rows.iter().map(|r| r.workshop_id).collect::<Vec<_>>() != lease.reserved_workshops
        || rows.iter().any(|r| r.target_slot != target)
    {
        return Err(DriverError::internal(
            "immutable release snapshot differs from admission",
        ));
    }
    let prior =
        observe_current_selector(&state.config.route_root).map_err(DriverError::internal)?;
    let disk_identity = crate::startup_generation_fs::observe_prior_route_worker_identity(
        &state.config.route_root,
        &prior,
    )
    .map_err(DriverError::internal)?;
    let running = observe_running_route_worker_identity(state).await?;
    if disk_identity.as_ref() != Some(&running) {
        return Err(DriverError::internal(
            "loaded release prior identity differs from selected immutable directory",
        ));
    }
    let identity = match running {
        RunningRouteWorkerIdentity::Startup(v) => serde_json::to_value(v),
        RunningRouteWorkerIdentity::ReleaseOverlay(v) => serde_json::to_value(v),
        RunningRouteWorkerIdentity::RouteSet(v) => serde_json::to_value(v),
    }
    .map_err(DriverError::internal)?;
    if prior != observe_current_selector(&state.config.route_root).map_err(DriverError::internal)? {
        return Err(DriverError::internal(
            "release prior selector changed during observation",
        ));
    }
    ledger::prior(
        &state.persistence.store,
        &lease.authority,
        prior.target(),
        device(prior.directory_device())?,
        device(prior.directory_inode())?,
        &identity,
    )
    .await
    .map_err(DriverError::internal)?;
    let maintenance = build(
        state,
        lease,
        fleet,
        target,
        ReleaseOverlayKind::Maintenance,
        &rows,
    )
    .await?;
    let maintenance = publish(
        state,
        lease,
        fleet,
        target,
        ReleaseOverlayKind::Maintenance,
        maintenance,
        &prior,
    )
    .await?;
    ledger::begin_effects(&state.persistence.store, &lease.authority)
        .await
        .map_err(DriverError::internal)?;
    let candidate = build(
        state,
        lease,
        fleet,
        target,
        ReleaseOverlayKind::Candidate,
        &rows,
    )
    .await?;
    let digest = candidate
        .sealed_evidence()
        .identity
        .route_set_digest
        .clone();
    Ok(Publication {
        candidate: Some(candidate),
        maintenance,
        fleet,
        target: target.to_owned(),
        digest,
    })
}
pub(super) async fn activate(
    state: &DriverState,
    lease: &ReleaseDriverLease,
    publication: &mut Publication,
) -> Result<(), DriverError> {
    let candidate = publication
        .candidate
        .take()
        .ok_or_else(|| DriverError::internal("release candidate already published"))?;
    publish(
        state,
        lease,
        publication.fleet,
        &publication.target,
        ReleaseOverlayKind::Candidate,
        candidate,
        &publication.maintenance,
    )
    .await?;
    Ok(())
}
