//! Observe the unchanged serving fleet before resuming a pre-isolation failure.
use super::*;
use crate::route_generation_fs;
use std::io::Read as _;

pub(super) async fn resume(
    state: &DriverState,
    _host_guard: &host_guard::SharedOdooHostGuard,
    request: &control_persistence::driver_release_operation::AdmissionRequest<'_>,
) -> Result<Option<ReleaseDriverLease>, DriverError> {
    let Some(expected) =
        control_persistence::driver_release_operation::pending_fleet_recovery_context(
            &state.persistence.store,
            request,
        )
        .await
        .map_err(DriverError::internal)?
    else {
        return Ok(None);
    };
    let runtime = expected
        .get("active_runtime")
        .ok_or_else(|| DriverError::internal("pending fleet runtime identity absent"))?;
    let field = |name| {
        runtime
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| DriverError::internal("pending fleet runtime identity incomplete"))
    };
    let slot = field("slot")?;
    if !matches!(slot, "blue" | "green") || state.config.backend != DriverBackendKind::Docker {
        return Ok(None);
    }
    let container = state.config.docker_resource(format!("odoo-{slot}"));
    let inspect = docker_inspect_container(state, &container).await?;
    if inspect.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
        return Ok(None);
    }
    for (pointer, value) in [
        ("/Config/Image", field("image_ref")?),
        ("/Image", field("image_config_digest")?),
        ("/Config/Labels/mb.image-digest", field("image_ref")?),
        ("/Config/Labels/mb.config-digest", field("config_digest")?),
        (
            "/Config/Labels/mb.workspace",
            state.config.workspace_namespace.as_str(),
        ),
        ("/Config/Labels/mb.kind", "odoo-release-runtime"),
    ] {
        if inspect.pointer(pointer).and_then(Value::as_str) != Some(value) {
            return Ok(None);
        }
    }
    let volume = field("extension_volume")?;
    if !inspect
        .get("Mounts")
        .and_then(Value::as_array)
        .is_some_and(|mounts| {
            mounts.iter().any(|mount| {
                mount.get("Destination").and_then(Value::as_str) == Some("/opt/mb-extension")
                    && mount.get("Type").and_then(Value::as_str) == Some("volume")
                    && mount.get("Name").and_then(Value::as_str) == Some(volume)
                    && mount.get("RW").and_then(Value::as_bool) == Some(false)
            })
        })
    {
        return Ok(None);
    }
    let (prior, identity) =
        route_set_application::observe_prior(&state.config.route_root, async || {
            gateway::observe_running_route_worker_identity(state).await
        })
        .await?;
    let routes = expected
        .get("routes")
        .and_then(Value::as_array)
        .ok_or_else(|| DriverError::internal("pending fleet route evidence absent"))?;
    for route in routes {
        let workshop = route
            .get("workshop_id")
            .and_then(Value::as_str)
            .and_then(|value| Uuid::parse_str(value).ok())
            .ok_or_else(|| DriverError::internal("pending fleet workshop identity invalid"))?;
        let path = state
            .config
            .route_root
            .join(prior.target())
            .join(format!("{workshop}.conf"));
        let metadata = std::fs::symlink_metadata(&path).map_err(DriverError::internal)?;
        if !metadata.is_file() || metadata.len() > 65_536 {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .map_err(DriverError::internal)?
            .take(65_537)
            .read_to_end(&mut bytes)
            .map_err(DriverError::internal)?;
        if bytes.len() > 65_536 {
            return Ok(None);
        }
        if route.get("rendered_digest").and_then(Value::as_str)
            != Some(format!("sha256:{:x}", sha2::Sha256::digest(&bytes)).as_str())
        {
            return Ok(None);
        }
    }
    if route_generation_fs::observe_current_selector(&state.config.route_root)
        .map_err(DriverError::internal)?
        != prior
    {
        return Ok(None);
    }
    let observed = json!({"runtime_container_id":inspect.get("Id").and_then(Value::as_str),
        "prior_selector":prior.target(),"prior_directory_device":prior.directory_device(),
        "prior_directory_inode":prior.directory_inode(),"prior_loaded_identity":identity});
    let result = control_persistence::driver_release_operation::reacquire_pending_fleet(
        &state.persistence.store,
        request,
        &expected,
        &observed,
    )
    .await
    .map_err(DriverError::internal)?;
    let reserved_workshops = result.reserved_workshops.clone();
    let Some(authority) = result.into_authority() else {
        return Ok(None);
    };
    let publication = control_persistence::driver_release_publication::admit(
        &state.persistence.store,
        &authority,
    )
    .await
    .map_err(DriverError::internal)?;
    if publication.reserved_workshops != reserved_workshops {
        return Err(DriverError::internal(
            "resumed fleet publication snapshot differs",
        ));
    }
    Ok(Some(ReleaseDriverLease {
        authority,
        fleet_run_id: request.fleet_run_id,
        reserved_workshops,
    }))
}
