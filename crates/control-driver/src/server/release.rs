use super::*;

use async_trait::async_trait;

use crate::executor_quiescence::{ReleaseExecutorBinding, ReleaseExecutorIdentity};
use crate::outbound_http::TraceRequestBuilderExt as _;

#[tracing::instrument(
    name = "deployment_driver.release.execute",
    skip_all,
    fields(
        release.route_reservations = lease.reserved_workshops.len(),
        release.route_reservations_match = tracing::field::Empty
    )
)]
pub(super) async fn release_fleet(
    state: &DriverState,
    payload: &Value,
    lease: &ReleaseDriverLease,
) -> Result<Value, DriverError> {
    renew_release_driver_lease(state, lease).await?;
    match payload.get("phase").and_then(Value::as_str) {
        Some("prepare-initial") => return prepare_initial_release(state, payload, lease).await,
        Some("adopt-fleet") => {}
        _ => return Err(DriverError::bad("invalid release fleet request")),
    }
    let fleet_run = payload_uuid(payload, "fleet_run_id")?;
    if lease.fleet_run_id != Some(fleet_run) {
        return Err(DriverError::internal(
            "release lease fleet identity differs from its payload",
        ));
    }
    let release_id = payload
        .get("release_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| DriverError::bad("release_id is required"))?;
    let run = control_persistence::driver_release_operation::fleet_run(
        &state.persistence.store,
        &lease.authority,
        fleet_run,
        release_id,
    )
    .await
    .map_err(DriverError::internal)?
    .ok_or_else(|| DriverError(StatusCode::NOT_FOUND, "fleet run not found".into()))?;
    if run.state() == "active" {
        return Ok(json!({"evidence":run.evidence(),"observed":true}));
    }
    if !matches!(run.state(), "preparing" | "activating") {
        return Err(DriverError::bad("fleet run is not adoptable"));
    }
    let fenced = control_persistence::driver_release_operation::fence_fleet_run(
        &state.persistence.store,
        &lease.authority,
        &run,
    )
    .await
    .map_err(DriverError::internal)?;
    if !fenced {
        return Err(DriverError::internal(
            "fleet run is fenced by another driver attempt",
        ));
    }
    let release_row = control_persistence::driver_release_operation::application_release(
        &state.persistence.store,
        &lease.authority,
        &run,
    )
    .await
    .map_err(DriverError::internal)?
    .ok_or_else(|| {
        DriverError(
            StatusCode::NOT_FOUND,
            "application release not found".into(),
        )
    })?;
    if release_row.status != "prepared" {
        return Err(DriverError::bad("application release is not prepared"));
    }
    let manifest: control_domain::release::ApplicationReleaseManifest =
        serde_json::from_value(release_row.manifest)
            .map_err(|_| DriverError::bad("stored release manifest is invalid"))?;
    manifest
        .validate()
        .map_err(|_| DriverError::bad("stored release manifest is invalid"))?;
    if manifest.release_id != release_id
        || manifest.odoo_runtime.subject_digest != release_row.odoo_subject_digest
    {
        return Err(DriverError::bad(
            "release identity does not match its manifest",
        ));
    }
    let tenants = release_tenants(state, lease, fleet_run, release_id).await?;
    if tenants.is_empty() {
        return Err(DriverError::bad("fleet run contains no tenants"));
    }
    if tenants.len() > control_domain::release::MAX_FLEET_TENANTS {
        return Err(DriverError::bad(
            "fleet release exceeds the bounded tenant limit",
        ));
    }
    if release_tenant_snapshot(&tenants) != *run.tenant_snapshot() {
        return Err(DriverError::bad(
            "fleet release tenant snapshot differs from its adoption ledger",
        ));
    }
    let tenant_workshops = release_tenant_workshops(&tenants)?;
    let reservations_match = tenant_workshops == lease.reserved_workshops;
    tracing::Span::current().record("release.route_reservations_match", reservations_match);
    if !reservations_match {
        return Err(DriverError::bad(
            "fleet release tenant set differs from its route reservation",
        ));
    }
    renew_release_driver_lease(state, lease).await?;
    let (runtime_platform, extension_platform, pair_qualification) =
        crate::release_orchestration::selected_release_platform(&manifest)
            .map_err(|error| DriverError::bad(error.to_string()))?;

    let active_slot = control_persistence::driver_release_operation::active_runtime_slot(
        &state.persistence.store,
        &lease.authority,
    )
    .await
    .map_err(DriverError::internal)?;
    let target_slot = if active_slot.as_ref().is_some_and(|row| row.0 == "blue") {
        "green"
    } else {
        "blue"
    };
    // Rehearse against isolated snapshots while the current fleet is serving.
    let extension_volume = materialize_extension(state, &manifest, &lease.authority).await?;
    for tenant in &tenants {
        renew_release_driver_lease(state, lease).await?;
        drain_workshop_operations(state, tenant.workshop_id).await?;
        let required = match control_persistence::driver_release_operation::required_tenant_addons(
            &state.persistence.tenant_ledger,
            tenant.workshop_id,
            tenant.id,
        )
        .await
        .map_err(DriverError::internal)?
        {
            Some(required) => required,
            None => {
                let pool = database_pool(state, &tenant.database_ref).await?;
                let required = control_persistence::driver_release_database_identity::ReleaseDatabaseIdentityReader::new(pool)
                    .required_addons(tenant.workshop_id, &manifest.addons).await.map_err(DriverError::internal)?;
                control_persistence::driver_release_operation::record_required_tenant_addons(
                    &state.persistence.tenant_ledger,
                    &lease.authority,
                    tenant,
                    &required,
                )
                .await
                .map_err(DriverError::internal)?;
                required
            }
        };
        super::release_rehearsal::rehearse(state, tenant, &manifest, &extension_volume, &required)
            .await?;
    }
    let mut publication =
        super::release_route_publication::prepare(state, lease, fleet_run, target_slot).await?;
    let prior_runtime = control_persistence::driver_release_operation::active_runtime_identity(
        &state.persistence.store,
        &lease.authority,
    )
    .await
    .map_err(DriverError::internal)?
    .ok_or_else(|| DriverError::internal("active fleet runtime identity is absent"))?;
    super::release_runtime_quiescence::quiesce_prior_runtime(state, lease, &prior_runtime).await?;

    let runtime_role = release_runtime_role(&manifest.odoo_runtime.subject_digest);
    let (runtime_password, runtime_role_authority) =
        ensure_release_runtime_role(state, &runtime_role, lease).await?;

    for upgrade in [false, true] {
        for tenant in &tenants {
            renew_release_driver_lease(state, lease).await?;
            if let Err(error) = prepare_release_tenant(
                state,
                tenant,
                &manifest,
                &extension_volume,
                &runtime_role_authority,
                &runtime_password,
                lease,
                &publication,
                upgrade,
            )
            .await
            {
                renew_release_driver_lease(state, lease).await?;
                // Recovery is fleet-wide. Never restore one database and attempt to
                // restart a process shared by tenants that may have different schemas.
                let failure = control_persistence::driver_release_operation::ReleaseTenantPreparationFailure::RecoveryRequired;
                renew_release_driver_lease(state, lease).await?;
                match control_persistence::driver_release_operation::fail_release_tenant_preparation(
                &state.persistence.tenant_ledger,
                &lease.authority,
                tenant,
                failure,
            )
            .await
            .map_err(DriverError::internal)?
            {
                control_persistence::driver_release_operation::ReleaseTenantPreparationFailureOutcome::Recorded
                | control_persistence::driver_release_operation::ReleaseTenantPreparationFailureOutcome::Replayed => {}
                control_persistence::driver_release_operation::ReleaseTenantPreparationFailureOutcome::AuthorityLost => {
                    return Err(DriverError::internal("release activation authority was lost"));
                }
                control_persistence::driver_release_operation::ReleaseTenantPreparationFailureOutcome::IdentityMismatch => {
                    return Err(DriverError::internal("release tenant identity differs from durable release identity"));
                }
                control_persistence::driver_release_operation::ReleaseTenantPreparationFailureOutcome::PhaseConflict => {
                    return Err(DriverError::internal("release tenant failure phase conflicts with durable state"));
                }
            }
                control_persistence::driver_release_operation::pause_fleet_run(
                    &state.persistence.store,
                    &lease.authority,
                    &run,
                )
                .await
                .map_err(DriverError::internal)?;
                return Err(error);
            }
        }
    }

    renew_release_driver_lease(state, lease).await?;
    let runtime_container = state.config.docker_resource(format!("odoo-{target_slot}"));
    ensure_release_runtime(
        state,
        &runtime_container,
        &selected_runtime_reference(&manifest)?,
        &extension_volume,
        &runtime_role,
        &runtime_password,
        false,
    )
    .await?;
    for tenant in &tenants {
        renew_release_driver_lease(state, lease).await?;
        smoke_release_runtime(state, &runtime_container, tenant).await?;
    }

    renew_release_driver_lease(state, lease).await?;
    let changed = control_persistence::driver_release_operation::begin_activation(
        &state.persistence.store,
        &lease.authority,
        &run,
        target_slot,
    )
    .await
    .map_err(DriverError::internal)?;
    if !changed && run.state() != "activating" {
        return Err(DriverError::internal(
            "fleet activation transition lost its compare-and-set",
        ));
    }
    if matches!(state.backend, RuntimeBackend::Docker) {
        docker_ensure_restart_policy(
            state,
            &runtime_container,
            DockerRestartPolicy::UnlessStopped,
        )
        .await?;
    } else {
        ensure_release_runtime(
            state,
            &runtime_container,
            &selected_runtime_reference(&manifest)?,
            &extension_volume,
            &runtime_role,
            &runtime_password,
            true,
        )
        .await?;
    }
    let prepared_tenants = release_tenant_evidence(&tenants);
    let existing_intent = control_persistence::driver_release_operation::activation_intent(
        &state.persistence.store,
        &lease.authority,
        &run,
    )
    .await
    .map_err(DriverError::internal)?;
    let intent = if let Some(existing) = existing_intent {
        if existing.prepared_tenants() != &prepared_tenants
            || existing.driver_fence_token() != Some(lease.authority.fence_token())
            || existing.target_slot() != target_slot
        {
            return Err(DriverError::internal(
                "stored fleet activation intent tenant set drifted",
            ));
        }
        if existing.gateway_identity_version() != Some(1) {
            return Err(DriverError::internal(
                "legacy fleet activation intent requires reconciliation",
            ));
        }
        existing
    } else {
        let digest = publication.candidate_digest().to_owned();
        let action_id = Uuid::new_v4();
        control_persistence::driver_release_operation::create_activation_intent(
            &state.persistence.store,
            &lease.authority,
            &run,
            &control_persistence::driver_release_operation::NewActivationIntent {
                id: Uuid::new_v4(),
                target_slot,
                odoo_subject_digest: &manifest.odoo_runtime.subject_digest,
                extension_subject_digest: &manifest.extension_bundle.subject_digest,
                pair_qualification_digest: &pair_qualification.qualification_digest,
                prepared_tenants: &prepared_tenants,
                gateway_configuration_digest: &digest,
                driver_action_id: action_id,
            },
        )
        .await
        .map_err(DriverError::internal)?
        .ok_or_else(|| DriverError::internal("release activation authority was lost"))?
    };
    let gateway_digest = intent.gateway_configuration_digest().to_owned();
    let action_id = intent.driver_action_id();
    if gateway_digest != publication.candidate_digest() {
        return Err(DriverError::internal(
            "activation intent differs from sealed immutable candidate",
        ));
    }
    super::release_route_publication::activate(state, lease, &mut publication).await?;
    let changed = control_persistence::driver_release_operation::observe_activation_intent(
        &state.persistence.store,
        &lease.authority,
        &intent,
    )
    .await
    .map_err(DriverError::internal)?;
    if !changed {
        return Err(DriverError::internal(
            "fleet activation intent observation lost its compare-and-set",
        ));
    }
    renew_release_driver_lease(state, lease).await?;
    if let Some((old_slot, _)) = &active_slot {
        let old_container = state.config.docker_resource(format!("odoo-{old_slot}"));
        match &state.backend {
            RuntimeBackend::Docker => {
                if docker_container_exists(state, &old_container).await? {
                    docker_ensure_restart_policy(state, &old_container, DockerRestartPolicy::No)
                        .await?;
                    docker_stop_container(state, &old_container).await?;
                }
            }
            RuntimeBackend::Quadlet(backend) => {
                backend.set_odoo_boot_selected(old_slot, false).await?;
            }
        }
    }
    renew_release_driver_lease(state, lease).await?;
    let evidence = json!({
        "release_id":release_id,
        "odoo_subject_digest":manifest.odoo_runtime.subject_digest,
        "extension_subject_digest":manifest.extension_bundle.subject_digest,
        "odoo_manifest_digest":runtime_platform.manifest_digest,
        "odoo_config_digest":runtime_platform.config_digest,
        "extension_manifest_digest":extension_platform.manifest_digest,
        "extension_config_digest":extension_platform.config_digest,
        "payload_digest":extension_platform.payload_digest,
        "extension_volume":extension_volume,
        "pair_qualification_digest":pair_qualification.qualification_digest,
        "bridge_contract_digest":manifest.bridge_contract_digest,
        "installed_addon_versions":manifest.addons,
        "runtime_key":"shared-odoo",
        "target_slot":target_slot,
        "runtime_container":runtime_container,
        "runtime_role":runtime_role,
        "runtime_deployment_ref":selected_runtime_reference(&manifest)?,
        "runtime_config_digest":release_runtime_config_digest(state, &selected_runtime_reference(&manifest)?, &runtime_role, &runtime_password),
        "prepared_tenants":prepared_tenants,
        "fleet_generation":run.fleet_generation(),
        "tenant_snapshot":run.tenant_snapshot(),
        "gateway_configuration_digest":gateway_digest,
        "driver_action_id":action_id,
        "driver_operation_id":lease.authority.driver_operation_id(),
        "driver_fence_token":lease.authority.fence_token(),
        "old_runtime_database_access_revoked":true,
        "tenant_recovery_verified":true,
        "candidate_smoke_verified":true
        ,"candidate_restart_policy":"unless-stopped"
        ,"retained_restart_policy":"no"
    });
    Ok(json!({"evidence":evidence}))
}

async fn prepare_initial_release(
    state: &DriverState,
    payload: &Value,
    lease: &ReleaseDriverLease,
) -> Result<Value, DriverError> {
    if crate::release_orchestration::validate_target_snapshot(
        crate::release_orchestration::ReleaseTarget::Initial,
        lease.reserved_workshops.is_empty(),
    )
    .is_err()
    {
        return Err(DriverError::internal(
            "initial release unexpectedly owns workshop route reservations",
        ));
    }
    let release_id = payload
        .get("release_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| DriverError::bad("release_id is required"))?;
    let expected_manifest_digest = payload
        .get("manifest_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| DriverError::bad("manifest_digest is required"))?;
    let release_row = control_persistence::driver_release_operation::initial_application_release(
        &state.persistence.store,
        &lease.authority,
        release_id,
    )
    .await
    .map_err(DriverError::internal)?
    .ok_or_else(|| {
        DriverError(
            StatusCode::NOT_FOUND,
            "application release not found".into(),
        )
    })?;
    if !matches!(
        release_row.status.as_str(),
        "preflighting" | "canary" | "prepared"
    ) || release_row.manifest_digest != expected_manifest_digest
    {
        return Err(DriverError::bad(
            "initial runtime preparation requires the verified preflight release",
        ));
    }
    let manifest: control_domain::release::ApplicationReleaseManifest =
        serde_json::from_value(release_row.manifest)
            .map_err(|_| DriverError::bad("stored release manifest is invalid"))?;
    manifest
        .validate()
        .map_err(|_| DriverError::bad("stored release manifest is invalid"))?;
    if manifest.release_id != release_id
        || manifest.odoo_runtime.subject_digest != release_row.odoo_subject_digest
    {
        return Err(DriverError::bad(
            "release identity does not match its manifest",
        ));
    }
    let registry_version =
        i32::try_from(manifest.capability_registry_version).map_err(DriverError::internal)?;
    let extension_volume = require_initial_empty_fleet_before(
        || async {
            control_persistence::driver_release_operation::initial_release_preparable(
                &state.persistence.store,
                &lease.authority,
                release_id,
                registry_version,
            )
            .await
            .map_err(DriverError::internal)
        },
        || async {
            renew_release_driver_lease(state, lease).await?;
            materialize_extension(state, &manifest, &lease.authority).await
        },
    )
    .await?;
    let (runtime_platform, extension_platform, pair_qualification) =
        crate::release_orchestration::selected_release_platform(&manifest)
            .map_err(|error| DriverError::bad(error.to_string()))?;
    if let Some(prepared) = control_persistence::driver_release_operation::prepared_initial_runtime(
        &state.persistence.store,
        &lease.authority,
        release_id,
    )
    .await
    .map_err(DriverError::internal)?
    {
        let mut evidence = prepared.evidence;
        if prepared.odoo_subject_digest == manifest.odoo_runtime.subject_digest
            && evidence.get("manifest_digest").and_then(Value::as_str)
                == Some(expected_manifest_digest)
        {
            evidence["driver_operation_id"] = json!(lease.authority.driver_operation_id());
            evidence["driver_fence_token"] = json!(lease.authority.fence_token());
            return Ok(json!({"evidence":evidence,"observed":true}));
        }
        return Err(DriverError::bad(
            "prepared initial runtime evidence drifted",
        ));
    }
    let runtime_role = release_runtime_role(&manifest.odoo_runtime.subject_digest);
    let (runtime_password, _runtime_role_authority) =
        ensure_release_runtime_role(state, &runtime_role, lease).await?;
    let slot_selection = control_persistence::driver_release_operation::initial_runtime_slot(
        &state.persistence.store,
        &lease.authority,
        release_id,
        registry_version,
    )
    .await
    .map_err(DriverError::internal)?;
    let target_slot = match slot_selection {
        control_persistence::driver_release_operation::InitialRuntimeSlotSelection::Available(
            slot,
        ) => slot,
        control_persistence::driver_release_operation::InitialRuntimeSlotSelection::AuthorityLost => {
            return Err(DriverError::internal(
                "release activation authority was lost",
            ));
        }
        control_persistence::driver_release_operation::InitialRuntimeSlotSelection::NotPreparable => {
            return Err(DriverError::bad(
                "initial runtime preparation requires an active registry and completely empty fleet",
            ));
        }
        control_persistence::driver_release_operation::InitialRuntimeSlotSelection::Unavailable => {
            return Err(DriverError::bad(
                "no reusable initial runtime slot is available",
            ));
        }
    };
    let runtime_container = state.config.docker_resource(format!("odoo-{target_slot}"));
    renew_release_driver_lease(state, lease).await?;
    ensure_release_runtime(
        state,
        &runtime_container,
        &selected_runtime_reference(&manifest)?,
        &extension_volume,
        &runtime_role,
        &runtime_password,
        false,
    )
    .await?;
    if matches!(state.backend, RuntimeBackend::Docker) {
        let inspect = docker_inspect_container(state, &runtime_container).await?;
        if !initial_runtime_inspection_matches(
            &inspect,
            &selected_runtime_reference(&manifest)?,
            &runtime_platform.config_digest,
            &extension_volume,
        ) {
            return Err(DriverError::internal(
                "initial release runtime inspection did not match the prepared image",
            ));
        }
    }
    renew_release_driver_lease(state, lease).await?;
    let evidence = json!({
        "release_id":release_id,
        "odoo_subject_digest":manifest.odoo_runtime.subject_digest,
        "extension_subject_digest":manifest.extension_bundle.subject_digest,
        "extension_volume":extension_volume,
        "odoo_manifest_digest":runtime_platform.manifest_digest,
        "odoo_config_digest":runtime_platform.config_digest,
        "extension_manifest_digest":extension_platform.manifest_digest,
        "extension_config_digest":extension_platform.config_digest,
        "payload_digest":extension_platform.payload_digest,
        "pair_qualification_digest":pair_qualification.qualification_digest,
        "bridge_contract_digest":manifest.bridge_contract_digest,
        "installed_addon_versions":manifest.addons,
        "manifest_digest":expected_manifest_digest,
        "runtime_key":"shared-odoo",
        "target_slot":target_slot,
        "runtime_container":runtime_container,
        "runtime_role":runtime_role,
        "runtime_deployment_ref":selected_runtime_reference(&manifest)?,
        "runtime_config_digest":release_runtime_config_digest(state, &selected_runtime_reference(&manifest)?, &runtime_role, &runtime_password),
        "provenance_verified":true,
        "runtime_inspection_verified":true,
        "verification":"empty_fleet_runtime_started_and_inspected"
        ,"driver_operation_id":lease.authority.driver_operation_id()
        ,"driver_fence_token":lease.authority.fence_token()
    });
    let installed_addon_versions =
        serde_json::to_value(&manifest.addons).map_err(DriverError::internal)?;
    let prepared = control_persistence::driver_release_operation::record_prepared_initial_runtime(
        &state.persistence.store,
        &lease.authority,
        &control_persistence::driver_release_operation::NewPreparedInitialRuntime {
            target_slot: &target_slot,
            release_id,
            registry_version,
            odoo_subject_digest: &manifest.odoo_runtime.subject_digest,
            odoo_manifest_digest: &runtime_platform.manifest_digest,
            odoo_config_digest: &runtime_platform.config_digest,
            extension_subject_digest: &manifest.extension_bundle.subject_digest,
            extension_manifest_digest: &extension_platform.manifest_digest,
            extension_config_digest: &extension_platform.config_digest,
            payload_digest: &extension_platform.payload_digest,
            extension_volume: &extension_volume,
            pair_qualification_digest: &pair_qualification.qualification_digest,
            bridge_contract_digest: &manifest.bridge_contract_digest,
            installed_addon_versions: &installed_addon_versions,
            evidence: &evidence,
        },
    )
    .await
    .map_err(DriverError::internal)?;
    match prepared {
        control_persistence::driver_release_operation::PrepareInitialRuntimeOutcome::Recorded => {}
        control_persistence::driver_release_operation::PrepareInitialRuntimeOutcome::AuthorityLost => {
            return Err(DriverError::internal(
                "release activation authority was lost",
            ));
        }
        control_persistence::driver_release_operation::PrepareInitialRuntimeOutcome::NotPreparable => {
            return Err(DriverError::bad(
                "initial runtime preparation requires an active registry and completely empty fleet",
            ));
        }
        control_persistence::driver_release_operation::PrepareInitialRuntimeOutcome::SlotOccupied => {
            return Err(DriverError::bad("initial runtime slot is already occupied"));
        }
    }
    Ok(json!({"evidence":evidence}))
}

async fn require_initial_empty_fleet_before<T, Check, CheckFuture, Effect, EffectFuture>(
    check: Check,
    effect: Effect,
) -> Result<T, DriverError>
where
    Check: FnOnce() -> CheckFuture,
    CheckFuture: Future<Output = Result<bool, DriverError>>,
    Effect: FnOnce() -> EffectFuture,
    EffectFuture: Future<Output = Result<T, DriverError>>,
{
    if !check().await? {
        return Err(DriverError::bad(
            "initial runtime preparation requires an active registry and completely empty fleet",
        ));
    }
    effect().await
}

pub(super) fn initial_runtime_inspection_matches(
    inspect: &Value,
    expected_image: &str,
    expected_config: &str,
    expected_extension_volume: &str,
) -> bool {
    inspect.pointer("/State/Running").and_then(Value::as_bool) == Some(true)
        && inspect.pointer("/Config/Image").and_then(Value::as_str) == Some(expected_image)
        && inspect.get("Image").and_then(Value::as_str) == Some(expected_config)
        && inspect
            .pointer("/HostConfig/ReadonlyRootfs")
            .and_then(Value::as_bool)
            == Some(true)
        && inspect
            .get("Mounts")
            .and_then(Value::as_array)
            .is_some_and(|mounts| {
                mounts.iter().any(|mount| {
                    mount.get("Type").and_then(Value::as_str) == Some("volume")
                        && mount.get("Name").and_then(Value::as_str)
                            == Some(expected_extension_volume)
                        && mount.get("Destination").and_then(Value::as_str)
                            == Some("/opt/mb-extension")
                        && mount.get("RW").and_then(Value::as_bool) == Some(false)
                })
            })
}

type ReleaseTenant = control_persistence::driver_release_operation::ReleaseTenant;

async fn release_tenants(
    state: &DriverState,
    lease: &ReleaseDriverLease,
    fleet_run: Uuid,
    release_id: &str,
) -> Result<Vec<ReleaseTenant>, DriverError> {
    control_persistence::driver_release_operation::tenants(
        &state.persistence.store,
        &lease.authority,
        fleet_run,
        release_id,
    )
    .await
    .map_err(DriverError::internal)
}

fn release_tenant_snapshot(tenants: &[ReleaseTenant]) -> Value {
    let mut tenants = tenants.iter().collect::<Vec<_>>();
    tenants.sort_by_key(|tenant| (tenant.workshop_id, tenant.database_id));
    Value::Array(
        tenants
        .into_iter()
        .map(|tenant| {
            json!({
                "workshop_id":tenant.workshop_id,
                "database_id":tenant.database_id,
                "database_ref":tenant.database_ref,
                "paperless_enabled":tenant.component_scope.iter().any(|value| value == "paperless"),
            })
        })
        .collect(),
    )
}

fn release_tenant_workshops(tenants: &[ReleaseTenant]) -> Result<Vec<Uuid>, DriverError> {
    let mut workshops = tenants
        .iter()
        .map(|tenant| tenant.workshop_id)
        .collect::<Vec<_>>();
    workshops.sort_unstable();
    if workshops.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(DriverError::bad(
            "fleet release contains duplicate workshop route reservations",
        ));
    }
    Ok(workshops)
}

pub(super) fn release_runtime_role(image_digest: &str) -> String {
    format!("mb_runtime_{}", &image_digest[7..23])
}

pub(super) fn odoo_configuration(
    state: &DriverState,
    runtime_role: &str,
    runtime_password: &str,
) -> Result<String, DriverError> {
    let values = [
        ("db_host", state.config.postgres_host.as_str()),
        ("db_port", &state.config.postgres_port.to_string()),
        ("db_user", runtime_role),
        ("db_password", runtime_password),
    ];
    for (_, value) in &values {
        if value.is_empty()
            || value.len() > 1024
            || !value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':')
            })
        {
            return Err(DriverError::internal("unsafe Odoo configuration value"));
        }
    }
    Ok(format!(
        "[options]\ndb_host = {}\ndb_port = {}\ndb_user = {}\ndb_password = {}\n",
        state.config.postgres_host, state.config.postgres_port, runtime_role, runtime_password
    ))
}

async fn materialize_extension(
    state: &DriverState,
    manifest: &control_domain::release::ApplicationReleaseManifest,
    authority: &control_persistence::driver_release_operation::Lease,
) -> Result<String, DriverError> {
    const MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
    let (runtime, extension, _) = crate::release_orchestration::selected_release_platform(manifest)
        .map_err(|error| DriverError::bad(error.to_string()))?;
    let runtime_ref = selected_runtime_reference(manifest)?;
    let extension_ref = selected_image_reference(
        &manifest.extension_bundle.oci_ref,
        &extension.manifest_digest,
    )?;
    for (subject_ref, subject_digest, selected_ref, selected_digest, config_digest) in [
        (
            &manifest.odoo_runtime.deployment_ref,
            &manifest.odoo_runtime.subject_digest,
            &runtime_ref,
            &runtime.manifest_digest,
            &runtime.config_digest,
        ),
        (
            &manifest.extension_bundle.oci_ref,
            &manifest.extension_bundle.subject_digest,
            &extension_ref,
            &extension.manifest_digest,
            &extension.config_digest,
        ),
    ] {
        docker_pull_image(state, subject_ref).await?;
        verify_engine_image_identity(
            &docker_inspect_image(state, subject_ref).await?,
            subject_digest,
            config_digest,
        )?;
        // Admission signs the subject/selected-manifest tuple. Pull and execute
        // that exact child rather than relying on optional Engine Descriptor
        // metadata (which is absent with the classic image store).
        docker_pull_image(state, selected_ref).await?;
        let selected_inspect = docker_inspect_image(state, selected_ref).await?;
        verify_selected_engine_image_identity(&selected_inspect, selected_digest, config_digest)?;
    }
    if state.config.extension_helper_image.contains("@sha256:") {
        docker_pull_image(state, &state.config.extension_helper_image).await?;
    }
    let volume = state.config.docker_resource(format!(
        "ext-{}-{}",
        &extension.manifest_digest[7..23],
        &extension.payload_digest[7..23]
    ));
    let preparation = match control_persistence::driver_release_operation::admit_extension_volume_preparation(
        &state.persistence.store,
        authority,
        &control_persistence::driver_release_operation::ExtensionVolumePreparationRequest {
            volume_name: &volume,
            release_id: &manifest.release_id,
            extension_manifest_digest: &extension.manifest_digest,
            payload_digest: &extension.payload_digest,
        },
    )
    .await
    .map_err(DriverError::internal)?
    {
        control_persistence::driver_release_operation::ExtensionVolumeAdmission::Acquired(preparation)
        | control_persistence::driver_release_operation::ExtensionVolumeAdmission::Replayed(preparation) => preparation,
        control_persistence::driver_release_operation::ExtensionVolumeAdmission::Busy => {
            return Err(DriverError::bad("extension volume has an active preparation lease"));
        }
        control_persistence::driver_release_operation::ExtensionVolumeAdmission::IdentityConflict => {
            return Err(DriverError::bad("extension volume has conflicting immutable identity"));
        }
        control_persistence::driver_release_operation::ExtensionVolumeAdmission::AuthorityLost => {
            return Err(DriverError::internal("extension-volume preparation lost release authority"));
        }
    };
    for _ in 0..16 {
        let claim = match control_persistence::driver_release_operation::claim_failed_extension_volume_gc(
            &state.persistence.store,
            authority,
            Uuid::new_v4(),
        )
        .await
        .map_err(DriverError::internal)?
        {
            control_persistence::driver_release_operation::ExtensionVolumeGcClaimOutcome::Claimed(claim)
            | control_persistence::driver_release_operation::ExtensionVolumeGcClaimOutcome::Replayed(claim) => claim,
            control_persistence::driver_release_operation::ExtensionVolumeGcClaimOutcome::Empty => break,
            control_persistence::driver_release_operation::ExtensionVolumeGcClaimOutcome::AuthorityLost => {
                return Err(DriverError::internal("extension-volume garbage collection lost release authority"));
            }
        };
        // Both a deletion and a definite absence authorize durable completion.
        let _deleted = docker_delete_extension_volume(state, claim.volume_name()).await?;
        match control_persistence::driver_release_operation::complete_extension_volume_gc(
            &state.persistence.store,
            authority,
            &claim,
        )
        .await
        .map_err(DriverError::internal)?
        {
            control_persistence::driver_release_operation::ExtensionVolumeGcCompletion::Completed
            | control_persistence::driver_release_operation::ExtensionVolumeGcCompletion::Replayed => {}
            control_persistence::driver_release_operation::ExtensionVolumeGcCompletion::AuthorityLost => {
                return Err(DriverError::internal("extension-volume garbage collection lost release authority"));
            }
            control_persistence::driver_release_operation::ExtensionVolumeGcCompletion::ClaimLost => {
                return Err(DriverError::internal("extension-volume garbage-collection claim was fenced"));
            }
        }
    }
    if docker_volume_exists(state, &volume).await? {
        let verifier = state
            .config
            .docker_resource(format!("ext-verify-{}", &extension.manifest_digest[7..19]));
        run_docker_job(state, &verifier, json!({
            "Image":state.config.extension_helper_image,
            "Entrypoint":["/usr/local/bin/control-extension-helper"],
            "Cmd":["verify","--staged","/target","--target","/target","--manifest","/target/manifest.json","--expected-payload",extension.payload_digest,"--max-files","20000","--max-file-bytes","67108864","--max-bytes",MAX_ARCHIVE_BYTES.to_string(),"--write-marker-last","/target/.mb-complete"],
            "User":"0:0","NetworkDisabled":true,
            "HostConfig":{"NetworkMode":"none","ReadonlyRootfs":true,"CapDrop":["ALL"],"PidsLimit":64,"Memory":536870912,"Tmpfs":{"/tmp":"rw,noexec,nosuid,size=64m"},"Binds":[format!("{volume}:/target:ro")]}
        })).await?;
        match control_persistence::driver_release_operation::record_verified_extension_volume(
            &state.persistence.store,
            authority,
            &preparation,
        )
        .await
        .map_err(DriverError::internal)?
        {
            control_persistence::driver_release_operation::ExtensionVolumeVerification::Recorded
            | control_persistence::driver_release_operation::ExtensionVolumeVerification::Replayed => {}
            control_persistence::driver_release_operation::ExtensionVolumeVerification::AuthorityLost => {
                return Err(DriverError::internal("extension-volume verification lost release authority"));
            }
            control_persistence::driver_release_operation::ExtensionVolumeVerification::LeaseLost => {
                return Err(DriverError::bad("extension volume preparation lease expired before verification"));
            }
        }
        return Ok(volume);
    }
    docker_create_extension_volume(
        state,
        &volume,
        &extension.manifest_digest,
        &extension.payload_digest,
    )
    .await?;
    let source = state
        .config
        .docker_resource(format!("ext-source-{}", &extension.manifest_digest[7..19]));
    if docker_container_exists(state, &source).await? {
        docker_delete_container(state, &source).await?;
    }
    docker_create_container(state, &source, DockerRestartPolicy::No, json!({
        "Image":extension_ref,
        "Entrypoint":["/bin/false"],
        "Cmd":[],
        "NetworkDisabled":true,
        "Labels":{"mb.kind":"odoo-extension-source"},
        "HostConfig":{"NetworkMode":"none","ReadonlyRootfs":true,"CapDrop":["ALL"],"PidsLimit":16,"Memory":134217728}
    })).await?;
    let extraction = async {
        let archive = tokio::time::timeout(
            Duration::from_secs(120),
            docker_get_archive_bounded(state, &source, "/payload/.", MAX_ARCHIVE_BYTES),
        ).await.map_err(|_| DriverError::bad("extension extraction exceeded its time limit"))??;
        // Docker's archive API writes directly into the otherwise empty target
        // volume; no executable from the transport image is ever started.
        let staging = state
            .config
            .docker_resource(format!("ext-stage-{}", &extension.manifest_digest[7..19]));
        docker_create_container(state, &staging, DockerRestartPolicy::No, json!({
            "Image":state.config.extension_helper_image,
            "Entrypoint":["/bin/false"],"Cmd":[],"NetworkDisabled":true,
            "HostConfig":{"NetworkMode":"none","ReadonlyRootfs":true,"CapDrop":["ALL"],"Binds":[format!("{volume}:/target")]}
        })).await?;
        let put = docker_put_archive(state, &staging, "/target", archive).await;
        let cleanup = docker_delete_container(state, &staging).await;
        put?; cleanup?;
        let helper = state
            .config
            .docker_resource(format!("ext-helper-{}", &extension.manifest_digest[7..19]));
        run_docker_job(state, &helper, json!({
            "Image":state.config.extension_helper_image,
            "Entrypoint":["/usr/local/bin/control-extension-helper"],
            "Cmd":["seal","--staged","/target","--target","/target","--manifest","/target/manifest.json","--expected-payload",extension.payload_digest,"--max-files","20000","--max-file-bytes","67108864","--max-bytes",MAX_ARCHIVE_BYTES.to_string(),"--write-marker-last","/target/.mb-complete"],
            "User":"0:0",
            "NetworkDisabled":true,
            "Labels":{"mb.kind":"odoo-extension-helper","mb.payload":extension.payload_digest},
            "HostConfig":{"NetworkMode":"none","ReadonlyRootfs":true,"CapDrop":["ALL"],"PidsLimit":64,"Memory":536870912,"Tmpfs":{"/tmp":"rw,noexec,nosuid,size=64m"},"Binds":[format!("{volume}:/target")]}
        })).await?;
        Ok::<(), DriverError>(())
    }.await;
    let cleanup = docker_delete_container(state, &source).await;
    extraction?;
    cleanup?;
    match control_persistence::driver_release_operation::record_verified_extension_volume(
        &state.persistence.store,
        authority,
        &preparation,
    )
    .await
    .map_err(DriverError::internal)?
    {
        control_persistence::driver_release_operation::ExtensionVolumeVerification::Recorded
        | control_persistence::driver_release_operation::ExtensionVolumeVerification::Replayed => {}
        control_persistence::driver_release_operation::ExtensionVolumeVerification::AuthorityLost => {
            return Err(DriverError::internal("extension-volume verification lost release authority"));
        }
        control_persistence::driver_release_operation::ExtensionVolumeVerification::LeaseLost => {
            return Err(DriverError::bad("extension volume preparation lease expired before verification"));
        }
    }
    Ok(volume)
}

fn selected_image_reference(
    subject_reference: &str,
    selected_digest: &str,
) -> Result<String, DriverError> {
    let (repository, _) = subject_reference
        .rsplit_once('@')
        .ok_or_else(|| DriverError::bad("release image reference is not digest pinned"))?;
    Ok(format!("{repository}@{selected_digest}"))
}

pub(super) fn selected_runtime_reference(
    manifest: &control_domain::release::ApplicationReleaseManifest,
) -> Result<String, DriverError> {
    let (runtime, _, _) = crate::release_orchestration::selected_release_platform(manifest)
        .map_err(|error| DriverError::bad(error.to_string()))?;
    selected_image_reference(
        &manifest.odoo_runtime.deployment_ref,
        &runtime.manifest_digest,
    )
}

fn verify_engine_image_identity(
    inspect: &Value,
    expected_subject: &str,
    expected_config: &str,
) -> Result<(), DriverError> {
    if inspect.get("Id").and_then(Value::as_str) != Some(expected_config) {
        return Err(DriverError::bad(
            "selected image configuration digest differs from the release contract",
        ));
    }
    let suffix = format!("@{expected_subject}");
    if !inspect
        .get("RepoDigests")
        .and_then(Value::as_array)
        .is_some_and(|values| {
            values.iter().any(|value| {
                value
                    .as_str()
                    .is_some_and(|reference| reference.ends_with(&suffix))
            })
        })
    {
        return Err(DriverError::bad(
            "local image subject digest differs from the release contract",
        ));
    }
    Ok(())
}

fn verify_selected_engine_image_identity(
    inspect: &Value,
    expected_manifest: &str,
    expected_config: &str,
) -> Result<(), DriverError> {
    verify_engine_image_identity(inspect, expected_manifest, expected_config)?;
    if let Some(descriptor) = inspect.get("Descriptor").filter(|value| !value.is_null())
        && descriptor.get("digest").and_then(Value::as_str) != Some(expected_manifest)
    {
        return Err(DriverError::bad(
            "selected image descriptor differs from the release contract",
        ));
    }
    Ok(())
}

async fn ensure_release_runtime_role(
    state: &DriverState,
    role: &str,
    lease: &ReleaseDriverLease,
) -> Result<
    (
        String,
        control_persistence::driver_release_operation::ReleaseRuntimeRole,
    ),
    DriverError,
> {
    if !control_persistence::driver_postgres::safe_identifier(role) {
        return Err(DriverError::bad("unsafe release runtime role"));
    }
    let directory = runtime_secret_root(&state.config.job_secret_root)
        .expect("validated job-secret root has a parent")
        .join("releases");
    secure_directory(&directory).map_err(DriverError::internal)?;
    let password_path = directory.join(role);
    let role_observation = control_persistence::driver_release_operation::release_runtime_role(
        &state.persistence.store,
        &state.persistence.postgres,
        &lease.authority,
        role,
    )
    .await
    .map_err(DriverError::internal)?;
    let (exists, bound_role) = match role_observation {
        control_persistence::driver_release_operation::RuntimeRoleObservation::Present(role) => {
            (true, role)
        }
        control_persistence::driver_release_operation::RuntimeRoleObservation::Absent(role) => {
            (false, role)
        }
        control_persistence::driver_release_operation::RuntimeRoleObservation::AuthorityLost => {
            return Err(DriverError::internal(
                "release activation authority was lost",
            ));
        }
        control_persistence::driver_release_operation::RuntimeRoleObservation::RoleMismatch => {
            return Err(DriverError::internal(
                "release runtime role differs from durable release identity",
            ));
        }
    };
    if exists && !password_path.is_file() {
        return Err(DriverError::internal(
            "release runtime role exists without its credential",
        ));
    }
    let password = secret_value(&password_path, 48).map_err(DriverError::internal)?;
    let bridge_token = secret_value(&state.config.odoo_bridge_token_path, 65_536)
        .map_err(DriverError::internal)?;
    write_secret(&directory.join("bridge-token"), &bridge_token).map_err(DriverError::internal)?;
    if !exists {
        let created = control_persistence::driver_release_operation::create_release_runtime_role(
            &state.persistence.store,
            &state.persistence.postgres,
            &lease.authority,
            &bound_role,
            &password,
        )
        .await
        .map_err(DriverError::internal)?;
        if created
            == control_persistence::driver_release_operation::RuntimeRoleCreation::AuthorityLost
        {
            return Err(DriverError::internal(
                "release activation authority was lost",
            ));
        }
        if created
            == control_persistence::driver_release_operation::RuntimeRoleCreation::RoleMismatch
        {
            return Err(DriverError::internal(
                "release runtime role differs from durable release identity",
            ));
        }
    }
    Ok((password, bound_role))
}

fn exact_release_tenant_preparation(
    outcome: control_persistence::driver_release_operation::ReleaseTenantPreparationOutcome,
) -> Result<control_persistence::driver_release_operation::ReleaseTenantPreparation, DriverError> {
    match outcome {
        control_persistence::driver_release_operation::ReleaseTenantPreparationOutcome::Ready(
            preparation,
        ) => Ok(preparation),
        control_persistence::driver_release_operation::ReleaseTenantPreparationOutcome::AuthorityLost => {
            Err(DriverError::internal("release activation authority was lost"))
        }
        control_persistence::driver_release_operation::ReleaseTenantPreparationOutcome::IdentityMismatch => {
            Err(DriverError::internal("release tenant identity differs from durable release identity"))
        }
        control_persistence::driver_release_operation::ReleaseTenantPreparationOutcome::PhaseConflict => {
            Err(DriverError::internal("release tenant preparation phase conflicts with durable state"))
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "one tenant under a single release authority"
)]
async fn prepare_release_tenant(
    state: &DriverState,
    tenant: &ReleaseTenant,
    manifest: &control_domain::release::ApplicationReleaseManifest,
    extension_volume: &str,
    runtime_role_authority: &control_persistence::driver_release_operation::ReleaseRuntimeRole,
    runtime_password: &str,
    lease: &ReleaseDriverLease,
    _publication: &super::release_route_publication::Publication,
    upgrade: bool,
) -> Result<(), DriverError> {
    let runtime_role = runtime_role_authority.name();
    renew_release_driver_lease(state, lease).await?;
    let required_addons =
        match control_persistence::driver_release_operation::required_tenant_addons(
            &state.persistence.tenant_ledger,
            tenant.workshop_id,
            tenant.id,
        )
        .await
        .map_err(DriverError::internal)?
        {
            Some(required) => required,
            None => {
                let pool = database_pool(state, &tenant.database_ref).await?;
                let required = control_persistence::driver_release_database_identity::ReleaseDatabaseIdentityReader::new(pool)
                .required_addons(tenant.workshop_id, &manifest.addons).await.map_err(DriverError::internal)?;
                control_persistence::driver_release_operation::record_required_tenant_addons(
                    &state.persistence.tenant_ledger,
                    &lease.authority,
                    tenant,
                    &required,
                )
                .await
                .map_err(DriverError::internal)?;
                required
            }
        };
    let mut preparation = exact_release_tenant_preparation(
        control_persistence::driver_release_operation::release_tenant_preparation(
            &state.persistence.tenant_ledger,
            &lease.authority,
            tenant,
        )
        .await
        .map_err(DriverError::internal)?,
    )?;
    if preparation.phase()
        == control_persistence::driver_release_operation::ReleaseTenantPreparationPhase::Pending
    {
        renew_release_driver_lease(state, lease).await?;
        preparation = exact_release_tenant_preparation(
            control_persistence::driver_release_operation::advance_release_tenant_preparation(
                &state.persistence.tenant_ledger,
                &lease.authority,
                tenant,
                &preparation,
                control_persistence::driver_release_operation::ReleaseTenantPreparationAdvance::BeginIsolation,
            )
            .await
            .map_err(DriverError::internal)?,
        )?;
    }
    if preparation.phase()
        == control_persistence::driver_release_operation::ReleaseTenantPreparationPhase::Isolating
    {
        renew_release_driver_lease(state, lease).await?;
        drain_workshop_operations(state, tenant.workshop_id).await?;
        isolate_release_database(state, tenant, runtime_role_authority, lease).await?;
        renew_release_driver_lease(state, lease).await?;
        preparation = exact_release_tenant_preparation(
            control_persistence::driver_release_operation::advance_release_tenant_preparation(
                &state.persistence.tenant_ledger,
                &lease.authority,
                tenant,
                &preparation,
                control_persistence::driver_release_operation::ReleaseTenantPreparationAdvance::IsolationCompleted,
            )
            .await
            .map_err(DriverError::internal)?,
        )?;
    }
    if preparation.phase()
        == control_persistence::driver_release_operation::ReleaseTenantPreparationPhase::BackingUp
    {
        renew_release_driver_lease(state, lease).await?;
        let receipt = create_recovery_set(
            state,
            tenant.workshop_id,
            tenant.backup_recovery_id,
            &tenant.database_ref,
            "backup",
            &tenant.component_scope,
        )
        .await?;
        if !control_persistence::driver_release_operation::record_release_backup_receipt(
            &state.persistence.tenant_ledger,
            &lease.authority,
            tenant,
            &preparation,
            &receipt,
        )
        .await
        .map_err(DriverError::internal)?
        {
            return Err(DriverError::internal(
                "release backup receipt authority was lost",
            ));
        }
        renew_release_driver_lease(state, lease).await?;
        preparation = exact_release_tenant_preparation(
            control_persistence::driver_release_operation::advance_release_tenant_preparation(
                &state.persistence.tenant_ledger,
                &lease.authority,
                tenant,
                &preparation,
                control_persistence::driver_release_operation::ReleaseTenantPreparationAdvance::BackupCompleted {
                    recovery_point_id: tenant.backup_recovery_id,
                },
            )
            .await
            .map_err(DriverError::internal)?,
        )?;
    }
    if !upgrade {
        return Ok(());
    }
    if preparation.phase()
        == control_persistence::driver_release_operation::ReleaseTenantPreparationPhase::Upgrading
    {
        renew_release_driver_lease(state, lease).await?;
        control_persistence::driver_release_operation::mark_tenant_upgrade_started(
            &state.persistence.tenant_ledger,
            &lease.authority,
            tenant,
        )
        .await
        .map_err(DriverError::internal)?;
        preparation = exact_release_tenant_preparation(
            control_persistence::driver_release_operation::release_tenant_preparation(
                &state.persistence.tenant_ledger,
                &lease.authority,
                tenant,
            )
            .await
            .map_err(DriverError::internal)?,
        )?;
        run_odoo_release_upgrade(
            state,
            tenant,
            lease,
            &selected_runtime_reference(manifest)?,
            extension_volume,
            runtime_role,
            runtime_password,
        )
        .await?;
        renew_release_driver_lease(state, lease).await?;
        preparation = exact_release_tenant_preparation(
            control_persistence::driver_release_operation::advance_release_tenant_preparation(
                &state.persistence.tenant_ledger,
                &lease.authority,
                tenant,
                &preparation,
                control_persistence::driver_release_operation::ReleaseTenantPreparationAdvance::UpgradeCompleted,
            )
            .await
            .map_err(DriverError::internal)?,
        )?;
    }
    if preparation.phase()
        == control_persistence::driver_release_operation::ReleaseTenantPreparationPhase::Verifying
    {
        renew_release_driver_lease(state, lease).await?;
        verify_release_database(state, tenant, &required_addons).await?;
        renew_release_driver_lease(state, lease).await?;
        preparation = exact_release_tenant_preparation(
            control_persistence::driver_release_operation::advance_release_tenant_preparation(
                &state.persistence.tenant_ledger,
                &lease.authority,
                tenant,
                &preparation,
                control_persistence::driver_release_operation::ReleaseTenantPreparationAdvance::VerificationCompleted(
                    control_persistence::driver_release_operation::VerifiedReleaseTenant {
                        odoo_subject_digest: &manifest.odoo_runtime.subject_digest,
                        extension_subject_digest: &manifest.extension_bundle.subject_digest,
                        addon_versions: &required_addons,
                        postconditions: &manifest.required_postconditions,
                    },
                ),
            )
            .await
            .map_err(DriverError::internal)?,
        )?;
    }
    if preparation.phase()
        != control_persistence::driver_release_operation::ReleaseTenantPreparationPhase::Prepared
    {
        return Err(DriverError::bad("tenant adoption is not preparable"));
    }
    Ok(())
}

async fn isolate_release_database(
    state: &DriverState,
    tenant: &ReleaseTenant,
    runtime_role: &control_persistence::driver_release_operation::ReleaseRuntimeRole,
    lease: &ReleaseDriverLease,
) -> Result<(), DriverError> {
    let isolated = control_persistence::driver_release_operation::isolate_release_database(
        &state.persistence.store,
        &state.persistence.postgres,
        &lease.authority,
        tenant,
        runtime_role,
    )
    .await
    .map_err(DriverError::internal)?;
    let isolated = match isolated {
        control_persistence::driver_release_operation::ReleaseDatabaseIsolation::Isolated(
            isolated,
        ) => isolated,
        control_persistence::driver_release_operation::ReleaseDatabaseIsolation::AuthorityLost => {
            return Err(DriverError::internal(
                "release activation authority was lost",
            ));
        }
        control_persistence::driver_release_operation::ReleaseDatabaseIsolation::IdentityMismatch => {
            return Err(DriverError::internal(
                "release database identity differs from durable release identity",
            ));
        }
    };
    drain_database_sessions(state, &tenant.database_ref).await?;
    match control_persistence::driver_release_operation::verify_release_database_isolation(
        &state.persistence.store,
        &state.persistence.postgres,
        &lease.authority,
        &isolated,
    )
    .await
    .map_err(DriverError::internal)?
    {
        control_persistence::driver_release_operation::ReleaseDatabaseIsolationProof::Verified => {
            Ok(())
        }
        control_persistence::driver_release_operation::ReleaseDatabaseIsolationProof::AuthorityLost => {
            Err(DriverError::internal(
                "release activation authority was lost",
            ))
        }
        control_persistence::driver_release_operation::ReleaseDatabaseIsolationProof::IdentityMismatch => {
            Err(DriverError::internal(
                "release database identity differs from durable release identity",
            ))
        }
        control_persistence::driver_release_operation::ReleaseDatabaseIsolationProof::PrivilegeDrift => {
            Err(DriverError::internal(
                "database isolation privilege proof failed",
            ))
        }
    }
}

#[derive(Debug)]
struct ReleaseUpgradeJobRequest {
    container: String,
    body: Value,
    odoo_configuration: String,
}

pub(super) fn release_upgrade_command() -> Vec<&'static str> {
    vec![
        "/bin/sh",
        "-ec",
        "exec odoo --database=\"$MB_ODOO_DATABASE\" --stop-after-init --no-http --no-database-list --addons-path=/opt/mb-extension/addons,/usr/lib/python3/dist-packages/odoo/addons --update=all --without-demo=all",
    ]
}

#[expect(
    clippy::too_many_arguments,
    reason = "the pure builder records one explicit immutable dispatch boundary"
)]
fn release_upgrade_job_request(
    tenant: &ReleaseTenant,
    executor: &ReleaseExecutorBinding,
    base_odoo_configuration: &str,
    image: &str,
    extension_volume: &str,
    runtime_role: &str,
    postgres_host: &str,
    postgres_port: u16,
    docker_network: &str,
    odoo_volume: &str,
    container: String,
) -> ReleaseUpgradeJobRequest {
    ReleaseUpgradeJobRequest {
        container,
        odoo_configuration: format!(
            "{}{}",
            base_odoo_configuration,
            executor.odoo_configuration_line()
        ),
        body: json!({
            "Image":image,
            "Cmd": release_upgrade_command(),
            "Env":[
                format!("MB_ODOO_DATABASE={}",tenant.database_ref),
                format!("HOST={postgres_host}"),
                format!("PORT={postgres_port}"),
                format!("USER={runtime_role}"),
                "ODOO_RC=/run/mb-job-secrets/odoo.conf".to_owned(),
                "PYTHONPATH=/opt/mb-extension/python".to_owned(),
                executor.postgres_environment(),
                "MB_CONTROL_BRIDGE_TOKEN_FILE=/run/mb-job-secrets/bridge-token".to_owned()
            ],
            "Labels": executor.labels().as_object().cloned().unwrap_or_default().into_iter().chain(serde_json::Map::from_iter([
                ("mb.kind".to_owned(), json!("odoo-release-upgrade")),
                ("mb.workshop".to_owned(), json!(tenant.workshop_id.to_string())),
                ("mb.database".to_owned(), json!(tenant.database_id.to_string())),
            ])).collect::<serde_json::Map<String, Value>>(),
            "HostConfig":{
                "NetworkMode":docker_network,
                "ReadonlyRootfs":true,
                "Binds":[format!("{odoo_volume}:/var/lib/odoo"),format!("{extension_volume}:/opt/mb-extension:ro")],
                "Tmpfs":{"/tmp":"rw,noexec,nosuid,size=64m","/var/run/odoo":"rw,noexec,nosuid,size=16m"},
                "CapDrop":["ALL"]
            }
        }),
    }
}

#[async_trait]
trait ReleaseUpgradeDispatcher: Sync {
    async fn dispatch(&self, request: ReleaseUpgradeJobRequest) -> Result<(), DriverError>;
}

async fn dispatch_release_upgrade<D: ReleaseUpgradeDispatcher>(
    dispatcher: &D,
    request: ReleaseUpgradeJobRequest,
) -> Result<(), DriverError> {
    dispatcher.dispatch(request).await
}

struct LiveReleaseUpgradeDispatcher<'a> {
    state: &'a DriverState,
}

#[async_trait]
impl ReleaseUpgradeDispatcher for LiveReleaseUpgradeDispatcher<'_> {
    async fn dispatch(&self, request: ReleaseUpgradeJobRequest) -> Result<(), DriverError> {
        let bridge_token = secret_value(&self.state.config.odoo_bridge_token_path, 65_536)
            .map_err(DriverError::internal)?;
        run_docker_job_with_secrets(
            self.state,
            &request.container,
            request.body,
            &[
                ("odoo.conf", request.odoo_configuration.as_str()),
                ("bridge-token", bridge_token.as_str()),
            ],
        )
        .await
    }
}

async fn run_odoo_release_upgrade(
    state: &DriverState,
    tenant: &ReleaseTenant,
    lease: &ReleaseDriverLease,
    image: &str,
    extension_volume: &str,
    runtime_role: &str,
    runtime_password: &str,
) -> Result<(), DriverError> {
    let executor = ReleaseExecutorIdentity::new(
        lease
            .fleet_run_id
            .ok_or_else(|| DriverError::internal("release executor fleet identity is absent"))?,
        lease.authority.driver_operation_id(),
        lease.authority.fence_token(),
        tenant.id,
    )
    .map_err(DriverError::internal)?
    .binding();
    let container = state.config.docker_resource(format!(
        "release-upgrade-{}",
        &tenant.id.simple().to_string()[..12]
    ));
    let request = release_upgrade_job_request(
        tenant,
        &executor,
        &odoo_configuration(state, runtime_role, runtime_password)?,
        image,
        extension_volume,
        runtime_role,
        &state.config.postgres_host,
        state.config.postgres_port,
        &state.config.docker_network,
        &state.config.odoo_volume,
        container,
    );
    dispatch_release_upgrade(&LiveReleaseUpgradeDispatcher { state }, request).await
}

async fn verify_release_database(
    state: &DriverState,
    tenant: &ReleaseTenant,
    required_addons: &std::collections::BTreeMap<String, String>,
) -> Result<(), DriverError> {
    let pool = database_pool(state, &tenant.database_ref).await?;
    control_persistence::driver_release_database_identity::ReleaseDatabaseIdentityReader::new(pool)
        .verify(tenant.workshop_id, required_addons)
        .await
        .map(|_| ())
        .map_err(DriverError::internal)
}

/// Rebuilds retained runtime files from the existing credential, never rotating it.
pub(super) fn restore_retained_runtime_configuration(
    state: &DriverState,
    image: &str,
    role: &str,
    expected_digest: &str,
) -> Result<(), DriverError> {
    if !control_persistence::driver_postgres::safe_identifier(role) {
        return Err(DriverError::internal("retained runtime role is invalid"));
    }
    let directory = runtime_secret_root(&state.config.job_secret_root)
        .ok_or_else(|| DriverError::internal("retained runtime secret root is invalid"))?
        .join("releases");
    let password = std::fs::read_to_string(directory.join(role)).map_err(DriverError::internal)?;
    let password = password.trim();
    if password.is_empty()
        || release_runtime_config_digest(state, image, role, password) != expected_digest
    {
        return Err(DriverError::internal(
            "retained runtime credential differs from its recorded configuration",
        ));
    }
    let bridge = std::fs::read_to_string(&state.config.odoo_bridge_token_path)
        .map_err(DriverError::internal)?;
    if bridge.trim().is_empty() {
        return Err(DriverError::internal(
            "retained runtime bridge credential is absent",
        ));
    }
    write_protected_configuration(
        &directory.join(format!("{role}.conf")),
        &odoo_configuration(state, role, password)?,
    )
    .map_err(DriverError::internal)?;
    write_secret(&directory.join("bridge-token"), bridge.trim()).map_err(DriverError::internal)
}

async fn ensure_release_runtime(
    state: &DriverState,
    container: &str,
    image: &str,
    extension_volume: &str,
    runtime_role: &str,
    runtime_password: &str,
    boot_selected: bool,
) -> Result<(), DriverError> {
    let release_secret_directory = runtime_secret_root(&state.config.job_secret_root)
        .expect("validated job-secret root has a parent")
        .join("releases");
    secure_directory(&release_secret_directory).map_err(DriverError::internal)?;
    // Initial release preparation precedes the first tenant provisioning, which
    // normally creates this directory. Docker still requires the empty mount
    // source to exist before it can start the bootstrap runtime.
    secure_directory(
        &runtime_secret_root(&state.config.job_secret_root)
            .expect("validated job-secret root has a parent")
            .join("odoo-clients"),
    )
    .map_err(DriverError::internal)?;
    let configuration_name = format!("{runtime_role}.conf");
    write_protected_configuration(
        &release_secret_directory.join(&configuration_name),
        &odoo_configuration(state, runtime_role, runtime_password)?,
    )
    .map_err(DriverError::internal)?;
    let config_digest = release_runtime_config_digest(state, image, runtime_role, runtime_password);
    let mut environment = vec![
        format!("HOST={}", state.config.postgres_host),
        format!("PORT={}", state.config.postgres_port),
        format!("USER={runtime_role}"),
        format!("MB_CONTROL_API_URL={}", state.config.control_internal_url),
        "MB_ODOO_CLIENT_TOKEN_ROOT=/run/mb-odoo-client-secrets".into(),
        "MB_CONTROL_BRIDGE_TOKEN_FILE=/run/mb-release-secrets/bridge-token".into(),
        format!("ODOO_RC=/run/mb-release-secrets/{configuration_name}"),
        "PYTHONPATH=/opt/mb-extension/python".into(),
    ];
    if state.config.postgres_ca_source.is_some() {
        environment.push("PGSSLMODE=verify-full".into());
        environment.push("PGSSLROOTCERT=/run/mb-postgres-ca/postgres-ca.crt".into());
    }
    if let RuntimeBackend::Quadlet(backend) = &state.backend {
        let slot = container
            .strip_suffix("-blue")
            .map(|_| "blue")
            .or_else(|| container.strip_suffix("-green").map(|_| "green"))
            .ok_or_else(|| DriverError::internal("Odoo slot container name is invalid"))?;
        backend
            .ensure_odoo_slot(&OdooSlotDesired {
                slot: slot.into(),
                container_name: container.into(),
                image: image.into(),
                config_digest,
                environment: environment
                    .iter()
                    .map(|entry| {
                        entry
                            .split_once('=')
                            .map(|(key, value)| (key.into(), value.into()))
                            .ok_or_else(|| DriverError::internal("invalid Odoo environment entry"))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                secret_directory: release_secret_directory,
                client_secret_directory: Path::new(&state.config.runtime_secret_source)
                    .join("runtime/odoo-clients"),
                postgres_ca: state.config.postgres_ca_source.clone(),
                extension_volume: extension_volume.into(),
                data_volume: state.config.odoo_volume.clone(),
                network: state.config.docker_network.clone(),
                boot_selected,
            })
            .await?;
        return Ok(());
    }
    if docker_container_exists(state, container).await? {
        let inspect = docker_inspect_container(state, container).await?;
        if inspect
            .pointer("/Config/Labels/mb.config-digest")
            .and_then(Value::as_str)
            != Some(&config_digest)
        {
            docker_stop_container(state, container).await?;
            docker_delete_container(state, container).await?;
        } else if inspect.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
            docker_start_container(state, container).await?;
        }
    }
    if !docker_container_exists(state, container).await? {
        let mut mounts = vec![
            secret_mount_payload(
                state.config.backend,
                &state.config.runtime_secret_source,
                &Path::new("runtime").join("releases"),
                "/run/mb-release-secrets",
            )?,
            secret_mount_payload(
                state.config.backend,
                &state.config.runtime_secret_source,
                &Path::new("runtime").join("odoo-clients"),
                "/run/mb-odoo-client-secrets",
            )?,
        ];
        if let Some(ca_mount) = build_postgres_ca_mount(state.config.postgres_ca_source.as_deref())?
        {
            mounts.push(ca_mount);
        }
        docker_create_container(
            state,
            container,
            DockerRestartPolicy::No,
            json!({
                "Image":image,
                "Cmd":[
                    "odoo","--no-database-list","--addons-path=/opt/mb-extension/addons,/usr/lib/python3/dist-packages/odoo/addons","--load=base,web,mb_dbfilter_gateway","--proxy-mode"
                ],
                "Env":environment,
                "Labels":{
                    "mb.kind":"odoo-release-runtime",
                    "mb.config-digest":config_digest,
                    "mb.image-digest":image
                },
                "HostConfig":{
                    "NetworkMode":state.config.docker_network,
                    "ReadonlyRootfs":true,
                    "Binds":[format!("{}:/var/lib/odoo",state.config.odoo_volume),format!("{extension_volume}:/opt/mb-extension:ro")],
                    "Tmpfs":{"/tmp":"rw,noexec,nosuid,size=64m","/var/run/odoo":"rw,noexec,nosuid,size=16m"},
                    "CapDrop":["ALL"],
                    "GroupAdd":["0"],
                    "Mounts":mounts
                }
            }),
        )
        .await?;
        docker_start_container(state, container).await?;
    }
    Ok(())
}

pub(super) fn release_runtime_config_digest(
    state: &DriverState,
    image: &str,
    runtime_role: &str,
    runtime_password: &str,
) -> String {
    format!(
        "sha256:{:x}",
        Sha256::digest(
            format!(
                "{image}\0{runtime_role}\0{runtime_password}\0{}\0driver-secret-runtime-v2",
                state.config.runtime_secret_source
            )
            .as_bytes()
        )
    )
}

async fn smoke_release_runtime(
    state: &DriverState,
    container: &str,
    tenant: &ReleaseTenant,
) -> Result<(), DriverError> {
    smoke_release_runtime_identity(state, container, tenant.workshop_id, &tenant.database_ref).await
}

pub(super) async fn smoke_release_runtime_identity(
    state: &DriverState,
    container: &str,
    workshop: Uuid,
    database_ref: &str,
) -> Result<(), DriverError> {
    let tenant_bridge_token = std::fs::read_to_string(
        state
            .config
            .secret_root
            .join("docker")
            .join(workshop.to_string())
            .join("odoo"),
    )
    .map_err(DriverError::internal)?
    .trim()
    .to_owned();
    if tenant_bridge_token.is_empty() {
        return Err(DriverError::internal(
            "tenant bridge credential is empty during release verification",
        ));
    }
    let client = super::startup::odoo_readiness_client()?;
    for _ in 0..90 {
        let runtime_url = match state.backend {
            RuntimeBackend::Docker => format!("http://{container}:8069"),
            RuntimeBackend::Quadlet(_) => {
                if container.ends_with("-blue") {
                    "http://127.0.0.1:18069".into()
                } else if container.ends_with("-green") {
                    "http://127.0.0.1:18070".into()
                } else {
                    return Err(DriverError::internal("invalid Odoo slot runtime name"));
                }
            }
        };
        let response = super::startup::odoo_readiness_request(
            &client,
            format!("{runtime_url}/mb_control/v1/health"),
            database_ref,
            &tenant_bridge_token,
            None,
        )?
        .with_current_trace_context()
        .send()
        .await;
        if let Ok(response) = response
            && response.status().is_success()
            && let Ok(body) = response.json::<Value>().await
            && body.get("status").and_then(Value::as_str) == Some("ready")
            && body.get("database").and_then(Value::as_str) == Some(database_ref)
            && body.get("workshop_id").and_then(Value::as_str)
                == Some(workshop.to_string().as_str())
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err(DriverError::internal(
        "candidate runtime failed an isolated tenant smoke test",
    ))
}

/// One read-only readiness observation for reconciliation. Unlike the normal
/// release path this does not retry under a fixed reconciliation claim.
pub(super) async fn observe_release_runtime_identity_once(
    state: &DriverState,
    container: &str,
    workshop: Uuid,
    database_ref: &str,
    tenant_bridge_token: &str,
) -> Result<bool, DriverError> {
    if tenant_bridge_token.is_empty() {
        return Ok(false);
    }
    let runtime_url = match state.backend {
        RuntimeBackend::Docker => format!("http://{container}:8069"),
        RuntimeBackend::Quadlet(_) if container.ends_with("-blue") => {
            "http://127.0.0.1:18069".into()
        }
        RuntimeBackend::Quadlet(_) if container.ends_with("-green") => {
            "http://127.0.0.1:18070".into()
        }
        RuntimeBackend::Quadlet(_) => return Ok(false),
    };
    let response = super::startup::odoo_readiness_request(
        &super::startup::odoo_readiness_client()?,
        format!("{runtime_url}/mb_control/v1/health"),
        database_ref,
        tenant_bridge_token,
        None,
    )?
    .with_current_trace_context()
    .send()
    .await;
    let Ok(response) = response else {
        return Ok(false);
    };
    if !response.status().is_success() {
        return Ok(false);
    }
    let body = response
        .json::<Value>()
        .await
        .map_err(DriverError::internal)?;
    Ok(body.get("status").and_then(Value::as_str) == Some("ready")
        && body.get("database").and_then(Value::as_str) == Some(database_ref)
        && body.get("workshop_id").and_then(Value::as_str) == Some(workshop.to_string().as_str()))
}

fn release_tenant_evidence(tenants: &[ReleaseTenant]) -> Value {
    Value::Array(
        tenants
            .iter()
            .map(|tenant| {
                json!({
                    "adoption_id":tenant.id,
                    "workshop_id":tenant.workshop_id,
                    "database_id":tenant.database_id,
                    "database_ref":tenant.database_ref,
                    "public_hostname":tenant.public_hostname,
                })
            })
            .collect(),
    )
}

pub(super) fn route_set_digest<'a>(routes: impl Iterator<Item = (Uuid, &'a [u8])>) -> String {
    let digest_input = routes
        .map(|(workshop, route)| format!("{workshop}:{}", String::from_utf8_lossy(route)))
        .collect::<Vec<_>>()
        .join("\n");
    format!("sha256:{:x}", Sha256::digest(digest_input.as_bytes()))
}

/// Forward recovery is entered only while the HTTP handler owns the shared
/// cross-process host guard. It observes a never-started candidate; it does not
/// manufacture a prepared slot or perform Docker effects before reacquisition.
pub(super) async fn reacquire_observed_initial(
    state: &DriverState,
    _host_guard: &host_guard::SharedOdooHostGuard,
    request: &control_persistence::driver_release_operation::AdmissionRequest<'_>,
) -> Result<Option<control_persistence::driver_release_operation::Lease>, DriverError> {
    if !matches!(state.backend, RuntimeBackend::Docker) {
        return Ok(None);
    }
    let Some(context) =
        control_persistence::driver_release_operation::initial_forward_recovery_context(
            &state.persistence.store,
            request,
        )
        .await
        .map_err(DriverError::internal)?
    else {
        return Ok(None);
    };
    let manifest: control_domain::release::ApplicationReleaseManifest =
        serde_json::from_value(context.manifest.clone()).map_err(DriverError::internal)?;
    manifest.validate().map_err(DriverError::internal)?;
    let (runtime, extension, _) =
        crate::release_orchestration::selected_release_platform(&manifest)
            .map_err(DriverError::internal)?;
    if context.extension_manifest_digest != extension.manifest_digest
        || context.payload_digest != extension.payload_digest
    {
        return Ok(None);
    }
    let image_ref = selected_runtime_reference(&manifest)?;
    let role = release_runtime_role(&manifest.odoo_runtime.subject_digest);
    let secrets = runtime_secret_root(&state.config.job_secret_root)
        .expect("validated job-secret root has a parent")
        .join("releases");
    let credential_path = secrets.join(&role);
    let metadata = std::fs::symlink_metadata(&credential_path).map_err(DriverError::internal)?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 4096 {
        return Ok(None);
    }
    let password = std::fs::read_to_string(&credential_path).map_err(DriverError::internal)?;
    let password = password.trim_end_matches(['\r', '\n']);
    let config_digest = release_runtime_config_digest(state, &image_ref, &role, password);
    let configuration_name = format!("{role}.conf");
    let configuration =
        std::fs::read(secrets.join(&configuration_name)).map_err(DriverError::internal)?;
    if configuration != odoo_configuration(state, &role, password)?.as_bytes() {
        return Ok(None);
    }
    let role_valid = sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from pg_roles where rolname=$1 and rolcanlogin and not rolsuper and not rolcreatedb and not rolcreaterole and not rolreplication and not rolbypassrls)",
    ).bind(&role).fetch_one(&state.persistence.postgres).await.map_err(DriverError::internal)?;
    if !role_valid {
        return Ok(None);
    }
    let response = state
        .transport
        .runtime
        .client
        .get(
            state
                .transport
                .runtime
                .endpoint(&format!("/volumes/{}", context.volume_name)),
        )
        .send()
        .await
        .map_err(DriverError::internal)?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let volume: Value = response.json().await.map_err(DriverError::internal)?;
    if volume.get("Name").and_then(Value::as_str) != Some(context.volume_name.as_str())
        || volume.pointer("/Labels/mb.kind").and_then(Value::as_str) != Some("odoo-extension")
        || volume
            .pointer("/Labels/mb.workspace")
            .and_then(Value::as_str)
            != Some(state.config.workspace_namespace.as_str())
        || volume
            .pointer("/Labels/mb.extension-manifest")
            .and_then(Value::as_str)
            != Some(extension.manifest_digest.as_str())
        || volume.pointer("/Labels/mb.payload").and_then(Value::as_str)
            != Some(extension.payload_digest.as_str())
    {
        return Ok(None);
    }
    let mut candidate = None;
    for slot in ["blue", "green"] {
        let name = state.config.docker_resource(format!("odoo-{slot}"));
        if docker_container_exists(state, &name).await? {
            if candidate.is_some() {
                return Ok(None);
            }
            candidate = Some((
                slot,
                name.clone(),
                docker_inspect_container(state, &name).await?,
            ));
        }
    }
    let Some((slot, name, inspect)) = candidate else {
        return Ok(None);
    };
    let candidate_id = super::initial_release_recovery::inspect_created_candidate(
        &inspect,
        &super::initial_release_recovery::CandidateExpectation {
            name: &name,
            image_ref: &image_ref,
            image_config: &runtime.config_digest,
            config_digest: &config_digest,
            extension_volume: &context.volume_name,
            odoo_data_volume: &state.config.odoo_volume,
            runtime_secret_source: &state.config.runtime_secret_source,
            network: &state.config.docker_network,
            role: &role,
            control_url: &state.config.control_internal_url,
            configuration_name: &configuration_name,
            workspace: &state.config.workspace_namespace,
            postgres_host: &state.config.postgres_host,
            postgres_port: &state.config.postgres_port.to_string(),
        },
    )?;
    let observation = json!({
        "runtime_container_id":candidate_id,"runtime_container_name":name,"slot":slot,
        "runtime_image_ref":image_ref,"runtime_image_config_digest":runtime.config_digest,
        "runtime_config_digest":config_digest,"runtime_role":role,
        "extension_manifest_digest":extension.manifest_digest,"payload_digest":extension.payload_digest,
    });
    let result = control_persistence::driver_release_operation::reacquire_observed_initial(
        &state.persistence.store,
        request,
        &context,
        &observation,
    )
    .await
    .map_err(DriverError::internal)?;
    Ok(result.into_authority())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use super::*;
    use serde_json::json;

    struct RecordingReleaseUpgradeDispatcher {
        request: StdMutex<Option<ReleaseUpgradeJobRequest>>,
    }

    #[async_trait]
    impl ReleaseUpgradeDispatcher for RecordingReleaseUpgradeDispatcher {
        async fn dispatch(&self, request: ReleaseUpgradeJobRequest) -> Result<(), DriverError> {
            *self.request.lock().unwrap() = Some(request);
            Ok(())
        }
    }

    #[tokio::test]
    async fn release_upgrade_dispatch_propagates_one_executor_binding() {
        let tenant = ReleaseTenant {
            id: Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap(),
            workshop_id: Uuid::parse_str("44444444-4444-4444-8444-444444444444").unwrap(),
            database_id: Uuid::parse_str("55555555-5555-4555-8555-555555555555").unwrap(),
            database_ref: "mb_55555555555545558555555555555555".into(),
            public_hostname: "release.example.test".into(),
            backup_recovery_id: Uuid::new_v4(),
            component_scope: vec!["odoo".into()],
        };
        let identity = ReleaseExecutorIdentity::new(
            Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
            Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap(),
            41,
            tenant.id,
        )
        .unwrap();
        let binding = identity.binding();
        let request = release_upgrade_job_request(
            &tenant,
            &binding,
            "[options]\n",
            "registry.example/odoo@sha256:aaaaaaaa",
            "mb-extension",
            "mb_runtime_test",
            "postgres",
            5432,
            "mb-network",
            "mb-odoo-data",
            "mb-release-upgrade-test".into(),
        );
        let recorder = RecordingReleaseUpgradeDispatcher {
            request: StdMutex::new(None),
        };

        dispatch_release_upgrade(&recorder, request).await.unwrap();

        let recorded = recorder.request.into_inner().unwrap().unwrap();
        let application_name = binding.application_name();
        assert!(
            recorded
                .odoo_configuration
                .contains(&format!("db_app_name = {application_name}\n"))
        );
        assert!(
            recorded.body["Env"]
                .as_array()
                .unwrap()
                .contains(&json!(format!("PGAPPNAME={application_name}")))
        );
        let mut expected_labels = binding.labels().as_object().unwrap().clone();
        expected_labels.insert("mb.kind".into(), json!("odoo-release-upgrade"));
        expected_labels.insert("mb.workshop".into(), json!(tenant.workshop_id.to_string()));
        expected_labels.insert("mb.database".into(), json!(tenant.database_id.to_string()));
        assert_eq!(recorded.body["Labels"], Value::Object(expected_labels));
    }

    #[test]
    fn initial_runtime_requires_the_running_declared_image() {
        let image = format!("registry.example/odoo@sha256:{}", "a".repeat(64));
        let config = format!("sha256:{}", "b".repeat(64));
        let volume = "mb-ext-example";
        let inspect = json!({
            "State":{"Running":true},"Config":{"Image":image},"Image":config,
            "HostConfig":{"ReadonlyRootfs":true},
            "Mounts":[{"Type":"volume","Name":volume,"Source":"/data/docker/volumes/example/_data","Destination":"/opt/mb-extension","RW":false}]
        });
        assert!(initial_runtime_inspection_matches(
            &inspect, &image, &config, volume,
        ));
        let mut stopped = inspect.clone();
        stopped["State"]["Running"] = json!(false);
        assert!(!initial_runtime_inspection_matches(
            &stopped, &image, &config, volume,
        ));
        let mut wrong_image = inspect.clone();
        wrong_image["Config"]["Image"] = json!("registry.example/odoo@sha256:wrong");
        assert!(!initial_runtime_inspection_matches(
            &wrong_image,
            &image,
            &config,
            volume,
        ));
        let mut writable_extension = inspect;
        writable_extension["Mounts"][0]["RW"] = json!(true);
        assert!(!initial_runtime_inspection_matches(
            &writable_extension,
            &image,
            &config,
            volume,
        ));
    }

    #[test]
    fn engine_identity_accepts_classic_store_and_requires_exact_pulled_digest() {
        let subject = format!("sha256:{}", "a".repeat(64));
        let manifest = format!("sha256:{}", "b".repeat(64));
        let config = format!("sha256:{}", "c".repeat(64));
        let inspect = json!({
            "Id":config,
            "RepoDigests":[format!("registry.example/odoo@{subject}")],
            "Descriptor":null
        });
        assert!(verify_engine_image_identity(&inspect, &subject, &config).is_ok());
        assert!(verify_engine_image_identity(&inspect, &manifest, &config).is_err());
        let selected =
            json!({"Id":config,"RepoDigests":[format!("registry.example/odoo@{manifest}")]});
        assert!(verify_selected_engine_image_identity(&selected, &manifest, &config).is_ok());
        let mut mismatched_descriptor = selected.clone();
        mismatched_descriptor["Descriptor"] = json!({"digest":subject});
        assert!(
            verify_selected_engine_image_identity(&mismatched_descriptor, &manifest, &config)
                .is_err()
        );
        assert!(verify_engine_image_identity(&selected, &manifest, &subject).is_err());
        assert_eq!(
            selected_image_reference(&format!("registry.example:5000/odoo@{subject}"), &manifest)
                .unwrap(),
            format!("registry.example:5000/odoo@{manifest}")
        );
    }

    #[test]
    fn fleet_snapshot_is_canonical_and_verified_before_external_effects() {
        let first_workshop = Uuid::parse_str("00000000-0000-0000-0000-000000000202").unwrap();
        let second_workshop = Uuid::parse_str("00000000-0000-0000-0000-000000000201").unwrap();
        let tenant = |workshop_id: Uuid, paperless: bool| ReleaseTenant {
            id: Uuid::new_v4(),
            workshop_id,
            database_id: Uuid::new_v4(),
            database_ref: format!("mb_{}", workshop_id.simple()),
            public_hostname: format!("{}.example.test", workshop_id.simple()),
            backup_recovery_id: Uuid::new_v4(),
            component_scope: if paperless {
                vec!["odoo".into(), "paperless".into()]
            } else {
                vec!["odoo".into()]
            },
        };
        let first = tenant(first_workshop, false);
        let second = tenant(second_workshop, true);
        let snapshot = release_tenant_snapshot(&[first, second]);
        let rows = snapshot.as_array().unwrap();
        assert_eq!(rows[0]["workshop_id"], json!(second_workshop));
        assert_eq!(rows[0]["paperless_enabled"], json!(true));
        assert_eq!(rows[1]["workshop_id"], json!(first_workshop));
        assert_eq!(rows[1]["paperless_enabled"], json!(false));

        let reservations = release_tenant_workshops(&[
            tenant(first_workshop, false),
            tenant(second_workshop, true),
        ])
        .unwrap();
        assert_eq!(reservations, vec![second_workshop, first_workshop]);
        assert!(
            release_tenant_workshops(&[
                tenant(first_workshop, false),
                tenant(first_workshop, true),
            ])
            .is_err()
        );
    }

    #[tokio::test]
    async fn initial_empty_fleet_precondition_gates_materialization() {
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let checked = events.clone();
        let effected = events.clone();
        let result = require_initial_empty_fleet_before(
            move || async move {
                checked.lock().unwrap().push("empty_fleet_checked");
                Ok(true)
            },
            move || async move {
                effected.lock().unwrap().push("runtime_materialized");
                Ok(41)
            },
        )
        .await
        .unwrap();
        assert_eq!(result, 41);
        assert_eq!(
            *events.lock().unwrap(),
            ["empty_fleet_checked", "runtime_materialized"]
        );

        let effects = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempted = effects.clone();
        assert!(
            require_initial_empty_fleet_before(
                || async { Ok(false) },
                move || async move {
                    attempted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(())
                },
            )
            .await
            .is_err()
        );
        assert_eq!(effects.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
