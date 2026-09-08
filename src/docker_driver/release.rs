use super::*;

use async_trait::async_trait;

use crate::outbound_http::TraceRequestBuilderExt as _;
use control_driver::executor_quiescence::{ReleaseExecutorBinding, ReleaseExecutorIdentity};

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
        &state.store,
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
        &state.store,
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
        &state.store,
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
    let extension_volume = materialize_extension(state, &manifest, &lease.authority).await?;
    let (runtime_platform, extension_platform, pair_qualification) =
        selected_release_platform(&manifest)?;

    let active_slot = control_persistence::driver_release_operation::active_runtime_slot(
        &state.store,
        &lease.authority,
    )
    .await
    .map_err(DriverError::internal)?;
    let target_slot = if active_slot.as_ref().is_some_and(|row| row.0 == "blue") {
        "green"
    } else {
        "blue"
    };
    let runtime_role = release_runtime_role(&manifest.odoo_runtime.subject_digest);
    let (runtime_password, runtime_role_authority) =
        ensure_release_runtime_role(state, &runtime_role, lease).await?;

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
        )
        .await
        {
            renew_release_driver_lease(state, lease).await?;
            let failure = match rollback_failed_release_tenant(
                state,
                tenant,
                &runtime_role_authority,
                lease,
            )
            .await
            {
                Ok(()) => control_persistence::driver_release_operation::ReleaseTenantPreparationFailure::RolledBack,
                Err(rollback_error) => {
                    tracing::error!(
                        adoption_id=%tenant.id,
                        error_class=rollback_error.safe_class(),
                        "release preparation and verified recovery rollback both failed; maintenance remains enabled"
                    );
                    control_persistence::driver_release_operation::ReleaseTenantPreparationFailure::RollbackFailed
                }
            };
            renew_release_driver_lease(state, lease).await?;
            match control_persistence::driver_release_operation::fail_release_tenant_preparation(
                &state.tenant_ledger,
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
                &state.store,
                &lease.authority,
                &run,
            )
            .await
            .map_err(DriverError::internal)?;
            return Err(error);
        }
    }

    renew_release_driver_lease(state, lease).await?;
    let runtime_container = state.config.docker_resource(format!("odoo-{target_slot}"));
    ensure_release_runtime(
        state,
        &runtime_container,
        &manifest.odoo_runtime.deployment_ref,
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
        &state.store,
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
            &manifest.odoo_runtime.deployment_ref,
            &extension_volume,
            &runtime_role,
            &runtime_password,
            true,
        )
        .await?;
    }
    let prepared_tenants = release_tenant_evidence(&tenants);
    let existing_intent = control_persistence::driver_release_operation::activation_intent(
        &state.store,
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
        let digest = planned_release_route_digest(state, &runtime_container, &tenants)?;
        let action_id = Uuid::new_v4();
        control_persistence::driver_release_operation::create_activation_intent(
            &state.store,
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
    let gateway_identity = ReleaseGatewayGenerationIdentity::new(
        fleet_run,
        action_id,
        lease.authority.fence_token(),
        gateway_digest.clone(),
        target_slot,
    )?;
    renew_release_driver_lease(state, lease).await?;
    let observed = observed_release_route_digest(state, &tenants)?;
    if observed.as_deref() != Some(&gateway_digest) {
        let activated = activate_release_routes(
            state,
            &runtime_container,
            &tenants,
            lease,
            &gateway_identity,
        )
        .await?;
        if activated != gateway_digest {
            return Err(DriverError::internal(
                "activated gateway configuration differs from its intent",
            ));
        }
    } else {
        publish_release_gateway_identity(state, lease, &gateway_identity).await?;
    }
    observe_running_release_gateway_generation(state, &gateway_identity).await?;
    remove_release_route_backups(state, lease, &tenants).await?;
    let changed = control_persistence::driver_release_operation::observe_activation_intent(
        &state.store,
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
        "runtime_deployment_ref":manifest.odoo_runtime.deployment_ref,
        "runtime_config_digest":release_runtime_config_digest(state, &manifest.odoo_runtime.deployment_ref, &runtime_role, &runtime_password),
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

#[async_trait]
trait ReleaseRollbackEffects: Sync {
    type Admitted: Send;
    type Applied: Send + Sync;

    async fn admit(&self) -> Result<Self::Admitted, DriverError>;
    async fn restore(&self, admitted: &Self::Admitted) -> Result<(), DriverError>;
    async fn apply(&self, admitted: Self::Admitted) -> Result<Self::Applied, DriverError>;
    async fn drain(&self, rollback: &Self::Applied) -> Result<(), DriverError>;
    async fn verify(&self, rollback: &Self::Applied) -> Result<bool, DriverError>;
    async fn smoke(&self, rollback: &Self::Applied) -> Result<(), DriverError>;
    async fn read_previous_route(&self, rollback: &Self::Applied) -> Result<Vec<u8>, DriverError>;
    async fn leave_maintenance(
        &self,
        rollback: &Self::Applied,
        previous_route: &[u8],
    ) -> Result<(), DriverError>;
    async fn record(&self, rollback: &Self::Applied) -> Result<bool, DriverError>;
}

async fn execute_release_rollback<E: ReleaseRollbackEffects>(
    effects: &E,
) -> Result<(), DriverError> {
    let admitted = effects.admit().await?;
    effects.restore(&admitted).await?;
    let rollback = effects.apply(admitted).await?;
    effects.drain(&rollback).await?;
    if !effects.verify(&rollback).await? {
        return Err(DriverError::internal(
            "release rollback database privilege proof failed",
        ));
    }
    effects.smoke(&rollback).await?;
    let previous_route = effects.read_previous_route(&rollback).await?;
    effects
        .leave_maintenance(&rollback, &previous_route)
        .await?;
    if !effects.record(&rollback).await? {
        return Err(DriverError::internal(
            "scoped release rollback evidence target was lost",
        ));
    }
    Ok(())
}

struct LiveReleaseRollbackEffects<'a> {
    state: &'a DriverState,
    tenant: &'a ReleaseTenant,
    failed_runtime_role: &'a control_persistence::driver_release_operation::ReleaseRuntimeRole,
    lease: &'a ReleaseDriverLease,
}

#[async_trait]
impl<'a> ReleaseRollbackEffects for LiveReleaseRollbackEffects<'a> {
    type Admitted =
        Box<control_persistence::driver_release_operation::AdmittedReleaseDatabaseRollback<'a>>;
    type Applied = control_persistence::driver_release_operation::ReleaseDatabaseRollback;

    async fn admit(&self) -> Result<Self::Admitted, DriverError> {
        let store: &'a Store = &self.state.store;
        match control_persistence::driver_release_operation::admit_release_database_rollback(
            store,
            &self.lease.authority,
            self.tenant,
            self.failed_runtime_role,
        )
        .await
        .map_err(DriverError::internal)?
        {
            control_persistence::driver_release_operation::ReleaseDatabaseRollbackAdmission::Admitted(
                admitted,
            ) => Ok(admitted),
            control_persistence::driver_release_operation::ReleaseDatabaseRollbackAdmission::AuthorityLost => {
                Err(DriverError::internal("release rollback authority was lost"))
            }
            control_persistence::driver_release_operation::ReleaseDatabaseRollbackAdmission::IdentityMismatch => {
                Err(DriverError::internal("release rollback database identity changed"))
            }
        }
    }

    async fn restore(&self, admitted: &Self::Admitted) -> Result<(), DriverError> {
        restore_recovery_set(
            self.state,
            admitted.workshop_id(),
            admitted.database_ref(),
            admitted.recovery_storage_ref(),
            admitted.recovery_component_scope(),
            admitted.recovery_format_version(),
        )
        .await
    }

    async fn apply(&self, admitted: Self::Admitted) -> Result<Self::Applied, DriverError> {
        control_persistence::driver_release_operation::apply_release_database_rollback(
            &self.state.postgres,
            admitted,
        )
        .await
        .map_err(DriverError::internal)
    }

    async fn drain(&self, rollback: &Self::Applied) -> Result<(), DriverError> {
        drain_database_sessions(self.state, rollback.database_ref()).await
    }

    async fn verify(&self, rollback: &Self::Applied) -> Result<bool, DriverError> {
        control_persistence::driver_release_operation::verify_release_database_rollback(
            &self.state.store,
            &self.state.postgres,
            &self.lease.authority,
            rollback,
        )
        .await
        .map(|proof| {
            proof
                == control_persistence::driver_release_operation::ReleaseDatabaseRollbackProof::Verified
        })
        .map_err(DriverError::internal)
    }

    async fn smoke(&self, rollback: &Self::Applied) -> Result<(), DriverError> {
        let prior_container = self
            .state
            .config
            .docker_resource(format!("odoo-{}", rollback.prior_slot()));
        smoke_release_runtime_identity(
            self.state,
            &prior_container,
            rollback.workshop_id(),
            rollback.database_ref(),
        )
        .await
    }

    async fn read_previous_route(&self, rollback: &Self::Applied) -> Result<Vec<u8>, DriverError> {
        let selected = selected_route_root(&self.state.config.route_root)?;
        std::fs::read(selected.join(format!("{}.recovery.bak", rollback.workshop_id())))
            .map_err(DriverError::internal)
    }

    async fn leave_maintenance(
        &self,
        rollback: &Self::Applied,
        previous_route: &[u8],
    ) -> Result<(), DriverError> {
        leave_release_maintenance(
            self.state,
            rollback.workshop_id(),
            previous_route,
            self.lease,
        )
        .await
    }

    async fn record(&self, rollback: &Self::Applied) -> Result<bool, DriverError> {
        control_persistence::driver_release_operation::record_release_database_rollback(
            &self.state.store,
            &self.lease.authority,
            rollback,
        )
        .await
        .map(|recording| {
            recording
                == control_persistence::driver_release_operation::ReleaseDatabaseRollbackRecording::Recorded
        })
        .map_err(DriverError::internal)
    }
}

async fn rollback_failed_release_tenant(
    state: &DriverState,
    tenant: &ReleaseTenant,
    failed_runtime_role: &control_persistence::driver_release_operation::ReleaseRuntimeRole,
    lease: &ReleaseDriverLease,
) -> Result<(), DriverError> {
    execute_release_rollback(&LiveReleaseRollbackEffects {
        state,
        tenant,
        failed_runtime_role,
        lease,
    })
    .await
}

async fn prepare_initial_release(
    state: &DriverState,
    payload: &Value,
    lease: &ReleaseDriverLease,
) -> Result<Value, DriverError> {
    if control_driver::release_orchestration::validate_target_snapshot(
        control_driver::release_orchestration::ReleaseTarget::Initial,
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
        &state.store,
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
                &state.store,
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
        selected_release_platform(&manifest)?;
    if let Some(prepared) = control_persistence::driver_release_operation::prepared_initial_runtime(
        &state.store,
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
        &state.store,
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
        &manifest.odoo_runtime.deployment_ref,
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
            &manifest.odoo_runtime.deployment_ref,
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
        "runtime_deployment_ref":manifest.odoo_runtime.deployment_ref,
        "runtime_config_digest":release_runtime_config_digest(state, &manifest.odoo_runtime.deployment_ref, &runtime_role, &runtime_password),
        "provenance_verified":true,
        "runtime_inspection_verified":true,
        "verification":"empty_fleet_runtime_started_and_inspected"
        ,"driver_operation_id":lease.authority.driver_operation_id()
        ,"driver_fence_token":lease.authority.fence_token()
    });
    let installed_addon_versions =
        serde_json::to_value(&manifest.addons).map_err(DriverError::internal)?;
    let prepared = control_persistence::driver_release_operation::record_prepared_initial_runtime(
        &state.store,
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
                    mount.get("Source").and_then(Value::as_str) == Some(expected_extension_volume)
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
        &state.store,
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

fn deployment_architecture() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        architecture => architecture,
    }
}

pub(super) fn selected_release_platform(
    manifest: &control_domain::release::ApplicationReleaseManifest,
) -> Result<
    (
        &control_domain::release::OdooRuntimePlatform,
        &control_domain::release::ExtensionPlatform,
        &control_domain::release::PairQualification,
    ),
    DriverError,
> {
    let runtime = manifest
        .odoo_runtime
        .platforms
        .iter()
        .find(|value| {
            value.platform.os == "linux" && value.platform.architecture == deployment_architecture()
        })
        .ok_or_else(|| {
            DriverError::bad("release has no descriptor for the deployment host platform")
        })?;
    let extension = manifest
        .extension_bundle
        .platforms
        .iter()
        .find(|value| value.platform == runtime.platform)
        .ok_or_else(|| DriverError::bad("extension platform descriptor is absent"))?;
    let pair = manifest
        .pair_qualifications
        .iter()
        .find(|value| value.platform == runtime.platform)
        .ok_or_else(|| DriverError::bad("pair qualification is absent"))?;
    Ok((runtime, extension, pair))
}

async fn materialize_extension(
    state: &DriverState,
    manifest: &control_domain::release::ApplicationReleaseManifest,
    authority: &control_persistence::driver_release_operation::Lease,
) -> Result<String, DriverError> {
    const MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
    let (runtime, extension, _) = selected_release_platform(manifest)?;
    docker_pull_image(state, &manifest.odoo_runtime.deployment_ref).await?;
    docker_pull_image(state, &manifest.extension_bundle.oci_ref).await?;
    if state.config.extension_helper_image.contains("@sha256:") {
        docker_pull_image(state, &state.config.extension_helper_image).await?;
    }
    verify_engine_image_identity(
        &docker_inspect_image(state, &manifest.odoo_runtime.deployment_ref).await?,
        &manifest.odoo_runtime.subject_digest,
        &runtime.manifest_digest,
        &runtime.config_digest,
    )?;
    verify_engine_image_identity(
        &docker_inspect_image(state, &manifest.extension_bundle.oci_ref).await?,
        &manifest.extension_bundle.subject_digest,
        &extension.manifest_digest,
        &extension.config_digest,
    )?;
    let volume = state.config.docker_resource(format!(
        "ext-{}-{}",
        &extension.manifest_digest[7..23],
        &extension.payload_digest[7..23]
    ));
    for _ in 0..16 {
        let claim = match control_persistence::driver_release_operation::claim_failed_extension_volume_gc(
            &state.store,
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
            &state.store,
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
    let preparation = match control_persistence::driver_release_operation::admit_extension_volume_preparation(
        &state.store,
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
            &state.store,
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
        "Image":manifest.extension_bundle.oci_ref,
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
        &state.store,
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

fn verify_engine_image_identity(
    inspect: &Value,
    expected_subject: &str,
    expected_manifest: &str,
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
    // API 1.48 exposes the OCI descriptor selected from an index. Requiring it
    // prevents a subject/config-only check from silently accepting a different
    // platform manifest that happens to point at the same configuration.
    if inspect
        .pointer("/Descriptor/digest")
        .and_then(Value::as_str)
        != Some(expected_manifest)
    {
        return Err(DriverError::bad(
            "selected platform manifest digest differs from the release contract",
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
    if !safe_pg_identifier(role) {
        return Err(DriverError::bad("unsafe release runtime role"));
    }
    let directory = driver_runtime_secret_root(state).join("releases");
    secure_directory(&directory).map_err(DriverError::internal)?;
    let password_path = directory.join(role);
    let role_observation = control_persistence::driver_release_operation::release_runtime_role(
        &state.store,
        &state.postgres,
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
    write_secret(
        &directory.join("bridge-token"),
        &state.config.odoo_bridge_token,
    )
    .map_err(DriverError::internal)?;
    if !exists {
        let created = control_persistence::driver_release_operation::create_release_runtime_role(
            &state.store,
            &state.postgres,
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

async fn prepare_release_tenant(
    state: &DriverState,
    tenant: &ReleaseTenant,
    manifest: &control_domain::release::ApplicationReleaseManifest,
    extension_volume: &str,
    runtime_role_authority: &control_persistence::driver_release_operation::ReleaseRuntimeRole,
    runtime_password: &str,
    lease: &ReleaseDriverLease,
) -> Result<(), DriverError> {
    let runtime_role = runtime_role_authority.name();
    renew_release_driver_lease(state, lease).await?;
    let mut preparation = exact_release_tenant_preparation(
        control_persistence::driver_release_operation::release_tenant_preparation(
            &state.tenant_ledger,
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
                &state.tenant_ledger,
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
        enter_release_maintenance(state, tenant.workshop_id, lease).await?;
        drain_workshop_operations(state, tenant.workshop_id).await?;
        isolate_release_database(state, tenant, runtime_role_authority, lease).await?;
        renew_release_driver_lease(state, lease).await?;
        preparation = exact_release_tenant_preparation(
            control_persistence::driver_release_operation::advance_release_tenant_preparation(
                &state.tenant_ledger,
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
        create_recovery_set(
            state,
            tenant.workshop_id,
            tenant.backup_recovery_id,
            &tenant.database_ref,
            "backup",
            &tenant.component_scope,
        )
        .await?;
        renew_release_driver_lease(state, lease).await?;
        preparation = exact_release_tenant_preparation(
            control_persistence::driver_release_operation::advance_release_tenant_preparation(
                &state.tenant_ledger,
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
    if preparation.phase()
        == control_persistence::driver_release_operation::ReleaseTenantPreparationPhase::Upgrading
    {
        renew_release_driver_lease(state, lease).await?;
        run_odoo_release_upgrade(
            state,
            tenant,
            lease,
            &manifest.odoo_runtime.deployment_ref,
            extension_volume,
            runtime_role,
            runtime_password,
        )
        .await?;
        renew_release_driver_lease(state, lease).await?;
        preparation = exact_release_tenant_preparation(
            control_persistence::driver_release_operation::advance_release_tenant_preparation(
                &state.tenant_ledger,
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
        verify_release_database(state, tenant, manifest).await?;
        renew_release_driver_lease(state, lease).await?;
        preparation = exact_release_tenant_preparation(
            control_persistence::driver_release_operation::advance_release_tenant_preparation(
                &state.tenant_ledger,
                &lease.authority,
                tenant,
                &preparation,
                control_persistence::driver_release_operation::ReleaseTenantPreparationAdvance::VerificationCompleted(
                    control_persistence::driver_release_operation::VerifiedReleaseTenant {
                        odoo_subject_digest: &manifest.odoo_runtime.subject_digest,
                        extension_subject_digest: &manifest.extension_bundle.subject_digest,
                        addon_versions: &manifest.addons,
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
        &state.store,
        &state.postgres,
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
        &state.store,
        &state.postgres,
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
            "Cmd":[
                "/bin/sh","-ec",
                "exec odoo --database=\"$MB_ODOO_DATABASE\" --stop-after-init --no-http --no-database-list --addons-path=/opt/mb-extension/addons,/usr/lib/python3/dist-packages/odoo/addons --update=all --without-demo=all"
            ],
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
        run_docker_job_with_secrets(
            self.state,
            &request.container,
            request.body,
            &[
                ("odoo.conf", request.odoo_configuration.as_str()),
                ("bridge-token", self.state.config.odoo_bridge_token.as_str()),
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
    manifest: &control_domain::release::ApplicationReleaseManifest,
) -> Result<(), DriverError> {
    let pool = database_pool(state, &tenant.database_ref).await?;
    control_persistence::driver_release_database_identity::ReleaseDatabaseIdentityReader::new(pool)
        .verify(tenant.workshop_id, &manifest.addons)
        .await
        .map(|_| ())
        .map_err(DriverError::internal)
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
    let release_secret_directory = driver_runtime_secret_root(state).join("releases");
    secure_directory(&release_secret_directory).map_err(DriverError::internal)?;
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
            runtime_secret_mount(state, Path::new("releases"), "/run/mb-release-secrets")?,
            runtime_secret_mount(
                state,
                Path::new("odoo-clients"),
                "/run/mb-odoo-client-secrets",
            )?,
        ];
        if let Some(ca_mount) = postgres_ca_mount(state)? {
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
        )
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
    )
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

async fn activate_release_routes(
    state: &DriverState,
    runtime_container: &str,
    tenants: &[ReleaseTenant],
    lease: &ReleaseDriverLease,
    gateway_identity: &ReleaseGatewayGenerationIdentity,
) -> Result<String, DriverError> {
    for tenant in tenants {
        require_release_route_reservation(lease, tenant.workshop_id)?;
    }
    renew_release_driver_lease(state, lease).await?;
    let selected = selected_route_root(&state.config.route_root)?;
    let mut replacements = Vec::with_capacity(tenants.len());
    for tenant in tenants {
        let backup = selected.join(format!("{}.recovery.bak", tenant.workshop_id));
        let previous = std::fs::read(&backup).map_err(DriverError::internal)?;
        let previous_text = std::str::from_utf8(&previous)
            .map_err(|_| DriverError::internal("saved tenant route is not UTF-8"))?;
        let candidate = select_odoo_route_upstream(previous_text, runtime_container)?.into_bytes();
        replacements.push((tenant.workshop_id, previous, candidate));
    }
    let digest = route_set_digest(
        replacements
            .iter()
            .map(|(workshop, _, candidate)| (*workshop, candidate.as_slice())),
    );
    if gateway_identity.gateway_configuration_digest != digest {
        return Err(DriverError::internal(
            "release gateway identity differs from its route candidate",
        ));
    }
    let generation_path = selected.join(RELEASE_GATEWAY_GENERATION_FILE);
    let previous_generation = std::fs::read(&generation_path).ok();
    for (workshop, _, candidate) in &replacements {
        renew_release_driver_lease(state, lease).await?;
        let path = selected.join(format!("{workshop}.conf"));
        let temporary = selected.join(format!("{workshop}.release.tmp"));
        write_gateway_file(&temporary, candidate).map_err(DriverError::internal)?;
        std::fs::rename(&temporary, &path).map_err(DriverError::internal)?;
    }
    let generation_temporary = selected.join(format!("{RELEASE_GATEWAY_GENERATION_FILE}.tmp"));
    write_gateway_file(
        &generation_temporary,
        release_gateway_generation_config(gateway_identity)?,
    )
    .map_err(DriverError::internal)?;
    std::fs::rename(&generation_temporary, &generation_path).map_err(DriverError::internal)?;
    renew_release_driver_lease(state, lease).await?;
    if let Err(error) = reload_gateway_runtime(state, &digest).await {
        for (workshop, previous, _) in &replacements {
            renew_release_driver_lease(state, lease).await?;
            let maintenance = previous_route_maintenance(previous)?;
            write_gateway_file(&selected.join(format!("{workshop}.conf")), maintenance)
                .map_err(DriverError::internal)?;
        }
        restore_release_gateway_identity(&generation_path, previous_generation.as_deref())?;
        return Err(error);
    }
    Ok(digest)
}

async fn remove_release_route_backups(
    state: &DriverState,
    lease: &ReleaseDriverLease,
    tenants: &[ReleaseTenant],
) -> Result<(), DriverError> {
    let selected = selected_route_root(&state.config.route_root)?;
    for tenant in tenants {
        renew_release_driver_lease(state, lease).await?;
        let backup = selected.join(format!("{}.recovery.bak", tenant.workshop_id));
        match std::fs::remove_file(backup) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(DriverError::internal(error)),
        }
    }
    renew_release_driver_lease(state, lease).await
}

fn restore_release_gateway_identity(
    path: &Path,
    previous: Option<&[u8]>,
) -> Result<(), DriverError> {
    if let Some(previous) = previous {
        write_gateway_file(path, previous).map_err(DriverError::internal)
    } else {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(DriverError::internal(error)),
        }
    }
}

async fn publish_release_gateway_identity(
    state: &DriverState,
    lease: &ReleaseDriverLease,
    identity: &ReleaseGatewayGenerationIdentity,
) -> Result<(), DriverError> {
    let selected = selected_route_root(&state.config.route_root)?;
    let path = selected.join(RELEASE_GATEWAY_GENERATION_FILE);
    let temporary = selected.join(format!("{RELEASE_GATEWAY_GENERATION_FILE}.tmp"));
    let previous = std::fs::read(&path).ok();
    renew_release_driver_lease(state, lease).await?;
    write_gateway_file(&temporary, release_gateway_generation_config(identity)?)
        .map_err(DriverError::internal)?;
    std::fs::rename(&temporary, &path).map_err(DriverError::internal)?;
    renew_release_driver_lease(state, lease).await?;
    if let Err(error) = reload_gateway_runtime(state, &identity.gateway_configuration_digest).await
    {
        restore_release_gateway_identity(&path, previous.as_deref())?;
        return Err(error);
    }
    renew_release_driver_lease(state, lease).await
}

fn require_release_route_reservation(
    lease: &ReleaseDriverLease,
    workshop: Uuid,
) -> Result<(), DriverError> {
    if lease.reserved_workshops.binary_search(&workshop).is_err() {
        return Err(DriverError::internal(
            "release attempted a route effect outside its frozen reservation",
        ));
    }
    Ok(())
}

async fn enter_release_maintenance(
    state: &DriverState,
    workshop: Uuid,
    lease: &ReleaseDriverLease,
) -> Result<Vec<u8>, DriverError> {
    require_release_route_reservation(lease, workshop)?;
    renew_release_driver_lease(state, lease).await?;
    let previous = enter_workshop_maintenance(state, workshop).await?;
    renew_release_driver_lease(state, lease).await?;
    Ok(previous)
}

async fn leave_release_maintenance(
    state: &DriverState,
    workshop: Uuid,
    previous: &[u8],
    lease: &ReleaseDriverLease,
) -> Result<(), DriverError> {
    require_release_route_reservation(lease, workshop)?;
    renew_release_driver_lease(state, lease).await?;
    leave_workshop_maintenance(state, workshop, previous).await?;
    renew_release_driver_lease(state, lease).await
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

fn planned_release_route_digest(
    state: &DriverState,
    runtime_container: &str,
    tenants: &[ReleaseTenant],
) -> Result<String, DriverError> {
    let selected = selected_route_root(&state.config.route_root)?;
    let mut routes = Vec::with_capacity(tenants.len());
    for tenant in tenants {
        let previous = std::fs::read(selected.join(format!("{}.recovery.bak", tenant.workshop_id)))
            .map_err(DriverError::internal)?;
        let candidate = select_odoo_route_upstream(
            std::str::from_utf8(&previous)
                .map_err(|_| DriverError::internal("saved tenant route is not UTF-8"))?,
            runtime_container,
        )?;
        routes.push((tenant.workshop_id, candidate.into_bytes()));
    }
    Ok(route_set_digest(
        routes
            .iter()
            .map(|(workshop, route)| (*workshop, route.as_slice())),
    ))
}

fn select_odoo_route_upstream(
    previous: &str,
    runtime_container: &str,
) -> Result<String, DriverError> {
    let marker = "set $tenant_upstream \"";
    let start = previous
        .find(marker)
        .map(|index| index + marker.len())
        .ok_or_else(|| DriverError::internal("saved tenant route has no Odoo upstream"))?;
    let relative_end = previous[start..]
        .find(":8069\";")
        .ok_or_else(|| DriverError::internal("saved tenant route has no Odoo upstream"))?;
    let end = start + relative_end + ":8069".len();
    let mut selected = previous.to_owned();
    selected.replace_range(start..end, &format!("{runtime_container}:8069"));
    Ok(selected)
}

fn observed_release_route_digest(
    state: &DriverState,
    tenants: &[ReleaseTenant],
) -> Result<Option<String>, DriverError> {
    let selected = selected_route_root(&state.config.route_root)?;
    let mut routes = Vec::with_capacity(tenants.len());
    for tenant in tenants {
        let path = selected.join(format!("{}.conf", tenant.workshop_id));
        let route = std::fs::read(path).map_err(DriverError::internal)?;
        if route
            .windows("Retry-After".len())
            .any(|value| value == b"Retry-After")
        {
            return Ok(None);
        }
        routes.push((tenant.workshop_id, route));
    }
    Ok(Some(route_set_digest(
        routes
            .iter()
            .map(|(workshop, route)| (*workshop, route.as_slice())),
    )))
}

pub(super) fn route_set_digest<'a>(routes: impl Iterator<Item = (Uuid, &'a [u8])>) -> String {
    let digest_input = routes
        .map(|(workshop, route)| format!("{workshop}:{}", String::from_utf8_lossy(route)))
        .collect::<Vec<_>>()
        .join("\n");
    format!("sha256:{:x}", Sha256::digest(digest_input.as_bytes()))
}

fn previous_route_maintenance(previous: &[u8]) -> Result<Vec<u8>, DriverError> {
    let text = std::str::from_utf8(previous)
        .map_err(|_| DriverError::internal("saved tenant route is not UTF-8"))?;
    let hostnames = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("server_name "))
        .map(|value| value.trim_end_matches(';'))
        .collect::<Vec<_>>();
    if hostnames.is_empty() {
        return Err(DriverError::internal("saved tenant route has no hostname"));
    }
    Ok(hostnames
        .iter()
        .map(|name| format!("server {{\n  listen 8080;\n  server_name {name};\n  add_header Retry-After 120 always;\n  location / {{ return 503; }}\n}}\n"))
        .collect::<String>()
        .into_bytes())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use super::*;
    use serde_json::json;

    struct RecordingReleaseUpgradeDispatcher {
        request: StdMutex<Option<ReleaseUpgradeJobRequest>>,
    }

    const ROLLBACK_STEPS: [&str; 9] = [
        "admit",
        "restore",
        "apply",
        "drain",
        "verify",
        "smoke",
        "read_previous_route",
        "leave_maintenance",
        "record",
    ];

    struct RecordingRollbackEffects {
        events: StdMutex<Vec<&'static str>>,
        fail_at: Option<&'static str>,
        verified: bool,
        recorded: bool,
    }

    impl RecordingRollbackEffects {
        fn successful() -> Self {
            Self {
                events: StdMutex::new(Vec::new()),
                fail_at: None,
                verified: true,
                recorded: true,
            }
        }

        fn record_step(&self, step: &'static str) -> Result<(), DriverError> {
            self.events.lock().unwrap().push(step);
            if self.fail_at == Some(step) {
                Err(DriverError::internal("injected rollback effect failure"))
            } else {
                Ok(())
            }
        }

        fn recorded_events(&self) -> Vec<&'static str> {
            self.events.lock().unwrap().clone()
        }
    }

    struct RecordedAdmission;
    struct RecordedRollback;

    #[async_trait]
    impl ReleaseRollbackEffects for RecordingRollbackEffects {
        type Admitted = RecordedAdmission;
        type Applied = RecordedRollback;

        async fn admit(&self) -> Result<Self::Admitted, DriverError> {
            self.record_step("admit")?;
            Ok(RecordedAdmission)
        }

        async fn restore(&self, _admitted: &Self::Admitted) -> Result<(), DriverError> {
            self.record_step("restore")
        }

        async fn apply(&self, _admitted: Self::Admitted) -> Result<Self::Applied, DriverError> {
            self.record_step("apply")?;
            Ok(RecordedRollback)
        }

        async fn drain(&self, _rollback: &Self::Applied) -> Result<(), DriverError> {
            self.record_step("drain")
        }

        async fn verify(&self, _rollback: &Self::Applied) -> Result<bool, DriverError> {
            self.record_step("verify")?;
            Ok(self.verified)
        }

        async fn smoke(&self, _rollback: &Self::Applied) -> Result<(), DriverError> {
            self.record_step("smoke")
        }

        async fn read_previous_route(
            &self,
            _rollback: &Self::Applied,
        ) -> Result<Vec<u8>, DriverError> {
            self.record_step("read_previous_route")?;
            Ok(b"previous route".to_vec())
        }

        async fn leave_maintenance(
            &self,
            _rollback: &Self::Applied,
            previous_route: &[u8],
        ) -> Result<(), DriverError> {
            assert_eq!(previous_route, b"previous route");
            self.record_step("leave_maintenance")
        }

        async fn record(&self, _rollback: &Self::Applied) -> Result<bool, DriverError> {
            self.record_step("record")?;
            Ok(self.recorded)
        }
    }

    #[async_trait]
    impl ReleaseUpgradeDispatcher for RecordingReleaseUpgradeDispatcher {
        async fn dispatch(&self, request: ReleaseUpgradeJobRequest) -> Result<(), DriverError> {
            *self.request.lock().unwrap() = Some(request);
            Ok(())
        }
    }

    #[tokio::test]
    async fn rollback_effects_execute_in_exact_reauthenticated_order() {
        let effects = RecordingRollbackEffects::successful();
        execute_release_rollback(&effects).await.unwrap();
        assert_eq!(effects.recorded_events(), ROLLBACK_STEPS);
    }

    #[tokio::test]
    async fn rollback_effect_failures_stop_every_later_effect() {
        for (failure_index, failure) in ROLLBACK_STEPS.into_iter().enumerate() {
            let effects = RecordingRollbackEffects {
                fail_at: Some(failure),
                ..RecordingRollbackEffects::successful()
            };
            assert!(execute_release_rollback(&effects).await.is_err());
            assert_eq!(
                effects.recorded_events(),
                ROLLBACK_STEPS[..=failure_index],
                "rollback continued after {failure} failed"
            );
        }
    }

    #[tokio::test]
    async fn rollback_refuses_unverified_privileges_and_unrecorded_completion() {
        let unverified = RecordingRollbackEffects {
            verified: false,
            ..RecordingRollbackEffects::successful()
        };
        assert!(execute_release_rollback(&unverified).await.is_err());
        assert_eq!(unverified.recorded_events(), ROLLBACK_STEPS[..=4]);

        let unrecorded = RecordingRollbackEffects {
            recorded: false,
            ..RecordingRollbackEffects::successful()
        };
        assert!(execute_release_rollback(&unrecorded).await.is_err());
        assert_eq!(unrecorded.recorded_events(), ROLLBACK_STEPS);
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
            "Mounts":[{"Source":volume,"Destination":"/opt/mb-extension","RW":false}]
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
    fn engine_identity_binds_subject_selected_manifest_and_configuration() {
        let subject = format!("sha256:{}", "a".repeat(64));
        let manifest = format!("sha256:{}", "b".repeat(64));
        let config = format!("sha256:{}", "c".repeat(64));
        let inspect = json!({
            "Id":config,
            "RepoDigests":[format!("registry.example/odoo@{subject}")],
            "Descriptor":{"digest":manifest}
        });
        assert!(verify_engine_image_identity(&inspect, &subject, &manifest, &config).is_ok());

        let mut wrong_manifest = inspect;
        wrong_manifest["Descriptor"]["digest"] = json!(format!("sha256:{}", "d".repeat(64)));
        assert!(
            verify_engine_image_identity(&wrong_manifest, &subject, &manifest, &config).is_err()
        );
    }

    #[test]
    fn release_persistence_is_package_owned() {
        let source = include_str!("release.rs");

        let retired_table = ["control.tenant_release_", "adoptions"].concat();
        assert!(!source.contains(&retired_table));
        for capability in [
            "::release_tenant_preparation(",
            "::advance_release_tenant_preparation(",
            "::fail_release_tenant_preparation(",
            "::admit_extension_volume_preparation(",
            "::record_verified_extension_volume(",
            "::claim_failed_extension_volume_gc(",
            "::complete_extension_volume_gc(",
        ] {
            assert!(source.contains(capability), "missing {capability}");
        }
        let query_prefix = ["sqlx::", "query"].concat();
        assert_eq!(source.matches(&query_prefix).count(), 0);
        let retired_volume_table = ["control.extension_volume_", "preparations"].concat();
        assert!(!source.contains(&retired_volume_table));

        let materialization = source
            .split("async fn materialize_extension(")
            .nth(1)
            .unwrap()
            .split("fn verify_engine_image_identity(")
            .next()
            .unwrap();
        assert!(
            materialization
                .find("claim_failed_extension_volume_gc(")
                .unwrap()
                < materialization
                    .find("docker_delete_extension_volume(")
                    .unwrap()
        );
        assert!(
            materialization
                .find("docker_delete_extension_volume(")
                .unwrap()
                < materialization
                    .find("complete_extension_volume_gc(")
                    .unwrap()
        );
        assert!(
            materialization
                .find("admit_extension_volume_preparation(")
                .unwrap()
                < materialization.find("docker_volume_exists(").unwrap()
        );
        assert!(
            materialization.find("run_docker_job(").unwrap()
                < materialization
                    .find("record_verified_extension_volume(")
                    .unwrap()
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

        let source = include_str!("release.rs");
        let fleet = source
            .split("pub(super) async fn release_fleet(")
            .nth(1)
            .unwrap();
        assert!(
            fleet.find("release_tenant_snapshot(&tenants)").unwrap()
                < fleet.find("materialize_extension(").unwrap(),
            "immutable tenant identity must be checked before Docker or PostgreSQL effects"
        );
        assert!(
            fleet.find("release_tenant_workshops(&tenants)").unwrap()
                < fleet.find("materialize_extension(").unwrap(),
            "the admitted route reservation must be verified before external effects"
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

    #[test]
    fn release_effects_checkpoint_the_database_lease_and_publish_fenced_evidence() {
        let source = include_str!("release.rs");
        let fleet = source
            .split("pub(super) async fn release_fleet(")
            .nth(1)
            .unwrap()
            .split("async fn rollback_failed_release_tenant(")
            .next()
            .unwrap();
        assert!(
            fleet
                .matches("renew_release_driver_lease(state, lease).await?")
                .count()
                >= 9,
            "fleet-wide materialization, tenant, runtime, routing, retirement and evidence boundaries must renew the database lease"
        );
        for effect in [
            "materialize_extension(state, &manifest, &lease.authority)",
            "prepare_release_tenant(",
            "ensure_release_runtime(",
            "smoke_release_runtime(",
            "activate_release_routes(",
            "docker_stop_container(state, &old_container)",
        ] {
            assert!(
                fleet.contains(effect),
                "missing release effect boundary {effect}"
            );
        }
        let intent_read = fleet.find("::activation_intent(").unwrap();
        let intent_create = fleet.find("::create_activation_intent(").unwrap();
        let route_publish = fleet.find("activate_release_routes(").unwrap();
        let intent_observed = fleet.find("::observe_activation_intent(").unwrap();
        let retained_stop = fleet
            .find("docker_stop_container(state, &old_container)")
            .unwrap();
        assert!(intent_read < intent_create);
        assert!(intent_create < route_publish);
        assert!(route_publish < intent_observed);
        assert!(intent_observed < retained_stop);
        assert!(
            !fleet.contains("control.fleet_activation_intents"),
            "activation publication persistence must remain package-owned"
        );
        let tenant = source
            .split("async fn prepare_release_tenant(")
            .nth(1)
            .unwrap()
            .split("async fn isolate_release_database(")
            .next()
            .unwrap();
        assert!(
            tenant
                .matches("renew_release_driver_lease(state, lease).await?")
                .count()
                >= 9,
            "every resumable tenant phase must renew before and after its external effect"
        );
        let failed_tenant = fleet
            .split("rollback_failed_release_tenant(")
            .nth(1)
            .unwrap();
        let post_rollback_renewal = failed_tenant
            .find("renew_release_driver_lease(state, lease).await?")
            .unwrap();
        let failure_record = failed_tenant
            .find("::fail_release_tenant_preparation(")
            .unwrap();
        let fleet_pause = failed_tenant.find("::pause_fleet_run(").unwrap();
        assert!(post_rollback_renewal < failure_record);
        assert!(failure_record < fleet_pause);
    }
}
