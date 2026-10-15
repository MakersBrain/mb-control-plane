//! Restore a prior fleet under either exact pre-upgrade proof or verified-backup recovery.
use super::*;
use crate::release_generation_fs::{ReleaseGenerationDirectory, ReleaseGenerationIntent};
use crate::route_generation_fs::{PriorSelector, ReleaseOverlayKind, observe_current_selector};
use control_persistence::driver_release_preupgrade_abort as abort;
use control_persistence::driver_release_route_recovery as recovery;
use control_persistence::driver_release_verified_restore as verified_restore;

#[derive(Clone, Copy)]
enum RecoveryPolicy {
    Preupgrade,
    VerifiedBackup,
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str, DriverError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| DriverError::internal("certified abort identity is incomplete"))
}
fn number(value: &Value, key: &str) -> Result<u64, DriverError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .filter(|v| *v > 0)
        .ok_or_else(|| DriverError::internal("certified abort numeric identity is invalid"))
}
fn uuid(value: &Value, key: &str) -> Result<Uuid, DriverError> {
    Uuid::parse_str(field(value, key)?).map_err(DriverError::internal)
}
fn selector(publication: &Value, prefix: &str) -> Result<PriorSelector, DriverError> {
    PriorSelector::from_recorded(
        field(publication, &format!("{prefix}_selector"))?.into(),
        number(publication, &format!("{prefix}_directory_device"))?,
        number(publication, &format!("{prefix}_directory_inode"))?,
    )
    .map_err(DriverError::internal)
}
fn validate_runtime(
    observed: &Value,
    runtime: &Value,
    workspace: &str,
) -> Result<String, DriverError> {
    for (pointer, expected) in [
        ("/Config/Image", field(runtime, "image_ref")?),
        ("/Image", field(runtime, "image_config_digest")?),
        (
            "/Config/Labels/mb.image-digest",
            field(runtime, "image_ref")?,
        ),
        (
            "/Config/Labels/mb.config-digest",
            field(runtime, "config_digest")?,
        ),
        ("/Config/Labels/mb.workspace", workspace),
        ("/Config/Labels/mb.kind", "odoo-release-runtime"),
    ] {
        if observed.pointer(pointer).and_then(Value::as_str) != Some(expected) {
            return Err(DriverError::internal(
                "certified prior runtime differs from retained container",
            ));
        }
    }
    let extension_volume = field(runtime, "extension_volume")?;
    if !observed
        .get("Mounts")
        .and_then(Value::as_array)
        .is_some_and(|mounts| {
            mounts.iter().any(|mount| {
                mount.get("Destination").and_then(Value::as_str) == Some("/opt/mb-extension")
                    && mount.get("Type").and_then(Value::as_str) == Some("volume")
                    && mount.get("Name").and_then(Value::as_str) == Some(extension_volume)
                    && mount.get("RW").and_then(Value::as_bool) == Some(false)
            })
        })
    {
        return Err(DriverError::internal(
            "certified prior extension mount differs",
        ));
    }
    Ok(field(observed, "Id")?.into())
}
async fn renew(state: &DriverState, claim: &recovery::ClaimLease<'_>) -> Result<(), DriverError> {
    if !recovery::renew(&state.persistence.store, claim)
        .await
        .map_err(DriverError::internal)?
    {
        return Err(DriverError::internal("certified abort claim expired"));
    }
    Ok(())
}
fn artifact(e: &crate::release_generation_fs::SealedReleaseGeneration, started: bool) -> Value {
    json!({"selector":e.selector.target(),"directory_device":e.selector.directory_device(),
        "directory_inode":e.selector.directory_inode(),"loaded_identity":e.identity,"publication_started":started})
}

async fn wait_for_restored_prior<F, Fut>(
    expected_selector: &PriorSelector,
    expected_identity: &Value,
    attempts: usize,
    delay: std::time::Duration,
    mut observe: F,
) -> Result<(PriorSelector, Value), DriverError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Option<(PriorSelector, Value)>, DriverError>> + Send,
{
    for attempt in 0..attempts {
        if let Some((selector, identity)) = observe().await?
            && selector == *expected_selector
            && identity == *expected_identity
        {
            return Ok((selector, identity));
        }
        if attempt + 1 < attempts {
            tokio::time::sleep(delay).await;
        }
    }
    Err(DriverError::internal(
        "restored prior gateway observation timed out",
    ))
}

pub(super) async fn restore(
    state: &DriverState,
    _host_guard: &host_guard::SharedOdooHostGuard,
    operation: &ControlOperationLease,
) -> Result<bool, DriverError> {
    // This implementation controls the exact retained Docker object. Unsupported
    // backends remain quarantined without performing any recovery effects.
    if state.config.backend != DriverBackendKind::Docker {
        return Ok(false);
    }
    let (certified, policy) = if let Some(context) = abort::certify(
        &state.persistence.store,
        operation.id,
        operation.attempt,
        &operation.owner,
    )
    .await
    .map_err(DriverError::internal)?
    {
        (context, RecoveryPolicy::Preupgrade)
    } else if let Some(context) = verified_restore::certify(
        &state.persistence.store,
        operation.id,
        operation.attempt,
        &operation.owner,
    )
    .await
    .map_err(DriverError::internal)?
    {
        (context, RecoveryPolicy::VerifiedBackup)
    } else {
        return Ok(false);
    };
    let request = recovery::ClaimRequest {
        driver_operation_id: uuid(&certified, "driver_operation_id")?,
        control_operation_id: operation.id,
        control_operation_attempt: operation.attempt,
        control_operation_owner: &operation.owner,
        reconciliation_owner: state.instance_id,
        reconciliation_token: Uuid::new_v4(),
        ttl_seconds: 1200,
    };
    let claimed = recovery::claim(&state.persistence.store, &request)
        .await
        .map_err(DriverError::internal)?;
    if !matches!(claimed.outcome.as_str(), "acquired" | "replay")
        || claimed.claim_mode.as_deref() != Some("restore_prior")
    {
        return Err(DriverError::internal(
            "certified abort could not acquire exact prior recovery",
        ));
    }
    let claim = recovery::ClaimLease {
        request,
        claim_fence: claimed
            .claim_fence
            .ok_or_else(|| DriverError::internal("abort claim fence absent"))?,
    };
    let execution = async {
        let publication = &certified["publication"];
        let prior = selector(publication, "prior")?;
        let maintenance_selector = selector(publication, "maintenance")?;
        let selected =
            observe_current_selector(&state.config.route_root).map_err(DriverError::internal)?;
        if selected != prior && selected != maintenance_selector {
            return Err(DriverError::internal("certified abort selector differs"));
        }
        let disk_prior = crate::startup_generation_fs::observe_prior_route_worker_identity(
            &state.config.route_root,
            &prior,
        )
        .map_err(DriverError::internal)?
        .ok_or_else(|| DriverError::internal("certified prior gateway identity absent"))?;
        let prior_identity = match disk_prior {
            crate::route_generation_fs::RunningRouteWorkerIdentity::Startup(v) => {
                serde_json::to_value(v)
            }
            crate::route_generation_fs::RunningRouteWorkerIdentity::RouteSet(v) => {
                serde_json::to_value(v)
            }
            crate::route_generation_fs::RunningRouteWorkerIdentity::ReleaseOverlay(v) => {
                serde_json::to_value(v)
            }
        }
        .map_err(DriverError::internal)?;
        if prior_identity != publication["prior_loaded_identity"] {
            return Err(DriverError::internal(
                "certified prior gateway identity drifted",
            ));
        }
        let fleet = uuid(&certified, "fleet_run_id")?;
        let intent = |kind| {
            ReleaseGenerationIntent::new(
                fleet,
                claim.request.driver_operation_id,
                i64::try_from(number(publication, "original_global_fence_token")?)
                    .map_err(DriverError::internal)?,
                kind,
                field(publication, "target_slot")?,
            )
            .map_err(DriverError::internal)
        };
        let count = usize::try_from(number(publication, "snapshot_count")?)
            .map_err(DriverError::internal)?;
        let mut maintenance = ReleaseGenerationDirectory::open_existing_published(
            &state.config.route_root,
            intent(ReleaseOverlayKind::Maintenance)?,
            field(publication, "maintenance_route_set_digest")?,
            count,
        )
        .map_err(DriverError::internal)?;
        let candidate = ReleaseGenerationDirectory::open_existing_sealed(
            &state.config.route_root,
            intent(ReleaseOverlayKind::Candidate)?,
            field(publication, "candidate_route_set_digest")?,
            count,
        )
        .map_err(DriverError::internal)?;
        let maintenance_identity = crate::release_generation_fs::observe_generation_identity(
            &state.config.route_root,
            &intent(ReleaseOverlayKind::Maintenance)?,
            count,
            true,
        )
        .map_err(DriverError::internal)?;
        let observed_maintenance = crate::release_generation_fs::observe_candidate_selector(
            &state.config.route_root,
            &intent(ReleaseOverlayKind::Maintenance)?,
        )
        .map_err(DriverError::internal)?;
        let maintenance_artifact = json!({"selector":observed_maintenance.target(),
        "directory_device":observed_maintenance.directory_device(),"directory_inode":observed_maintenance.directory_inode(),
        "loaded_identity":maintenance_identity,"publication_started":true});
        let candidate_artifact = artifact(candidate.sealed_evidence(), false);
        if observed_maintenance != maintenance_selector
            || candidate.sealed_evidence().selector != selector(publication, "candidate")?
        {
            return Err(DriverError::internal(
                "certified overlay filesystem identity drifted",
            ));
        }
        let targets = certified["tenants"]
            .as_array()
            .ok_or_else(|| DriverError::internal("recovery tenant set missing"))?
            .iter()
            .map(|tenant| {
                let adoption = uuid(tenant, "adoption_id")?;
                Ok(
                    crate::executor_quiescence::ReleaseExecutorObservationTarget::new(
                        state.config.docker_resource(format!(
                            "release-upgrade-{}",
                            &adoption.simple().to_string()[..12]
                        )),
                        adoption,
                    ),
                )
            })
            .collect::<Result<Vec<_>, DriverError>>()?;
        let postgres = Store::from_existing_pool(state.persistence.postgres.clone());
        let quiescent = crate::executor_quiescence::observe_release_executor_fleet_quiescence(
            &super::release_runtime_observation::LiveExecutorRuntimeObservation { state },
            &postgres,
            fleet,
            claim.request.driver_operation_id,
            i64::try_from(number(publication, "original_global_fence_token")?)
                .map_err(DriverError::internal)?,
            uuid(publication, "original_instance_owner")?,
            &targets,
        )
        .await?;
        if quiescent != crate::executor_quiescence::ReleaseExecutorFleetState::Quiescent {
            return Err(DriverError::internal(
                "release executors must be quiescent before restoring databases",
            ));
        }
        // A cancelled previous claimant may have left a restore helper running.
        // The host guard excludes live drivers; terminal observation excludes jobs
        // that can outlive their driver before another restore may begin.
        if matches!(policy, RecoveryPolicy::VerifiedBackup) {
            for tenant in certified["tenants"]
                .as_array()
                .ok_or_else(|| DriverError::internal("restore tenant snapshot missing"))?
            {
                let id = uuid(tenant, "recovery_point_id")?;
                let name = state
                    .config
                    .docker_resource(format!("restore-{}", &id.simple().to_string()[..12]));
                if let Some(job) = docker_inspect_optional_container(state, &name).await?
                    && job.pointer("/State/Status").and_then(Value::as_str) != Some("exited")
                {
                    return Err(DriverError::internal(
                        "previous restore executor is not quiescent",
                    ));
                }
            }
        }
        let runtime = &certified["runtime"];
        let slot = field(runtime, "slot")?;
        if !matches!(slot, "blue" | "green") {
            return Err(DriverError::internal("invalid prior runtime slot"));
        }
        let container = state.config.docker_resource(format!("odoo-{slot}"));
        let target_slot = field(publication, "target_slot")?;
        if !matches!(target_slot, "blue" | "green") || target_slot == slot {
            return Err(DriverError::internal(
                "certified candidate slot is not distinct from prior runtime",
            ));
        }
        let target_container = state.config.docker_resource(format!("odoo-{target_slot}"));
        if docker_container_exists(state, &target_container).await? {
            let mut target = docker_inspect_container(state, &target_container).await?;
            if matches!(policy, RecoveryPolicy::VerifiedBackup) {
                let manifest: control_domain::release::ApplicationReleaseManifest =
                    serde_json::from_value(certified["candidate_manifest"].clone())
                        .map_err(DriverError::internal)?;
                manifest.validate().map_err(DriverError::internal)?;
                let (runtime_platform, extension, _) =
                    crate::release_orchestration::selected_release_platform(&manifest)
                        .map_err(DriverError::internal)?;
                let image = release::selected_runtime_reference(&manifest)?;
                let role = release::release_runtime_role(&manifest.odoo_runtime.subject_digest);
                let secrets = runtime_secret_root(&state.config.job_secret_root)
                    .expect("validated secret root")
                    .join("releases");
                let password =
                    secret_value(&secrets.join(&role), 4096).map_err(DriverError::internal)?;
                let identity = json!({"image_ref":image,"image_config_digest":runtime_platform.config_digest,
                "config_digest":release::release_runtime_config_digest(state,&image,&role,&password),
                "extension_volume":state.config.docker_resource(format!("ext-{}-{}",&extension.manifest_digest[7..23],&extension.payload_digest[7..23]))});
                let object =
                    validate_runtime(&target, &identity, &state.config.workspace_namespace)?;
                renew(state, &claim).await?;
                docker_ensure_restart_policy(state, &object, DockerRestartPolicy::No).await?;
                if target.pointer("/State/Running").and_then(Value::as_bool) == Some(true) {
                    docker_stop_container(state, &object).await?;
                }
                target = docker_inspect_container(state, &target_container).await?;
                if validate_runtime(&target, &identity, &state.config.workspace_namespace)?
                    != object
                {
                    return Err(DriverError::internal(
                        "candidate changed during recovery stop",
                    ));
                }
            }
            if target.pointer("/State/Running").and_then(Value::as_bool) != Some(false)
                || target.pointer("/State/Restarting").and_then(Value::as_bool) == Some(true)
                || target
                    .pointer("/HostConfig/RestartPolicy/Name")
                    .and_then(Value::as_str)
                    != Some("no")
            {
                return Err(DriverError::internal(
                    "candidate runtime remains active during certified abort",
                ));
            }
        }

        let before = docker_inspect_container(state, &container).await?;
        let object_id = validate_runtime(&before, runtime, &state.config.workspace_namespace)?;
        renew(state, &claim).await?;
        match policy {
            RecoveryPolicy::Preupgrade => {
                abort::restore_database_access(
                    &state.persistence.store,
                    &state.persistence.postgres,
                    &claim,
                )
                .await
                .map_err(DriverError::internal)?;
            }
            RecoveryPolicy::VerifiedBackup => {
                // A replay can encounter a restarted prior runtime. Stop the exact
                // object again before replacing databases or filestores.
                docker_ensure_restart_policy(state, &object_id, DockerRestartPolicy::No).await?;
                if before.pointer("/State/Running").and_then(Value::as_bool) == Some(true) {
                    docker_stop_container(state, &object_id).await?;
                }
                let stopped = docker_inspect_container(state, &container).await?;
                if validate_runtime(&stopped, runtime, &state.config.workspace_namespace)?
                    != object_id
                    || stopped.pointer("/State/Running").and_then(Value::as_bool) != Some(false)
                    || stopped
                        .pointer("/HostConfig/RestartPolicy/Name")
                        .and_then(Value::as_str)
                        != Some("no")
                {
                    return Err(DriverError::internal(
                        "prior runtime was not quiescent before backup restore",
                    ));
                }
                super::release_verified_restore::restore_backups(state, &claim, &certified).await?;
                verified_restore::restore_database_access(
                    &state.persistence.store,
                    &state.persistence.postgres,
                    &claim,
                )
                .await
                .map_err(DriverError::internal)?;
            }
        }
        renew(state, &claim).await?;
        let current = docker_inspect_container(state, &container).await?;
        if validate_runtime(&current, runtime, &state.config.workspace_namespace)? != object_id {
            return Err(DriverError::internal(
                "prior runtime replaced before restart",
            ));
        }
        release::restore_retained_runtime_configuration(
            state,
            field(runtime, "image_ref")?,
            field(runtime, "prior_runtime_role")?,
            field(runtime, "config_digest")?,
        )?;
        docker_ensure_restart_policy(state, &object_id, DockerRestartPolicy::UnlessStopped).await?;
        if current.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
            docker_start_container(state, &object_id).await?;
        }
        let tenants = certified["tenants"]
            .as_array()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| DriverError::internal("certified fleet is empty"))?;
        let mut verified = Vec::new();
        for tenant in tenants {
            renew(state, &claim).await?;
            let workshop = uuid(tenant, "workshop_id")?;
            release::smoke_release_runtime_identity(
                state,
                &container,
                workshop,
                field(tenant, "database_ref")?,
            )
            .await?;
            verified.push(workshop);
        }
        let running = docker_inspect_container(state, &container).await?;
        if validate_runtime(&running, runtime, &state.config.workspace_namespace)? != object_id
            || running.pointer("/State/Running").and_then(Value::as_bool) != Some(true)
            || running
                .pointer("/HostConfig/RestartPolicy/Name")
                .and_then(Value::as_str)
                != Some("unless-stopped")
        {
            return Err(DriverError::internal(
                "prior runtime did not remain restored",
            ));
        }
        renew(state, &claim).await?;
        let observation = json!({"runtime_container_id":object_id,"prior_slot":slot,"verified_workshops":verified});
        match policy {
            RecoveryPolicy::Preupgrade => {
                abort::record_runtime_restored(&state.persistence.store, &claim, &observation).await
            }
            RecoveryPolicy::VerifiedBackup => {
                verified_restore::record_runtime_restored(
                    &state.persistence.store,
                    &claim,
                    &observation,
                )
                .await
            }
        }
        .map_err(DriverError::internal)?;
        let authorized =
            recovery::authorize_exchange(&state.persistence.store, &claim, "restore_prior", None)
                .await
                .map_err(DriverError::internal)?;
        if !matches!(authorized.as_str(), "authorized" | "replay") {
            return Err(DriverError::internal(
                "prior selector restoration was not authorized",
            ));
        }
        if selected == maintenance_selector {
            maintenance
                .restore_prior(&prior)
                .map_err(DriverError::internal)?;
        }
        reload_gateway_runtime(state, field(&prior_identity, "route_set_digest")?).await?;
        // Nginx HUP starts new workers asynchronously. Retain the exact claim and
        // wait for the prior identity to be loaded before recording its receipt.
        let (_, loaded) = wait_for_restored_prior(
            &prior,
            &prior_identity,
            50,
            std::time::Duration::from_millis(200),
            || async {
                renew(state, &claim).await?;
                Ok(
                    route_set_application::observe_prior(&state.config.route_root, async || {
                        gateway::observe_running_route_worker_identity(state).await
                    })
                    .await
                    .ok(),
                )
            },
        )
        .await?;
        let evidence = json!({"protocol_version":1,"driver_operation_id":claim.request.driver_operation_id,"fleet_run_id":fleet,
        "claim_fence":claim.claim_fence,"resolution_kind":"prior","observed_selector":prior.target(),
        "observed_directory_device":prior.directory_device(),"observed_directory_inode":prior.directory_inode(),
        "observed_loaded_identity":loaded,"maintenance_artifact":maintenance_artifact,"candidate_artifact":candidate_artifact});
        let resolved = recovery::resolve(&state.persistence.store, &claim, "prior", &evidence)
            .await
            .map_err(DriverError::internal)?;
        if !matches!(resolved.as_str(), "recorded" | "replay") {
            return Err(DriverError::internal(
                "certified prior resolution was rejected",
            ));
        }
        let terminal = match policy {
            RecoveryPolicy::Preupgrade => {
                abort::finish_certified(&state.persistence.store, &claim).await
            }
            RecoveryPolicy::VerifiedBackup => {
                verified_restore::finish_certified(&state.persistence.store, &claim).await
            }
        }
        .map_err(DriverError::internal)?;
        if terminal.outcome != "not_applied" {
            return Err(DriverError::internal(
                "certified abort finalization was not confirmed",
            ));
        }
        Ok(true)
    };
    let heartbeat = async {
        let mut timer = tokio::time::interval(Duration::from_secs(10));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        timer.tick().await;
        loop {
            timer.tick().await;
            if let Err(error) = renew(state, &claim).await {
                return error;
            }
        }
    };
    tokio::pin!(execution, heartbeat);
    tokio::select! {
        biased;
        result = &mut execution => result,
        error = &mut heartbeat => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn restored_prior_waits_for_worker_handoff_and_rejects_drift() {
        let prior = PriorSelector::from_recorded("generations/boot-live".into(), 1, 2).unwrap();
        let other = PriorSelector::from_recorded("generations/other".into(), 1, 3).unwrap();
        let expected = json!({"route_set_digest":"expected"});
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let observed =
            wait_for_restored_prior(&prior, &expected, 4, std::time::Duration::ZERO, || async {
                let call = calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                Ok(match call {
                    1 => None,
                    2 => Some((prior.clone(), json!({"route_set_digest":"old"}))),
                    3 => Some((other.clone(), expected.clone())),
                    _ => Some((prior.clone(), expected.clone())),
                })
            })
            .await
            .unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 4);
        assert_eq!(observed, (prior.clone(), expected.clone()));
        assert!(
            wait_for_restored_prior(&prior, &expected, 2, std::time::Duration::ZERO, || async {
                Ok(Some((other.clone(), expected.clone())))
            })
            .await
            .is_err()
        );
        let authority_checks = std::sync::atomic::AtomicUsize::new(0);
        assert!(
            wait_for_restored_prior(&prior, &expected, 4, std::time::Duration::ZERO, || async {
                authority_checks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Err(DriverError::internal("claim expired"))
            })
            .await
            .is_err()
        );
        assert_eq!(
            authority_checks.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "lost authority must abort without retry"
        );
    }

    fn runtime() -> Value {
        json!({"image_ref":"registry/odoo@sha256:abc","image_config_digest":"sha256:def",
            "config_digest":"sha256:config","extension_volume":"prior-extension"})
    }
    fn container() -> Value {
        json!({"Id":"exact-container","Image":"sha256:def","Config":{
            "Image":"registry/odoo@sha256:abc","Labels":{"mb.image-digest":"registry/odoo@sha256:abc",
                "mb.config-digest":"sha256:config","mb.workspace":"dev1","mb.kind":"odoo-release-runtime"}},
            "Mounts":[{"Destination":"/opt/mb-extension","Type":"volume","Name":"prior-extension","RW":false}]})
    }
    #[test]
    fn prior_runtime_requires_exact_image_configuration_and_readonly_extension() {
        assert_eq!(
            validate_runtime(&container(), &runtime(), "dev1").unwrap(),
            "exact-container"
        );
        for pointer in [
            "/Config/Image",
            "/Image",
            "/Config/Labels/mb.image-digest",
            "/Config/Labels/mb.config-digest",
            "/Config/Labels/mb.workspace",
            "/Config/Labels/mb.kind",
            "/Mounts/0/Name",
            "/Mounts/0/Type",
        ] {
            let mut wrong = container();
            *wrong.pointer_mut(pointer).unwrap() = json!("different");
            assert!(
                validate_runtime(&wrong, &runtime(), "dev1").is_err(),
                "{pointer}"
            );
        }
        let mut writable = container();
        writable["Mounts"][0]["RW"] = json!(true);
        assert!(validate_runtime(&writable, &runtime(), "dev1").is_err());
    }
    #[test]
    fn incomplete_certification_and_missing_runtime_id_are_rejected() {
        for key in [
            "image_ref",
            "image_config_digest",
            "config_digest",
            "extension_volume",
        ] {
            let mut missing = runtime();
            missing.as_object_mut().unwrap().remove(key);
            assert!(
                validate_runtime(&container(), &missing, "dev1").is_err(),
                "{key}"
            );
        }
        let mut missing = container();
        missing.as_object_mut().unwrap().remove("Id");
        assert!(validate_runtime(&missing, &runtime(), "dev1").is_err());
        assert!(selector(&json!({"prior_selector":"generations/boot-live","prior_directory_device":0,"prior_directory_inode":2}),"prior").is_err());
    }
}
