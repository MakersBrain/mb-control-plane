//! Odoo releases: one runtime container, upgraded with automatic rollback.
//!
//! A release is an Odoo image with the MakersBrain addons baked in. Adopting
//! one puts every workshop in maintenance, snapshots each database and
//! filestore, stops the runtime, runs `odoo -u all` per database with the new
//! image, starts the new runtime and smoke-tests every workshop. Any failure
//! restores every snapshot and restarts the previous image.

use super::*;
use crate::outbound_http::TraceRequestBuilderExt as _;
use control_persistence::driver_routes::ReleaseDatabase;

/// Addons path inside every release image.
pub(super) const ODOO_ADDONS_PATH_ARG: &str =
    "--addons-path=/opt/makersbrain/addons,/usr/lib/python3/dist-packages/odoo/addons";

/// PostgreSQL role used by the Odoo runtime and its jobs.
const ODOO_ROLE: &str = "odoo";

/// The image Odoo currently runs. The runtime container is the authority:
/// after a release succeeds it runs the new image before the worker records
/// the activation. Without a container, the active release decides.
pub(super) async fn known_odoo_image(state: &DriverState) -> Result<Option<String>, DriverError> {
    if let Some(inspect) =
        docker_inspect_optional_container(state, &super::odoo_runtime_container(state)).await?
        && let Some(image) = inspect
            .pointer("/Config/Labels/mb.image")
            .and_then(Value::as_str)
    {
        return Ok(Some(image.to_owned()));
    }
    control_persistence::driver_routes::active_odoo_image(&state.persistence.ledger)
        .await
        .map_err(DriverError::internal)
}

/// Like [`known_odoo_image`], but a workshop cannot be served without one.
pub(super) async fn current_odoo_image(state: &DriverState) -> Result<String, DriverError> {
    known_odoo_image(state).await?.ok_or_else(|| {
        DriverError(
            StatusCode::CONFLICT,
            "active_release_missing: deploy an application release before provisioning a workshop"
                .into(),
        )
    })
}

/// Odoo's data folder below its volume: sessions and every uploaded file.
///
/// Odoo falls back to this folder when its configuration names none. Name it,
/// so that Odoo and the backups cannot disagree about where the files are.
pub(super) const ODOO_DATA_DIR: &str = ".local/share/Odoo";

/// The uploaded files of one Odoo database, as the driver sees them.
pub(super) fn filestore(state: &DriverState, database_ref: &str) -> PathBuf {
    state
        .config
        .odoo_data_root
        .join(ODOO_DATA_DIR)
        .join("filestore")
        .join(database_ref)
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
        "[options]\ndata_dir = /var/lib/odoo/{ODOO_DATA_DIR}\ndb_host = {}\ndb_port = {}\ndb_user = {}\ndb_password = {}\n",
        state.config.postgres_host, state.config.postgres_port, runtime_role, runtime_password
    ))
}

fn validate_image(image: &str) -> Result<(), DriverError> {
    if image.is_empty()
        || image.len() > 512
        || !image.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':' | b'/' | b'@')
        })
    {
        return Err(DriverError::bad("release image reference is invalid"));
    }
    Ok(())
}

/// Ensures the shared Odoo runtime container runs `image`.
pub(super) async fn ensure_odoo_runtime(
    state: &DriverState,
    image: &str,
) -> Result<(), DriverError> {
    let container = super::odoo_runtime_container(state);
    let password = secret_value(&state.config.odoo_postgres_password_path, 65_536)
        .map_err(DriverError::internal)?;
    let secrets = runtime_secret_root(&state.config.job_secret_root)
        .expect("validated job-secret root has a parent");
    let release_secrets = secrets.join("releases");
    secure_directory(&release_secrets).map_err(DriverError::internal)?;
    secure_directory(&secrets.join("odoo-clients")).map_err(DriverError::internal)?;
    let configuration = odoo_configuration(state, ODOO_ROLE, &password)?;
    // Regenerated at every start, so a changed setting replaces the old file.
    crate::application::replace_private_file(&release_secrets.join("odoo.conf"), &configuration)
        .map_err(DriverError::internal)?;
    write_secret(
        &release_secrets.join("bridge-token"),
        &secret_value(&state.config.odoo_bridge_token_path, 65_536)
            .map_err(DriverError::internal)?,
    )
    .map_err(DriverError::internal)?;
    let config_digest = format!(
        "sha256:{:x}",
        Sha256::digest(
            format!(
                "{image}\0{configuration}\0{}\0odoo-runtime-v3",
                state.config.runtime_secret_source
            )
            .as_bytes()
        )
    );
    if let Some(inspect) = docker_inspect_optional_container(state, &container).await? {
        if inspect
            .pointer("/Config/Labels/mb.config-digest")
            .and_then(Value::as_str)
            == Some(config_digest.as_str())
        {
            if inspect.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
                docker_start_container(state, &container).await?;
            }
            return Ok(());
        }
        let _ = docker_stop_container(state, &container).await;
        docker_delete_container(state, &container).await?;
    }
    let mut environment = vec![
        format!("HOST={}", state.config.postgres_host),
        format!("PORT={}", state.config.postgres_port),
        format!("USER={ODOO_ROLE}"),
        format!("MB_CONTROL_API_URL={}", state.config.control_internal_url),
        "MB_ODOO_CLIENT_TOKEN_ROOT=/run/mb-odoo-client-secrets".into(),
        "MB_CONTROL_BRIDGE_TOKEN_FILE=/run/mb-release-secrets/bridge-token".into(),
        "ODOO_RC=/run/mb-release-secrets/odoo.conf".into(),
    ];
    let mut mounts = vec![
        secret_mount_payload(
            &state.config.runtime_secret_source,
            &Path::new("runtime").join("releases"),
            "/run/mb-release-secrets",
        )?,
        secret_mount_payload(
            &state.config.runtime_secret_source,
            &Path::new("runtime").join("odoo-clients"),
            "/run/mb-odoo-client-secrets",
        )?,
    ];
    if let Some(ca_mount) = build_postgres_ca_mount(state.config.postgres_ca_source.as_deref())? {
        environment.push("PGSSLMODE=verify-full".into());
        environment.push("PGSSLROOTCERT=/run/mb-postgres-ca/postgres-ca.crt".into());
        mounts.push(ca_mount);
    }
    docker_create_container(
        state,
        &container,
        DockerRestartPolicy::UnlessStopped,
        json!({
            "Image":image,
            "Cmd":["odoo","--no-database-list",ODOO_ADDONS_PATH_ARG,"--load=base,web,mb_dbfilter_gateway","--proxy-mode"],
            "Env":environment,
            "Labels":{"mb.kind":"odoo-runtime","mb.config-digest":config_digest,"mb.image":image},
            "HostConfig":{
                "NetworkMode":state.config.docker_network,
                "ReadonlyRootfs":true,
                "Binds":[format!("{}:/var/lib/odoo",state.config.odoo_volume)],
                "Tmpfs":{"/tmp":"rw,noexec,nosuid,size=64m","/var/run/odoo":"rw,noexec,nosuid,size=16m"},
                "CapDrop":["ALL"],
                "GroupAdd":["0"],
                "Mounts":mounts
            }
        }),
    )
    .await?;
    docker_start_container(state, &container).await
}

/// Waits until one workshop answers the bridge health check with its identity.
async fn smoke_workshop(
    state: &DriverState,
    database: &ReleaseDatabase,
) -> Result<(), DriverError> {
    let token = std::fs::read_to_string(
        state
            .config
            .secret_root
            .join("docker")
            .join(database.workshop_id.to_string())
            .join("odoo"),
    )
    .map_err(DriverError::internal)?
    .trim()
    .to_owned();
    let filter = control_domain::odoo_client::trusted_database_filter(&database.database_ref)
        .map_err(DriverError::internal)?;
    let client =
        control_domain::http_client::internal_service_builder("mb-control-driver/odoo-smoke")
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(DriverError::internal)?;
    let url = format!("{}/mb_control/v1/health", super::odoo_runtime_url(state));
    for _ in 0..90 {
        let response = client
            .get(&url)
            .header("X-Odoo-Dbfilter", &filter)
            .header("X-Odoo-Database", &database.database_ref)
            .bearer_auth(&token)
            .with_current_trace_context()
            .send()
            .await;
        if let Ok(response) = response
            && response.status().is_success()
            && let Ok(body) = response.json::<Value>().await
            && body.get("status").and_then(Value::as_str) == Some("ready")
            && body.get("database").and_then(Value::as_str) == Some(database.database_ref.as_str())
            && body.get("workshop_id").and_then(Value::as_str)
                == Some(database.workshop_id.to_string().as_str())
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err(DriverError::internal(format!(
        "workshop {} failed the release smoke test",
        database.workshop_id
    )))
}

/// Release-specific snapshot name, so a retried release keeps the snapshot
/// its interrupted attempt took before any upgrade ran.
fn snapshot_name(database_ref: &str, release_id: &str) -> String {
    let digest = format!("{:x}", Sha256::digest(release_id.as_bytes()));
    format!("{database_ref}_pre_{}", &digest[..8])
}

/// Copies the filestore, then the database. The database snapshot is taken
/// last, so its existence marks a complete snapshot.
async fn snapshot(
    state: &DriverState,
    database: &ReleaseDatabase,
    release_id: &str,
) -> Result<(), DriverError> {
    let snapshot = snapshot_name(&database.database_ref, release_id);
    if control_persistence::driver_postgres::database_exists(&state.persistence.postgres, &snapshot)
        .await
        .map_err(DriverError::internal)?
    {
        return Ok(());
    }
    let source = filestore(state, &database.database_ref);
    let target = filestore(state, &snapshot);
    if target.exists() {
        std::fs::remove_dir_all(&target).map_err(DriverError::internal)?;
    }
    copy_directory(
        &source,
        &target,
        Some((state.config.odoo_uid, state.config.odoo_gid)),
    )
    .map_err(DriverError::internal)?;
    control_persistence::driver_postgres::snapshot_database_on_pool(
        &state.persistence.postgres,
        &database.database_ref,
        &snapshot,
        ODOO_ROLE,
    )
    .await
    .map_err(DriverError::internal)
}

async fn restore(
    state: &DriverState,
    database: &ReleaseDatabase,
    release_id: &str,
) -> Result<(), DriverError> {
    let snapshot = snapshot_name(&database.database_ref, release_id);
    control_persistence::driver_postgres::restore_database_snapshot_on_pool(
        &state.persistence.postgres,
        &snapshot,
        &database.database_ref,
    )
    .await
    .map_err(DriverError::internal)?;
    let current = filestore(state, &database.database_ref);
    let saved = filestore(state, &snapshot);
    // Without a saved copy an interrupted attempt already put it back.
    if saved.exists() {
        if current.exists() {
            std::fs::remove_dir_all(&current).map_err(DriverError::internal)?;
        }
        std::fs::rename(&saved, &current).map_err(DriverError::internal)?;
    }
    Ok(())
}

async fn discard_snapshot(
    state: &DriverState,
    database: &ReleaseDatabase,
    release_id: &str,
) -> Result<(), DriverError> {
    let snapshot = snapshot_name(&database.database_ref, release_id);
    control_persistence::driver_postgres::drop_database_on_pool(
        &state.persistence.postgres,
        &snapshot,
    )
    .await
    .map_err(DriverError::internal)?;
    let saved = filestore(state, &snapshot);
    if saved.exists() {
        std::fs::remove_dir_all(saved).map_err(DriverError::internal)?;
    }
    Ok(())
}

async fn upgrade_database(
    state: &DriverState,
    image: &str,
    database: &ReleaseDatabase,
) -> Result<(), DriverError> {
    let password = secret_value(&state.config.odoo_postgres_password_path, 65_536)
        .map_err(DriverError::internal)?;
    let container = state
        .config
        .docker_resource(format!("odoo-upgrade-{}", tenant_key(database.workshop_id)));
    if docker_container_exists(state, &container).await? {
        let _ = docker_delete_container(state, &container).await;
    }
    run_docker_job_with_secrets(
        state,
        &container,
        json!({
            "Image":image,
            "Cmd":["odoo","--database",database.database_ref,"--update=all","--stop-after-init","--no-http","--no-database-list",ODOO_ADDONS_PATH_ARG],
            "Env":[
                format!("HOST={}",state.config.postgres_host),
                format!("PORT={}",state.config.postgres_port),
                format!("USER={ODOO_ROLE}"),
                "ODOO_RC=/run/mb-job-secrets/odoo.conf"
            ],
            "Labels":{"mb.kind":"odoo-upgrade"},
            "HostConfig":{
                "NetworkMode":state.config.docker_network,
                "ReadonlyRootfs":true,
                "CapDrop":["ALL"],
                "Tmpfs":{"/tmp":"rw,noexec,nosuid,size=64m","/var/run/odoo":"rw,noexec,nosuid,size=16m"},
                "Binds":[format!("{}:/var/lib/odoo",state.config.odoo_volume)]
            }
        }),
        &[("odoo.conf", &odoo_configuration(state, ODOO_ROLE, &password)?)],
    )
    .await
}

fn fleet_maintenance_marker(config: &DriverStartupConfig) -> PathBuf {
    config.route_root.join("fleet-maintenance")
}

/// Whether a release left the fleet in maintenance before the driver restarted.
pub(super) fn fleet_maintenance_marked(config: &DriverStartupConfig) -> bool {
    fleet_maintenance_marker(config).exists()
}

/// Sets fleet maintenance, persists it and republishes every route.
async fn set_fleet_maintenance(state: &DriverState, on: bool) -> Result<(), DriverError> {
    let marker = fleet_maintenance_marker(&state.config);
    if on {
        std::fs::write(&marker, b"release\n").map_err(DriverError::internal)?;
    } else if marker.exists() {
        std::fs::remove_file(&marker).map_err(DriverError::internal)?;
    }
    state
        .fleet_maintenance
        .store(on, std::sync::atomic::Ordering::SeqCst);
    sync_routes(state).await.map(|_| ())
}

/// Adopts a release: `{"release_id": "...", "odoo_image": "..."}`.
///
/// The caller holds the fleet lock exclusively and the driver operation
/// ledger entry for this request.
pub(super) async fn release(state: &DriverState, payload: &Value) -> Result<Value, DriverError> {
    let release_id = payload
        .get("release_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 100)
        .ok_or_else(|| DriverError::bad("release_id is required"))?;
    let image = payload
        .get("odoo_image")
        .and_then(Value::as_str)
        .ok_or_else(|| DriverError::bad("odoo_image is required"))?;
    validate_image(image)?;
    let previous = known_odoo_image(state).await?;
    if docker_inspect_image(state, image).await.is_err() {
        docker_pull_image(state, image).await?;
    }
    let databases =
        control_persistence::driver_routes::release_databases(&state.persistence.ledger)
            .await
            .map_err(DriverError::internal)?;
    let Some(previous) = previous.filter(|previous| previous != image) else {
        // First release, or the same image again: nothing to upgrade.
        ensure_odoo_runtime(state, image).await?;
        for database in &databases {
            smoke_workshop(state, database).await?;
        }
        return Ok(json!({"outcome":"activated","release_id":release_id,"upgraded":0}));
    };
    set_fleet_maintenance(state, true).await?;
    let runtime = super::odoo_runtime_container(state);
    if docker_container_exists(state, &runtime).await? {
        docker_stop_container(state, &runtime).await?;
    }
    let mut snapshotted = Vec::with_capacity(databases.len());
    let upgraded = async {
        for database in &databases {
            snapshot(state, database, release_id).await?;
            snapshotted.push(database.clone());
        }
        for database in &databases {
            upgrade_database(state, image, database).await?;
        }
        ensure_odoo_runtime(state, image).await?;
        for database in &databases {
            smoke_workshop(state, database).await?;
        }
        Ok::<(), DriverError>(())
    }
    .await;
    match upgraded {
        Ok(()) => {
            for database in &snapshotted {
                if let Err(error) = discard_snapshot(state, database, release_id).await {
                    tracing::warn!(workshop_id=%database.workshop_id, error=%error.1, "release snapshot cleanup failed");
                }
            }
            set_fleet_maintenance(state, false).await?;
            tracing::info!(release_id, upgraded = databases.len(), "release activated");
            Ok(json!({"outcome":"activated","release_id":release_id,"upgraded":databases.len()}))
        }
        Err(failure) => {
            tracing::error!(release_id, error=%failure.1, "release upgrade failed; rolling back");
            let rolled_back = async {
                if docker_container_exists(state, &runtime).await? {
                    let _ = docker_stop_container(state, &runtime).await;
                }
                for database in &snapshotted {
                    restore(state, database, release_id).await?;
                }
                ensure_odoo_runtime(state, &previous).await?;
                for database in &snapshotted {
                    smoke_workshop(state, database).await?;
                }
                Ok::<(), DriverError>(())
            }
            .await;
            match rolled_back {
                Ok(()) => {
                    set_fleet_maintenance(state, false).await?;
                    Err(DriverError(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!("release upgrade failed and was rolled back: {}", failure.1),
                    ))
                }
                Err(error) => {
                    // Maintenance stays on: an operator restores by hand.
                    tracing::error!(release_id, error=%error.1, "release rollback failed; workshops stay in maintenance");
                    Err(DriverError::internal(
                        "release rollback failed; workshops stay in maintenance until an operator recovers them",
                    ))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_names_are_release_specific_and_fit_postgres_identifiers() {
        let database = "mb_0123456789abcdef0123456789abcdef";
        let first = snapshot_name(database, "odoo-2026.12.23-abc1234");
        assert_ne!(first, snapshot_name(database, "odoo-2026.12.24-def5678"));
        assert!(first.len() <= 63);
        assert!(control_persistence::driver_postgres::safe_identifier(
            &first
        ));
    }

    #[test]
    fn image_references_are_closed() {
        assert!(validate_image("ghcr.io/org/odoo@sha256:abc").is_ok());
        assert!(validate_image("mb-odoo:dev").is_ok());
        assert!(validate_image("").is_err());
        assert!(validate_image("odoo; rm -rf /").is_err());
    }
}
