//! Execute the actual upgrade against a disposable, network-isolated tenant copy.
use super::*;
use std::collections::BTreeMap;

pub(super) async fn rehearse(
    state: &DriverState,
    tenant: &control_persistence::driver_release_operation::ReleaseTenant,
    manifest: &control_domain::release::ApplicationReleaseManifest,
    extension: &str,
    required: &BTreeMap<String, String>,
) -> Result<(), DriverError> {
    if !matches!(state.backend, RuntimeBackend::Docker) {
        return Err(DriverError::bad(
            "isolated release rehearsal is required for this runtime backend",
        ));
    }
    let key = Uuid::new_v4().simple().to_string();
    let pg = state.config.docker_resource(format!("rehearsal-pg-{key}"));
    let job = state
        .config
        .docker_resource(format!("rehearsal-upgrade-{key}"));
    let data = state
        .config
        .docker_resource(format!("rehearsal-data-{key}"));
    let files = state
        .config
        .docker_resource(format!("rehearsal-files-{key}"));
    let relative = format!("release-rehearsal/{key}");
    let directory = state.config.backup_root.join(&relative);
    secure_directory(&directory).map_err(DriverError::internal)?;
    let dump = format!("/backups/{relative}/database.dump");
    run_postgres_job(
        state,
        &state
            .config
            .docker_resource(format!("rehearsal-dump-{key}")),
        vec![
            "pg_dump".into(),
            "--format=custom".into(),
            "--no-owner".into(),
            "--no-acl".into(),
            format!("--host={}", state.config.postgres_host),
            format!("--port={}", state.config.postgres_port),
            format!("--username={}", state.config.postgres_admin_user),
            format!("--file={dump}"),
            tenant.database_ref.clone(),
        ],
    )
    .await?;
    docker_create_volume(state, &data).await?;
    docker_create_volume(state, &files).await?;
    // Trust authentication is confined to an unpublished namespace with no network
    // interfaces except loopback. No production credential enters this PostgreSQL.
    docker_create_container(state, &pg, DockerRestartPolicy::No, json!({
        "Image":state.config.postgres_image,
        "Env":["POSTGRES_HOST_AUTH_METHOD=trust", "PGDATA=/var/lib/postgresql/rehearsal"],
        "Labels":{"mb.kind":"release-rehearsal-postgres","mb.workspace":state.config.workspace_namespace},
        "HostConfig":{"NetworkMode":"none","Binds":[format!("{data}:/var/lib/postgresql/rehearsal")]}
    })).await?;
    docker_start_container(state, &pg).await?;
    let result = async {
        let mut ready = false;
        for _ in 0..60 {
            if docker_exec(state, &pg, &["pg_isready", "-h", "127.0.0.1", "-U", "postgres"]).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        if !ready { return Err(DriverError::internal("rehearsal database did not start")); }
        docker_exec(state, &pg, &["psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c", "CREATE ROLE odoo LOGIN"]).await?;
        docker_exec(state, &pg, &["createdb", "-U", "postgres", "-O", "odoo", &tenant.database_ref]).await?;
        let restore = state.config.docker_resource(format!("rehearsal-restore-{key}"));
        run_docker_job(state, &restore, json!({
            "Image":state.config.postgres_image,"User":"0:0",
            "Cmd":["sh","-ec", "pg_restore --exit-on-error --no-owner --no-acl --host=127.0.0.1 --username=odoo --dbname=\"$DATABASE\" \"$DUMP\"; mkdir -p \"/data/filestore/$DATABASE\"; if [ -d \"/source/filestore/$DATABASE\" ]; then cp -a \"/source/filestore/$DATABASE/.\" \"/data/filestore/$DATABASE/\"; fi; chown -R \"$ODOO_OWNER\" /data"],
            "Env":[format!("DATABASE={}",tenant.database_ref),format!("DUMP={dump}"),format!("ODOO_OWNER={}:{}",state.config.odoo_uid,state.config.odoo_gid)],
            "Labels":{"mb.kind":"release-rehearsal-restore"},
            "HostConfig":{"NetworkMode":format!("container:{pg}"),"Binds":[format!("{}:/backups:ro",state.config.backup_volume),format!("{}:/source:ro",state.config.odoo_volume),format!("{files}:/data")]}
        })).await?;
        run_docker_job_with_secrets(state, &job, json!({
            "Image":super::release::selected_runtime_reference(manifest)?,
            "Cmd":super::release::release_upgrade_command(),
            "Env":[format!("MB_ODOO_DATABASE={}",tenant.database_ref),"ODOO_RC=/run/mb-job-secrets/odoo.conf","PYTHONPATH=/opt/mb-extension/python"],
            "Labels":{"mb.kind":"release-rehearsal-upgrade","mb.workspace":state.config.workspace_namespace,"mb.release":manifest.release_id},
            "HostConfig":{"NetworkMode":format!("container:{pg}"),"ReadonlyRootfs":true,"CapDrop":["ALL"],
                "Binds":[format!("{files}:/var/lib/odoo"),format!("{extension}:/opt/mb-extension:ro")],
                "Tmpfs":{"/tmp":"rw,noexec,nosuid,size=64m","/var/run/odoo":"rw,noexec,nosuid,size=16m"}}
        }), &[("odoo.conf","[options]\ndb_host = 127.0.0.1\ndb_port = 5432\ndb_user = odoo\ndb_sslmode = disable\nmax_cron_threads = 0\n")]).await?;
        let snapshot = docker_exec_capture(state, &pg, &["psql", "-U", "postgres", "-d", &tenant.database_ref, "-Atc",
            control_persistence::driver_release_database_identity::REHEARSAL_SNAPSHOT_SQL], 2 * 1024 * 1024).await?;
        let snapshot: Value = serde_json::from_slice(&snapshot).map_err(DriverError::internal)?;
        control_persistence::driver_release_database_identity::verify_rehearsal_snapshot(&snapshot, tenant.workshop_id, required)
            .map_err(DriverError::internal)?;
        Ok(())
    }.await;
    // Failed isolated executors and snapshots remain available for diagnostics.
    // They cannot reach the production database or send email/webhooks.
    if result.is_ok() {
        docker_stop_container(state, &pg).await?;
        docker_delete_container(state, &pg).await?;
        docker_delete_extension_volume(state, &data).await?;
        docker_delete_extension_volume(state, &files).await?;
        std::fs::remove_dir_all(&directory).map_err(DriverError::internal)?;
    }
    result
}
