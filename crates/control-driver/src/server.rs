//! Deployment-driver HTTP application.
//!
//! The driver is the only process holding the container socket. It serves one
//! authenticated dispatcher, `/v1/tenants/{workshop}/{action}`, and the
//! privacy export endpoint. Each request is serialized by an in-process lock
//! (per workshop, or the shared runtime for releases) and recorded in a plain
//! idempotency ledger so a retried request replays its first success.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use crate::application::{
    CONTROL_SERVICE_UID, DriverError, DriverTransport, ResourceLockRegistry,
    delete_carrier_secret as delete_carrier_secret_package, payload_uuid,
    postgres_ca_mount as build_postgres_ca_mount, prepare_startup_files, runtime_secret_root,
    safe_component_path, secret_mount_payload, secret_value, secure_directory, share_with_control,
    tenant_bridge_secret, tenant_key, valid_job_secret_name, valid_sha256_hex,
    validate_s3_storage_ref, validate_secret_relative_path, validate_storage_ref,
    validated_hostname, write_carrier_secret as write_carrier_secret_package,
    write_protected_configuration, write_secret,
};
use crate::config::{DriverStartupConfig, scrub_postgres_admin_url};
use crate::filesystem::{copy_directory, directory_size, holds_files, write_job_secret};
use crate::recovery_contracts::{
    RECOVERY_FORMAT_V2, RecoveryComponent, RecoveryManifest, S3BackupConfig, StoredRecovery,
};
use control_domain::odoo_client::{ErasureReplayCommand, OdooClient, TenantBootstrapCommand};
use control_persistence::driver_persistence::DriverPersistence;
use control_persistence::driver_postgres::{FLEET_ACTION, LEDGER_ACTIONS};
use control_persistence::{Store, TenantStore};

mod docker_client;
mod gateway;
mod postgres;
mod privacy;
mod progress;
mod recovery;
mod release;
mod services;

use docker_client::*;
use gateway::*;
use postgres::*;
use progress::OperationProgress;
use recovery::*;
use services::*;

#[cfg(test)]
use crate::application::{clear_stale_job_secrets, normalize_secret_permissions};

#[derive(Clone)]
struct DriverState {
    config: DriverStartupConfig,
    persistence: DriverPersistence,
    transport: DriverTransport,
    resource_locks: ResourceLockRegistry,
    /// A release holds it exclusively; every action that runs Odoo shares it.
    fleet: Arc<tokio::sync::RwLock<()>>,
    /// Set while a release upgrades the fleet, or after a failed rollback:
    /// every route serves maintenance. Persisted as a marker file.
    fleet_maintenance: Arc<AtomicBool>,
}

/// Builds the authenticated deployment-driver HTTP router.
///
/// Startup consumes one-shot credentials, restores interrupted database
/// connection limits, starts the active Odoo runtime and republishes every
/// gateway route.
pub async fn build_application(mut config: DriverStartupConfig) -> Result<Router, DriverError> {
    prepare_startup_files(&mut config).map_err(DriverError::internal)?;
    let database_url = std::mem::take(&mut config.database_url)
        .ok_or_else(|| DriverError::internal("driver database URL was already consumed"))?;
    let postgres_admin_url = std::mem::take(&mut config.postgres_admin_url);
    let persistence =
        DriverPersistence::connect(&database_url, &postgres_admin_url, "mb-control-driver")
            .await
            .map_err(DriverError::internal)?;
    drop(database_url);
    config.postgres_admin_url =
        scrub_postgres_admin_url(&postgres_admin_url).map_err(DriverError::internal)?;
    drop(postgres_admin_url);
    let rauthy_admin_key = std::mem::take(&mut config.rauthy_admin_key)
        .ok_or_else(|| DriverError::internal("Rauthy admin key was already consumed"))?;
    let transport =
        DriverTransport::construct(config.runtime_socket.as_deref(), rauthy_admin_key.into())
            .map_err(DriverError::internal)?;
    let fleet_maintenance = release::fleet_maintenance_marked(&config);
    let state = Arc::new(DriverState {
        config,
        persistence,
        transport,
        resource_locks: ResourceLockRegistry::new(),
        fleet: Arc::new(tokio::sync::RwLock::new(())),
        fleet_maintenance: Arc::new(AtomicBool::new(fleet_maintenance)),
    });
    recover_database_connection_limits(&state).await?;
    if let Some(image) = release::known_odoo_image(&state).await? {
        release::ensure_odoo_runtime(&state, &image).await?;
    }
    sync_routes(&state).await?;
    Ok(Router::new()
        .route("/health/live", get(|| async { "live" }))
        .route("/health/ready", get(|| async { "ready" }))
        .route("/v1/tenants/{workshop}/{action}", post(tenant))
        .route("/v1/privacy/{workshop}/export", post(privacy::export))
        .with_state(state))
}

/// Name of the shared Odoo runtime container.
fn odoo_runtime_container(state: &DriverState) -> String {
    state.config.docker_resource("odoo")
}

/// Internal URL of the shared Odoo runtime.
fn odoo_runtime_url(state: &DriverState) -> String {
    format!("http://{}:8069", odoo_runtime_container(state))
}

#[tracing::instrument(name = "driver.startup.recover_database_connection_limits", skip_all)]
async fn recover_database_connection_limits(state: &DriverState) -> Result<(), DriverError> {
    let recoveries = control_persistence::driver_postgres::interrupted_connection_limits(
        &state.persistence.ledger,
    )
    .await
    .map_err(DriverError::internal)?;
    for recovery in recoveries {
        set_database_connection_limit(state, &recovery.database_ref, recovery.prior_limit).await?;
        control_persistence::driver_postgres::finish_connection_limit_recovery(
            &state.persistence.ledger,
            &recovery,
        )
        .await
        .map_err(DriverError::internal)?;
        tracing::warn!(database_id=%recovery.database_id,"recovered PostgreSQL connection limit left by an interrupted lifecycle operation");
    }
    Ok(())
}

/// Actions that run Odoo or its jobs, and so wait while a release runs.
const RUNTIME_ACTIONS: &[&str] = &["provision", "reconcile", "lifecycle", "erasure"];

async fn tenant(
    State(state): State<Arc<DriverState>>,
    AxumPath((workshop, action)): AxumPath<(Uuid, String)>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, DriverError> {
    if !headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| crate::application::bearer_matches(value, &state.config.token_digest))
    {
        return Err(DriverError(StatusCode::UNAUTHORIZED, "unauthorized".into()));
    }
    // A download changes nothing, so it is not recorded in the ledger.
    if action == "download" {
        return download_backup(&state, workshop, &payload).await.map(Json);
    }
    if !LEDGER_ACTIONS.contains(&action.as_str()) {
        return Err(DriverError(StatusCode::NOT_FOUND, "unknown action".into()));
    }
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 180)
        .ok_or_else(|| DriverError::bad("idempotency-key is required"))?;
    let digest = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&payload).map_err(DriverError::internal)?)
    );
    let fleet = action == FLEET_ACTION;
    let _release_guard = if fleet {
        Some(state.fleet.clone().write_owned().await)
    } else {
        None
    };
    let _runtime_guard = if RUNTIME_ACTIONS.contains(&action.as_str()) {
        Some(state.fleet.clone().read_owned().await)
    } else {
        None
    };
    let lock = state
        .resource_locks
        .lock(if fleet {
            "runtime/shared-odoo".to_owned()
        } else {
            format!("workshop/{workshop}")
        })
        .map_err(|_| DriverError::internal("resource lock registry is poisoned"))?;
    let _guard = lock.lock().await;
    // Holding the lock, any unfinished ledger entry is from an interrupted or
    // failed attempt and runs again; a success replays its response.
    let operation_workshop = (!fleet).then_some(workshop);
    if let Some(response) = admit_driver_operation(
        &state.persistence.store,
        operation_workshop,
        &action,
        idempotency_key,
        &digest,
    )
    .await?
    {
        return Ok(Json(response));
    }
    let result = match action.as_str() {
        "provision" | "reconcile" => {
            let progress = OperationProgress::from_headers(workshop, &headers);
            provision(&state, workshop, &payload, progress).await
        }
        "lifecycle" => lifecycle(&state, workshop, &payload).await,
        "release" => release::release(&state, &payload).await,
        "erasure" => apply_restored_erasure(&state, workshop, &payload).await,
        "restrict" | "route-project" => sync_routes(&state).await.map(
            |value| json!({"outcome":"applied","workshop_id":workshop,"route_evidence":value}),
        ),
        "route-maintenance-enter" | "route-maintenance-exit" => {
            set_maintenance(
                &state,
                workshop,
                action == "route-maintenance-enter",
                &payload,
            )
            .await
        }
        "carrier-secret" => write_carrier_secret_package(
            &state.config.secret_root,
            workshop,
            &payload,
            CONTROL_SERVICE_UID,
        ),
        "carrier-secret-delete" => {
            delete_carrier_secret_package(&state.config.secret_root, workshop, &payload)
        }
        _ => Err(DriverError(StatusCode::NOT_FOUND, "unknown action".into())),
    };
    let (outcome, response, safe_error) = match &result {
        Ok(value) => ("succeeded", Some(value), None),
        Err(error) if error.0.is_client_error() => ("failed", None, Some("request_rejected")),
        Err(_) => ("failed", None, Some("runtime_failed")),
    };
    control_persistence::driver_postgres::finish_driver_operation(
        state.persistence.store.pool(),
        operation_workshop,
        &action,
        idempotency_key,
        outcome,
        response,
        safe_error,
    )
    .await
    .map_err(DriverError::internal)?;
    result.map(Json)
}

/// Records a new attempt, or returns the response of an earlier success.
async fn admit_driver_operation(
    store: &Store,
    workshop: Option<Uuid>,
    action: &str,
    idempotency_key: &str,
    request_digest: &str,
) -> Result<Option<Value>, DriverError> {
    let record = control_persistence::driver_postgres::admit_driver_operation(
        store.pool(),
        workshop,
        action,
        idempotency_key,
        request_digest,
    )
    .await
    .map_err(DriverError::internal)?;
    let Some(record) = record else {
        return Ok(None);
    };
    if record.request_digest != request_digest {
        return Err(DriverError(
            StatusCode::CONFLICT,
            "idempotency key reused with different payload".into(),
        ));
    }
    if record.state == "succeeded" {
        return record
            .response
            .map(Some)
            .ok_or_else(|| DriverError::internal("successful operation response is absent"));
    }
    control_persistence::driver_postgres::retry_driver_operation(
        store.pool(),
        workshop,
        action,
        idempotency_key,
    )
    .await
    .map_err(DriverError::internal)?;
    Ok(None)
}

/// Puts a workshop behind, or takes it out of, its maintenance page.
/// Enters or exits a workshop's maintenance page. Entry mints the effect-run
/// identity the exit request must echo; the ledger replays it on retry.
async fn set_maintenance(
    state: &DriverState,
    workshop: Uuid,
    maintenance: bool,
    payload: &Value,
) -> Result<Value, DriverError> {
    let effect_run_id = if maintenance {
        Uuid::new_v4()
    } else {
        payload_uuid(payload, "effect_run_id")?
    };
    let present = control_persistence::driver_routes::set_workshop_maintenance(
        &state.persistence.ledger,
        workshop,
        maintenance,
    )
    .await
    .map_err(DriverError::internal)?;
    let evidence = sync_routes(state).await?;
    Ok(json!({
        "outcome":if maintenance { "maintenance" } else { "restored" },
        "workshop_id":workshop,
        "effect_run_id":effect_run_id,
        "route_present":present,
        "route_evidence":evidence
    }))
}

async fn provision(
    state: &DriverState,
    workshop: Uuid,
    payload: &Value,
    progress: OperationProgress,
) -> Result<Value, DriverError> {
    progress
        .report(state, 2, "preparing", "Preparing the workshop")
        .await;
    let release_id = active_platform_release(state).await?;
    release::ensure_odoo_runtime(state, &release::current_odoo_image(state).await?).await?;
    let database_id = payload_uuid(payload, "database_id")?;
    let database_identity = crate::provisioning::resolve_physical_database_identity(
        &state.persistence.store,
        workshop,
        database_id,
    )
    .await
    .map_err(|error| match error {
        crate::provisioning::PhysicalDatabaseIdentityError::Lookup(error) => {
            DriverError::internal(error)
        }
        crate::provisioning::PhysicalDatabaseIdentityError::NotFound => {
            DriverError(StatusCode::NOT_FOUND, "database not found".into())
        }
        crate::provisioning::PhysicalDatabaseIdentityError::Invalid => {
            DriverError::internal("durable physical database identity is invalid")
        }
    })?;
    let database_ref = database_identity.database_ref();
    let odoo_hostname = validated_hostname(payload, "public_hostname")?;
    let paperless_enabled = payload
        .get("paperless_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let paperless_hostname = if paperless_enabled {
        Some(validated_hostname(payload, "paperless_hostname")?)
    } else {
        None
    };
    let compact = tenant_key(workshop);
    let tenant_secret_dir = state
        .config
        .secret_root
        .join("docker")
        .join(workshop.to_string());
    secure_directory(&tenant_secret_dir).map_err(DriverError::internal)?;
    share_with_control(&tenant_secret_dir, CONTROL_SERVICE_UID).map_err(DriverError::internal)?;
    let odoo_runtime = runtime_secret_root(&state.config.job_secret_root)
        .expect("validated job-secret root has a parent")
        .join("odoo")
        .join(workshop.to_string());
    secure_directory(&odoo_runtime).map_err(DriverError::internal)?;
    let _odoo_admin =
        secret_value(&odoo_runtime.join("admin-password"), 64).map_err(DriverError::internal)?;
    ensure_database(&state.persistence, database_ref, "odoo", None).await?;
    let (odoo_client_id, paperless_oidc) =
        ensure_oidc_clients(state, &compact, odoo_hostname, paperless_hostname).await?;
    progress
        .report(state, 8, "odoo", "Starting Odoo for the workshop")
        .await;
    ensure_odoo_database(state, database_ref, &compact, progress).await?;
    progress
        .report(state, 88, "connecting", "Connecting Odoo to MakersBrain")
        .await;
    let (tenant_bridge_token, tenant_credential_created) =
        tenant_bridge_secret(&tenant_secret_dir.join("odoo")).map_err(DriverError::internal)?;
    share_with_control(&tenant_secret_dir.join("odoo"), CONTROL_SERVICE_UID)
        .map_err(DriverError::internal)?;
    write_secret(
        &state
            .config
            .odoo_client_secret_root
            .join(workshop.to_string()),
        &tenant_bridge_token,
    )
    .map_err(DriverError::internal)?;
    let runtime_clients = runtime_secret_root(&state.config.job_secret_root)
        .expect("validated job-secret root has a parent")
        .join("odoo-clients");
    secure_directory(&runtime_clients).map_err(DriverError::internal)?;
    write_secret(
        &runtime_clients.join(workshop.to_string()),
        &tenant_bridge_token,
    )
    .map_err(DriverError::internal)?;
    {
        std::os::unix::fs::chown(
            runtime_clients.join(workshop.to_string()),
            Some(state.config.odoo_uid),
            Some(state.config.odoo_gid),
        )
        .map_err(DriverError::internal)?;
        std::os::unix::fs::chown(
            state
                .config
                .odoo_client_secret_root
                .join(workshop.to_string()),
            Some(state.config.odoo_uid),
            Some(state.config.odoo_gid),
        )
        .map_err(DriverError::internal)?;
    }
    // A newly created database has no tenant verifier yet, so its one initial
    // bootstrap is authenticated by the process bootstrap credential. On
    // retries the persisted tenant credential is used directly; an
    // Unauthorized response is never retried with the shared credential.
    let process_bridge_token = secret_value(&state.config.odoo_bridge_token_path, 65_536)
        .map_err(DriverError::internal)?;
    let bootstrap_token = if tenant_credential_created {
        &process_bridge_token
    } else {
        &tenant_bridge_token
    };
    let odoo_runtime_url = odoo_runtime_url(state);
    let bootstrap_client = OdooClient::new(
        &odoo_runtime_url,
        bootstrap_token,
        Some(database_ref),
        Duration::from_secs(30),
    )
    .map_err(DriverError::internal)?;
    let bootstrap = TenantBootstrapCommand {
        operation_key: format!("tenant-bootstrap-v3:{workshop}"),
        workshop_id: workshop,
        oidc_client_id: odoo_client_id.clone(),
        oidc_issuer: state.config.oidc_issuer.clone(),
        bridge_token: tenant_bridge_token.clone(),
        public_hostname: odoo_hostname.to_owned(),
    };
    bootstrap_client
        .bootstrap_tenant(&bootstrap)
        .await
        .map_err(DriverError::internal)?;
    ensure_odoo_break_glass(state, workshop, database_ref, &compact).await?;
    let mut response = json!({
        "workshop_id": workshop,
        "action": "provision",
        "release_id": release_id,
        "odoo": {
            "base_url": odoo_runtime_url,
            "secret_ref": format!("docker/{workshop}/odoo"),
            "break_glass_secret_ref": format!("driver-runtime/odoo/{workshop}/admin-password"),
            "database": {"database_ref": database_ref, "public_hostname": odoo_hostname}
        },
        "odoo_oidc": {"client_id": odoo_client_id, "issuer": state.config.oidc_issuer},
    });

    if let (Some(paperless_hostname), Some((paperless_client_id, paperless_oidc_secret))) =
        (paperless_hostname, paperless_oidc)
    {
        progress
            .report(state, 93, "documents", "Starting the document archive")
            .await;
        let paperless_database = format!("pl_{compact}");
        let paperless_role = paperless_database.clone();
        let paperless_container = state.config.docker_resource(format!("paperless-{compact}"));
        let redis_container = state
            .config
            .docker_resource(format!("paperless-redis-{compact}"));
        let paperless_runtime = runtime_secret_root(&state.config.job_secret_root)
            .expect("validated job-secret root has a parent")
            .join("paperless")
            .join(workshop.to_string());
        secure_directory(&paperless_runtime).map_err(DriverError::internal)?;
        write_secret(
            &paperless_runtime.join("oidc-secret"),
            &paperless_oidc_secret,
        )
        .map_err(DriverError::internal)?;
        let paperless_admin = secret_value(&paperless_runtime.join("admin-password"), 64)
            .map_err(DriverError::internal)?;
        let paperless_db_password = secret_value(&paperless_runtime.join("database-password"), 64)
            .map_err(DriverError::internal)?;
        let paperless_secret_key = secret_value(&paperless_runtime.join("secret-key"), 96)
            .map_err(DriverError::internal)?;
        let redis_password = secret_value(&paperless_runtime.join("redis-password"), 64)
            .map_err(DriverError::internal)?;
        let paperless_client_dir = state
            .config
            .paperless_client_secret_root
            .join("docker")
            .join(workshop.to_string());
        secure_directory(&paperless_client_dir).map_err(DriverError::internal)?;
        write_secret(
            &paperless_client_dir.join("paperless"),
            &format!("basic:local-admin:{paperless_admin}"),
        )
        .map_err(DriverError::internal)?;
        ensure_database(
            &state.persistence,
            &paperless_database,
            &paperless_role,
            Some(&paperless_db_password),
        )
        .await?;
        let redis_url =
            ensure_paperless_redis(state, workshop, &redis_container, &redis_password).await?;
        ensure_paperless(
            state,
            workshop,
            &paperless_container,
            &paperless_database,
            &paperless_role,
            &paperless_db_password,
            &paperless_admin,
            &paperless_secret_key,
            &redis_url,
            &paperless_client_id,
            &paperless_oidc_secret,
            &tenant_bridge_token,
            paperless_hostname,
        )
        .await?;
        response["paperless"] = json!({
            "base_url": format!("http://{paperless_container}:8000"),
            "public_hostname": paperless_hostname,
            "secret_ref": format!("docker/{workshop}/paperless")
        });
        response["paperless_oidc"] =
            json!({"client_id": paperless_client_id, "issuer": state.config.oidc_issuer});
        response["redis"] = json!({"container": redis_container});
    }
    Ok(response)
}

async fn run_docker_job(
    state: &DriverState,
    container: &str,
    body: Value,
) -> Result<(), DriverError> {
    if docker_container_exists(state, container).await? {
        let previous = docker_inspect_container(state, container).await?;
        if previous.pointer("/State/Status").and_then(Value::as_str) != Some("exited") {
            return Err(DriverError::internal(
                "existing executor is not terminal; reconciliation required",
            ));
        }
        docker_delete_container(state, container).await?;
    }
    let kind = body
        .pointer("/Labels/mb.kind")
        .and_then(Value::as_str)
        .unwrap_or("helper")
        .to_owned();
    docker_create_container(state, container, DockerRestartPolicy::No, body).await?;
    docker_start_container(state, container).await?;
    let wait = docker_wait_container(state, container).await;
    // Keep failed/unknown objects for exact executor reconciliation and protected
    // Docker diagnostics. In particular a broken wait connection must never kill
    // a database migration that may still be committing work.
    match wait {
        Ok(0) => docker_delete_container(state, container).await,
        result => {
            let exit_code = result.as_ref().ok().copied();
            tracing::error!(executor = container, job_kind = %kind, ?exit_code,
                error_class = "executor_failed", "runtime job requires investigation");
            let directory = state.config.backup_root.join("job-diagnostics");
            secure_directory(&directory).map_err(DriverError::internal)?;
            let report = json!({"executor":container,"job_kind":kind,"exit_code":exit_code,
                "observed_at":time::OffsetDateTime::now_utc().unix_timestamp(),
                "state":if exit_code.is_some() { "failed" } else { "unknown" }});
            write_protected_configuration(
                &directory.join(format!("{container}.json")),
                &report.to_string(),
            )
            .map_err(DriverError::internal)?;
            match result {
                Err(error) => Err(error),
                Ok(_) => Err(DriverError::internal(
                    "executor failed; diagnostic receipt retained",
                )),
            }
        }
    }
}

async fn run_docker_job_with_secrets(
    state: &DriverState,
    container: &str,
    mut body: Value,
    secrets: &[(&str, &str)],
) -> Result<(), DriverError> {
    let job = Uuid::new_v4().simple().to_string();
    let directory = state.config.job_secret_root.join(&job);
    secure_directory(&directory).map_err(DriverError::internal)?;
    let result = async {
        for (name, value) in secrets {
            if !valid_job_secret_name(name) {
                return Err(DriverError::internal("invalid job-secret name"));
            }
            write_job_secret(&directory, name, value).map_err(DriverError::internal)?;
        }
        let host = body
            .get_mut("HostConfig")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| DriverError::internal("job HostConfig is required"))?;
        host.entry("GroupAdd")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| DriverError::internal("job GroupAdd must be an array"))?
            .push(json!("0"));
        host.entry("Mounts")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| DriverError::internal("job Mounts must be an array"))?
            .push(secret_mount_payload(
                &state.config.runtime_secret_source,
                &Path::new("jobs").join(&job),
                "/run/mb-job-secrets",
            )?);
        if let Some(mount) = build_postgres_ca_mount(state.config.postgres_ca_source.as_deref())? {
            host.get_mut("Mounts")
                .and_then(Value::as_array_mut)
                .expect("Mounts was validated above")
                .push(mount);
            let environment = body
                .as_object_mut()
                .expect("job body is an object")
                .entry("Env")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or_else(|| DriverError::internal("job Env must be an array"))?;
            environment.push(json!("PGSSLMODE=verify-full"));
            environment.push(json!("PGSSLROOTCERT=/run/mb-postgres-ca/postgres-ca.crt"));
        }
        run_docker_job(state, container, body).await
    }
    .await;
    let still_active = match docker_inspect_optional_container(state, container).await {
        Ok(None) => false,
        Ok(Some(observed)) => {
            observed.pointer("/State/Status").and_then(Value::as_str) != Some("exited")
        }
        Err(_) => true,
    };
    if still_active {
        return result.and(Err(DriverError::internal(
            "runtime job secrets retained while its terminal state is unknown",
        )));
    }
    let cleanup = std::fs::remove_dir_all(&directory).map_err(DriverError::internal);
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (_, Err(error)) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::field::{Field, Visit};
    use tracing::{Event, Subscriber};
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt as _;

    #[derive(Clone, Default)]
    struct RecordedEvents(Arc<std::sync::Mutex<Vec<String>>>);

    struct EventVisitor<'a>(&'a mut String);

    impl Visit for EventVisitor<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, "{}={value:?};", field.name());
        }
    }

    impl<S: Subscriber> Layer<S> for RecordedEvents {
        fn on_event(&self, event: &Event<'_>, _context: tracing_subscriber::layer::Context<'_, S>) {
            let mut rendered = String::new();
            event.record(&mut EventVisitor(&mut rendered));
            self.0.lock().expect("recorded event lock").push(rendered);
        }
    }

    #[test]
    fn driver_error_logs_emit_only_stable_classes() {
        let _subscriber_guard = crate::test_tracing::subscriber_guard();
        const TOKEN: &str = "Bearer driver-log-token";
        const EMAIL: &str = "artisan@example.test";
        const HOSTNAME: &str = "private-workshop.example.test";
        const PAYLOAD: &str = "{\"private_invoice\":\"kiln purchase\"}";
        const SECRET_PATH: &str = "/run/mb-odoo-client-secrets/private/bridge-token";
        let canary = format!("{TOKEN} {EMAIL} {HOSTNAME} {PAYLOAD} {SECRET_PATH}");
        let recorded = RecordedEvents::default();
        let subscriber = tracing_subscriber::registry().with(recorded.clone());

        tracing::subscriber::with_default(subscriber, || {
            crate::test_tracing::refresh_interest_cache();
            let error = DriverError::internal(canary);
            assert_eq!(error.safe_class(), "deployment_backend_failure");
            let integration =
                DriverError::integration(control_domain::IntegrationError::UnknownOutcome);
            assert_eq!(integration.safe_class(), "deployment_backend_failure");
        });

        let rendered = recorded.0.lock().expect("recorded event lock").join("\n");
        assert!(rendered.contains("error_class"));
        assert!(rendered.contains("deployment_backend"));
        assert!(rendered.contains("unknown_outcome"));
        for sensitive in [TOKEN, EMAIL, HOSTNAME, PAYLOAD, SECRET_PATH] {
            assert!(
                !rendered.contains(sensitive),
                "captured driver log leaked {sensitive}"
            );
        }
    }

    #[test]
    fn job_secret_leaf_accepts_odoo_configuration_without_allowing_paths() {
        for valid in ["odoo.conf", "pgpass", "aws-access-key-id"] {
            assert!(valid_job_secret_name(valid), "{valid}");
        }
        for invalid in ["", ".", "..", ".hidden", "trailing.", "a..b", "a/b"] {
            assert!(!valid_job_secret_name(invalid), "{invalid}");
        }
    }

    #[test]
    fn protected_job_configuration_is_readable_only_by_root_and_its_group() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!("mb-job-config-{}", Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let target = root.join("odoo.conf");
        write_protected_configuration(&target, "[options]\ndb_user = odoo\n").unwrap();
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o640
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn postgres_job_password_file_is_private_to_root() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!("mb-job-pgpass-{}", Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        write_job_secret(&root, "pgpass", "postgres:5432:*:postgres:password").unwrap();
        assert_eq!(
            std::fs::metadata(root.join("pgpass"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn docker_secret_mount_uses_a_named_volume_subpath() {
        let mount = secret_mount_payload(
            "control-secrets",
            Path::new("runtime/paperless/tenant"),
            "/run/secrets",
        )
        .unwrap();
        assert_eq!(mount["Type"], "volume");
        assert_eq!(mount["Source"], "control-secrets");
        assert_eq!(
            mount["VolumeOptions"]["Subpath"],
            "runtime/paperless/tenant"
        );
    }

    #[test]
    fn host_directory_secret_mount_uses_a_protected_bind() {
        let mount = secret_mount_payload(
            "/var/lib/mb/tenant-runtime-secrets",
            Path::new("jobs/job-id"),
            "/run/secrets",
        )
        .unwrap();
        assert_eq!(mount["Type"], "bind");
        assert_eq!(
            mount["Source"],
            "/var/lib/mb/tenant-runtime-secrets/jobs/job-id"
        );
        assert!(mount.get("VolumeOptions").is_none());
    }

    #[test]
    fn secret_mount_scope_cannot_escape_its_root() {
        assert!(
            secret_mount_payload(
                "/var/lib/mb/tenant-runtime-secrets",
                Path::new("../other-user"),
                "/run/secrets",
            )
            .is_err()
        );
    }

    #[test]
    fn public_hostnames_cannot_inject_gateway_configuration() {
        assert!(
            validated_hostname(&json!({"host":"atelier.dev1.makersbrain.net"}), "host").is_ok()
        );
        assert!(validated_hostname(&json!({"host":"atelier; return 200"}), "host").is_err());
    }

    #[test]
    fn canonical_custom_hostname_keeps_platform_origin_and_redirects_custom_aliases() {
        let config = route_config_with_custom_hostnames(
            "mb_00000000000000000000000000000001",
            "atelier.makersbrain.com",
            None,
            false,
            &[
                CustomHostnameRoute {
                    hostname: "www.atelier-luna.fr".into(),
                    canonical: true,
                },
                CustomHostnameRoute {
                    hostname: "shop.atelier-luna.fr".into(),
                    canonical: false,
                },
            ],
        );
        assert!(config.contains("server_name www.atelier-luna.fr atelier.makersbrain.com;"));
        assert!(config.contains(
            "server_name shop.atelier-luna.fr;\n  return 308 https://www.atelier-luna.fr$request_uri;"
        ));
        assert_eq!(config.matches("X-Odoo-Dbfilter").count(), 1);
    }

    #[test]
    fn platform_hostname_redirects_active_noncanonical_custom_hosts() {
        let config = route_config_with_custom_hostnames(
            "mb_00000000000000000000000000000001",
            "atelier.makersbrain.com",
            None,
            false,
            &[CustomHostnameRoute {
                hostname: "www.atelier-luna.fr".into(),
                canonical: false,
            }],
        );
        assert!(config.contains("server_name atelier.makersbrain.com;"));
        assert!(config.contains(
            "server_name www.atelier-luna.fr;\n  return 308 https://atelier.makersbrain.com$request_uri;"
        ));
        assert_eq!(config.matches("X-Odoo-Dbfilter").count(), 1);
    }

    #[test]
    fn docker_resource_names_use_the_complete_workshop_identity() {
        let first = Uuid::parse_str("00000000-0000-0000-0000-000000000201").unwrap();
        let second = Uuid::parse_str("00000000-0000-0000-0000-000000000202").unwrap();
        assert_ne!(tenant_key(first), tenant_key(second));
        assert_eq!(tenant_key(first).len(), 32);
    }

    #[test]
    fn tenant_bridge_credentials_are_unique_and_invalid_values_fail_closed() {
        let root = std::env::temp_dir().join(format!("mb-tenant-token-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let first_path = root.join("first");
        let second_path = root.join("second");

        let (first, first_created) = tenant_bridge_secret(&first_path).unwrap();
        let (second, second_created) = tenant_bridge_secret(&second_path).unwrap();

        assert!(first_created && second_created);
        assert_ne!(first, second);
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        assert_eq!(tenant_bridge_secret(&first_path).unwrap(), (first, false));
        write_secret(&first_path, "invalid").unwrap();
        assert!(tenant_bridge_secret(&first_path).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tenant_routes_resolve_container_addresses_dynamically() {
        let config = route_config_with_custom_hostnames(
            "mb_00000000000000000000000000000001",
            "atelier.dev1.makersbrain.net",
            Some((
                "docs-atelier.dev1.makersbrain.net",
                "mb-paperless-00000000000000000000000000000001",
            )),
            false,
            &[],
        );
        assert!(config.contains("set $tenant_upstream \"odoo:8069\";"));
        assert!(config.contains(
            "set $tenant_upstream \"mb-paperless-00000000000000000000000000000001:8000\";"
        ));
        assert_eq!(
            config
                .matches("proxy_pass http://$tenant_upstream;")
                .count(),
            2
        );
        assert!(!config.contains("proxy_pass http://odoo:8069;"));
    }

    #[test]
    fn paperless_restriction_blocks_mutations_but_retains_reads() {
        let config = route_config_for_upstream(
            "mb_00000000000000000000000000000001",
            "atelier.dev1.makersbrain.net",
            "mb-odoo-green",
            Some(("docs-atelier.dev1.makersbrain.net", "mb-paperless-fixture")),
            true,
            &[
                CustomHostnameRoute {
                    hostname: "shop.atelier.test".into(),
                    canonical: true,
                },
                CustomHostnameRoute {
                    hostname: "www.atelier.test".into(),
                    canonical: false,
                },
            ],
        );
        assert!(config.contains("limit_except GET HEAD OPTIONS { deny all; }"));
        assert!(config.contains("proxy_pass http://$tenant_upstream;"));
        assert!(config.contains("set $tenant_upstream \"mb-odoo-green:8069\";"));
        assert!(config.contains("server_name shop.atelier.test atelier.dev1.makersbrain.net;"));
        assert!(config.contains(
            "server_name www.atelier.test;\n  return 308 https://shop.atelier.test$request_uri;"
        ));
    }

    #[test]
    fn tenant_secret_permissions_are_normalized_for_worker_access() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!("mb-secrets-{}", Uuid::new_v4()));
        let tenant = root.join("docker/00000000-0000-0000-0000-000000000201");
        std::fs::create_dir_all(&tenant).unwrap();
        let secret = tenant.join("odoo");
        std::fs::write(&secret, "sensitive").unwrap();
        let paperless = tenant.join("paperless-runtime");
        std::fs::create_dir(&paperless).unwrap();
        let paperless_secret = paperless.join("database-password");
        std::fs::write(&paperless_secret, "sensitive").unwrap();
        std::fs::set_permissions(&tenant, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&paperless, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&paperless_secret, std::fs::Permissions::from_mode(0o600))
            .unwrap();

        normalize_secret_permissions(&root, None).unwrap();

        assert_eq!(
            std::fs::metadata(&tenant).unwrap().permissions().mode() & 0o777,
            0o750
        );
        assert_eq!(
            std::fs::metadata(&secret).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(
            std::fs::metadata(&paperless).unwrap().permissions().mode() & 0o777,
            0o750
        );
        assert_eq!(
            std::fs::metadata(&paperless_secret)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn control_services_own_only_the_credentials_they_read() {
        use std::os::unix::fs::MetadataExt;

        // Only root can give a file away. Any other user can still prove which
        // paths are shared: changing the owner of exactly those must fail.
        let root = std::env::temp_dir().join(format!("mb-secrets-{}", Uuid::new_v4()));
        let workshop = Uuid::parse_str("00000000-0000-0000-0000-000000000201").unwrap();
        let tenant = root.join("docker").join(workshop.to_string());
        std::fs::create_dir_all(tenant.join("carrier")).unwrap();
        std::fs::create_dir_all(tenant.join("paperless-runtime")).unwrap();
        let carrier = tenant.join("carrier/00000000-0000-0000-0000-000000000301");
        for file in [
            tenant.join("odoo"),
            carrier.clone(),
            tenant.join("paperless-runtime/database-password"),
            root.join("postgres-admin-password"),
        ] {
            std::fs::write(file, "sensitive").unwrap();
        }
        let owner = |path: &std::path::Path| std::fs::metadata(path).unwrap().uid();
        let writer = owner(&root);
        let outcome = normalize_secret_permissions(&root, Some(CONTROL_SERVICE_UID));
        if writer == 0 {
            outcome.unwrap();
            for shared in [
                &root.join("docker"),
                &tenant,
                &tenant.join("odoo"),
                &tenant.join("carrier"),
                &carrier,
            ] {
                assert_eq!(owner(shared), CONTROL_SERVICE_UID, "{}", shared.display());
            }
            for private in [
                &root,
                &root.join("postgres-admin-password"),
                &tenant.join("paperless-runtime"),
                &tenant.join("paperless-runtime/database-password"),
            ] {
                assert_eq!(owner(private), 0, "{}", private.display());
            }
        } else {
            assert_eq!(
                outcome.unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
            normalize_secret_permissions(&root, Some(writer)).unwrap();
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn control_services_run_as_the_user_the_driver_shares_with() {
        let dockerfile = include_str!("../../../Dockerfile");
        assert!(dockerfile.contains(&format!("USER {CONTROL_SERVICE_UID}:")));
        let compose = include_str!("../../../deploy/compose.yml");
        assert!(compose.contains(&format!("user: \"{CONTROL_SERVICE_UID}:0\"")));
    }

    #[test]
    fn odoo_receives_the_private_address_its_sign_in_accepts() {
        // The addons send identity tokens over plain HTTP to this exact address
        // only (`PRIVATE_API_URL` in mb_control_bridge). Change both together.
        let compose = include_str!("../../../deploy/compose.yml");
        assert!(compose.contains("DRIVER_CONTROL_INTERNAL_URL: http://control-api:8080\n"));
    }

    #[test]
    fn driver_secret_writes_are_bounded_atomic_and_do_not_follow_links() {
        let root = std::env::temp_dir().join(format!("mb-secret-write-{}", Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let target = root.join("credential");
        write_secret(&target, "first-value").unwrap();
        write_secret(&target, "rotated-value").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "rotated-value");
        assert!(write_secret(&target, "two\nlines").is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "rotated-value");
        let victim = root.join("victim");
        std::fs::write(&victim, "must-not-change").unwrap();
        std::fs::remove_file(&target).unwrap();
        std::os::unix::fs::symlink(&victim, &target).unwrap();
        write_secret(&target, "safe-replacement").unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "must-not-change");
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "safe-replacement"
        );
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 2);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stale_job_secrets_are_removed_but_unexpected_entries_fail_closed() {
        let root = std::env::temp_dir().join(format!("mb-job-secrets-{}", Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let stale = root.join(Uuid::new_v4().simple().to_string());
        std::fs::create_dir(&stale).unwrap();
        std::fs::write(stale.join("credential"), "sensitive").unwrap();
        clear_stale_job_secrets(&root).unwrap();
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        std::fs::write(root.join("operator-material"), "preserve").unwrap();
        assert!(clear_stale_job_secrets(&root).is_err());
        assert!(root.join("operator-material").is_file());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restored_filestore_uses_the_configured_runtime_owner() {
        use std::os::unix::fs::MetadataExt;

        let root = std::env::temp_dir().join(format!("mb-filestore-{}", Uuid::new_v4()));
        let source = root.join("source");
        let target = root.join("target");
        std::fs::create_dir_all(source.join("ab")).unwrap();
        std::fs::write(source.join("ab/attachment"), "asset").unwrap();
        let metadata = std::fs::metadata(&source).unwrap();

        copy_directory(&source, &target, Some((metadata.uid(), metadata.gid()))).unwrap();

        let restored = std::fs::metadata(target.join("ab/attachment")).unwrap();
        assert_eq!(restored.uid(), metadata.uid());
        assert_eq!(restored.gid(), metadata.gid());
        assert_eq!(
            std::fs::read_to_string(target.join("ab/attachment")).unwrap(),
            "asset"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn copying_files_that_are_not_there_fails_instead_of_saving_nothing() {
        let root = std::env::temp_dir().join(format!("mb-filestore-{}", Uuid::new_v4()));
        let target = root.join("target");
        assert!(copy_directory(&root.join("missing"), &target, None).is_err());
        assert!(!target.exists());
        std::fs::create_dir_all(root.join("empty/ab")).unwrap();
        assert!(!holds_files(&root.join("empty")).unwrap());
        std::fs::write(root.join("empty/ab/attachment"), "asset").unwrap();
        assert!(holds_files(&root.join("empty")).unwrap());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn recovery_manifest_rejects_corrupt_components_and_scope_mismatches() {
        let root = std::env::temp_dir().join(format!("mb-recovery-{}", Uuid::new_v4()));
        std::fs::create_dir_all(root.join("odoo/filestore")).unwrap();
        std::fs::write(root.join("odoo/database.dump"), "database").unwrap();
        std::fs::write(root.join("odoo/filestore/asset"), "attachment").unwrap();
        let workshop = Uuid::new_v4();
        let recovery = Uuid::new_v4();
        let manifest = RecoveryManifest {
            format: RECOVERY_FORMAT_V2.into(),
            recovery_id: recovery,
            workshop_id: workshop,
            database_ref: "mb_00000000000000000000000000000001".into(),
            kind: "snapshot".into(),
            source_release: env!("CARGO_PKG_VERSION").into(),
            odoo_version: "odoo:19".into(),
            paperless_version: None,
            paperless_database_ref: None,
            created_at_unix: time::OffsetDateTime::now_utc().unix_timestamp(),
            expires_at_unix: None,
            encryption: None,
            encryption_key_id: None,
            component_scope: vec!["odoo".into()],
            components: vec![
                recovery_component("odoo-database", "odoo/database.dump", &root).unwrap(),
                recovery_component("odoo-filestore", "odoo/filestore", &root).unwrap(),
            ],
        };
        std::fs::write(
            root.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let manifest_digest = digest_file(&root.join("manifest.json")).unwrap();
        std::fs::write(
            root.join("complete.json"),
            serde_json::to_vec(&json!({"manifest_sha256":manifest_digest})).unwrap(),
        )
        .unwrap();

        assert!(verify_recovery_directory(&root, workshop, &["odoo".into()]).is_ok());
        assert!(
            verify_recovery_directory(&root, workshop, &["odoo".into(), "paperless".into()])
                .is_err()
        );
        std::fs::write(root.join("odoo/filestore/asset"), "tampered").unwrap();
        assert!(verify_recovery_directory(&root, workshop, &["odoo".into()]).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn encrypted_components_record_raw_ciphertext_sha256() {
        let root = std::env::temp_dir().join(format!("mb-encrypted-component-{}", Uuid::new_v4()));
        std::fs::create_dir_all(root.join("odoo")).unwrap();
        std::fs::write(root.join("odoo/database.dump.enc"), b"ciphertext").unwrap();
        std::fs::write(
            root.join("odoo/database.dump.plain.sha256"),
            "0000000000000000000000000000000000000000000000000000000000000000\n",
        )
        .unwrap();
        let component = encrypted_recovery_component(
            "odoo-database",
            "odoo/database.dump.enc",
            "odoo/database.dump.plain.sha256",
            &root,
        )
        .unwrap();
        assert_eq!(component.size_bytes, 10);
        assert_eq!(
            component.sha256,
            format!("{:x}", Sha256::digest(b"ciphertext"))
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn s3_recovery_references_are_bucket_and_workshop_scoped() {
        let workshop = Uuid::new_v4();
        let recovery = Uuid::new_v4();
        let valid = format!("s3://mb-production-backups/workshops/{workshop}/recovery/{recovery}");
        assert_eq!(
            safe_s3_storage_ref(&valid, "mb-production-backups", workshop)
                .unwrap()
                .1,
            recovery
        );
        assert!(safe_s3_storage_ref(&valid, "mb-staging-backups", workshop).is_err());
        assert!(safe_s3_storage_ref(&valid, "mb-production-backups", Uuid::new_v4()).is_err());
        assert!(
            safe_s3_storage_ref(
                &format!("{valid}/../../other"),
                "mb-production-backups",
                workshop
            )
            .is_err()
        );
    }

    #[test]
    fn component_paths_cannot_escape_the_recovery_root() {
        assert!(safe_component_path("paperless/media.tar.zst.enc"));
        assert!(!safe_component_path("../secrets"));
        assert!(!safe_component_path("/etc/passwd"));
        assert!(!safe_component_path("odoo/file name.enc"));
        assert!(!safe_component_path("odoo/file;touch-pwned.enc"));
    }

    #[test]
    fn bearer_digest_authentication_is_exact_and_scheme_sensitive() {
        let digest = crate::application::bearer_digest(b"driver-secret");
        assert!(crate::application::bearer_matches(
            "Bearer driver-secret",
            &digest
        ));
        assert!(!crate::application::bearer_matches(
            "bearer driver-secret",
            &digest
        ));
        assert!(!crate::application::bearer_matches(
            "Bearer driver-secret ",
            &digest
        ));
        assert!(!crate::application::bearer_matches(
            "Bearer other-secret",
            &digest
        ));
        assert!(!crate::application::bearer_matches(
            "Bearer driver-secret\n",
            &digest
        ));
    }

    #[test]
    fn bearer_digest_has_fixed_size_and_does_not_retain_plaintext() {
        let digest = crate::application::bearer_digest(b"driver-secret");
        assert_eq!(digest.len(), 32);
        assert_ne!(digest, [0; 32]);
    }
}
