use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Row};
use tokio::sync::RwLock;
use url::Url;
use uuid::Uuid;

use crate::application::{
    ControlOperationLease, DriverAdmission, DriverError, DriverLifecycle, DriverServerApplication,
    DriverTransport, ResourceLockRegistry, RouteProjectionContract,
    delete_carrier_secret as delete_carrier_secret_package, fleet_reconciliation_inconclusive,
    optional_control_operation, parse_custom_hostname_pairs, parse_route_projection_contract,
    payload_uuid, postgres_ca_mount as build_postgres_ca_mount, prepare_startup_files,
    readiness_status, release_admission_error, release_control_operation, runtime_secret_root,
    safe_component_path, secret_mount_payload, secret_value, secure_directory,
    tenant_bridge_secret, tenant_key, valid_job_secret_name, valid_sha256_hex,
    validate_s3_storage_ref, validate_secret_relative_path, validate_storage_ref,
    validated_hostname, write_carrier_secret as write_carrier_secret_package,
    write_protected_configuration, write_secret,
};
use crate::config::{DriverStartupConfig, scrub_postgres_admin_url};
use crate::filesystem::{copy_directory, directory_size, write_job_secret};
use crate::host_guard;
use crate::recovery_contracts::{
    RECOVERY_FORMAT_V2, RecoveryComponent, RecoveryManifest, S3BackupConfig, StoredRecovery,
};
use crate::runtime::{RuntimeBackendKind as DriverBackendKind, validate_name};
use crate::startup_report::StartupReport;
use crate::task_supervision::{DriverTaskSupervisorConfig, new_driver_task_supervisor};
use control_odoo_client::{ErasureReplayCommand, OdooClient, TenantBootstrapCommand};
use control_persistence::driver_persistence::DriverPersistence;
use control_persistence::{Store, TenantStore};

mod docker_client;
mod gateway;
mod initial_release_recovery;
mod pending_fleet_recovery;
mod postgres;
mod privacy;
mod recovery;
mod release;
mod release_preupgrade_abort;
mod release_rehearsal;
mod release_route_publication;
mod release_runtime_observation;
mod release_runtime_quiescence;
mod release_verified_restore;
mod route_set_application;
mod services;
mod startup;
mod startup_publication;

use crate::quadlet::{OdooSlotDesired, PaperlessDesired, RuntimeBackend, RuntimeState};
use crate::route_projection;
use crate::startup_generation_fs;
use docker_client::*;
use gateway::*;
use postgres::*;
use recovery::*;
use services::*;

#[cfg(test)]
use crate::application::{clear_stale_job_secrets, normalize_secret_permissions};

#[derive(Clone)]
struct DriverStartupAuthority {
    report: Arc<RwLock<StartupReport>>,
    admission: DriverAdmission,
}

#[derive(Clone)]
struct DriverState {
    instance_id: Uuid,
    config: DriverStartupConfig,
    persistence: DriverPersistence,
    transport: DriverTransport,
    backend: RuntimeBackend,
    resource_locks: ResourceLockRegistry,
    startup: DriverStartupAuthority,
}

/// Builds the authenticated deployment-driver HTTP application.
///
/// Startup consumes one-shot credentials, restores interrupted database
/// limits, reconciles runtime state, and returns the router with its drain
/// lifecycle. Errors are projected into the bounded driver error contract.
pub async fn build_application(
    mut config: DriverStartupConfig,
) -> Result<DriverServerApplication<DriverLifecycle>, DriverError> {
    prepare_startup_files(&mut config).map_err(DriverError::internal)?;
    let instance_id = Uuid::new_v4();
    let database_url = std::mem::take(&mut config.database_url)
        .ok_or_else(|| DriverError::internal("driver database URL was already consumed"))?;
    let postgres_admin_url = std::mem::take(&mut config.postgres_admin_url);
    let persistence = DriverPersistence::connect(
        &database_url,
        &postgres_admin_url,
        &crate::executor_quiescence::driver_postgres_application_name(instance_id),
    )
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
    let backend_config = config
        .backend
        .resolve(
            config.quadlet_root.clone(),
            config.systemd_runtime_dir.clone(),
            config.image_grant_root.clone(),
            config.allow_raw_podman_migration,
        )
        .map_err(DriverError::internal)?;
    let backend = RuntimeBackend::from_config(&backend_config).map_err(DriverError::internal)?;
    let (task_supervisor, task_lifecycle) =
        new_driver_task_supervisor(DriverTaskSupervisorConfig {
            admitted_capacity: 32,
        })
        .map_err(|_| DriverError::internal("driver task supervisor configuration was invalid"))?;
    let state = Arc::new(DriverState {
        instance_id,
        config,
        persistence,
        transport,
        backend,
        resource_locks: ResourceLockRegistry::new(),
        startup: DriverStartupAuthority {
            report: Arc::new(RwLock::new(StartupReport::default())),
            admission: DriverAdmission::new(task_supervisor),
        },
    });
    recover_database_connection_limits(&state)
        .await
        .map_err(|error| DriverError::internal(error.1))?;
    let startup_report = startup::reconcile(&state).await;
    *state.startup.report.write().await = startup_report;
    let router = Router::new()
        .route("/health/live", get(|| async { "live" }))
        .route("/health/ready", get(ready))
        .route("/v1/tenants/{workshop}/{action}", post(tenant))
        .route("/v1/privacy/{workshop}/export", post(privacy::export))
        .with_state(state.clone());
    Ok(DriverServerApplication::new(
        router,
        DriverLifecycle::new(task_lifecycle, state.clone()),
    ))
}

async fn ready(State(state): State<Arc<DriverState>>) -> Response {
    let report = state.startup.report.read().await.clone();
    let status = readiness_status(
        report.command_ready(),
        state.startup.admission.is_accepting(),
    );
    (status, Json(report)).into_response()
}

#[tracing::instrument(
    name = "driver.startup.recover_database_connection_limits",
    skip_all,
    fields(scope.kind = "bounded_fleet")
)]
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

#[tracing::instrument(
    name = "deployment_driver.release_reconciliation.observe_fleet",
    skip_all,
    fields(
        reconciliation.id = %reconciliation.id,
        driver_operation_id = %reconciliation.driver_operation_id,
        reconciliation.outcome = tracing::field::Empty
    )
)]
async fn reconcile_fleet_release(
    state: &DriverState,
    payload: &Value,
    reconciliation: &FleetReleaseReconciliation,
) -> Result<Value, DriverError> {
    use crate::fleet_reconciliation::{
        FleetGatewayClaim, FleetObservationError, FleetReconciliationClaim,
        FleetReconciliationError,
    };

    let claim = FleetReconciliationClaim::new(
        reconciliation.id,
        reconciliation.driver_operation_id,
        reconciliation.original_fence_token,
        reconciliation.original_instance_owner,
        reconciliation.instance_owner,
        reconciliation.execution_token,
        FleetGatewayClaim::new(
            reconciliation.gateway_identity.fleet_run_id,
            reconciliation.gateway_identity.driver_action_id,
            reconciliation.gateway_identity.original_driver_fence_token,
            reconciliation
                .gateway_identity
                .gateway_configuration_digest
                .clone(),
            reconciliation
                .gateway_identity
                .target_slot
                .as_str()
                .to_owned(),
        ),
    );
    let store = Store::from_existing_pool(state.persistence.ledger.clone());
    match crate::fleet_reconciliation::reconcile_fleet_release(
        &release_runtime_observation::LiveFleetRuntimeObservation::new(state),
        &store,
        payload,
        &claim,
    )
    .await
    {
        Ok(response) => {
            tracing::Span::current().record("reconciliation.outcome", "succeeded");
            Ok(response)
        }
        Err(FleetReconciliationError::ObservationInconclusive(error)) => {
            tracing::warn!(
                error_class = match error {
                    FleetObservationError::InvalidRequest(_) => "invalid_request",
                    FleetObservationError::Inconclusive(_) => "deployment_backend_failure",
                },
                "fleet release observation was inconclusive"
            );
            tracing::Span::current().record("reconciliation.outcome", "inconclusive");
            Err(fleet_reconciliation_inconclusive())
        }
        Err(FleetReconciliationError::ObservationFinalizationFailed(error)) => {
            tracing::warn!(
                error_class = match error {
                    FleetObservationError::InvalidRequest(_) => "invalid_request",
                    FleetObservationError::Inconclusive(_) => "deployment_backend_failure",
                },
                "fleet release observation was inconclusive"
            );
            tracing::warn!(
                error_class = "deployment_backend_failure",
                "fleet release reconciliation inconclusive result was not durably confirmed"
            );
            tracing::Span::current().record("reconciliation.outcome", "inconclusive");
            Err(fleet_reconciliation_inconclusive())
        }
        Err(FleetReconciliationError::TimedOut) => {
            tracing::Span::current().record("reconciliation.outcome", "timed_out");
            Err(fleet_reconciliation_inconclusive())
        }
        Err(FleetReconciliationError::TimeoutFinalizationFailed) => {
            tracing::warn!(
                error_class = "deployment_backend_failure",
                "fleet release reconciliation timeout was not durably confirmed"
            );
            tracing::Span::current().record("reconciliation.outcome", "timed_out");
            Err(fleet_reconciliation_inconclusive())
        }
        Err(FleetReconciliationError::SuccessFinalizationFailed) => {
            tracing::warn!(
                error_class = "deployment_backend_failure",
                "fleet release reconciliation success was not durably confirmed"
            );
            Err(fleet_reconciliation_inconclusive())
        }
    }
}

#[derive(Debug)]
enum DriverOperationAdmission {
    New,
    Replay(Value),
}

const RELEASE_DRIVER_LEASE_SECONDS: i32 = 1200;
const RELEASE_DRIVER_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);
const RELEASE_DRIVER_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);
const ROUTE_APPLICATION_LEASE_SECONDS: i32 = 1200;
const RECOVERY_ROUTE_EFFECT_LEASE_SECONDS: i32 = 1200;

struct ReleaseDriverLease {
    authority: control_persistence::driver_release_operation::Lease,
    fleet_run_id: Option<Uuid>,
    reserved_workshops: Vec<Uuid>,
}

struct InitialReleaseReconciliation {
    id: Uuid,
    driver_operation_id: Uuid,
    instance_owner: Uuid,
    execution_token: Uuid,
    evidence: Value,
}

struct FleetReleaseReconciliation {
    id: Uuid,
    driver_operation_id: Uuid,
    original_fence_token: i64,
    original_instance_owner: Uuid,
    instance_owner: Uuid,
    execution_token: Uuid,
    gateway_identity: gateway::ReleaseGatewayGenerationIdentity,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ReleaseTarget {
    Initial {
        target_key: String,
    },
    Fleet {
        target_key: String,
        fleet_run_id: Uuid,
    },
}

impl ReleaseTarget {
    fn from_payload(payload: &Value) -> Result<Self, DriverError> {
        match payload.get("phase").and_then(Value::as_str) {
            Some("prepare-initial") => payload
                .get("release_id")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(|value| Self::Initial {
                    target_key: format!("initial/{value}"),
                }),
            Some("adopt-fleet") => payload
                .get("fleet_run_id")
                .and_then(Value::as_str)
                .and_then(|value| Uuid::parse_str(value).ok())
                .map(|fleet_run_id| Self::Fleet {
                    target_key: format!("fleet/{fleet_run_id}"),
                    fleet_run_id,
                }),
            _ => None,
        }
        .ok_or_else(|| DriverError::bad("release target identity is invalid"))
    }

    fn target_key(&self) -> &str {
        match self {
            Self::Initial { target_key } | Self::Fleet { target_key, .. } => target_key,
        }
    }

    const fn fleet_run_id(&self) -> Option<Uuid> {
        match self {
            Self::Initial { .. } => None,
            Self::Fleet { fleet_run_id, .. } => Some(*fleet_run_id),
        }
    }

    const fn class(&self) -> &'static str {
        match self {
            Self::Initial { .. } => "initial",
            Self::Fleet { .. } => "fleet",
        }
    }
}

type RouteApplicationLease = route_set_application::ProjectionLease;

struct RecoveryRouteEffectLease {
    effect_run_id: Uuid,
    control_operation: ControlOperationLease,
    workshop: Uuid,
    generation: i64,
    projection_digest: String,
    disposition: String,
    instance_owner: Uuid,
    execution_token: Uuid,
    resource_lease_token: Uuid,
    fence_token: i64,
    /// Route-set publication this effect publishes through.
    publication: route_set_application::ProjectionLease,
}

#[expect(
    clippy::large_enum_variant,
    reason = "short-lived admission carries exact publication authority"
)]
enum RecoveryMaintenanceAdmission {
    Acquired(RecoveryRouteEffectLease, Value),
    Maintenance {
        effect_run_id: Uuid,
        fence_token: i64,
        evidence: Value,
    },
    Replay {
        effect_run_id: Uuid,
        response: Value,
    },
}

#[expect(
    clippy::large_enum_variant,
    reason = "short-lived claim carries exact publication authority"
)]
enum RecoveryMaintenanceExitClaim {
    Acquired(RecoveryRouteEffectLease, Option<Value>),
    Replay(Value),
}

enum ReleaseDriverAdmission {
    Acquired(ReleaseDriverLease),
    ReconcileInitial(InitialReleaseReconciliation),
    ReconcileFleet(FleetReleaseReconciliation),
    Replay(Value),
}

#[tracing::instrument(
    name = "deployment_driver.recovery_route.admit",
    skip_all,
    fields(workshop_id = %workshop, route.effect_run_id = tracing::field::Empty,
        route.admission = tracing::field::Empty)
)]
/// Interprets one recovery admission row for either maintenance or restore.
///
/// Both admissions freeze the same publication shape, so the outcome handling
/// and lease construction are shared; only the publication kind differs.
fn recovery_admission(
    state: &DriverState,
    control_operation: ControlOperationLease,
    workshop: Uuid,
    authority: control_persistence::driver_route_set_recovery_publication::AdmissionAuthority,
    row: control_persistence::driver_route_set_recovery_publication::AdmissionRow,
    kind: crate::route_generation_fs::RouteSetPublicationKind,
) -> Result<RecoveryMaintenanceAdmission, DriverError> {
    let (
        outcome,
        publication_id,
        effect_run_id,
        _target_workshop_id,
        global_fence_token,
        target_route_fence_token,
        selector,
        snapshot_count,
        target_generation,
        target_projection_digest,
        target_disposition,
        stored_response,
    ) = row;
    let absent = |field: &'static str| move || DriverError::internal(field);
    tracing::Span::current().record("route.admission", outcome.as_str());
    match outcome.as_str() {
        "acquired" => {
            let effect_run_id =
                effect_run_id.ok_or_else(absent("recovery effect run is absent"))?;
            let generation =
                target_generation.ok_or_else(absent("recovery route generation is absent"))?;
            let projection_digest =
                target_projection_digest.ok_or_else(absent("recovery route digest is absent"))?;
            let disposition =
                target_disposition.ok_or_else(absent("recovery route disposition is absent"))?;
            let fence_token =
                target_route_fence_token.ok_or_else(absent("recovery route fence is absent"))?;
            let publication = route_set_application::ProjectionLease {
                kind,
                publication_id: publication_id
                    .ok_or_else(absent("recovery publication identity is absent"))?,
                driver_operation_id: control_operation.id,
                workshop,
                generation,
                projection_digest: projection_digest.clone(),
                disposition: disposition.clone(),
                instance_owner: authority.instance_owner,
                execution_token: authority.execution_token,
                global_lease_token: authority.global_lease_token,
                route_lease_token: authority.route_lease_token,
                global_fence_token: global_fence_token
                    .ok_or_else(absent("recovery global fence is absent"))?,
                target_route_fence_token: fence_token,
                selector: selector.ok_or_else(absent("recovery selector is absent"))?,
                snapshot_count: snapshot_count
                    .ok_or_else(absent("recovery snapshot size is absent"))?,
                ttl_seconds: authority.ttl_seconds,
            };
            Ok(RecoveryMaintenanceAdmission::Acquired(
                RecoveryRouteEffectLease {
                    effect_run_id,
                    control_operation,
                    workshop,
                    generation,
                    projection_digest,
                    disposition,
                    instance_owner: authority.instance_owner,
                    execution_token: authority.execution_token,
                    resource_lease_token: authority.route_lease_token,
                    fence_token,
                    publication,
                },
                stored_response.unwrap_or(Value::Null),
            ))
        }
        "maintenance" => Ok(RecoveryMaintenanceAdmission::Maintenance {
            effect_run_id: effect_run_id.ok_or_else(absent("maintenance effect run is absent"))?,
            fence_token: target_route_fence_token
                .ok_or_else(absent("maintenance fence is absent"))?,
            evidence: stored_response.ok_or_else(absent("maintenance evidence is absent"))?,
        }),
        "replay" => Ok(RecoveryMaintenanceAdmission::Replay {
            effect_run_id: effect_run_id
                .ok_or_else(absent("maintenance replay effect run is absent"))?,
            response: stored_response
                .ok_or_else(absent("maintenance replay response is absent"))?,
        }),
        "fleet_busy"
        | "fleet_quarantined"
        | "busy"
        | "uninitialized"
        | "quarantined"
        | "projection_pending"
        | "upstream_lease_lost"
        | "protocol_inactive" => Err(DriverError(
            StatusCode::SERVICE_UNAVAILABLE,
            "recovery route maintenance is not currently admissible".into(),
        )),
        _ => Err(DriverError::bad(
            "recovery route maintenance admission was invalid",
        )),
    }
    .inspect(|_admission| {
        let _ = state;
    })
}

async fn admit_recovery_maintenance(
    state: &DriverState,
    control_operation: ControlOperationLease,
    workshop: Uuid,
    idempotency_key: &str,
    request_digest: &str,
) -> Result<RecoveryMaintenanceAdmission, DriverError> {
    let authority =
        control_persistence::driver_route_set_recovery_publication::AdmissionAuthority {
            instance_owner: state.instance_id,
            execution_token: Uuid::new_v4(),
            global_lease_token: Uuid::new_v4(),
            route_lease_token: Uuid::new_v4(),
            ttl_seconds: RECOVERY_ROUTE_EFFECT_LEASE_SECONDS,
        };
    let row = control_persistence::driver_route_set_recovery_publication::admit(
        &state.persistence.store,
        &control_persistence::driver_route_set_recovery_publication::RecoveryAdmission::Maintenance {
            operation: control_persistence::driver_route_set_recovery_publication::ControlOperation {
                id: control_operation.id,
                attempt: control_operation.attempt,
                owner: &control_operation.owner,
            },
            workshop_id: workshop,
            idempotency_key,
            request_digest,
        },
        authority,
    )
    .await
    .map_err(DriverError::internal)?;
    recovery_admission(
        state,
        control_operation,
        workshop,
        authority,
        row,
        crate::route_generation_fs::RouteSetPublicationKind::RecoveryMaintenance,
    )
}

async fn begin_recovery_maintenance(
    state: &DriverState,
    lease: &RecoveryRouteEffectLease,
) -> Result<(), DriverError> {
    let begun = control_persistence::driver_postgres::begin_workshop_route_maintenance(
        &state.persistence.ledger,
        lease.effect_run_id,
        lease.instance_owner,
        lease.execution_token,
        lease.resource_lease_token,
        lease.fence_token,
    )
    .await
    .map_err(DriverError::internal)?;
    if !begun {
        return Err(DriverError::internal(
            "recovery maintenance start was fenced",
        ));
    }
    Ok(())
}

async fn renew_recovery_route_effect(
    state: &DriverState,
    lease: &RecoveryRouteEffectLease,
) -> Result<(), DriverError> {
    let renewed = control_persistence::driver_postgres::renew_workshop_route_effect(
        &state.persistence.ledger,
        &control_persistence::driver_postgres::RouteEffectRenewRequest {
            effect_run_id: lease.effect_run_id,
            control_operation_id: lease.control_operation.id,
            control_operation_attempt: lease.control_operation.attempt,
            control_operation_owner: &lease.control_operation.owner,
            instance_owner: lease.instance_owner,
            execution_token: lease.execution_token,
            resource_lease_token: lease.resource_lease_token,
            fence_token: lease.fence_token,
            lease_seconds: RECOVERY_ROUTE_EFFECT_LEASE_SECONDS,
        },
    )
    .await
    .map_err(DriverError::internal)?;
    if !renewed {
        return Err(DriverError::internal(
            "recovery route effect lease was lost",
        ));
    }
    Ok(())
}

async fn finish_recovery_maintenance_entry(
    state: &DriverState,
    lease: &RecoveryRouteEffectLease,
    outcome: &str,
    rendered_digest: Option<&str>,
    evidence: Option<&Value>,
) -> Result<(), DriverError> {
    let finished = control_persistence::driver_postgres::finish_workshop_route_maintenance_entry(
        &state.persistence.ledger,
        &control_persistence::driver_postgres::MaintenanceEntryFinishRequest {
            effect_run_id: lease.effect_run_id,
            instance_owner: lease.instance_owner,
            execution_token: lease.execution_token,
            resource_lease_token: lease.resource_lease_token,
            fence_token: lease.fence_token,
            outcome,
            rendered_digest,
            evidence,
        },
    )
    .await
    .map_err(DriverError::internal)?;
    if !finished {
        return Err(DriverError::internal(
            "recovery maintenance finalization was fenced",
        ));
    }
    Ok(())
}

async fn enter_recovery_route_maintenance(
    state: &DriverState,
    admission: RecoveryMaintenanceAdmission,
) -> Result<Value, DriverError> {
    match admission {
        RecoveryMaintenanceAdmission::Maintenance {
            effect_run_id,
            fence_token,
            evidence,
        } => Ok(json!({
            "outcome":"maintenance",
            "effect_run_id":effect_run_id,
            "route_fence_token":fence_token,
            "route_evidence":evidence,
        })),
        RecoveryMaintenanceAdmission::Replay {
            effect_run_id,
            mut response,
        } => {
            response["outcome"] = json!("restored");
            response["effect_run_id"] = json!(effect_run_id);
            Ok(response)
        }
        RecoveryMaintenanceAdmission::Acquired(lease, projection) => {
            if let Err(error) = begin_recovery_maintenance(state, &lease).await {
                finish_recovery_maintenance_entry(state, &lease, "unknown", None, None).await?;
                return Err(error);
            }
            match apply_recovery_maintenance_entry(state, &lease, &projection).await {
                Ok((rendered_digest, evidence)) => {
                    finish_recovery_maintenance_entry(
                        state,
                        &lease,
                        "maintenance",
                        Some(&rendered_digest),
                        Some(&evidence),
                    )
                    .await?;
                    Ok(json!({
                        "outcome":"maintenance",
                        "effect_run_id":lease.effect_run_id,
                        "route_fence_token":lease.fence_token,
                        "route_evidence":evidence,
                    }))
                }
                Err(error) => {
                    finish_recovery_maintenance_entry(state, &lease, "unknown", None, None).await?;
                    Err(error)
                }
            }
        }
    }
}

async fn claim_recovery_maintenance_exit(
    state: &DriverState,
    control_operation: ControlOperationLease,
    workshop: Uuid,
    effect_run_id: Uuid,
) -> Result<RecoveryMaintenanceExitClaim, DriverError> {
    let authority =
        control_persistence::driver_route_set_recovery_publication::AdmissionAuthority {
            instance_owner: state.instance_id,
            execution_token: Uuid::new_v4(),
            global_lease_token: Uuid::new_v4(),
            route_lease_token: Uuid::new_v4(),
            ttl_seconds: RECOVERY_ROUTE_EFFECT_LEASE_SECONDS,
        };
    let row = control_persistence::driver_route_set_recovery_publication::admit(
        &state.persistence.store,
        &control_persistence::driver_route_set_recovery_publication::RecoveryAdmission::Restore {
            effect_run_id,
            operation:
                control_persistence::driver_route_set_recovery_publication::ControlOperation {
                    id: control_operation.id,
                    attempt: control_operation.attempt,
                    owner: &control_operation.owner,
                },
            workshop_id: workshop,
        },
        authority,
    )
    .await
    .map_err(DriverError::internal)?;
    let projection = row.11.clone();
    match recovery_admission(
        state,
        control_operation,
        workshop,
        authority,
        row,
        crate::route_generation_fs::RouteSetPublicationKind::RecoveryRestore,
    )? {
        RecoveryMaintenanceAdmission::Acquired(lease, _) => {
            Ok(RecoveryMaintenanceExitClaim::Acquired(lease, projection))
        }
        RecoveryMaintenanceAdmission::Replay {
            effect_run_id,
            mut response,
        } => {
            response["outcome"] = json!("restored");
            response["effect_run_id"] = json!(effect_run_id);
            Ok(RecoveryMaintenanceExitClaim::Replay(response))
        }
        RecoveryMaintenanceAdmission::Maintenance { .. } => Err(DriverError(
            StatusCode::SERVICE_UNAVAILABLE,
            "recovery maintenance exit is not currently admissible".into(),
        )),
    }
}

async fn finish_recovery_maintenance_exit(
    state: &DriverState,
    lease: &RecoveryRouteEffectLease,
    outcome: &str,
    rendered_digest: Option<&str>,
    evidence: Option<&Value>,
) -> Result<(), DriverError> {
    let finished = control_persistence::driver_postgres::finish_workshop_route_maintenance_exit(
        &state.persistence.ledger,
        &control_persistence::driver_postgres::MaintenanceExitFinishRequest {
            effect_run_id: lease.effect_run_id,
            instance_owner: lease.instance_owner,
            execution_token: lease.execution_token,
            resource_lease_token: lease.resource_lease_token,
            fence_token: lease.fence_token,
            outcome,
            rendered_digest,
            evidence,
        },
    )
    .await
    .map_err(DriverError::internal)?;
    if !finished {
        return Err(DriverError::internal(
            "recovery maintenance exit finalization was fenced",
        ));
    }
    Ok(())
}

async fn exit_recovery_route_maintenance(
    state: &DriverState,
    control_operation: ControlOperationLease,
    workshop: Uuid,
    payload: &Value,
) -> Result<Value, DriverError> {
    let effect_run_id = payload_uuid(payload, "effect_run_id")?;
    let claim =
        claim_recovery_maintenance_exit(state, control_operation, workshop, effect_run_id).await?;
    let (lease, projection) = match claim {
        RecoveryMaintenanceExitClaim::Replay(response) => return Ok(response),
        RecoveryMaintenanceExitClaim::Acquired(lease, projection) => (lease, projection),
    };
    match apply_recovery_maintenance_exit(state, &lease, projection.as_ref()).await {
        Ok((rendered_digest, evidence)) => {
            finish_recovery_maintenance_exit(
                state,
                &lease,
                "succeeded",
                Some(&rendered_digest),
                Some(&evidence),
            )
            .await?;
            Ok(json!({
                "outcome":"restored",
                "effect_run_id":lease.effect_run_id,
                "route_evidence":evidence,
            }))
        }
        Err(error) => {
            finish_recovery_maintenance_exit(state, &lease, "unknown", None, None).await?;
            Err(error)
        }
    }
}

async fn validate_control_operation_lease(
    ledger: &PgPool,
    workshop: Uuid,
    lease: &ControlOperationLease,
) -> Result<(), DriverError> {
    let current = control_persistence::driver_postgres::control_operation_lease_current(
        ledger,
        lease.id,
        workshop,
        lease.attempt,
        &lease.owner,
    )
    .await
    .map_err(DriverError::internal)?;
    if !current {
        return Err(DriverError(
            StatusCode::SERVICE_UNAVAILABLE,
            "control operation lease is no longer current".into(),
        ));
    }
    Ok(())
}

#[tracing::instrument(
    name = "deployment_driver.release_lease.admit",
    skip_all,
    fields(
        resource = "runtime/shared-odoo",
        release.target = target.class(),
        release.reserved_workshops = tracing::field::Empty,
        lease.outcome = tracing::field::Empty
    )
)]
async fn admit_release_driver_operation(
    state: &DriverState,
    host_guard: &host_guard::SharedOdooHostGuard,
    operation: ControlOperationLease,
    idempotency_key: &str,
    target: &ReleaseTarget,
    request_digest: &str,
) -> Result<ReleaseDriverAdmission, DriverError> {
    // Recover the previous release before ordinary candidate admission.
    if matches!(target, ReleaseTarget::Fleet { .. })
        && release_preupgrade_abort::restore(state, host_guard, &operation).await?
    {
        return Err(DriverError::bad(
            "Release was not applied; the previous runtime was restored",
        ));
    }
    let execution_token = Uuid::new_v4();
    let resource_lease_token = Uuid::new_v4();
    let row = control_persistence::driver_release_operation::admit(
        &state.persistence.store,
        &control_persistence::driver_release_operation::AdmissionRequest {
            control_operation_id: operation.id,
            control_operation_attempt: operation.attempt,
            control_operation_owner: &operation.owner,
            idempotency_key,
            target_key: target.target_key(),
            fleet_run_id: target.fleet_run_id(),
            request_digest,
            instance_owner: state.instance_id,
            execution_token,
            resource_lease_token,
            ttl_seconds: RELEASE_DRIVER_LEASE_SECONDS,
        },
    )
    .await
    .map_err(DriverError::internal)?;
    tracing::Span::current().record("lease.outcome", row.outcome.as_str());
    let mut reserved_workshops = row.reserved_workshops.clone();
    reserved_workshops.sort_unstable();
    if reserved_workshops.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(DriverError::internal(
            "release route reservation contains duplicate workshops",
        ));
    }
    tracing::Span::current().record("release.reserved_workshops", reserved_workshops.len());
    match row.outcome.as_str() {
        "acquired" => {
            if matches!(target, ReleaseTarget::Initial { .. }) && !reserved_workshops.is_empty() {
                return Err(DriverError::internal(
                    "initial release unexpectedly reserved workshop routes",
                ));
            }
            let authority = row
                .into_authority()
                .ok_or_else(|| DriverError::internal("release lease authority is absent"))?;
            if target.fleet_run_id().is_some() {
                let overlay = control_persistence::driver_release_publication::admit(
                    &state.persistence.store,
                    &authority,
                )
                .await
                .map_err(DriverError::internal)?;
                if overlay.reserved_workshops != reserved_workshops {
                    return Err(DriverError::internal(
                        "release overlay reservation differs from frozen fleet",
                    ));
                }
            }
            Ok(ReleaseDriverAdmission::Acquired(ReleaseDriverLease {
                authority,
                fleet_run_id: target.fleet_run_id(),
                reserved_workshops,
            }))
        }
        "replay" => Ok(ReleaseDriverAdmission::Replay(
            row.stored_response
                .ok_or_else(|| DriverError::internal("release replay response is absent"))?,
        )),
        "quarantined" if matches!(target, ReleaseTarget::Initial { .. }) => {
            admit_initial_release_reconciliation(
                state,
                host_guard,
                operation,
                idempotency_key,
                target,
                request_digest,
            )
            .await
        }
        "quarantined" | "protocol_conflict" if matches!(target, ReleaseTarget::Fleet { .. }) => {
            if let Some(lease) = pending_fleet_recovery::resume(
                state,
                host_guard,
                &control_persistence::driver_release_operation::AdmissionRequest {
                    control_operation_id: operation.id,
                    control_operation_attempt: operation.attempt,
                    control_operation_owner: &operation.owner,
                    idempotency_key,
                    target_key: target.target_key(),
                    fleet_run_id: target.fleet_run_id(),
                    request_digest,
                    instance_owner: state.instance_id,
                    execution_token,
                    resource_lease_token,
                    ttl_seconds: RELEASE_DRIVER_LEASE_SECONDS,
                },
            )
            .await?
            {
                return Ok(ReleaseDriverAdmission::Acquired(lease));
            }
            admit_fleet_release_reconciliation(
                state,
                operation,
                idempotency_key,
                target,
                request_digest,
            )
            .await
        }
        "busy"
        | "route_busy"
        | "route_uninitialized"
        | "fleet_not_empty"
        | "quarantined"
        | "route_quarantined"
        | "upstream_lease_lost"
        | "digest_conflict"
        | "failed"
        | "invalid_fleet" => Err(release_admission_error(row.outcome.as_str())),
        _ => Err(release_admission_error(row.outcome.as_str())),
    }
}

#[tracing::instrument(
    name = "deployment_driver.release_reconciliation.admit_fleet",
    skip_all,
    fields(
        reconciliation.kind = "fleet_activation_forward",
        reconciliation.outcome = tracing::field::Empty,
        driver_operation_id = tracing::field::Empty
    )
)]
async fn admit_fleet_release_reconciliation(
    state: &DriverState,
    operation: ControlOperationLease,
    idempotency_key: &str,
    target: &ReleaseTarget,
    request_digest: &str,
) -> Result<ReleaseDriverAdmission, DriverError> {
    let fleet_run_id = target
        .fleet_run_id()
        .ok_or_else(|| DriverError::internal("fleet reconciliation target is absent"))?;
    let execution_token = Uuid::new_v4();
    let row = control_persistence::driver_postgres::admit_fleet_release_reconciliation(
        &state.persistence.ledger,
        &control_persistence::driver_postgres::FleetReconciliationAdmissionRequest {
            operation_id: operation.id,
            operation_attempt: operation.attempt,
            operation_owner: &operation.owner,
            idempotency_key,
            target_key: target.target_key(),
            fleet_run_id,
            request_digest,
            instance_owner: state.instance_id,
            execution_token,
        },
    )
    .await
    .map_err(DriverError::internal)?;
    tracing::Span::current().record("reconciliation.outcome", row.outcome.as_str());
    if let Some(driver_operation_id) = row.driver_operation_id {
        tracing::Span::current().record(
            "driver_operation_id",
            tracing::field::display(driver_operation_id),
        );
    }
    match row.outcome.as_str() {
        "acquired" => {
            let identity = row.activation_identity.ok_or_else(|| {
                DriverError::internal("fleet reconciliation activation identity is absent")
            })?;
            if identity
                .get("release_executor_protocol_version")
                .and_then(Value::as_i64)
                != Some(1)
            {
                return Err(DriverError::internal(
                    "fleet reconciliation executor protocol is invalid",
                ));
            }
            let original_instance_owner = identity
                .get("original_instance_owner")
                .and_then(Value::as_str)
                .and_then(|value| Uuid::parse_str(value).ok())
                .ok_or_else(|| {
                    DriverError::internal("fleet reconciliation original owner is invalid")
                })?;
            let gateway_identity = gateway::ReleaseGatewayGenerationIdentity::new(
                identity
                    .get("fleet_run_id")
                    .and_then(Value::as_str)
                    .and_then(|value| Uuid::parse_str(value).ok())
                    .ok_or_else(|| DriverError::internal("fleet identity run is invalid"))?,
                identity
                    .get("driver_action_id")
                    .and_then(Value::as_str)
                    .and_then(|value| Uuid::parse_str(value).ok())
                    .ok_or_else(|| DriverError::internal("fleet action identity is invalid"))?,
                identity
                    .get("original_driver_fence_token")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| DriverError::internal("fleet fence identity is invalid"))?,
                identity
                    .get("gateway_configuration_digest")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| DriverError::internal("fleet gateway digest is invalid"))?,
                identity
                    .get("target_slot")
                    .and_then(Value::as_str)
                    .ok_or_else(|| DriverError::internal("fleet target slot is invalid"))?,
            )?;
            if gateway_identity.fleet_run_id != fleet_run_id
                || identity.get("protocol_version").and_then(Value::as_i64) != Some(1)
            {
                return Err(DriverError::internal(
                    "fleet reconciliation activation identity drifted",
                ));
            }
            Ok(ReleaseDriverAdmission::ReconcileFleet(
                FleetReleaseReconciliation {
                    id: row.reconciliation_id.ok_or_else(|| {
                        DriverError::internal("fleet release reconciliation id is absent")
                    })?,
                    driver_operation_id: row.driver_operation_id.ok_or_else(|| {
                        DriverError::internal("reconciled fleet driver operation id is absent")
                    })?,
                    original_fence_token: row.original_fence_token.ok_or_else(|| {
                        DriverError::internal("reconciled fleet fence token is absent")
                    })?,
                    original_instance_owner,
                    instance_owner: state.instance_id,
                    execution_token,
                    gateway_identity,
                },
            ))
        }
        "replay" => Ok(ReleaseDriverAdmission::Replay(
            row.stored_response.ok_or_else(|| {
                DriverError::internal("fleet reconciliation replay response is absent")
            })?,
        )),
        "busy" => Err(fleet_reconciliation_inconclusive()),
        "activation_identity_absent"
        | "fleet_state_mismatch"
        | "not_reconcilable"
        | "not_quarantined" => Err(fleet_reconciliation_inconclusive()),
        "upstream_lease_lost" => Err(DriverError(
            StatusCode::SERVICE_UNAVAILABLE,
            "release worker lease is no longer current".into(),
        )),
        "conflict" => Err(DriverError::internal(
            "fleet release reconciliation authority conflicted",
        )),
        _ => Err(DriverError::bad(
            "fleet release reconciliation admission was invalid",
        )),
    }
}

#[tracing::instrument(
    name = "deployment_driver.release_reconciliation.admit",
    skip_all,
    fields(
        reconciliation.kind = "initial_runtime_inspection",
        reconciliation.outcome = tracing::field::Empty,
        driver_operation_id = tracing::field::Empty
    )
)]
async fn admit_initial_release_reconciliation(
    state: &DriverState,
    host_guard: &host_guard::SharedOdooHostGuard,
    operation: ControlOperationLease,
    idempotency_key: &str,
    target: &ReleaseTarget,
    request_digest: &str,
) -> Result<ReleaseDriverAdmission, DriverError> {
    let execution_token = Uuid::new_v4();
    let target_key = target.target_key();
    let row = control_persistence::driver_fleet_reconciliation::admit_initial(
        &state.persistence.ledger,
        &control_persistence::driver_fleet_reconciliation::InitialReconciliationAdmission {
            operation_id: operation.id,
            operation_attempt: operation.attempt,
            operation_owner: &operation.owner,
            idempotency_key,
            target_key,
            request_digest,
            instance_owner: state.instance_id,
            execution_token,
            ttl_seconds: 120,
        },
    )
    .await
    .map_err(DriverError::internal)?;
    tracing::Span::current().record("reconciliation.outcome", row.outcome.as_str());
    if let Some(driver_operation_id) = row.driver_operation_id {
        tracing::Span::current().record(
            "driver_operation_id",
            tracing::field::display(driver_operation_id),
        );
    }
    match row.outcome.as_str() {
        "acquired" => {
            row.original_fence_token
                .ok_or_else(|| DriverError::internal("reconciled release fence token is absent"))?;
            Ok(ReleaseDriverAdmission::ReconcileInitial(
                InitialReleaseReconciliation {
                    id: row.reconciliation_id.ok_or_else(|| {
                        DriverError::internal("initial release reconciliation id is absent")
                    })?,
                    driver_operation_id: row.driver_operation_id.ok_or_else(|| {
                        DriverError::internal("reconciled release driver operation id is absent")
                    })?,
                    instance_owner: state.instance_id,
                    execution_token,
                    evidence: row.stored_evidence.ok_or_else(|| {
                        DriverError::internal("initial release reconciliation evidence is absent")
                    })?,
                },
            ))
        }
        "busy" => Err(DriverError(
            StatusCode::SERVICE_UNAVAILABLE,
            "initial release reconciliation is already being observed".into(),
        )),
        "evidence_absent" => {
            let recovered =
                control_persistence::driver_release_operation::reacquire_unprepared_initial(
                    &state.persistence.store,
                    &control_persistence::driver_release_operation::AdmissionRequest {
                        control_operation_id: operation.id,
                        control_operation_attempt: operation.attempt,
                        control_operation_owner: &operation.owner,
                        idempotency_key,
                        target_key,
                        fleet_run_id: None,
                        request_digest,
                        instance_owner: state.instance_id,
                        execution_token: Uuid::new_v4(),
                        resource_lease_token: Uuid::new_v4(),
                        ttl_seconds: RELEASE_DRIVER_LEASE_SECONDS,
                    },
                )
                .await
                .map_err(DriverError::internal)?;
            let authority = if recovered.outcome == "acquired" {
                recovered.into_authority()
            } else if recovered.outcome == "effects_present"
                || recovered.outcome == "not_reconcilable"
            {
                release::reacquire_observed_initial(
                    state,
                    host_guard,
                    &control_persistence::driver_release_operation::AdmissionRequest {
                        control_operation_id: operation.id,
                        control_operation_attempt: operation.attempt,
                        control_operation_owner: &operation.owner,
                        idempotency_key,
                        target_key,
                        fleet_run_id: None,
                        request_digest,
                        instance_owner: state.instance_id,
                        execution_token: Uuid::new_v4(),
                        resource_lease_token: Uuid::new_v4(),
                        ttl_seconds: RELEASE_DRIVER_LEASE_SECONDS,
                    },
                )
                .await?
            } else {
                None
            };
            let authority = authority.ok_or_else(fleet_reconciliation_inconclusive)?;
            Ok(ReleaseDriverAdmission::Acquired(ReleaseDriverLease {
                authority,
                fleet_run_id: None,
                reserved_workshops: vec![],
            }))
        }
        "fleet_not_empty" | "not_reconcilable" | "not_quarantined" => Err(DriverError(
            StatusCode::SERVICE_UNAVAILABLE,
            "release outcome cannot yet be reconciled automatically".into(),
        )),
        "upstream_lease_lost" => Err(DriverError(
            StatusCode::SERVICE_UNAVAILABLE,
            "release worker lease is no longer current".into(),
        )),
        "conflict" => Err(DriverError::internal(
            "initial release reconciliation authority conflicted",
        )),
        _ => Err(DriverError::bad(
            "initial release reconciliation admission was invalid",
        )),
    }
}

#[tracing::instrument(
    name = "deployment_driver.release_reconciliation.finish",
    skip_all,
    fields(
        reconciliation.id = %reconciliation.id,
        driver_operation_id = %reconciliation.driver_operation_id,
        reconciliation.outcome = outcome,
        reconciliation.finished = tracing::field::Empty
    )
)]
async fn finish_initial_release_reconciliation(
    state: &DriverState,
    reconciliation: &InitialReleaseReconciliation,
    outcome: &str,
    response: Option<&Value>,
) -> Result<(), DriverError> {
    let finished = control_persistence::driver_postgres::finish_initial_release_reconciliation(
        &state.persistence.ledger,
        reconciliation.id,
        reconciliation.instance_owner,
        reconciliation.execution_token,
        outcome,
        response,
    )
    .await
    .map_err(DriverError::internal)?;
    tracing::Span::current().record("reconciliation.finished", finished);
    if !finished {
        return Err(DriverError::internal(
            "initial release reconciliation fence was lost",
        ));
    }
    Ok(())
}

#[tracing::instrument(
    name = "deployment_driver.release_reconciliation.observe_initial",
    skip_all,
    fields(
        reconciliation.id = %reconciliation.id,
        driver_operation_id = %reconciliation.driver_operation_id,
        reconciliation.verified = tracing::field::Empty
    )
)]
async fn reconcile_initial_release(
    state: &DriverState,
    payload: &Value,
    reconciliation: &InitialReleaseReconciliation,
) -> Result<Value, DriverError> {
    let release_id = payload.get("release_id").and_then(Value::as_str);
    let target_slot = reconciliation
        .evidence
        .get("target_slot")
        .and_then(Value::as_str);
    let runtime_container = reconciliation
        .evidence
        .get("runtime_container")
        .and_then(Value::as_str);
    let runtime_deployment_ref = reconciliation
        .evidence
        .get("runtime_deployment_ref")
        .and_then(Value::as_str);
    let runtime_config_digest = reconciliation
        .evidence
        .get("odoo_config_digest")
        .and_then(Value::as_str);
    let extension_volume = reconciliation
        .evidence
        .get("extension_volume")
        .and_then(Value::as_str);
    let expected_container = target_slot
        .filter(|slot| matches!(*slot, "blue" | "green"))
        .map(|slot| state.config.docker_resource(format!("odoo-{slot}")));
    let contract_valid = release_id.is_some()
        && release_id
            == reconciliation
                .evidence
                .get("release_id")
                .and_then(Value::as_str)
        && runtime_container == expected_container.as_deref()
        && runtime_deployment_ref.is_some_and(|value| !value.is_empty())
        && runtime_config_digest.is_some_and(|value| value.starts_with("sha256:"))
        && extension_volume.is_some_and(|value| !value.is_empty());
    let verified = if contract_valid && matches!(state.backend, RuntimeBackend::Docker) {
        match docker_inspect_container(
            state,
            runtime_container.expect("validated reconciliation runtime container"),
        )
        .await
        {
            Ok(inspect) => release::initial_runtime_inspection_matches(
                &inspect,
                runtime_deployment_ref.expect("validated reconciliation runtime image"),
                runtime_config_digest.expect("validated reconciliation config digest"),
                extension_volume.expect("validated reconciliation extension volume"),
            ),
            Err(error) => {
                tracing::warn!(
                    error_class = error.safe_class(),
                    "initial release runtime observation was unavailable"
                );
                false
            }
        }
    } else {
        false
    };
    tracing::Span::current().record("reconciliation.verified", verified);
    if !verified {
        finish_initial_release_reconciliation(state, reconciliation, "inconclusive", None).await?;
        return Err(DriverError(
            StatusCode::SERVICE_UNAVAILABLE,
            "initial release runtime observation was inconclusive".into(),
        ));
    }
    let response = json!({
        "evidence": reconciliation.evidence,
        "observed": true,
        "reconciliation": {
            "id": reconciliation.id,
            "kind": "initial_runtime_inspection",
            "runtime_matches_prepared_slot": true
        }
    });
    finish_initial_release_reconciliation(state, reconciliation, "succeeded", Some(&response))
        .await?;
    Ok(response)
}

#[tracing::instrument(
    name = "deployment_driver.release_lease.renew",
    skip_all,
    fields(
        resource = "runtime/shared-odoo",
        lease.renewed = tracing::field::Empty
    )
)]
async fn renew_release_driver_lease(
    state: &DriverState,
    lease: &ReleaseDriverLease,
) -> Result<(), DriverError> {
    let renewed = if lease.fleet_run_id.is_some() {
        control_persistence::driver_release_publication::renew(
            &state.persistence.store,
            &lease.authority,
        )
        .await
        .map_err(DriverError::internal)?
    } else {
        control_persistence::driver_release_operation::renew(
            &state.persistence.store,
            &lease.authority,
            RELEASE_DRIVER_LEASE_SECONDS,
        )
        .await
        .map_err(DriverError::internal)?
    };
    tracing::Span::current().record("lease.renewed", renewed);
    if !renewed {
        return Err(DriverError::internal("release driver lease was lost"));
    }
    Ok(())
}

/// Run one release effect while its exact database lease remains renewable.
///
/// This is structured concurrency rather than a detached task: completing the
/// effect drops the heartbeat before durable finalization, while heartbeat
/// failure drops the effect future so it cannot advance to another unfenced
/// phase. The caller then records the already-conservative unknown outcome and
/// quarantines the shared runtime authority.
async fn with_release_driver_heartbeat<T>(
    effect: impl Future<Output = Result<T, DriverError>>,
    heartbeat: impl Future<Output = DriverError>,
) -> Result<T, DriverError> {
    tokio::pin!(effect);
    tokio::pin!(heartbeat);
    tokio::select! {
        biased;
        error = &mut heartbeat => Err(error),
        result = &mut effect => result,
    }
}

#[tracing::instrument(
    name = "deployment_driver.release_lease.heartbeat",
    skip_all,
    fields(
        resource = "runtime/shared-odoo",
        driver_operation_id = %lease.authority.driver_operation_id(),
        heartbeat.interval_seconds = RELEASE_DRIVER_HEARTBEAT_INTERVAL.as_secs()
    )
)]
async fn monitor_release_driver_lease(
    state: &DriverState,
    lease: &ReleaseDriverLease,
) -> DriverError {
    let mut interval = tokio::time::interval(RELEASE_DRIVER_HEARTBEAT_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Tokio intervals tick immediately once. Admission and the post-lock check
    // already renewed the lease, so consume that tick before waiting a full
    // heartbeat period.
    interval.tick().await;
    loop {
        interval.tick().await;
        let renewal = tokio::time::timeout(
            RELEASE_DRIVER_HEARTBEAT_TIMEOUT,
            renew_release_driver_lease(state, lease),
        )
        .await;
        let error = match renewal {
            Ok(Ok(())) => continue,
            Ok(Err(error)) => error,
            Err(_) => DriverError::internal("release driver lease renewal timed out"),
        };
        {
            tracing::error!(
                error_class = "release_driver_lease_lost",
                "release execution cancelled after its lease heartbeat failed"
            );
            return error;
        }
    }
}

#[tracing::instrument(
    name = "deployment_driver.release_lease.finish",
    skip_all,
    fields(
        resource = "runtime/shared-odoo",
        lease.outcome = tracing::field::Empty,
        lease.finished = tracing::field::Empty
    )
)]
async fn finish_release_driver_operation(
    state: &DriverState,
    lease: &ReleaseDriverLease,
    completion: crate::release_orchestration::ReleaseDriverCompletion<'_>,
) -> Result<bool, DriverError> {
    let durable = crate::release_orchestration::finalize_release_dispatch(completion);
    if lease.fleet_run_id.is_some() {
        if durable.response().is_none()
            && control_persistence::driver_release_publication::cancel_before_maintenance(
                &state.persistence.store,
                &lease.authority,
            )
            .await
            .map_err(DriverError::internal)?
        {
            return Ok(true);
        }
        let finished = match durable.response() {
            Some(response) => {
                control_persistence::driver_release_publication::finish(
                    &state.persistence.store,
                    &lease.authority,
                    response,
                )
                .await
            }
            None => {
                control_persistence::driver_release_publication::quarantine(
                    &state.persistence.store,
                    &lease.authority,
                )
                .await
            }
        }
        .map_err(DriverError::internal)?;
        if !finished {
            return Err(DriverError::internal(
                "immutable release finalization requires reconciliation",
            ));
        }
        return Ok(false);
    }
    let finished = match durable.response() {
        Some(response) => {
            control_persistence::driver_release_operation::finish_succeeded(
                &state.persistence.store,
                &lease.authority,
                response,
            )
            .await
        }
        None => {
            control_persistence::driver_release_operation::finish_dispatch_uncertain(
                &state.persistence.store,
                &lease.authority,
            )
            .await
        }
    };
    tracing::Span::current().record("lease.outcome", durable.outcome());
    let finished = finished.map_err(DriverError::internal)?;
    tracing::Span::current().record("lease.finished", finished);
    if !finished {
        return Err(DriverError::internal(
            "release driver lease finalization was fenced",
        ));
    }
    Ok(false)
}

#[tracing::instrument(
    name = "deployment_driver.route_projection.admit",
    skip_all,
    fields(
        workshop_id = %workshop,
        route_generation = projection.generation,
        route.admission = tracing::field::Empty
    )
)]
async fn admit_route_application(
    state: &DriverState,
    control_operation: ControlOperationLease,
    workshop: Uuid,
    action: &str,
    idempotency_key: &str,
    request_digest: &str,
    projection: &RouteProjectionContract,
) -> Result<route_set_application::ProjectionAdmission, DriverError> {
    let execution_token = Uuid::new_v4();
    let global_lease_token = Uuid::new_v4();
    let route_lease_token = Uuid::new_v4();
    let admission = route_set_application::admit(
        &state.persistence.store,
        &control_persistence::driver_route_set_publication::AdmissionRequest {
            control_operation_id: control_operation.id,
            control_operation_attempt: control_operation.attempt,
            control_operation_owner: &control_operation.owner,
            workshop_id: workshop,
            publication_kind: "projection",
            idempotency_key,
            request_digest,
            projection_generation: projection.generation,
            projection_digest: &projection.digest,
            instance_owner: state.instance_id,
            execution_token,
            global_lease_token,
            route_lease_token,
            ttl_seconds: ROUTE_APPLICATION_LEASE_SECONDS,
        },
        &projection.disposition,
        ROUTE_APPLICATION_LEASE_SECONDS,
    )
    .await?;
    let _ = action;
    tracing::Span::current().record(
        "route.admission",
        match &admission {
            route_set_application::ProjectionAdmission::Acquired(_) => "acquired",
            route_set_application::ProjectionAdmission::Replay(_) => "replay",
            route_set_application::ProjectionAdmission::Superseded(_) => "superseded",
        },
    );
    Ok(admission)
}

#[tracing::instrument(
    name = "deployment_driver.route_projection.renew",
    skip_all,
    fields(
        workshop_id = %lease.workshop,
        route_generation = lease.generation,
        route.renewed = tracing::field::Empty
    )
)]
async fn renew_route_application(
    state: &DriverState,
    lease: &RouteApplicationLease,
) -> Result<(), DriverError> {
    route_set_application::renew(&state.persistence.store, lease).await?;
    tracing::Span::current().record("route.renewed", true);
    Ok(())
}

#[tracing::instrument(
    name = "deployment_driver.route_projection.finish",
    skip_all,
    fields(
        workshop_id = %lease.workshop,
        route_generation = lease.generation,
        route.outcome = outcome,
        route.finished = tracing::field::Empty
    )
)]
async fn finish_route_application(
    state: &DriverState,
    lease: &RouteApplicationLease,
    outcome: &str,
    _response: Option<&Value>,
    _rendered_digest: Option<&str>,
    _safe_error: Option<&str>,
) -> Result<(), DriverError> {
    // A succeeded publication is completed by `route_set_application::publish`
    // once the gateway has loaded the generation. Everything else leaves the
    // publication quarantined for recovery.
    if outcome == "succeeded" {
        return Ok(());
    }
    route_set_application::quarantine(&state.persistence.store, lease).await?;
    tracing::Span::current().record("route.finished", true);
    Ok(())
}

#[tracing::instrument(
    name = "deployment_driver.operation.admit",
    skip_all,
    fields(driver_action = action, driver_scope = if workshop.is_some() { "tenant" } else { "fleet" })
)]
async fn admit_driver_operation(
    ledger: &PgPool,
    workshop: Option<Uuid>,
    action: &str,
    idempotency_key: &str,
    request_digest: &str,
) -> Result<DriverOperationAdmission, DriverError> {
    let record = control_persistence::driver_postgres::admit_driver_operation(
        ledger,
        workshop,
        action,
        idempotency_key,
        request_digest,
    )
    .await
    .map_err(DriverError::internal)?;
    let Some(record) = record else {
        return Ok(DriverOperationAdmission::New);
    };
    if record.request_digest != request_digest {
        return Err(DriverError(
            StatusCode::CONFLICT,
            "idempotency key reused with different payload".into(),
        ));
    }
    match record.state.as_str() {
        "succeeded" => Ok(DriverOperationAdmission::Replay(
            record
                .response
                .ok_or_else(|| DriverError::internal("successful operation response is absent"))?,
        )),
        "in_progress" => {
            let unknown = record.safe_error.as_deref() == Some("runtime_outcome_unknown");
            Err(DriverError(
                if unknown {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::CONFLICT
                },
                if unknown {
                    "operation outcome requires reconciliation before retry"
                } else {
                    "operation is already in progress"
                }
                .into(),
            ))
        }
        _ => Err(DriverError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "idempotent operation previously failed".into(),
        )),
    }
}

#[tracing::instrument(
    name = "deployment_driver.operation.finish",
    skip_all,
    fields(driver_action = action, driver_scope = if workshop.is_some() { "tenant" } else { "fleet" }, driver_outcome = state)
)]
async fn finish_driver_operation(
    ledger: &PgPool,
    workshop: Option<Uuid>,
    action: &str,
    idempotency_key: &str,
    state: &str,
    response: Option<&Value>,
    safe_error: Option<&str>,
) -> Result<(), DriverError> {
    let changed = control_persistence::driver_postgres::finish_driver_operation(
        ledger,
        workshop,
        action,
        idempotency_key,
        state,
        response,
        safe_error,
    )
    .await
    .map_err(DriverError::internal)?;
    if !changed {
        return Err(DriverError::internal(
            "deployment driver operation scope was lost",
        ));
    }
    Ok(())
}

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
    if !matches!(
        action.as_str(),
        "provision"
            | "reconcile"
            | "lifecycle"
            | "rehearse"
            | "download"
            | "release"
            | "erasure"
            | "restrict"
            | "carrier-secret"
            | "carrier-secret-delete"
            | "route-project"
            | "route-maintenance-enter"
            | "route-maintenance-exit"
    ) {
        return Err(DriverError(StatusCode::NOT_FOUND, "unknown action".into()));
    }
    if action == "download" {
        return download_backup(&state, workshop, &payload).await.map(Json);
    }
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 180)
        .ok_or_else(|| DriverError::bad("idempotency-key is required"))?;
    let digest = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&payload).unwrap())
    );
    let tenant_control_operation = if action == "release" {
        None
    } else {
        optional_control_operation(&headers)?
    };
    if let Some(lease) = &tenant_control_operation {
        validate_control_operation_lease(&state.persistence.ledger, workshop, lease).await?;
    }
    // This host-wide guard is acquired before release database admission and
    // held through the exact driver receipt transition below. Its async wait
    // owns no database transaction, and admission revalidates the upstream
    // operation lease after the wait.
    let _shared_odoo_host_guard = if action == "release" {
        Some(
            host_guard::SharedOdooHostGuard::acquire(&state.config.route_root)
                .await
                .map_err(DriverError::internal)?,
        )
    } else {
        None
    };
    let operation_workshop = (action != "release").then_some(workshop);
    let route_lease = if action == "route-project" {
        let control_operation = tenant_control_operation
            .clone()
            .ok_or_else(|| DriverError::bad("route projection lease headers are required"))?;
        let projection = parse_route_projection_contract(&payload)?
            .ok_or_else(|| DriverError::bad("route projection authority is required"))?;
        match admit_route_application(
            &state,
            control_operation,
            workshop,
            &action,
            idempotency_key,
            &digest,
            &projection,
        )
        .await?
        {
            route_set_application::ProjectionAdmission::Acquired(lease) => Some(*lease),
            route_set_application::ProjectionAdmission::Replay(response)
            | route_set_application::ProjectionAdmission::Superseded(response) => {
                return Ok(Json(response));
            }
        }
    } else {
        None
    };
    let recovery_maintenance_admission = if action == "route-maintenance-enter" {
        let control_operation = tenant_control_operation
            .clone()
            .ok_or_else(|| DriverError::bad("recovery maintenance lease headers are required"))?;
        Some(
            admit_recovery_maintenance(
                &state,
                control_operation,
                workshop,
                idempotency_key,
                &digest,
            )
            .await?,
        )
    } else {
        None
    };
    let (release_lease, initial_release_reconciliation, fleet_release_reconciliation) = if action
        == "release"
    {
        let control_operation = release_control_operation(&headers)?;
        let target = ReleaseTarget::from_payload(&payload)?;
        match admit_release_driver_operation(
            &state,
            _shared_odoo_host_guard
                .as_ref()
                .ok_or_else(|| DriverError::internal("release host guard is absent"))?,
            control_operation,
            idempotency_key,
            &target,
            &digest,
        )
        .await?
        {
            ReleaseDriverAdmission::Acquired(lease) => (Some(lease), None, None),
            ReleaseDriverAdmission::ReconcileInitial(reconciliation) => {
                (None, Some(reconciliation), None)
            }
            ReleaseDriverAdmission::ReconcileFleet(reconciliation) => {
                (None, None, Some(reconciliation))
            }
            ReleaseDriverAdmission::Replay(response) => return Ok(Json(response)),
        }
    } else if !matches!(
        action.as_str(),
        "route-project" | "route-maintenance-enter" | "route-maintenance-exit"
    ) {
        let reclaimed_provision = if action == "provision" {
            if !control_persistence::driver_postgres::provision_release_available(
                &state.persistence.ledger,
            )
            .await
            .map_err(DriverError::internal)?
            {
                return Err(DriverError(StatusCode::CONFLICT,
                        "active_release_missing: deploy an application release before provisioning a workshop".into()));
            }
            if let Some(operation) = &tenant_control_operation {
                control_persistence::driver_postgres::reclaim_bootstrap_pending_provision(
                    &state.persistence.ledger,
                    &control_persistence::driver_postgres::BootstrapProvisionReclaim {
                        operation_id: operation.id,
                        attempt: operation.attempt,
                        owner: &operation.owner,
                        workshop_id: workshop,
                        database_id: payload_uuid(&payload, "database_id")?,
                        idempotency_key,
                        request_digest: &digest,
                    },
                )
                .await
                .map_err(DriverError::internal)?
            } else {
                false
            }
        } else {
            false
        };
        if !reclaimed_provision
            && let DriverOperationAdmission::Replay(response) = admit_driver_operation(
                &state.persistence.ledger,
                operation_workshop,
                &action,
                idempotency_key,
                &digest,
            )
            .await?
        {
            return Ok(Json(response));
        }
        (None, None, None)
    } else {
        (None, None, None)
    };
    let lock_key = if action == "release" {
        "runtime/shared-odoo".to_owned()
    } else {
        format!("workshop/{workshop}")
    };
    let resource_lock = state
        .resource_locks
        .lock(lock_key)
        .map_err(|_| DriverError::internal("resource lock registry is poisoned"))?;
    let _guard = resource_lock.lock().await;
    if let Some(reconciliation) = &initial_release_reconciliation {
        return reconcile_initial_release(&state, &payload, reconciliation)
            .await
            .map(Json);
    }
    if let Some(reconciliation) = &fleet_release_reconciliation {
        return reconcile_fleet_release(&state, &payload, reconciliation)
            .await
            .map(Json);
    }
    if let Some(lease) = &release_lease {
        renew_release_driver_lease(&state, lease).await?;
    }
    if let Some(lease) = &route_lease {
        renew_route_application(&state, lease).await?;
    }
    if let Some(lease) = &tenant_control_operation {
        // The request may have waited behind another operation after its first
        // admission check. Fence it again immediately before runtime effects.
        if let Err(error) =
            validate_control_operation_lease(&state.persistence.ledger, workshop, lease).await
        {
            if let Some(route_lease) = &route_lease {
                finish_route_application(
                    &state,
                    route_lease,
                    "failed",
                    None,
                    None,
                    Some("control_operation_lease_lost"),
                )
                .await?;
            } else if let Some(RecoveryMaintenanceAdmission::Acquired(route_lease, _)) =
                &recovery_maintenance_admission
            {
                finish_recovery_maintenance_entry(&state, route_lease, "unknown", None, None)
                    .await?;
            } else if recovery_maintenance_admission.is_none() {
                finish_driver_operation(
                    &state.persistence.ledger,
                    operation_workshop,
                    &action,
                    idempotency_key,
                    "failed",
                    None,
                    Some("control_operation_lease_lost"),
                )
                .await?;
            }
            return Err(error);
        }
    }
    if let Some(admission) = recovery_maintenance_admission {
        return enter_recovery_route_maintenance(&state, admission)
            .await
            .map(Json);
    }
    if action == "route-maintenance-exit" {
        let control_operation = tenant_control_operation
            .clone()
            .ok_or_else(|| DriverError::bad("recovery maintenance lease headers are required"))?;
        return exit_recovery_route_maintenance(&state, control_operation, workshop, &payload)
            .await
            .map(Json);
    }
    let result = match action.as_str() {
        "provision" | "reconcile" => provision(&state, workshop, &payload).await,
        "lifecycle" => lifecycle(&state, workshop, &payload).await,
        "rehearse" => rehearse(&state, workshop, &payload).await,
        "release" => {
            let lease = release_lease
                .as_ref()
                .expect("release action has an admitted database lease");
            with_release_driver_heartbeat(
                release::release_fleet(&state, &payload, lease),
                monitor_release_driver_lease(&state, lease),
            )
            .await
        }
        "erasure" => apply_restored_erasure(&state, workshop, &payload).await,
        "restrict" => restrict_capability(&state, workshop, &payload).await,
        "carrier-secret" => {
            write_carrier_secret_package(&state.config.secret_root, workshop, &payload)
        }
        "carrier-secret-delete" => {
            delete_carrier_secret_package(&state.config.secret_root, workshop, &payload)
        }
        "route-project" => {
            apply_route_projection(
                &state,
                workshop,
                &payload,
                route_lease
                    .as_ref()
                    .expect("route projection has an admitted database lease"),
            )
            .await
        }
        _ => unreachable!(),
    };
    match result {
        Ok(value) => {
            if let Some(lease) = &route_lease {
                let rendered_digest = value
                    .get("route_evidence")
                    .and_then(|evidence| evidence.get("rendered_digest"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| DriverError::internal("route evidence digest is absent"))?;
                finish_route_application(
                    &state,
                    lease,
                    "succeeded",
                    Some(&value),
                    Some(rendered_digest),
                    None,
                )
                .await?;
            } else if let Some(lease) = &release_lease {
                finish_release_driver_operation(
                    &state,
                    lease,
                    crate::release_orchestration::ReleaseDriverCompletion::Succeeded(&value),
                )
                .await?;
            } else {
                finish_driver_operation(
                    &state.persistence.ledger,
                    operation_workshop,
                    &action,
                    idempotency_key,
                    "succeeded",
                    Some(&value),
                    None,
                )
                .await?;
            }
            Ok(Json(value))
        }
        Err(error) => {
            if let Some(lease) = &route_lease {
                if error.0.is_client_error() {
                    finish_route_application(
                        &state,
                        lease,
                        "failed",
                        None,
                        None,
                        Some("request_rejected"),
                    )
                    .await?;
                } else {
                    finish_route_application(&state, lease, "unknown", None, None, None).await?;
                }
            } else if let Some(lease) = &release_lease {
                // Once release dispatch owns the shared-runtime lease, an HTTP
                // status class cannot prove that no runtime, database, route,
                // or maintenance effect occurred. Keep the global authority
                // quarantined until authoritative reconciliation.
                let cancelled = finish_release_driver_operation(
                    &state,
                    lease,
                    crate::release_orchestration::ReleaseDriverCompletion::DispatchUncertain,
                )
                .await?;
                if cancelled {
                    return Err(DriverError::bad(
                        "Release checks failed before maintenance; the previous release remains selected",
                    ));
                }
                // Durable uncertainty must also be visible at the HTTP boundary:
                // a client error would otherwise dead-letter the worker even
                // though this operation still requires reconciliation.
                return Err(fleet_reconciliation_inconclusive());
            } else if error.0.is_client_error() {
                finish_driver_operation(
                    &state.persistence.ledger,
                    operation_workshop,
                    &action,
                    idempotency_key,
                    "failed",
                    None,
                    Some("request_rejected"),
                )
                .await?;
            } else {
                // A transport failure may have happened after the host effect.
                // Keep the durable operation reconcilable instead of converting
                // an ambiguous outcome into a blind ordinary retry.
                finish_driver_operation(
                    &state.persistence.ledger,
                    operation_workshop,
                    &action,
                    idempotency_key,
                    "in_progress",
                    None,
                    Some("runtime_outcome_unknown"),
                )
                .await?;
            }
            Err(error)
        }
    }
}

async fn provision(
    state: &DriverState,
    workshop: Uuid,
    payload: &Value,
) -> Result<Value, DriverError> {
    let fleet_fenced = control_persistence::driver_postgres::release_fleet_provisioning_fenced(
        &state.persistence.ledger,
    )
    .await
    .map_err(DriverError::internal)?;
    if fleet_fenced {
        return Err(DriverError(
            StatusCode::CONFLICT,
            "tenant provisioning is held behind the active fleet release fence".into(),
        ));
    }
    let release_id = active_platform_release(state).await?;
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
    let odoo_runtime = runtime_secret_root(&state.config.job_secret_root)
        .expect("validated job-secret root has a parent")
        .join("odoo")
        .join(workshop.to_string());
    secure_directory(&odoo_runtime).map_err(DriverError::internal)?;
    let _odoo_admin =
        secret_value(&odoo_runtime.join("admin-password"), 64).map_err(DriverError::internal)?;
    ensure_database(&state.persistence.postgres, database_ref, "odoo", None).await?;
    let (odoo_client_id, paperless_oidc) =
        ensure_oidc_clients(state, &compact, odoo_hostname, paperless_hostname).await?;
    ensure_odoo_database(state, database_ref, &compact).await?;
    let (tenant_bridge_token, tenant_credential_created) =
        tenant_bridge_secret(&tenant_secret_dir.join("odoo")).map_err(DriverError::internal)?;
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
    if state.config.backend == DriverBackendKind::Docker {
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
    let odoo_runtime_url = active_odoo_runtime_url(state).await?;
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
        let paperless_database = format!("pl_{compact}");
        let paperless_role = paperless_database.clone();
        let paperless_container = state.config.docker_resource(format!("paperless-{compact}"));
        let redis_user = format!("pl_{compact}");
        let redis_prefix = format!("mb:{compact}:");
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
            &state.persistence.postgres,
            &paperless_database,
            &paperless_role,
            Some(&paperless_db_password),
        )
        .await?;
        ensure_redis_acl(
            &state.config.redis_admin_address,
            &redis_user,
            &redis_password,
            &redis_prefix,
        )
        .await?;
        ensure_paperless(
            state,
            workshop,
            &paperless_container,
            &paperless_database,
            &paperless_role,
            &paperless_db_password,
            &paperless_admin,
            &paperless_secret_key,
            &redis_user,
            &redis_password,
            &redis_prefix,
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
        response["redis"] = json!({"shared": true, "prefix": redis_prefix, "acl_user": redis_user});
    }
    Ok(response)
}

async fn apply_route_projection(
    state: &DriverState,
    workshop: Uuid,
    payload: &Value,
    lease: &RouteApplicationLease,
) -> Result<Value, DriverError> {
    let contract = parse_route_projection_contract(payload)?
        .ok_or_else(|| DriverError::bad("route projection authority is required"))?;
    if contract.generation != lease.generation || contract.digest != lease.projection_digest {
        return Err(DriverError(
            StatusCode::CONFLICT,
            "route projection lease does not match the request".into(),
        ));
    }
    if contract.disposition != lease.disposition {
        return Err(DriverError(
            StatusCode::CONFLICT,
            "route projection disposition does not match the lease".into(),
        ));
    }
    if lease.workshop != workshop {
        return Err(DriverError(
            StatusCode::CONFLICT,
            "route projection lease belongs to another workshop".into(),
        ));
    }
    let (rendered, rendered_digest) = if lease.disposition == "absent" {
        let expected = json!({
            "database_id":null,
            "database_ref":null,
            "public_hostname":null,
            "paperless_mode":"absent",
            "paperless_hostname":null,
            "custom_hostnames":[],
            "route_generation":lease.generation,
            "route_projection_digest":lease.projection_digest,
            "route_disposition":"absent",
        });
        if payload != &expected {
            return Err(DriverError(
                StatusCode::CONFLICT,
                "absent route projection payload is invalid".into(),
            ));
        }
        (Vec::new(), gateway::absent_route_digest())
    } else {
        let database_id = payload_uuid(payload, "database_id")?;
        let database_ref =
            database_ref(WorkshopRecoveryLedger::new(state, workshop), database_id).await?;
        if payload.get("database_ref").and_then(Value::as_str) != Some(database_ref.as_str()) {
            return Err(DriverError(
                StatusCode::CONFLICT,
                "route projection database identity drifted".into(),
            ));
        }
        let public_hostname = validated_hostname(payload, "public_hostname")?;
        let custom_hostnames: Vec<CustomHostnameRoute> = parse_custom_hostname_pairs(payload)?
            .into_iter()
            .map(|(hostname, canonical)| CustomHostnameRoute {
                hostname,
                canonical,
            })
            .collect();
        let paperless_mode = payload
            .get("paperless_mode")
            .and_then(Value::as_str)
            .ok_or_else(|| DriverError::bad("paperless route mode is required"))?;
        let paperless_hostname = match paperless_mode {
            "absent"
                if payload
                    .get("paperless_hostname")
                    .is_some_and(Value::is_null) =>
            {
                None
            }
            "read_write" | "read_only" => Some(validated_hostname(payload, "paperless_hostname")?),
            _ => return Err(DriverError::bad("paperless route mode is invalid")),
        };
        let paperless_container = paperless_hostname.as_ref().map(|_| {
            state
                .config
                .docker_resource(format!("paperless-{}", tenant_key(workshop)))
        });
        let (config, digest) = gateway::render_route_config(
            state,
            RouteRenderSpec {
                database_ref: &database_ref,
                odoo_hostname: public_hostname,
                paperless: paperless_hostname.zip(paperless_container.as_deref()),
                paperless_read_only: paperless_mode == "read_only",
                custom_hostnames: &custom_hostnames,
            },
        )
        .await?;
        (config.into_bytes(), digest)
    };
    // Publishing exchanges the selector for a complete immutable route set in
    // which this workshop is the only changed entry, then completes the durable
    // publication once the gateway has loaded it.
    route_set_application::publish(
        &state.persistence.store,
        &state.config.route_root,
        lease,
        &rendered,
        &rendered_digest,
        async || gateway::observe_running_route_worker_identity(state).await,
        async |identity| {
            gateway::reload_gateway_runtime(state, &rendered_digest).await?;
            gateway::observe_running_route_set_generation(state, identity).await?;
            Ok(())
        },
    )
    .await?;
    Ok(json!({
        "outcome":"applied",
        "workshop_id":workshop,
        "route_evidence":{
            "workshop_id":workshop,
            "route_generation":lease.generation,
            "projection_digest":lease.projection_digest,
            "disposition":lease.disposition,
            "rendered_digest":rendered_digest,
            "driver_operation_id":lease.driver_operation_id,
            "route_fence_token":lease.target_route_fence_token
        }
    }))
}

async fn active_odoo_runtime_url(state: &DriverState) -> Result<String, DriverError> {
    let slots =
        control_persistence::driver_postgres::active_runtime_slots(&state.persistence.ledger)
            .await
            .map_err(DriverError::internal)?;
    active_odoo_runtime_url_for_slots(
        state.config.backend,
        &state.config.workspace_namespace,
        &slots,
    )
}

fn active_odoo_runtime_url_for_slots(
    backend: DriverBackendKind,
    workspace_namespace: &str,
    slots: &[String],
) -> Result<String, DriverError> {
    match slots {
        [slot] if matches!(slot.as_str(), "blue" | "green") => match backend {
            DriverBackendKind::Docker => {
                Ok(format!("http://{workspace_namespace}-odoo-{slot}:8069"))
            }
            DriverBackendKind::Quadlet => {
                let port = if slot == "blue" { 18069 } else { 18070 };
                Ok(format!("http://127.0.0.1:{port}"))
            }
        },
        [] => Err(DriverError::internal("no active Odoo runtime is available")),
        _ => Err(DriverError::internal("Odoo runtime selection is ambiguous")),
    }
}

async fn active_odoo_runtime_container(state: &DriverState) -> Result<String, DriverError> {
    let slots =
        control_persistence::driver_postgres::active_runtime_slots(&state.persistence.ledger)
            .await
            .map_err(DriverError::internal)?;
    match slots.as_slice() {
        [slot] if matches!(slot.as_str(), "blue" | "green") => {
            Ok(state.config.docker_resource(format!("odoo-{slot}")))
        }
        [] => url::Url::parse(&state.config.odoo_base_url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .filter(|host| !host.is_empty())
            .ok_or_else(|| DriverError::internal("configured Odoo runtime has no route host")),
        _ => Err(DriverError::internal(
            "Odoo runtime container selection is ambiguous",
        )),
    }
}

async fn run_docker_job(
    state: &DriverState,
    container: &str,
    body: Value,
) -> Result<(), DriverError> {
    if let RuntimeBackend::Quadlet(backend) = &state.backend {
        return backend.run_job(container, &body).await;
    }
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
                state.config.backend,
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
    let still_active = match &state.backend {
        RuntimeBackend::Quadlet(backend) => backend.job_active(container).await.unwrap_or(true),
        RuntimeBackend::Docker => match docker_inspect_optional_container(state, container).await {
            Ok(None) => false,
            Ok(Some(observed)) => {
                observed.pointer("/State/Status").and_then(Value::as_str) != Some("exited")
            }
            Err(_) => true,
        },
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
    use std::sync::atomic::{AtomicBool, Ordering};
    use tracing::field::{Field, Visit};
    use tracing::{Event, Subscriber};
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt as _;

    #[test]
    fn active_odoo_runtime_url_tracks_release_slot_for_both_backends() {
        for (slot, port) in [("blue", 18069), ("green", 18070)] {
            let slots = vec![slot.to_owned()];
            assert_eq!(
                active_odoo_runtime_url_for_slots(DriverBackendKind::Docker, "mb-dev1", &slots)
                    .unwrap(),
                format!("http://mb-dev1-odoo-{slot}:8069")
            );
            assert_eq!(
                active_odoo_runtime_url_for_slots(DriverBackendKind::Quadlet, "mb-dev1", &slots)
                    .unwrap(),
                format!("http://127.0.0.1:{port}")
            );
        }
    }

    #[test]
    fn active_odoo_runtime_url_rejects_missing_ambiguous_or_invalid_release_slots() {
        for backend in [DriverBackendKind::Docker, DriverBackendKind::Quadlet] {
            for slots in [
                vec![],
                vec!["blue".into(), "green".into()],
                vec!["blue".into(), "blue".into()],
                vec!["shared".into()],
            ] {
                assert!(active_odoo_runtime_url_for_slots(backend, "mb-dev1", &slots).is_err());
            }
        }
    }

    #[test]
    fn readiness_requires_startup_authority_and_open_task_admission() {
        assert_eq!(readiness_status(true, true), StatusCode::OK);
        assert_eq!(
            readiness_status(true, false),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            readiness_status(false, true),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            readiness_status(false, false),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn release_target_binds_fleet_run_without_forging_initial_scope() {
        let fleet_run_id = Uuid::new_v4();
        let fleet = ReleaseTarget::from_payload(&json!({
            "phase":"adopt-fleet",
            "fleet_run_id":fleet_run_id,
            "release_id":"odoo-2026.08"
        }))
        .unwrap();
        assert_eq!(fleet.fleet_run_id(), Some(fleet_run_id));
        assert_eq!(fleet.target_key(), format!("fleet/{fleet_run_id}"));
        assert_eq!(fleet.class(), "fleet");

        let initial = ReleaseTarget::from_payload(&json!({
            "phase":"prepare-initial",
            "release_id":"odoo-2026.08"
        }))
        .unwrap();
        assert_eq!(initial.fleet_run_id(), None);
        assert_eq!(initial.target_key(), "initial/odoo-2026.08");
        assert_eq!(initial.class(), "initial");

        assert!(
            ReleaseTarget::from_payload(&json!({
                "phase":"adopt-fleet",
                "fleet_run_id":"not-a-uuid"
            }))
            .is_err()
        );
    }

    struct DropSignal(Arc<AtomicBool>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn release_lease_loss_cancels_the_in_flight_effect() {
        let effect_cancelled = Arc::new(AtomicBool::new(false));
        let signal = effect_cancelled.clone();
        let effect = async move {
            let _drop_signal = DropSignal(signal);
            std::future::pending::<()>().await;
            Ok::<(), DriverError>(())
        };
        let heartbeat = async {
            tokio::task::yield_now().await;
            DriverError(StatusCode::SERVICE_UNAVAILABLE, "lease lost".into())
        };

        let result = with_release_driver_heartbeat(effect, heartbeat).await;

        assert!(result.is_err());
        assert!(effect_cancelled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn release_completion_cancels_its_heartbeat() {
        let heartbeat_cancelled = Arc::new(AtomicBool::new(false));
        let signal = heartbeat_cancelled.clone();
        let heartbeat = async move {
            let _drop_signal = DropSignal(signal);
            std::future::pending::<()>().await;
            unreachable!("heartbeat only terminates when renewal fails")
        };

        let value = with_release_driver_heartbeat(async { Ok(42_u8) }, heartbeat)
            .await
            .expect("completed release effect");

        assert_eq!(value, 42);
        assert!(heartbeat_cancelled.load(Ordering::SeqCst));
    }

    #[test]
    fn release_heartbeat_has_ample_margin_before_lease_expiry() {
        assert!(
            (RELEASE_DRIVER_HEARTBEAT_INTERVAL + RELEASE_DRIVER_HEARTBEAT_TIMEOUT).as_secs() * 3
                < u64::try_from(RELEASE_DRIVER_LEASE_SECONDS).unwrap()
        );
    }

    fn route_projection_payload() -> Value {
        let mut payload = json!({
            "database_id": Uuid::nil(),
            "database_ref": "mb_00000000000000000000000000000000",
            "public_hostname": "shop.example.test",
            "paperless_mode": "absent",
            "paperless_hostname": null,
            "custom_hostnames": []
        });
        let digest = format!(
            "sha256:{:x}",
            Sha256::digest(serde_jcs::to_vec(&payload).unwrap())
        );
        payload["route_generation"] = json!(7);
        payload["route_projection_digest"] = json!(digest);
        payload
    }

    #[test]
    fn route_projection_authority_is_complete_and_payload_bound() {
        let payload = route_projection_payload();
        let contract = parse_route_projection_contract(&payload).unwrap().unwrap();
        assert_eq!(contract.generation, 7);
        assert_eq!(contract.disposition, "present");

        let mut missing_digest = payload.clone();
        missing_digest
            .as_object_mut()
            .unwrap()
            .remove("route_projection_digest");
        assert!(parse_route_projection_contract(&missing_digest).is_err());

        let mut changed = payload;
        changed["public_hostname"] = json!("other.example.test");
        let error = parse_route_projection_contract(&changed).err().unwrap();
        assert_eq!(error.0, StatusCode::CONFLICT);

        let mut tombstone = json!({
            "database_id":null,
            "database_ref":null,
            "public_hostname":null,
            "paperless_mode":"absent",
            "paperless_hostname":null,
            "custom_hostnames":[],
        });
        let digest = format!(
            "sha256:{:x}",
            Sha256::digest(serde_jcs::to_vec(&tombstone).unwrap())
        );
        tombstone["route_generation"] = json!(8);
        tombstone["route_projection_digest"] = json!(digest);
        tombstone["route_disposition"] = json!("absent");
        let contract = parse_route_projection_contract(&tombstone)
            .unwrap()
            .unwrap();
        assert_eq!(contract.generation, 8);
        assert_eq!(contract.disposition, "absent");
    }

    #[test]
    fn tenant_lease_headers_are_all_or_nothing() {
        let mut headers = HeaderMap::new();
        assert!(optional_control_operation(&headers).unwrap().is_none());
        headers.insert("x-control-operation-attempt", "1".parse().unwrap());
        assert!(optional_control_operation(&headers).is_err());
        headers.insert(
            "x-control-operation-lease-owner",
            "worker-a".parse().unwrap(),
        );
        headers.insert(
            "x-control-operation-id",
            Uuid::new_v4().to_string().parse().unwrap(),
        );
        let lease = optional_control_operation(&headers).unwrap().unwrap();
        assert_eq!(lease.attempt, 1);
        assert_eq!(lease.owner, "worker-a");
    }

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn tenant_driver_effects_require_the_exact_live_control_lease() {
        let database_url =
            std::env::var("CONTROL_TEST_DATABASE_URL").expect("CONTROL_TEST_DATABASE_URL");
        let store = control_persistence::Store::connect(&database_url)
            .await
            .unwrap();
        control_persistence::migrate_embedded_registry(&store)
            .await
            .unwrap();
        let workshop = Uuid::new_v4();
        sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Driver lease fixture','Europe/Paris')")
            .bind(workshop)
            .bind(format!("driver-lease-{}", workshop.simple()))
            .execute(store.pool())
            .await
            .unwrap();
        let operation = Uuid::new_v4();
        sqlx::query(
            "insert into control.operations(
                 id,kind,queue,workshop_id,payload,correlation_id,idempotency_key,
                 state,attempt,leased_by,lease_expires_at
             ) values($1,'webshop-domain.reconcile','tenant-reconciliation',$2,'{}',$3,$4,
                      'in_flight',2,'worker-current',now()+interval '5 minutes')",
        )
        .bind(operation)
        .bind(workshop)
        .bind(Uuid::new_v4())
        .bind(format!("driver-lease:{operation}"))
        .execute(store.pool())
        .await
        .unwrap();
        let current = ControlOperationLease {
            id: operation,
            attempt: 2,
            owner: "worker-current".into(),
        };
        validate_control_operation_lease(store.pool(), workshop, &current)
            .await
            .unwrap();
        let stale = ControlOperationLease {
            attempt: 1,
            ..current.clone()
        };
        assert_eq!(
            validate_control_operation_lease(store.pool(), workshop, &stale)
                .await
                .unwrap_err()
                .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        sqlx::query(
            "update control.operations set lease_expires_at=now()-interval '1 second' where id=$1",
        )
        .bind(operation)
        .execute(store.pool())
        .await
        .unwrap();
        assert_eq!(
            validate_control_operation_lease(store.pool(), workshop, &current)
                .await
                .unwrap_err()
                .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn tenant_driver_idempotency_is_atomic_and_scoped_by_workshop_and_action() {
        let database_url =
            std::env::var("CONTROL_TEST_DATABASE_URL").expect("CONTROL_TEST_DATABASE_URL");
        let store = control_persistence::Store::connect(&database_url)
            .await
            .unwrap();
        control_persistence::migrate_embedded_registry(&store)
            .await
            .unwrap();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        for workshop in [first, second] {
            sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Driver idempotency fixture','Europe/Paris')")
                .bind(workshop).bind(format!("driver-idempotency-{}",workshop.simple()))
                .execute(store.pool()).await.unwrap();
        }
        let key = format!("driver-scope:{}", Uuid::new_v4());
        let digest = "1".repeat(64);
        let first_admission =
            admit_driver_operation(store.pool(), Some(first), "lifecycle", &key, &digest);
        let concurrent_admission =
            admit_driver_operation(store.pool(), Some(first), "lifecycle", &key, &digest);
        let (left, right) = tokio::join!(first_admission, concurrent_admission);
        assert_eq!(
            usize::from(matches!(left, Ok(DriverOperationAdmission::New)))
                + usize::from(matches!(right, Ok(DriverOperationAdmission::New))),
            1,
            "exactly one concurrent caller must own execution"
        );
        assert!(matches!(
            (&left, &right),
            (Ok(DriverOperationAdmission::New), Err(error))
                | (Err(error), Ok(DriverOperationAdmission::New))
                if error.0 == StatusCode::CONFLICT
        ));

        assert!(matches!(
            admit_driver_operation(store.pool(), Some(second), "lifecycle", &key, &digest)
                .await
                .unwrap(),
            DriverOperationAdmission::New
        ));
        assert!(matches!(
            admit_driver_operation(store.pool(), Some(first), "reconcile", &key, &digest)
                .await
                .unwrap(),
            DriverOperationAdmission::New
        ));
        let mismatch = admit_driver_operation(
            store.pool(),
            Some(first),
            "lifecycle",
            &key,
            &"2".repeat(64),
        )
        .await
        .unwrap_err();
        assert_eq!(mismatch.0, StatusCode::CONFLICT);

        let response = json!({"status":"done"});
        finish_driver_operation(
            store.pool(),
            Some(first),
            "lifecycle",
            &key,
            "succeeded",
            Some(&response),
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            admit_driver_operation(store.pool(), Some(first), "lifecycle", &key, &digest)
                .await
                .unwrap(),
            DriverOperationAdmission::Replay(value) if value == response
        ));

        // Release admission is deliberately excluded from the generic helper:
        // current release rows require the control-operation and fenced resource
        // lease bindings installed by `admit_release_driver_operation`.
        assert!(
            sqlx::query("insert into control.deployment_driver_operations(idempotency_key,workshop_id,action,request_digest) values($1,$2,'release',$3)")
                .bind(format!("invalid-release:{}",Uuid::new_v4())).bind(first).bind(&digest)
                .execute(store.pool()).await.is_err()
        );
        assert!(
            sqlx::query("insert into control.deployment_driver_operations(idempotency_key,workshop_id,action,request_digest) values($1,null,'lifecycle',$2)")
                .bind(format!("invalid-tenant:{}",Uuid::new_v4())).bind(&digest)
                .execute(store.pool()).await.is_err()
        );
    }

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
            DriverBackendKind::Docker,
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
    fn podman_secret_mount_uses_a_protected_host_path() {
        let mount = secret_mount_payload(
            DriverBackendKind::Quadlet,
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
                DriverBackendKind::Quadlet,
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
    fn custom_hostname_routes_are_bounded_unique_and_injection_safe() {
        let routes = parse_custom_hostname_pairs(&json!({"custom_hostnames":[
            {"hostname":"www.atelier-luna.fr","canonical":true},
            {"hostname":"shop.atelier-luna.fr","canonical":false}
        ]}))
        .unwrap();
        assert_eq!(routes.len(), 2);
        assert!(routes[0].1);
        assert!(
            parse_custom_hostname_pairs(&json!({"custom_hostnames":[
                {"hostname":"atelier; return 200","canonical":true}
            ]}))
            .is_err()
        );
        assert!(
            parse_custom_hostname_pairs(&json!({"custom_hostnames":[
                {"hostname":"a.example.fr","canonical":true},
                {"hostname":"b.example.fr","canonical":true}
            ]}))
            .is_err()
        );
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
        let config = route_config(
            "mb_00000000000000000000000000000001",
            "atelier.dev1.makersbrain.net",
            Some((
                "docs-atelier.dev1.makersbrain.net",
                "mb-paperless-00000000000000000000000000000001",
            )),
            false,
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

        normalize_secret_permissions(&root).unwrap();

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
    fn paperless_redis_acl_excludes_shared_service_administration() {
        let rules = crate::redis_acl::acl_arguments("tenant", "password", "mb:tenant:");
        let position = |rule: &str| {
            rules
                .iter()
                .position(|candidate| candidate == rule)
                .unwrap()
        };
        assert!(rules.iter().any(|rule| rule == "~mb:tenant:*"));
        assert!(rules.iter().any(|rule| rule == "&mb:tenant:*"));
        assert!(
            rules
                .iter()
                .any(|rule| rule == "&mb:tenant:/0.celery.pidbox")
        );
        assert!(position("-@admin") > position("+@all"));
        assert!(position("-@dangerous") > position("+@all"));
        assert!(position("+evalsha") > position("-@dangerous"));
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
    fn release_admission_outcomes_preserve_public_http_classification() {
        let invalid = release_admission_error("invalid");
        assert_eq!(invalid.0, StatusCode::BAD_REQUEST);
        assert_eq!(invalid.1, "release lease admission was invalid");

        let stale = release_admission_error("upstream_lease_lost");
        assert_eq!(stale.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(stale.1, "release worker lease is no longer current");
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
