use std::collections::{BTreeMap, BTreeSet};

use super::*;

use crate::outbound_http::TraceRequestBuilderExt as _;

use control_persistence::driver_route_set_startup_publication as startup_route_set;

static ODOO_READINESS_HTTP: std::sync::OnceLock<Result<reqwest::Client, String>> =
    std::sync::OnceLock::new();

#[cfg(test)]
static ODOO_READINESS_HTTP_BUILDS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub(super) fn odoo_readiness_client() -> Result<reqwest::Client, DriverError> {
    let client = ODOO_READINESS_HTTP.get_or_init(|| {
        #[cfg(test)]
        ODOO_READINESS_HTTP_BUILDS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

        control_http_client::internal_service_builder("mb-control-container-driver/odoo-readiness")
            .build()
            .map_err(|error| error.to_string())
    });
    client
        .as_ref()
        .cloned()
        .map_err(|error| DriverError::internal(error.clone()))
}

pub(super) fn odoo_readiness_request(
    client: &reqwest::Client,
    url: impl reqwest::IntoUrl,
    database_ref: &str,
    token: &str,
    timeout: Option<Duration>,
) -> Result<reqwest::RequestBuilder, DriverError> {
    let database_filter = control_odoo_client::trusted_database_filter(database_ref)
        .map_err(DriverError::internal)?;
    let request = client
        .get(url)
        .header("X-Odoo-Dbfilter", database_filter)
        .header("X-Odoo-Database", database_ref)
        .bearer_auth(token);
    Ok(if let Some(timeout) = timeout {
        request.timeout(timeout)
    } else {
        request
    })
}

#[derive(Debug)]
pub(super) struct TenantRoute {
    pub(super) workshop: Uuid,
    pub(super) database_ref: String,
    pub(super) paperless_base_url: Option<String>,
    pub(super) unresolved_operation: bool,
}

#[derive(Debug)]
struct StartupRouteLease {
    effect_run_id: Uuid,
    execution_token: Uuid,
    global_lease_token: Uuid,
    route_lease_token: Uuid,
    global_fence_token: i64,
}

#[derive(Debug)]
struct StartupRouteProjection {
    workshop: Uuid,
    generation: i64,
    projection_digest: String,
    disposition: String,
    action: String,
    route_fence_token: i64,
}

#[derive(Debug)]
struct StartupRenderedRoute {
    projection: StartupRouteProjection,
    contents: Option<String>,
    rendered_digest: String,
}

enum StartupRouteAdmission {
    Acquired(StartupRouteLease),
    Replay,
    Unavailable(&'static str),
}

const STARTUP_ROUTE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);
const STARTUP_ROUTE_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);
const STARTUP_INTERRUPTED_RECONCILIATION_LIMIT: usize = 32;

type StartupRouteRow = (
    Uuid,
    Option<i64>,
    Option<String>,
    Option<String>,
    String,
    i64,
    Option<Value>,
);

#[derive(Debug, PartialEq, Eq)]
struct SlotStartupPlan {
    active_count: usize,
    candidate_present: bool,
}

fn slot_startup_plan<'a>(states: impl IntoIterator<Item = &'a str>) -> SlotStartupPlan {
    let mut plan = SlotStartupPlan {
        active_count: 0,
        candidate_present: false,
    };
    for state in states {
        if state == "active" {
            plan.active_count += 1;
        }
        if matches!(state, "starting" | "verifying" | "prepared") {
            plan.candidate_present = true;
        }
    }
    plan
}

fn unknown_resources(
    observed: impl IntoIterator<Item = String>,
    expected: &BTreeSet<String>,
) -> Vec<String> {
    observed
        .into_iter()
        .filter(|name| !expected.contains(name))
        .collect()
}

pub(super) fn install_fail_closed_routes(route_root: &Path) -> std::io::Result<usize> {
    let mut removed = 0;
    for entry in std::fs::read_dir(route_root)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let generated = name
            .strip_suffix(".conf")
            .or_else(|| name.strip_suffix(".conf.tmp"))
            .or_else(|| name.strip_suffix(".release.tmp"))
            .or_else(|| name.strip_suffix(".startup.tmp"))
            .is_some_and(|stem| Uuid::parse_str(stem).is_ok());
        if generated {
            std::fs::remove_file(entry.path())?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[tracing::instrument(
    name = "deployment_driver.startup_routes.admit",
    skip_all,
    fields(driver.instance_id = %state.instance_id, route.outcome = tracing::field::Empty)
)]
async fn admit_startup_route_rebuild(
    state: &DriverState,
) -> Result<StartupRouteAdmission, DriverError> {
    let boot_id = state.instance_id;
    let request = json!({"boot_id":boot_id,"kind":"startup-rebuild"});
    let request_digest = format!(
        "{:x}",
        Sha256::digest(
            serde_jcs::to_vec(&request)
                .map_err(|_| DriverError::internal("startup route request is not canonical"))?
        )
    );
    let execution_token = Uuid::new_v4();
    let global_lease_token = Uuid::new_v4();
    let route_lease_token = Uuid::new_v4();
    let row = startup_route_set::admit(
        &state.persistence.store,
        &startup_route_set::StartupAdmission {
            boot_id,
            idempotency_key: &format!("startup/{boot_id}"),
            request_digest: &request_digest,
            instance_owner: state.instance_id,
            execution_token,
            global_lease_token,
            route_lease_token,
            ttl_seconds: ROUTE_APPLICATION_LEASE_SECONDS,
        },
    )
    .await
    .map_err(|error| DriverError::internal(error.to_string()))?;
    tracing::Span::current().record("route.outcome", row.outcome.as_str());
    match row.outcome.as_str() {
        "acquired" => Ok(StartupRouteAdmission::Acquired(StartupRouteLease {
            effect_run_id: row
                .effect_run_id
                .ok_or_else(|| DriverError::internal("startup route run identity is missing"))?,
            execution_token,
            global_lease_token,
            route_lease_token,
            global_fence_token: row
                .global_fence_token
                .ok_or_else(|| DriverError::internal("startup route fence is missing"))?,
        })),
        "replay" if row.stored_response.is_some() => Ok(StartupRouteAdmission::Replay),
        "busy" | "route_busy" => Ok(StartupRouteAdmission::Unavailable("route_authority_busy")),
        "quarantined" | "route_quarantined" => Ok(StartupRouteAdmission::Unavailable(
            "route_authority_quarantined",
        )),
        "digest_conflict" => Ok(StartupRouteAdmission::Unavailable(
            "route_authority_conflict",
        )),
        _ => Ok(StartupRouteAdmission::Unavailable(
            "route_authority_invalid",
        )),
    }
}

async fn renew_startup_route_rebuild(
    state: &DriverState,
    lease: &StartupRouteLease,
) -> Result<(), DriverError> {
    let renewed = sqlx::query_scalar::<_, bool>(
        "select control.renew_startup_route_rebuild($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(lease.effect_run_id)
    .bind(state.instance_id)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(ROUTE_APPLICATION_LEASE_SECONDS)
    .fetch_one(&state.persistence.ledger)
    .await
    .map_err(DriverError::internal)?;
    if !renewed {
        return Err(DriverError::internal(
            "startup route rebuild lease was lost",
        ));
    }
    Ok(())
}

async fn with_startup_route_heartbeat<T, E>(
    effect: impl Future<Output = Result<T, E>>,
    heartbeat: impl Future<Output = DriverError>,
) -> Result<T, E>
where
    E: From<DriverError>,
{
    tokio::pin!(effect);
    tokio::pin!(heartbeat);
    tokio::select! {
        biased;
        result = &mut effect => result,
        error = &mut heartbeat => Err(E::from(error)),
    }
}

#[tracing::instrument(
    name = "deployment_driver.startup_routes.heartbeat",
    skip_all,
    fields(
        route.effect_run_id = %lease.effect_run_id,
        heartbeat.interval_seconds = STARTUP_ROUTE_HEARTBEAT_INTERVAL.as_secs()
    )
)]
async fn startup_route_heartbeat(state: &DriverState, lease: &StartupRouteLease) -> DriverError {
    let first_renewal = tokio::time::Instant::now() + STARTUP_ROUTE_HEARTBEAT_INTERVAL;
    let mut interval = tokio::time::interval_at(first_renewal, STARTUP_ROUTE_HEARTBEAT_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let renewal = tokio::time::timeout(
            STARTUP_ROUTE_HEARTBEAT_TIMEOUT,
            renew_startup_route_rebuild(state, lease),
        )
        .await;
        match renewal {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!(
                    route.effect_run_id = %lease.effect_run_id,
                    error_class = error.safe_class(),
                    "startup route heartbeat lost authority"
                );
                return error;
            }
            Err(_) => {
                tracing::warn!(
                    route.effect_run_id = %lease.effect_run_id,
                    "startup route heartbeat timed out"
                );
                return DriverError::internal("startup route heartbeat timed out");
            }
        }
    }
}

async fn assert_startup_global_fence(
    state: &DriverState,
    lease: &StartupRouteLease,
) -> Result<(), DriverError> {
    let current = sqlx::query_scalar::<_, bool>(
        "select control.assert_startup_route_global_fence($1,$2,$3,$4,$5)",
    )
    .bind(lease.effect_run_id)
    .bind(state.instance_id)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.global_fence_token)
    .fetch_one(&state.persistence.ledger)
    .await
    .map_err(DriverError::internal)?;
    if !current {
        return Err(DriverError::internal(
            "startup global route authority was lost",
        ));
    }
    Ok(())
}

async fn assert_startup_workshop_fence(
    state: &DriverState,
    lease: &StartupRouteLease,
    route: &StartupRouteProjection,
) -> Result<(), DriverError> {
    let current = sqlx::query_scalar::<_, bool>(
        "select control.assert_startup_route_workshop_fence(
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(lease.effect_run_id)
    .bind(state.instance_id)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(route.workshop)
    .bind(route.generation)
    .bind(&route.projection_digest)
    .bind(&route.disposition)
    .bind(&route.action)
    .bind(route.route_fence_token)
    .fetch_one(&state.persistence.ledger)
    .await
    .map_err(DriverError::internal)?;
    if !current {
        return Err(DriverError::internal(
            "startup workshop route authority was lost",
        ));
    }
    Ok(())
}

async fn finish_startup_route_rebuild(
    state: &DriverState,
    lease: &StartupRouteLease,
    outcome: &str,
    response: Option<&Value>,
) -> Result<(), DriverError> {
    let finished = sqlx::query_scalar::<_, bool>(
        "select control.finish_startup_route_rebuild_v2($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(lease.effect_run_id)
    .bind(state.instance_id)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(outcome)
    .bind(response)
    .bind(Option::<&str>::None)
    .fetch_one(&state.persistence.ledger)
    .await
    .map_err(DriverError::internal)?;
    if !finished {
        return Err(DriverError::internal(
            "startup route rebuild finalization was fenced",
        ));
    }
    Ok(())
}

async fn read_startup_route_rebuild(
    state: &DriverState,
    lease: &StartupRouteLease,
) -> Result<Vec<StartupRouteRow>, DriverError> {
    let mut rows = Vec::new();
    let mut after = None;
    loop {
        let batch = sqlx::query_as::<_, StartupRouteRow>(
            "select workshop_id,generation,projection_digest,disposition,action,
                    route_fence_token,projection
               from control.read_startup_route_rebuild_batch($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(lease.effect_run_id)
        .bind(state.instance_id)
        .bind(lease.execution_token)
        .bind(lease.global_lease_token)
        .bind(lease.global_fence_token)
        .bind(after)
        .bind(500_i32)
        .fetch_all(&state.persistence.ledger)
        .await
        .map_err(DriverError::internal)?;
        if batch.is_empty() {
            break;
        }
        after = batch.last().map(|row| row.0);
        let full = batch.len() == 500;
        rows.extend(batch);
        if !full {
            break;
        }
    }
    Ok(rows)
}

async fn startup_projection_source(
    state: &DriverState,
    lease: &StartupRouteLease,
    workshop: Uuid,
) -> Result<(String, Value, String), DriverError> {
    let source = sqlx::query_as::<_, (String, Option<String>, Option<Value>)>(
        "select outcome,disposition,projection
           from control.read_startup_route_projection_source(
               $1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(lease.effect_run_id)
    .bind(state.instance_id)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(workshop)
    .bind(&state.config.tenant_domain)
    .fetch_one(&state.persistence.ledger)
    .await
    .map_err(DriverError::internal)?;
    if source.0 != "read" {
        return Err(DriverError::internal(
            "startup route projection source is ambiguous",
        ));
    }
    let disposition = source
        .1
        .ok_or_else(|| DriverError::internal("startup route disposition is missing"))?;
    let projection = source
        .2
        .ok_or_else(|| DriverError::internal("startup route projection is missing"))?;
    let digest = format!(
        "sha256:{:x}",
        Sha256::digest(
            serde_jcs::to_vec(&projection)
                .map_err(|_| DriverError::internal("startup route projection is not canonical"))?
        )
    );
    Ok((disposition, projection, digest))
}

async fn initialize_startup_route_projections(
    state: &DriverState,
    lease: &StartupRouteLease,
) -> Result<(), DriverError> {
    for row in read_startup_route_rebuild(state, lease).await? {
        if row.4 != "remove-uninitialized" {
            continue;
        }
        let (disposition, projection, digest) =
            startup_projection_source(state, lease, row.0).await?;
        let initialized = sqlx::query_as::<_, (String, Option<i64>)>(
            "select outcome,generation from control.initialize_startup_route_projection(
                $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
        )
        .bind(lease.effect_run_id)
        .bind(state.instance_id)
        .bind(lease.execution_token)
        .bind(lease.global_lease_token)
        .bind(lease.route_lease_token)
        .bind(lease.global_fence_token)
        .bind(row.0)
        .bind(&state.config.tenant_domain)
        .bind(disposition)
        .bind(projection)
        .bind(digest)
        .fetch_one(&state.persistence.ledger)
        .await
        .map_err(DriverError::internal)?;
        if initialized.0 != "initialized" && initialized.0 != "already_initialized" {
            return Err(DriverError::internal(format!(
                "startup route initialization was rejected: {}",
                initialized.0
            )));
        }
    }
    Ok(())
}

fn render_startup_routes(
    state: &DriverState,
    active_container: Option<&str>,
    verified_tenants: &BTreeMap<Uuid, String>,
    rows: Vec<StartupRouteRow>,
) -> Result<Vec<StartupRenderedRoute>, DriverError> {
    rows.into_iter()
        .map(
            |(workshop, generation, digest, disposition, action, fence, projection)| {
                let generation = generation.ok_or_else(|| {
                    DriverError::internal("startup route projection generation is missing")
                })?;
                let projection_digest = digest.ok_or_else(|| {
                    DriverError::internal("startup route projection digest is missing")
                })?;
                let disposition = disposition.ok_or_else(|| {
                    DriverError::internal("startup route projection disposition is missing")
                })?;
                let projection = projection.ok_or_else(|| {
                    DriverError::internal("startup route projection payload is missing")
                })?;
                let canonical = serde_jcs::to_vec(&projection).map_err(|_| {
                    DriverError::internal("startup route projection is not canonical")
                })?;
                if format!("sha256:{:x}", Sha256::digest(canonical)) != projection_digest {
                    return Err(DriverError::internal(
                        "startup route projection digest does not match its payload",
                    ));
                }
                if projection.as_object().map(serde_json::Map::len) != Some(6) {
                    return Err(DriverError::internal(
                        "startup route projection has an invalid shape",
                    ));
                }
                let contents = match (disposition.as_str(), action.as_str()) {
                    ("absent", "remove-absent")
                        if projection
                            == json!({"database_id":null,"database_ref":null,
                                "public_hostname":null,"paperless_mode":"absent",
                                "paperless_hostname":null,"custom_hostnames":[]}) =>
                    {
                        None
                    }
                    ("present", "render") => {
                        let active_container = active_container.ok_or_else(|| {
                            DriverError::internal("active Odoo runtime is unavailable")
                        })?;
                        let database_ref = projection
                            .get("database_ref")
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                            DriverError::internal("route database reference is missing")
                        })?;
                        if !control_persistence::driver_postgres::safe_identifier(database_ref)
                            || projection
                                .get("database_id")
                                .and_then(Value::as_str)
                                .and_then(|value| Uuid::parse_str(value).ok())
                                .is_none()
                        {
                            return Err(DriverError::internal(
                                "route database identity is invalid",
                            ));
                        }
                        if verified_tenants.get(&workshop).map(String::as_str) != Some(database_ref)
                        {
                            return Err(DriverError::internal(
                                "tenant route identity was not verified",
                            ));
                        }
                        let public_hostname = validated_hostname(&projection, "public_hostname")?;
                        let custom_hostnames: Vec<CustomHostnameRoute> =
                            parse_custom_hostname_pairs(&projection)?
                                .into_iter()
                                .map(|(hostname, canonical)| CustomHostnameRoute {
                                    hostname,
                                    canonical,
                                })
                                .collect();
                        let paperless_mode = projection
                            .get("paperless_mode")
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                DriverError::internal("Paperless route mode is missing")
                            })?;
                        let paperless_hostname = match paperless_mode {
                            "absent"
                                if projection
                                    .get("paperless_hostname")
                                    .is_some_and(Value::is_null) =>
                            {
                                None
                            }
                            "read_write" | "read_only" => {
                                Some(validated_hostname(&projection, "paperless_hostname")?)
                            }
                            _ => {
                                return Err(DriverError::internal(
                                    "Paperless route mode is invalid",
                                ));
                            }
                        };
                        let paperless_container = paperless_hostname.as_ref().map(|_| {
                            state
                                .config
                                .docker_resource(format!("paperless-{}", tenant_key(workshop)))
                        });
                        Some(route_config_for_upstream(
                            database_ref,
                            public_hostname,
                            active_container,
                            paperless_hostname.zip(paperless_container.as_deref()),
                            paperless_mode == "read_only",
                            &custom_hostnames,
                        ))
                    }
                    _ => {
                        return Err(DriverError::internal(
                            "startup route reservation shape is invalid",
                        ));
                    }
                };
                let rendered_digest = format!(
                    "sha256:{:x}",
                    Sha256::digest(contents.as_deref().unwrap_or_default().as_bytes())
                );
                Ok(StartupRenderedRoute {
                    projection: StartupRouteProjection {
                        workshop,
                        generation,
                        projection_digest,
                        disposition,
                        action,
                        route_fence_token: fence,
                    },
                    contents,
                    rendered_digest,
                })
            },
        )
        .collect()
}

async fn record_startup_route_candidate(
    state: &DriverState,
    lease: &StartupRouteLease,
    route: &StartupRenderedRoute,
) -> Result<(), DriverError> {
    let evidence = json!({
        "effect_run_id":lease.effect_run_id,
        "workshop_id":route.projection.workshop,
        "generation":route.projection.generation,
        "projection_digest":route.projection.projection_digest,
        "disposition":route.projection.disposition,
        "rendered_digest":route.rendered_digest,
        "route_fence_token":route.projection.route_fence_token,
    });
    let recorded = sqlx::query_scalar::<_, bool>(
        "select control.record_startup_route_candidate_v2(
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
    )
    .bind(lease.effect_run_id)
    .bind(state.instance_id)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .bind(route.projection.workshop)
    .bind(route.projection.generation)
    .bind(&route.projection.projection_digest)
    .bind(&route.projection.disposition)
    .bind(&route.projection.action)
    .bind(route.projection.route_fence_token)
    .bind(&route.rendered_digest)
    .bind(evidence)
    .fetch_one(&state.persistence.ledger)
    .await
    .map_err(DriverError::internal)?;
    if !recorded {
        return Err(DriverError::internal(
            "startup route candidate evidence was fenced",
        ));
    }
    Ok(())
}

#[tracing::instrument(
    name = "deployment_driver.startup_routes.apply",
    skip_all,
    fields(
        route.effect_run_id = %lease.effect_run_id,
        route.workshop_count = routes.len()
    )
)]
async fn apply_startup_route_rebuild(
    state: &DriverState,
    lease: &StartupRouteLease,
    routes: &[StartupRenderedRoute],
) -> Result<usize, DriverError> {
    let began = sqlx::query_scalar::<_, bool>(
        "select control.begin_startup_route_rebuild($1,$2,$3,$4,$5,$6)",
    )
    .bind(lease.effect_run_id)
    .bind(state.instance_id)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .fetch_one(&state.persistence.ledger)
    .await
    .map_err(DriverError::internal)?;
    if !began {
        return Err(DriverError::internal(
            "startup route rebuild could not begin",
        ));
    }

    let selected_routes = selected_route_root(&state.config.route_root)?;

    assert_startup_global_fence(state, lease).await?;
    install_fail_closed_routes(&selected_routes).map_err(DriverError::internal)?;
    assert_startup_global_fence(state, lease).await?;

    for route in routes {
        assert_startup_workshop_fence(state, lease, &route.projection).await?;
        let path = selected_routes.join(format!("{}.conf", route.projection.workshop));
        if let Some(contents) = &route.contents {
            let temporary =
                selected_routes.join(format!("{}.startup.tmp", route.projection.workshop));
            write_gateway_file(&temporary, contents).map_err(DriverError::internal)?;
            std::fs::rename(&temporary, &path).map_err(DriverError::internal)?;
        } else if path.exists() {
            std::fs::remove_file(&path).map_err(DriverError::internal)?;
        }
        assert_startup_workshop_fence(state, lease, &route.projection).await?;
        record_startup_route_candidate(state, lease, route).await?;
    }

    let projection_evidence = routes
        .iter()
        .map(|route| {
            json!({"workshop_id":route.projection.workshop,
                "generation":route.projection.generation,
                "projection_digest":route.projection.projection_digest,
                "disposition":route.projection.disposition,
                "rendered_digest":route.rendered_digest})
        })
        .collect::<Vec<_>>();
    let projection_set_digest = format!(
        "sha256:{:x}",
        Sha256::digest(
            serde_jcs::to_vec(&projection_evidence)
                .map_err(|_| DriverError::internal("route evidence is not canonical"))?
        )
    );
    let gateway_reload_digest = projection_set_digest.clone();
    assert_startup_global_fence(state, lease).await?;
    reload_gateway_runtime(state, &gateway_reload_digest).await?;
    assert_startup_global_fence(state, lease).await?;
    let response = json!({
        "effect_run_id":lease.effect_run_id,
        "global_fence_token":lease.global_fence_token,
        "workshop_count":routes.len(),
        "projection_set_digest":projection_set_digest,
        "gateway_reload_digest":gateway_reload_digest,
    });
    finish_startup_route_rebuild(state, lease, "succeeded", Some(&response)).await?;
    Ok(routes
        .iter()
        .filter(|route| route.contents.is_some())
        .count())
}

#[tracing::instrument(
    name = "deployment_driver.startup_routes.fail_closed",
    skip_all,
    fields(route.effect_run_id = %lease.effect_run_id)
)]
async fn fail_closed_startup_route_rebuild(
    state: &DriverState,
    lease: &StartupRouteLease,
) -> Result<(), DriverError> {
    let began = sqlx::query_scalar::<_, bool>(
        "select control.begin_startup_route_rebuild($1,$2,$3,$4,$5,$6)",
    )
    .bind(lease.effect_run_id)
    .bind(state.instance_id)
    .bind(lease.execution_token)
    .bind(lease.global_lease_token)
    .bind(lease.route_lease_token)
    .bind(lease.global_fence_token)
    .fetch_one(&state.persistence.ledger)
    .await
    .map_err(DriverError::internal)?;
    if !began {
        return Err(DriverError::internal(
            "fail-closed startup route rebuild could not begin",
        ));
    }
    let selected_routes = selected_route_root(&state.config.route_root)?;
    let effect_result = async {
        assert_startup_global_fence(state, lease).await?;
        install_fail_closed_routes(&selected_routes).map_err(DriverError::internal)?;
        assert_startup_global_fence(state, lease).await?;
        let fail_closed_digest = format!("sha256:{:x}", Sha256::digest([]));
        assert_startup_global_fence(state, lease).await?;
        reload_gateway_runtime(state, &fail_closed_digest).await?;
        assert_startup_global_fence(state, lease).await
    }
    .await;
    let finish_result = finish_startup_route_rebuild(state, lease, "unknown", None).await;
    effect_result.and(finish_result)
}

async fn execute_startup_route_rebuild(
    state: &DriverState,
    lease: &StartupRouteLease,
    active_container: Option<&str>,
    verified_tenants: &BTreeMap<Uuid, String>,
) -> Result<usize, DriverError> {
    initialize_startup_route_projections(state, lease).await?;
    let rows = read_startup_route_rebuild(state, lease).await?;
    let routes = render_startup_routes(state, active_container, verified_tenants, rows)?;
    apply_startup_route_rebuild(state, lease, &routes).await
}

async fn admit_staged_startup_publication(
    state: &DriverState,
) -> Result<startup_publication::StartupPublicationAdmission, DriverError> {
    let request = json!({"boot_id":state.instance_id,"kind":"staged-startup-publication-v1"});
    let request_digest = format!(
        "{:x}",
        Sha256::digest(
            serde_jcs::to_vec(&request).map_err(|_| DriverError::internal(
                "startup publication request is not canonical"
            ))?
        )
    );
    let idempotency_key = format!("startup/v1/{}", state.instance_id);
    startup_publication::admit(
        state,
        startup_publication::StartupPublicationAdmissionRequest {
            boot_id: state.instance_id,
            idempotency_key: &idempotency_key,
            request_digest: &request_digest,
            ttl_seconds: ROUTE_APPLICATION_LEASE_SECONDS,
        },
    )
    .await
}

fn worker_identity_value(
    identity: &crate::route_generation_fs::RunningRouteWorkerIdentity,
) -> Result<Value, DriverError> {
    use crate::route_generation_fs::RunningRouteWorkerIdentity as Identity;
    match identity {
        Identity::Startup(value) => serde_json::to_value(value),
        Identity::RouteSet(value) => serde_json::to_value(value),
        Identity::ReleaseOverlay(value) => serde_json::to_value(value),
    }
    .map_err(DriverError::internal)
}
fn prior_gateway_observation(
    prior: &startup_generation_fs::PriorSelector,
    identity: Option<&crate::route_generation_fs::RunningRouteWorkerIdentity>,
) -> Result<startup_publication::GatewayPublicationObservation, DriverError> {
    let loaded_identity = identity.map(worker_identity_value).transpose()?;
    let effect_run_id = loaded_identity
        .as_ref()
        .and_then(|v| {
            v.get("startup_effect_run_id")
                .or_else(|| v.get("effect_run_id"))
        })
        .and_then(Value::as_str)
        .and_then(|v| Uuid::parse_str(v).ok());
    let projection_set_digest = loaded_identity
        .as_ref()
        .and_then(|v| v.get("route_set_digest").or_else(|| v.get("sealed_digest")))
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(startup_publication::GatewayPublicationObservation {
        selector: prior.target().to_owned(),
        directory_device: prior.directory_device(),
        directory_inode: prior.directory_inode(),
        effect_run_id,
        projection_set_digest,
        loaded_identity,
    })
}

fn recorded_prior_selector(
    prior: &startup_publication::GatewayPublicationObservation,
) -> Result<startup_generation_fs::PriorSelector, DriverError> {
    startup_generation_fs::PriorSelector::from_recorded(
        prior.selector.clone(),
        prior.directory_device,
        prior.directory_inode,
    )
    .map_err(DriverError::internal)
}

fn recorded_gateway_identity(
    prior: &startup_publication::GatewayPublicationObservation,
) -> Result<Option<crate::route_generation_fs::RunningRouteWorkerIdentity>, DriverError> {
    use crate::route_generation_fs::RunningRouteWorkerIdentity as Identity;
    if let Some(value) = prior.loaded_identity.as_ref().filter(|v| !v.is_null()) {
        if let Ok(identity) = serde_json::from_value(value.clone()) {
            return Ok(Some(Identity::RouteSet(identity)));
        }
        if let Ok(identity) = serde_json::from_value(value.clone()) {
            return Ok(Some(Identity::Startup(identity)));
        }
        if let Ok(identity) = serde_json::from_value(value.clone()) {
            return Ok(Some(Identity::ReleaseOverlay(identity)));
        }
        return Err(DriverError::internal("recorded prior identity is invalid"));
    }
    match (&prior.effect_run_id, &prior.projection_set_digest) {
        (None, None) => Ok(None),
        (Some(effect_run_id), Some(sealed_digest)) => {
            Ok(Some(Identity::Startup(GatewayGenerationIdentity {
                effect_run_id: *effect_run_id,
                sealed_digest: sealed_digest.clone(),
            })))
        }
        _ => Err(DriverError::internal(
            "recorded prior gateway identity is incomplete",
        )),
    }
}

fn selector_is_recorded_prior(
    selected: &startup_generation_fs::PriorSelector,
    prior: &startup_publication::GatewayPublicationObservation,
) -> bool {
    selected.target() == prior.selector
        && selected.directory_device() == prior.directory_device
        && selected.directory_inode() == prior.directory_inode
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InterruptedPublicationEvidenceStep {
    Selected,
    Candidate,
    Published,
    GatewayReloaded,
    WorkerObserved,
    Confirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InterruptedPublicationEvidence {
    next: InterruptedPublicationEvidenceStep,
}

impl InterruptedPublicationEvidence {
    const fn new() -> Self {
        Self {
            next: InterruptedPublicationEvidenceStep::Selected,
        }
    }

    fn advance(&mut self, step: InterruptedPublicationEvidenceStep) -> Result<(), DriverError> {
        if self.next != step {
            return Err(DriverError::internal(
                "interrupted publication evidence order is invalid",
            ));
        }
        self.next = match step {
            InterruptedPublicationEvidenceStep::Selected => {
                InterruptedPublicationEvidenceStep::Candidate
            }
            InterruptedPublicationEvidenceStep::Candidate => {
                InterruptedPublicationEvidenceStep::Published
            }
            InterruptedPublicationEvidenceStep::Published => {
                InterruptedPublicationEvidenceStep::GatewayReloaded
            }
            InterruptedPublicationEvidenceStep::GatewayReloaded => {
                InterruptedPublicationEvidenceStep::WorkerObserved
            }
            InterruptedPublicationEvidenceStep::WorkerObserved => {
                InterruptedPublicationEvidenceStep::Confirmed
            }
            InterruptedPublicationEvidenceStep::Confirmed => {
                InterruptedPublicationEvidenceStep::Confirmed
            }
        };
        Ok(())
    }
}

fn dispose_unpublished_startup_candidate(
    route_root: &Path,
    publication_id: Uuid,
    effect_run_id: Uuid,
) -> Result<(), DriverError> {
    match crate::route_set_generation_fs::dispose_startup_recovery_candidate(
        route_root,
        publication_id,
        effect_run_id,
    ) {
        Ok(_) => Ok(()),
        // Pre-cutover startup used the same directory name without a canonical
        // intent. Only its absence permits the strict legacy cleanup fallback.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match startup_generation_fs::dispose_exact_unpublished_candidate(
                route_root,
                publication_id,
            ) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(DriverError::internal(error)),
            }
        }
        Err(error) => Err(DriverError::internal(error)),
    }
}

async fn reconcile_interrupted_publication_claim(
    state: &DriverState,
    route_root: &Path,
    claim: &startup_publication::InterruptedStartupPublication,
) -> Result<startup_publication::InterruptedPublicationResolution, DriverError> {
    use startup_publication::{
        InterruptedPublicationPhase as Phase, InterruptedPublicationResolution as Resolution,
    };

    if claim.interrupted_phase == Phase::Staging && claim.prior.is_none() && claim.seal.is_none() {
        return Ok(Resolution::Unstarted);
    }

    let prior_observation = claim
        .prior
        .as_ref()
        .ok_or_else(|| DriverError::internal("interrupted startup publication prior is missing"))?;
    let prior = recorded_prior_selector(prior_observation)?;
    let expected_prior_identity = recorded_gateway_identity(prior_observation)?;
    let filesystem_prior_identity =
        startup_generation_fs::observe_prior_route_worker_identity(route_root, &prior)
            .map_err(DriverError::internal)?;
    if filesystem_prior_identity != expected_prior_identity {
        return Ok(Resolution::Inconclusive);
    }

    let selected = startup_generation_fs::observe_current_selector(route_root)
        .map_err(DriverError::internal)?;
    if matches!(claim.interrupted_phase, Phase::Staging | Phase::Sealed) {
        if !selector_is_recorded_prior(&selected, prior_observation) {
            return Ok(Resolution::Inconclusive);
        }
        match claim.interrupted_phase {
            Phase::Staging => {
                dispose_unpublished_startup_candidate(
                    route_root,
                    claim.publication_id,
                    claim.effect_run_id,
                )?;
            }
            Phase::Sealed => {
                let seal = claim.seal.as_ref().ok_or_else(|| {
                    DriverError::internal("interrupted startup publication seal is missing")
                })?;
                crate::route_set_generation_fs::RouteSetGenerationDirectory::<
                    crate::route_set_generation_fs::Sealed,
                >::open_existing_sealed(
                    route_root,
                    crate::route_set_generation_fs::RouteSetGenerationIntent::new_startup(
                        claim.publication_id,
                        claim.effect_run_id,
                        claim.original_global_fence_token,
                    )
                    .map_err(DriverError::internal)?,
                    &seal.projection_set_digest,
                    seal.candidate_count,
                    seal.present_count,
                )
                .map_err(DriverError::internal)?
                .into_unpublished()
                .map_err(|_| DriverError::internal("sealed startup candidate requires recovery"))?
                .dispose()
                .map_err(DriverError::internal)?;
            }
            _ => unreachable!("prepublication phases were matched above"),
        }
        return Ok(Resolution::Prior {
            observation: prior_observation.clone(),
        });
    }

    let seal = claim
        .seal
        .as_ref()
        .ok_or_else(|| DriverError::internal("interrupted startup publication seal is missing"))?;
    if selected.target() == claim.staging_selector {
        let mut evidence = InterruptedPublicationEvidence::new();
        evidence.advance(InterruptedPublicationEvidenceStep::Selected)?;
        let generation = crate::route_set_generation_fs::RouteSetGenerationDirectory::<
            crate::route_set_generation_fs::PublicationStarted,
        >::open_existing_published(
            route_root,
            crate::route_set_generation_fs::RouteSetGenerationIntent::new_startup(
                claim.publication_id,
                claim.effect_run_id,
                claim.original_global_fence_token,
            )
            .map_err(DriverError::internal)?,
            &seal.projection_set_digest,
            seal.candidate_count,
            seal.present_count,
        )
        .map_err(DriverError::internal)?;
        generation
            .observe_selected()
            .map_err(DriverError::internal)?;
        evidence.advance(InterruptedPublicationEvidenceStep::Candidate)?;
        reload_gateway_runtime(state, &seal.projection_set_digest).await?;
        evidence.advance(InterruptedPublicationEvidenceStep::Published)?;
        let expected = crate::route_generation_fs::RouteSetGenerationIdentity::new_startup(
            claim.publication_id,
            claim.effect_run_id,
            claim.original_global_fence_token,
            seal.projection_set_digest.clone(),
        )
        .map_err(DriverError::internal)?;
        gateway::observe_running_route_set_generation(state, &expected).await?;
        evidence.advance(InterruptedPublicationEvidenceStep::GatewayReloaded)?;
        let confirmed = startup_generation_fs::observe_current_selector(route_root)
            .map_err(DriverError::internal)?;
        evidence.advance(InterruptedPublicationEvidenceStep::WorkerObserved)?;
        if confirmed != selected {
            return Ok(Resolution::Inconclusive);
        }
        evidence.advance(InterruptedPublicationEvidenceStep::Confirmed)?;
        generation
            .observe_selected()
            .map_err(DriverError::internal)?;
        return Ok(Resolution::Candidate {
            observation: startup_publication::GatewayPublicationObservation {
                selector: confirmed.target().to_owned(),
                directory_device: confirmed.directory_device(),
                directory_inode: confirmed.directory_inode(),
                effect_run_id: Some(claim.effect_run_id),
                projection_set_digest: Some(seal.projection_set_digest.clone()),
                loaded_identity: Some(
                    serde_json::to_value(&expected).map_err(DriverError::internal)?,
                ),
            },
            gateway_reload_digest: seal.projection_set_digest.clone(),
        });
    }

    if !selector_is_recorded_prior(&selected, prior_observation)
        || claim.interrupted_phase == Phase::Observed
    {
        return Ok(Resolution::Inconclusive);
    }
    let runtime_matches_prior = match expected_prior_identity.as_ref() {
        Some(expected) => gateway::observe_running_route_worker_identity(state)
            .await
            .is_ok_and(|observed| observed == *expected),
        // `boot-live` is the sole legacy generation without an embedded
        // identity endpoint. Its exact selector, directory identity, canonical
        // filesystem absence, and nullable database identity are the complete
        // legacy proof. A transport or parse failure is never reclassified as
        // evidence.
        None => true,
    };
    let confirmed = startup_generation_fs::observe_current_selector(route_root)
        .map_err(DriverError::internal)?;
    if !runtime_matches_prior || confirmed != selected {
        return Ok(Resolution::Inconclusive);
    }

    // A database publication-start transition can commit before the local
    // marker is installed. Exact sealed-without-marker bytes are still safely
    // disposable when both selector and worker prove the prior generation.
    match crate::route_set_generation_fs::RouteSetGenerationDirectory::<
        crate::route_set_generation_fs::Sealed,
    >::open_existing_sealed(
        route_root,
        crate::route_set_generation_fs::RouteSetGenerationIntent::new_startup(
            claim.publication_id,
            claim.effect_run_id,
            claim.original_global_fence_token,
        )
        .map_err(DriverError::internal)?,
        &seal.projection_set_digest,
        seal.candidate_count,
        seal.present_count,
    ) {
        Ok(candidate) => candidate
            .into_recovery_required()
            .dispose_after_reconciliation()
            .map_err(DriverError::internal)?,
        Err(_) => {
            crate::route_set_generation_fs::RouteSetGenerationDirectory::<
                crate::route_set_generation_fs::PublicationStarted,
            >::open_existing_published(
                route_root,
                crate::route_set_generation_fs::RouteSetGenerationIntent::new_startup(
                    claim.publication_id,
                    claim.effect_run_id,
                    claim.original_global_fence_token,
                )
                .map_err(DriverError::internal)?,
                &seal.projection_set_digest,
                seal.candidate_count,
                seal.present_count,
            )
            .map_err(DriverError::internal)?;
        }
    }
    Ok(Resolution::Prior {
        observation: prior_observation.clone(),
    })
}

async fn reconcile_interrupted_startup_publications(
    state: &DriverState,
    route_root: &Path,
) -> Result<bool, DriverError> {
    // A publication whose authority was lost before it could quarantine itself
    // is invisible to interrupted discovery, so reclaim those first.
    startup_publication::quarantine_abandoned(state).await?;
    let mut budget = InterruptedReconciliationBudget::new();
    loop {
        budget.permit_attempt()?;
        let claim =
            startup_publication::claim_interrupted(state, ROUTE_APPLICATION_LEASE_SECONDS).await?;
        let startup_publication::InterruptedPublicationClaim::Acquired(claim) = claim else {
            return match claim {
                startup_publication::InterruptedPublicationClaim::None => Ok(true),
                startup_publication::InterruptedPublicationClaim::Invalid => Err(
                    DriverError::internal("interrupted startup publication claim is invalid"),
                ),
                startup_publication::InterruptedPublicationClaim::Acquired(_) => unreachable!(),
            };
        };
        let resolution =
            match reconcile_interrupted_publication_claim(state, route_root, &claim).await {
                Ok(resolution) => resolution,
                Err(error) => {
                    tracing::warn!(
                        error_class = error.safe_class(),
                        "interrupted startup publication evidence was inconclusive"
                    );
                    startup_publication::InterruptedPublicationResolution::Inconclusive
                }
            };
        let inconclusive = matches!(
            resolution,
            startup_publication::InterruptedPublicationResolution::Inconclusive
        );
        startup_publication::finish_interrupted(state, &claim, &resolution).await?;
        if inconclusive {
            return Ok(false);
        }
    }
}

struct InterruptedReconciliationBudget {
    remaining: usize,
}

impl InterruptedReconciliationBudget {
    const fn new() -> Self {
        Self {
            remaining: STARTUP_INTERRUPTED_RECONCILIATION_LIMIT,
        }
    }

    fn permit_attempt(&mut self) -> Result<(), DriverError> {
        self.remaining = self.remaining.checked_sub(1).ok_or_else(|| {
            DriverError::internal(
                "interrupted startup publication reconciliation bound was exhausted",
            )
        })?;
        Ok(())
    }
}

async fn reconcile_then_admit<R, RF, A, AF, T>(
    reconcile_interrupted: R,
    admit: A,
) -> Result<Option<T>, DriverError>
where
    R: FnOnce() -> RF,
    RF: std::future::Future<Output = Result<bool, DriverError>>,
    A: FnOnce() -> AF,
    AF: std::future::Future<Output = Result<T, DriverError>>,
{
    if !reconcile_interrupted().await? {
        return Ok(None);
    }
    admit().await.map(Some)
}

pub(super) async fn observe_runtime_inventory_bounded(
    state: &DriverState,
    maximum_items: usize,
) -> Result<usize, DriverError> {
    if maximum_items == 0 {
        return Err(DriverError::internal(
            "runtime inventory observation bound is invalid",
        ));
    }
    let mut observed_count = 0_usize;
    match &state.backend {
        RuntimeBackend::Docker => {
            let mut before = None;
            loop {
                let page = docker_workspace_container_page(
                    state,
                    before.as_deref(),
                    WORKSPACE_RUNTIME_PAGE_LIMIT,
                )
                .await?;
                observed_count = observed_count
                    .checked_add(page.names.len())
                    .ok_or_else(|| DriverError::internal("runtime inventory count overflowed"))?;
                if observed_count > maximum_items {
                    return Err(DriverError::internal(
                        "runtime inventory exceeded its startup observation bound",
                    ));
                }
                let full = page.names.len() == WORKSPACE_RUNTIME_PAGE_LIMIT;
                if full && page.next_cursor.as_deref() == before.as_deref() {
                    return Err(DriverError::internal(
                        "workspace runtime cursor did not advance",
                    ));
                }
                before = page.next_cursor;
                if !full {
                    break;
                }
            }
        }
        RuntimeBackend::Quadlet(backend) => {
            let mut after = None;
            loop {
                let page = backend
                    .workspace_resource_page(after.as_deref(), WORKSPACE_RUNTIME_PAGE_LIMIT)?;
                observed_count = observed_count
                    .checked_add(page.len())
                    .ok_or_else(|| DriverError::internal("runtime inventory count overflowed"))?;
                if observed_count > maximum_items {
                    return Err(DriverError::internal(
                        "runtime inventory exceeded its startup observation bound",
                    ));
                }
                let full = page.len() == WORKSPACE_RUNTIME_PAGE_LIMIT;
                let next = page.last().cloned();
                if full && next.as_ref() == after.as_ref() {
                    return Err(DriverError::internal(
                        "workspace runtime cursor did not advance",
                    ));
                }
                after = next;
                if !full {
                    break;
                }
            }
        }
    }
    tracing::info!(
        runtime.observed_count = observed_count,
        runtime.page_limit = WORKSPACE_RUNTIME_PAGE_LIMIT,
        runtime.maximum_items = maximum_items,
        "observed bounded startup runtime inventory"
    );
    Ok(observed_count)
}

pub(super) async fn reconcile_frozen_active_odoo(
    state: &DriverState,
    identity: &startup_publication::ActiveRuntimeIdentity,
) -> Result<String, DriverError> {
    let container = state
        .config
        .docker_resource(format!("odoo-{}", identity.slot));
    match &state.backend {
        RuntimeBackend::Quadlet(_) => {
            reconcile_active_odoo(
                state,
                &container,
                &identity.deployment_ref,
                &identity.config_digest,
            )
            .await?;
        }
        RuntimeBackend::Docker => {
            if !docker_container_exists(state, &container).await? {
                return Err(DriverError::internal(
                    "frozen active Odoo runtime is missing",
                ));
            }
            let inspect = docker_inspect_container(state, &container).await?;
            for (pointer, expected) in [
                ("/Config/Labels/mb.kind", "odoo-release-runtime"),
                (
                    "/Config/Labels/mb.workspace",
                    state.config.workspace_namespace.as_str(),
                ),
                (
                    "/Config/Labels/mb.image-digest",
                    identity.deployment_ref.as_str(),
                ),
                (
                    "/Config/Labels/mb.config-digest",
                    identity.config_digest.as_str(),
                ),
                ("/Config/Image", identity.deployment_ref.as_str()),
            ] {
                if inspect.pointer(pointer).and_then(Value::as_str) != Some(expected) {
                    return Err(DriverError::internal(
                        "frozen active Odoo runtime identity mismatch",
                    ));
                }
            }
            docker_ensure_restart_policy(state, &container, DockerRestartPolicy::UnlessStopped)
                .await?;
            if inspect.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
                docker_start_container(state, &container).await?;
            }
        }
    }
    Ok(container)
}

pub(super) fn render_staged_startup_route(
    state: &DriverState,
    route: &startup_publication::StagedStartupRoute,
    active_container: &str,
) -> Result<Option<String>, DriverError> {
    match (route.disposition, route.action) {
        (
            startup_publication::RouteDisposition::Absent,
            startup_publication::RouteAction::RemoveAbsent,
        ) => route_projection::RouteProjection::parse(
            &route.projection,
            &route.projection_digest,
            route_projection::RouteDisposition::Absent,
        )?
        .render(None)
        .map(route_projection::RenderedRoute::into_contents)
        .map_err(Into::into),
        (
            startup_publication::RouteDisposition::Present,
            startup_publication::RouteAction::Render,
        ) => {
            let projection = route_projection::RouteProjection::parse(
                &route.projection,
                &route.projection_digest,
                route_projection::RouteDisposition::Present,
            )?;
            let paperless_container =
                match route.paperless_mode {
                    startup_publication::PaperlessRouteMode::Absent => None,
                    startup_publication::PaperlessRouteMode::ReadOnly
                    | startup_publication::PaperlessRouteMode::ReadWrite => {
                        route.paperless_hostname.as_deref().ok_or_else(|| {
                            DriverError::internal("frozen Paperless hostname is missing")
                        })?;
                        Some(state.config.docker_resource(format!(
                            "paperless-{}",
                            tenant_key(route.workshop_id)
                        )))
                    }
                };
            projection
                .render(Some(route_projection::RouteRuntime {
                    odoo_upstream: active_container,
                    paperless_upstream: paperless_container.as_deref(),
                }))
                .map(route_projection::RenderedRoute::into_contents)
                .map_err(Into::into)
        }
        _ => Err(DriverError::internal(
            "frozen startup route disposition is invalid",
        )),
    }
}

pub(super) async fn reconcile_frozen_paperless(
    state: &DriverState,
    route: &startup_publication::StagedStartupRoute,
) -> Result<(), DriverError> {
    if route.paperless_mode == startup_publication::PaperlessRouteMode::Absent {
        return Ok(());
    }
    route
        .paperless_service_id
        .ok_or_else(|| DriverError::internal("frozen Paperless service identity is missing"))?;
    let spec = route.paperless_runtime_spec.as_ref().ok_or_else(|| {
        DriverError::internal("frozen Paperless runtime specification is missing")
    })?;
    let config_digest = spec
        .get("config_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| DriverError::internal("frozen Paperless runtime digest is missing"))?;
    let image = spec
        .get("image")
        .and_then(Value::as_str)
        .ok_or_else(|| DriverError::internal("frozen Paperless runtime image is missing"))?;
    let container = state
        .config
        .docker_resource(format!("paperless-{}", tenant_key(route.workshop_id)));
    if spec.get("container_name").and_then(Value::as_str) != Some(container.as_str()) {
        return Err(DriverError::internal(
            "frozen Paperless runtime name is not deterministic",
        ));
    }
    match &state.backend {
        RuntimeBackend::Quadlet(backend) => {
            let unit = format!("mb-paperless-{}", route.workshop_id.simple());
            if !backend.workspace_resource_exists(&unit)? {
                reconstruct_paperless(state, route.workshop_id, &container, spec).await?;
            } else {
                backend
                    .reconcile_persistent_unit(
                        "paperless",
                        &unit,
                        Some(image),
                        config_digest,
                        RuntimeState::Running,
                    )
                    .await?;
            }
        }
        RuntimeBackend::Docker => {
            if !docker_container_exists(state, &container).await? {
                return Err(DriverError::internal("frozen Paperless runtime is missing"));
            }
            let inspect = docker_inspect_container(state, &container).await?;
            for (pointer, expected) in [
                ("/Config/Labels/mb.kind", "paperless"),
                (
                    "/Config/Labels/mb.workspace",
                    state.config.workspace_namespace.as_str(),
                ),
                ("/Config/Labels/mb.config-digest", config_digest),
                ("/Config/Image", image),
            ] {
                if inspect.pointer(pointer).and_then(Value::as_str) != Some(expected) {
                    return Err(DriverError::internal(
                        "frozen Paperless runtime identity mismatch",
                    ));
                }
            }
            if inspect
                .pointer("/Config/Labels/mb.workshop")
                .and_then(Value::as_str)
                != Some(route.workshop_id.to_string().as_str())
            {
                return Err(DriverError::internal(
                    "frozen Paperless workshop identity mismatch",
                ));
            }
            docker_ensure_restart_policy(state, &container, DockerRestartPolicy::UnlessStopped)
                .await?;
            if inspect.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
                docker_start_container(state, &container).await?;
            }
            wait_for_healthy_container(state, &container, "Paperless").await?;
        }
    }
    Ok(())
}

async fn staged_startup_heartbeat(
    state: &DriverState,
    lease: &startup_publication::StartupPublicationLease,
) -> DriverError {
    let first_renewal = tokio::time::Instant::now() + STARTUP_ROUTE_HEARTBEAT_INTERVAL;
    let mut interval = tokio::time::interval_at(first_renewal, STARTUP_ROUTE_HEARTBEAT_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        match tokio::time::timeout(
            STARTUP_ROUTE_HEARTBEAT_TIMEOUT,
            startup_publication::renew(state, lease, ROUTE_APPLICATION_LEASE_SECONDS),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return error,
            Err(_) => return DriverError::internal("startup publication heartbeat timed out"),
        }
    }
}

type PostSealStartupFailure = crate::route_set_orchestration::SealedRouteSetFailure<
    startup_generation_fs::PriorSelector,
    crate::route_set_generation_fs::RouteSetGenerationDirectory<
        crate::route_set_generation_fs::Sealed,
    >,
    Box<crate::route_set_generation_fs::RouteSetRecoveryRequired>,
    DriverError,
>;

enum StagedStartupExecutionError {
    Driver(DriverError),
    RecoveryRequired(Box<PostSealStartupFailure>),
}

fn startup_route_page_is_full(
    requested_after: Option<Uuid>,
    route_count: usize,
    next_cursor: Option<Uuid>,
) -> Result<bool, DriverError> {
    let maximum = startup_publication::STARTUP_PUBLICATION_MAX_BATCH;
    if route_count > maximum {
        return Err(DriverError::internal(
            "startup publication route batch exceeded the protocol bound",
        ));
    }
    let full = route_count == maximum;
    if full && next_cursor == requested_after {
        return Err(DriverError::internal(
            "startup publication route cursor did not advance",
        ));
    }
    Ok(full)
}

impl StagedStartupExecutionError {
    fn safe_class(&self) -> &'static str {
        match self {
            Self::Driver(error) => error.safe_class(),
            Self::RecoveryRequired(failure) => failure.source().safe_class(),
        }
    }
}

impl From<DriverError> for StagedStartupExecutionError {
    fn from(error: DriverError) -> Self {
        Self::Driver(error)
    }
}

fn startup_active_runtime(
    runtime: Option<&startup_publication::ActiveRuntimeIdentity>,
    reserved_count: usize,
) -> Result<Option<&startup_publication::ActiveRuntimeIdentity>, DriverError> {
    if runtime.is_none() && reserved_count != 0 {
        return Err(DriverError::internal(
            "frozen active Odoo runtime identity is unavailable",
        ));
    }
    Ok(runtime)
}

#[tracing::instrument(
    name = "deployment_driver.startup_publication.execute",
    skip_all,
    fields(publication.effect_run_id = %lease.effect_run_id)
)]
async fn execute_staged_startup_publication(
    state: &DriverState,
    lease: &startup_publication::StartupPublicationLease,
) -> Result<usize, StagedStartupExecutionError> {
    let prior = startup_generation_fs::observe_current_selector(&state.config.route_root)
        .map_err(DriverError::internal)?;
    let prior_identity = startup_generation_fs::observe_prior_route_worker_identity(
        &state.config.route_root,
        &prior,
    )
    .map_err(DriverError::internal)?;
    if let Some(identity) = prior_identity.as_ref()
        && gateway::observe_running_route_worker_identity(state).await? != *identity
    {
        return Err(DriverError::internal("running gateway prior identity differs").into());
    }
    let confirmed_prior = startup_generation_fs::observe_current_selector(&state.config.route_root)
        .map_err(DriverError::internal)?;
    if confirmed_prior != prior {
        return Err(DriverError::internal(
            "startup selector changed during prior gateway observation",
        )
        .into());
    }
    let prior_observation = prior_gateway_observation(&prior, prior_identity.as_ref())?;
    startup_publication::record_prior(state, lease, &prior_observation).await?;
    startup_publication::begin(state, lease).await?;

    let mut staging_generation = None;
    let mut sealed_generation = None;
    let mut published_generation = None;
    let mut cleanup_candidate = None;
    let mut recovery_required = false;
    let mut post_seal_failure = None;
    let effect = async {
        if lease.fleet_release_unresolved {
            return Err(DriverError::internal(
                "frozen startup publication release authority is unresolved",
            ));
        }
        // A fresh fleet has no application release yet. Its empty route set
        // must become authoritative before the first release can be prepared.
        let active_runtime =
            startup_active_runtime(lease.active_runtime.as_ref(), lease.reserved_count)?;
        let inventory_bound = lease
            .reserved_count
            .checked_add(1_024)
            .ok_or_else(|| DriverError::internal("runtime inventory bound overflowed"))?;
        observe_runtime_inventory_bounded(state, inventory_bound).await?;
        let active_container = match active_runtime {
            Some(runtime) => Some(reconcile_frozen_active_odoo(state, runtime).await?),
            None => None,
        };

        staging_generation = Some(
            crate::route_set_generation_fs::RouteSetGenerationDirectory::create_or_open(
                &state.config.route_root,
                crate::route_set_generation_fs::RouteSetGenerationIntent::new_startup(lease.publication_id,lease.effect_run_id,lease.global_fence_token).map_err(DriverError::internal)?,
            )
            .map_err(DriverError::internal)?,
        );
        let (sealed, opened) = {
            let mut sealer = staging_generation
                .as_mut()
                .ok_or_else(|| DriverError::internal("startup generation state is unavailable"))?
                .begin_seal()
                .map_err(DriverError::internal)?;
            let mut after = None;
            let mut candidate_count = 0_usize;
            let mut opened = 0_usize;
            loop {
                let batch = startup_publication::read_batch(
                    state,
                    lease,
                    after,
                    startup_publication::STARTUP_PUBLICATION_MAX_BATCH,
                )
                .await?;
                let full =
                    startup_route_page_is_full(after, batch.routes.len(), batch.next_cursor)?;
                for route in &batch.routes {
                    if route.unresolved_operation {
                        return Err(DriverError::internal(
                            "frozen startup route has unresolved tenant authority",
                        ));
                    }
                    let (runtime, contents) = match route.disposition {
                        startup_publication::RouteDisposition::Absent => (
                            startup_publication::StartupRuntimeObservation::absent(
                                lease,
                                route,
                                time::OffsetDateTime::now_utc().unix_timestamp().to_string(),
                            )?,
                            None,
                        ),
                        startup_publication::RouteDisposition::Present => {
                            let active_container =
                                active_container.as_deref().ok_or_else(|| {
                                    DriverError::internal(
                                        "present startup route has no active runtime",
                                    )
                                })?;
                            let database_ref = route.database_ref.clone().ok_or_else(|| {
                                DriverError::internal(
                                    "frozen startup database reference is missing",
                                )
                            })?;
                            let tenant = TenantRoute {
                                workshop: route.workshop_id,
                                database_ref,
                                paperless_base_url: route.paperless_service_base_url.clone(),
                                unresolved_operation: false,
                            };
                            verify_odoo_tenant(state, active_container, &tenant).await?;
                            reconcile_frozen_paperless(state, route).await?;
                            (
                                startup_publication::StartupRuntimeObservation::ready(
                                    lease,
                                    route,
                                    time::OffsetDateTime::now_utc().unix_timestamp().to_string(),
                                )?,
                                render_staged_startup_route(state, route, active_container)?,
                            )
                        }
                    };
                    let seal_evidence = if let Some(contents) = contents.as_deref() {
                        opened = opened.checked_add(1).ok_or_else(|| {
                            DriverError::internal("startup opened route count overflowed")
                        })?;
                        sealer
                            .stage_startup_present(
                                route.workshop_id,
                                route.generation,
                                &route.projection_digest,
                                route.baseline_applied_rendered_digest.as_deref(),
                                contents.as_bytes(),
                            )
                            .map_err(DriverError::internal)?
                    } else {
                        sealer
                            .stage_startup_absent(
                                route.workshop_id,
                                route.generation,
                                &route.projection_digest,
                                route.baseline_applied_rendered_digest.as_deref(),
                            )
                            .map_err(DriverError::internal)?
                    };
                    startup_publication::record_candidate(
                        state,
                        lease,
                        after,
                        route,
                        &runtime,
                        &seal_evidence.rendered_digest,
                    )
                    .await?;
                    after = Some(route.workshop_id);
                    candidate_count = candidate_count.checked_add(1).ok_or_else(|| {
                        DriverError::internal("startup publication candidate count overflowed")
                    })?;
                }
                if !full {
                    break;
                }
            }
            if candidate_count != lease.reserved_count {
                return Err(DriverError::internal(
                    "startup publication reserved count changed while staging",
                ));
            }
            let plan = sealer.finish().map_err(DriverError::internal)?;
            (plan, opened)
        };

        let sealed_handle = match staging_generation
            .take()
            .ok_or_else(|| DriverError::internal("startup generation state is unavailable"))?
            .seal(sealed)
        {
            Ok(sealed) => sealed,
            Err(failure) => {
                match failure.outcome {
                    crate::route_set_generation_fs::RouteSetSealFailureOutcome::Unpublished(candidate) => {
                        cleanup_candidate = Some(candidate);
                    }
                    crate::route_set_generation_fs::RouteSetSealFailureOutcome::RecoveryRequired(_) => {
                        recovery_required = true;
                    }
                }
                return Err(DriverError::internal(failure.error));
            }
        };
        let sealed = sealed_handle.evidence().clone();
        sealed_generation = Some(sealed_handle);

        let seal = startup_publication::StartupPublicationSeal {
            candidate_count: sealed.route_count,
            present_count: sealed.present_route_count,
            projection_set_digest: sealed.identity.route_set_digest.clone(),
        };
        if seal.candidate_count != lease.reserved_count {
            return Err(DriverError::internal(
                "filesystem and database startup publication counts differ",
            ));
        }
        // The package coordinator owns every post-seal linearization point.
        // It moves the handle before polling either commit-ambiguous database
        // write and retains forward-recovery ownership on every failure.
        recovery_required = true;
        let published = match crate::route_set_orchestration::publish_sealed_route_set(
            prior.clone(),
            sealed_generation.take().ok_or_else(|| {
                DriverError::internal("sealed startup generation state is unavailable")
            })?,
            || startup_publication::seal(state, lease, &seal),
            || startup_publication::start_publication(state, lease, &seal.projection_set_digest),
            |generation, authenticated_prior| {
                generation
                    .publish(authenticated_prior)
                    .map(|(published, _)| published)
                    .map_err(|failure| (failure.recovery, DriverError::internal(failure.error)))
            },
        )
        .await
        {
            Ok(published) => published,
            Err(failure) => {
                post_seal_failure = Some(failure);
                return Err(DriverError::internal(
                    "startup publication requires typed forward recovery",
                ));
            }
        };
        published_generation = Some(published.into_published());
        reload_gateway_runtime(state, &seal.projection_set_digest).await?;
        gateway::observe_running_route_set_generation(state, &sealed.identity).await?;
        published_generation
            .as_ref()
            .ok_or_else(|| {
                DriverError::internal("published startup generation state is unavailable")
            })?
            .observe_selected()
            .map_err(DriverError::internal)?;
        let selected = startup_generation_fs::observe_generation_selector(
            &state.config.route_root,
            &lease.staging_selector,
        )
        .map_err(DriverError::internal)?;
        let observation = startup_publication::GatewayPublicationObservation {
            selector: selected.target().to_owned(),
            directory_device: selected.directory_device(),
            directory_inode: selected.directory_inode(),
            effect_run_id: Some(lease.effect_run_id),
            projection_set_digest: Some(seal.projection_set_digest.clone()),
            loaded_identity: Some(serde_json::to_value(&sealed.identity).map_err(DriverError::internal)?),
        };
        startup_publication::observe(state, lease, &observation).await?;
        startup_publication::finish(state, lease, &seal, &seal.projection_set_digest).await?;
        Ok(opened)
    }
    .await;

    if effect.is_err() && !recovery_required {
        let observed_prior =
            startup_generation_fs::observe_current_selector(&state.config.route_root)
                .map_err(DriverError::internal)?;
        if observed_prior != prior {
            return Err(DriverError::internal(
                "startup selector changed before prepublication cleanup",
            )
            .into());
        }
        if let Some(candidate) = cleanup_candidate.take() {
            candidate.dispose().map_err(DriverError::internal)?;
        } else if let Some(candidate) = staging_generation.take() {
            candidate
                .into_unpublished()
                .map_err(|_| DriverError::internal("startup candidate requires recovery"))?
                .dispose()
                .map_err(DriverError::internal)?;
        } else if let Some(candidate) = sealed_generation.take() {
            candidate
                .into_unpublished()
                .map_err(|_| DriverError::internal("sealed startup candidate requires recovery"))?
                .dispose()
                .map_err(DriverError::internal)?;
        }
        startup_publication::abort(state, lease, &prior_observation).await?;
    }
    match post_seal_failure {
        Some(failure) => Err(StagedStartupExecutionError::RecoveryRequired(Box::new(
            failure,
        ))),
        None => effect.map_err(StagedStartupExecutionError::Driver),
    }
}

fn staged_unavailable_error_class(
    reason: startup_publication::StartupPublicationUnavailable,
) -> &'static str {
    match reason {
        startup_publication::StartupPublicationUnavailable::Busy => "route_authority_busy",
        startup_publication::StartupPublicationUnavailable::Quarantined => {
            "route_authority_quarantined"
        }
        startup_publication::StartupPublicationUnavailable::DigestConflict => {
            "route_authority_conflict"
        }
        startup_publication::StartupPublicationUnavailable::RuntimeIdentityMissing => {
            "runtime_identity_missing"
        }
        startup_publication::StartupPublicationUnavailable::RuntimeAmbiguous => {
            "runtime_identity_ambiguous"
        }
        startup_publication::StartupPublicationUnavailable::InitializationRequired => {
            "route_initialization_required"
        }
        startup_publication::StartupPublicationUnavailable::ProtocolInactive => {
            "route_protocol_inactive"
        }
        startup_publication::StartupPublicationUnavailable::Invalid => "route_authority_invalid",
    }
}

/// Whether this database has activated the route-set startup protocol.
///
/// The protocol state is a single global switch: until it reaches
/// `generation_v1`, the route-set functions answer `protocol_inactive`, and
/// every flat wrapper answers busy once it leaves `flat_v1`. Boot therefore
/// follows whichever protocol is actually active rather than assuming the
/// migration has completed.
async fn route_set_startup_activated(state: &DriverState) -> Result<bool, DriverError> {
    sqlx::query_scalar::<_, Option<bool>>(
        "select control.route_set_publication_protocol_ready('startup')",
    )
    .fetch_one(&state.persistence.ledger)
    .await
    .map_err(DriverError::internal)?
    .ok_or_else(|| DriverError::internal("route-set protocol readiness is unknown"))
}

pub(super) async fn reconcile(state: &DriverState) -> StartupReport {
    // Dispatch before taking the shared host guard: the flat path acquires the
    // same guard itself.
    match route_set_startup_activated(state).await {
        Ok(true) => {}
        Ok(false) => return reconcile_legacy(state).await,
        Err(error) => {
            let mut report = StartupReport::default();
            report.degraded("gateway", error.safe_class());
            return report;
        }
    }
    let mut report = StartupReport::default();
    let _shared_odoo_host_guard =
        match host_guard::SharedOdooHostGuard::acquire(&state.config.route_root).await {
            Ok(guard) => guard,
            Err(error) => {
                report.degraded("runtime-backend", DriverError::internal(error).safe_class());
                return report;
            }
        };
    // Resolve expired staged publications while holding the same host guard
    // as normal admission. An inconclusive claim retains quarantine and must
    // keep both backend and command readiness false for this boot.
    let admission = match reconcile_then_admit(
        || reconcile_interrupted_startup_publications(state, &state.config.route_root),
        || admit_staged_startup_publication(state),
    )
    .await
    {
        Ok(Some(admission)) => admission,
        Ok(None) => {
            report.degraded("gateway", "route_authority_quarantined");
            return report;
        }
        Err(error) => {
            report.degraded("gateway", error.safe_class());
            return report;
        }
    };
    // Admission freezes runtime and route authority before the first runtime
    // discovery call or host effect in this boot.
    match admission {
        startup_publication::StartupPublicationAdmission::Replay(response) => {
            let inventory_bound = response
                .get("workshop_count")
                .and_then(Value::as_u64)
                .and_then(|count| usize::try_from(count).ok())
                .and_then(|count| count.checked_add(1_024))
                .unwrap_or(1_024);
            match observe_runtime_inventory_bounded(state, inventory_bound).await {
                Ok(_) => report.backend_ready = true,
                Err(error) => report.degraded("runtime-backend", error.safe_class()),
            }
            report.routes_authoritative = true;
        }
        startup_publication::StartupPublicationAdmission::Unavailable(reason) => {
            report.degraded("gateway", staged_unavailable_error_class(reason));
        }
        startup_publication::StartupPublicationAdmission::Acquired(lease) => {
            let execution = execute_staged_startup_publication(state, &lease);
            match with_startup_route_heartbeat(execution, staged_startup_heartbeat(state, &lease))
                .await
            {
                Ok(opened) => {
                    report.backend_ready = true;
                    report.routes_opened = opened;
                    report.routes_authoritative = true;
                }
                Err(error) => report.degraded("gateway", error.safe_class()),
            }
        }
    }
    report
}

async fn reconcile_legacy(state: &DriverState) -> StartupReport {
    let mut report = StartupReport::default();
    // Startup observes and may reconcile the same shared Odoo runtime and
    // gateway selector as a fleet release. Keep the cross-process host guard
    // for the complete observation/effect/finalization interval; database
    // admission happens only after this non-transactional wait.
    let _shared_odoo_host_guard =
        match host_guard::SharedOdooHostGuard::acquire(&state.config.route_root).await {
            Ok(guard) => guard,
            Err(error) => {
                report.degraded("runtime-backend", DriverError::internal(error).safe_class());
                return report;
            }
        };
    let observed_result = match &state.backend {
        RuntimeBackend::Docker => docker_workspace_containers(state).await,
        RuntimeBackend::Quadlet(backend) => backend.workspace_resources(),
    };
    let observed = match observed_result {
        Ok(value) => {
            report.backend_ready = true;
            value
        }
        Err(error) => {
            report.degraded("runtime-backend", error.safe_class());
            return report;
        }
    };
    let mut expected = BTreeSet::new();

    let slots = match sqlx::query_as::<_, (String, String, String, String)>(
        "select slot,state,coalesce(evidence->>'runtime_deployment_ref',''),
                coalesce(evidence->>'runtime_config_digest','')
           from control.runtime_release_slots where runtime_key='shared-odoo' order by slot",
    )
    .fetch_all(&state.persistence.ledger)
    .await
    {
        Ok(value) => value,
        Err(_error) => {
            report.backend_ready = false;
            report.degraded("driver-ledger", "deployment_backend");
            return report;
        }
    };
    let release_unresolved = sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.release_fleet_runs
          where state in ('preflighting','preparing','paused','activating'))",
    )
    .fetch_one(&state.persistence.ledger)
    .await
    .unwrap_or(true);
    let slot_plan = slot_startup_plan(slots.iter().map(|(_, state, _, _)| state.as_str()));
    let active_count = slot_plan.active_count;
    let candidate_present = slot_plan.candidate_present;
    if active_count > 1 {
        report
            .degraded_resources
            .push("ambiguous-active-odoo-slots".into());
    }

    let mut active_container = None;
    for (slot, slot_state, image_digest, config_digest) in &slots {
        let container = state.config.docker_resource(format!("odoo-{slot}"));
        expected.insert(match state.backend {
            RuntimeBackend::Docker => container.clone(),
            RuntimeBackend::Quadlet(_) => format!("mb-odoo-{slot}"),
        });
        match slot_state.as_str() {
            "active" => {
                if active_count != 1 {
                    continue;
                }
                match reconcile_active_odoo(state, &container, image_digest, config_digest).await {
                    Ok(()) => active_container = Some(container),
                    Err(error) => report.degraded(format!("odoo-slot:{slot}"), error.safe_class()),
                }
            }
            "inactive" | "retained" | "failed" => {
                if let Err(error) = stop_non_active_runtime(state, &container).await {
                    report.degraded(format!("odoo-slot:{slot}"), error.safe_class());
                }
            }
            // Candidate state is owned by the interrupted release operation. Do not
            // start, stop, delete, or otherwise reinterpret it during boot.
            "starting" | "verifying" | "prepared" => {}
            _ => report.degraded(format!("odoo-slot:{slot}"), "runtime_state_contract"),
        }
    }

    let tenants = match load_tenant_routes(state).await {
        Ok(value) => value,
        Err(error) => {
            report.backend_ready = false;
            report.degraded("driver-ledger", error.safe_class());
            return report;
        }
    };
    for tenant in &tenants {
        if tenant.paperless_base_url.is_none() {
            continue;
        }
        let container = state
            .config
            .docker_resource(format!("paperless-{}", tenant_key(tenant.workshop)));
        expected.insert(match state.backend {
            RuntimeBackend::Docker => container.clone(),
            RuntimeBackend::Quadlet(_) => format!("mb-paperless-{}", tenant.workshop.simple()),
        });
        if tenant.unresolved_operation {
            let fenced = match &state.backend {
                RuntimeBackend::Docker => {
                    async {
                        if docker_container_exists(state, &container).await? {
                            docker_ensure_restart_policy(
                                state,
                                &container,
                                DockerRestartPolicy::No,
                            )
                            .await?;
                            let inspect = docker_inspect_container(state, &container).await?;
                            if inspect.pointer("/State/Running").and_then(Value::as_bool)
                                == Some(true)
                            {
                                docker_stop_container(state, &container).await?;
                            }
                        }
                        Ok::<(), DriverError>(())
                    }
                    .await
                }
                RuntimeBackend::Quadlet(backend) => match backend.workspace_resources() {
                    Ok(resources)
                        if resources
                            .contains(&format!("mb-paperless-{}", tenant.workshop.simple())) =>
                    {
                        backend.set_container_boot_selected(&container, false).await
                    }
                    Ok(_) => Ok(()),
                    Err(error) => Err(error),
                },
            };
            if let Err(error) = fenced {
                report.degraded(
                    format!("paperless-fence:{}", tenant.workshop),
                    error.safe_class(),
                );
            }
            continue;
        }
        match reconcile_paperless(state, tenant.workshop, &container).await {
            Ok(()) => {}
            Err(error) => {
                report.degraded(format!("paperless:{}", tenant.workshop), error.safe_class())
            }
        }
    }

    report.unknown_resources = unknown_resources(observed, &expected);
    if !report.unknown_resources.is_empty() {
        tracing::warn!(
            resource_class = "unknown_workspace_runtime",
            count = report.unknown_resources.len(),
            "leaving unknown workspace runtimes untouched during startup"
        );
    }

    if release_unresolved || candidate_present {
        if release_unresolved || candidate_present {
            report.degraded_resources.push("release-fence".into());
        }
        return report;
    }
    let mut verified_tenants = BTreeMap::new();
    for tenant in &tenants {
        if tenant.unresolved_operation {
            report
                .degraded_resources
                .push(format!("tenant-fence:{}", tenant.workshop));
            continue;
        }
        let Some(active_container) = active_container.as_deref() else {
            report.degraded(
                format!("odoo-tenant:{}", tenant.workshop),
                "runtime_unavailable",
            );
            continue;
        };
        if let Err(error) = verify_odoo_tenant(state, active_container, tenant).await {
            report.degraded(
                format!("odoo-tenant:{}", tenant.workshop),
                error.safe_class(),
            );
            continue;
        }
        verified_tenants.insert(tenant.workshop, tenant.database_ref.clone());
    }

    let admission = match admit_startup_route_rebuild(state).await {
        Ok(admission) => admission,
        Err(error) => {
            report.degraded("gateway", error.safe_class());
            return report;
        }
    };
    let lease = match admission {
        StartupRouteAdmission::Replay => {
            report.routes_authoritative = true;
            return report;
        }
        StartupRouteAdmission::Unavailable(error_class) => {
            report.degraded("gateway", error_class);
            return report;
        }
        StartupRouteAdmission::Acquired(lease) => lease,
    };
    let execution = execute_startup_route_rebuild(
        state,
        &lease,
        active_container.as_deref(),
        &verified_tenants,
    );
    match with_startup_route_heartbeat(execution, startup_route_heartbeat(state, &lease)).await {
        Ok(opened) => {
            report.routes_opened = opened;
            report.routes_authoritative = true;
        }
        Err(error) => {
            let _ = fail_closed_startup_route_rebuild(state, &lease).await;
            report.degraded("gateway", error.safe_class());
        }
    }
    report
}

async fn reconcile_active_odoo(
    state: &DriverState,
    container: &str,
    image_digest: &str,
    config_digest: &str,
) -> Result<(), DriverError> {
    if let RuntimeBackend::Quadlet(backend) = &state.backend {
        let slot = if container.ends_with("-blue") {
            "blue"
        } else if container.ends_with("-green") {
            "green"
        } else {
            return Err(DriverError::internal("invalid Odoo slot runtime name"));
        };
        backend.set_odoo_boot_selected(slot, true).await?;
        backend
            .reconcile_persistent_unit(
                "odoo-slots",
                &format!("mb-odoo-{slot}"),
                Some(image_digest),
                config_digest,
                RuntimeState::Running,
            )
            .await?;
        return Ok(());
    }
    if !docker_container_exists(state, container).await? {
        return Err(DriverError::internal("active Odoo runtime is missing"));
    }
    let inspect = docker_inspect_container(state, container).await?;
    for (pointer, expected) in [
        ("/Config/Labels/mb.kind", "odoo-release-runtime"),
        ("/Config/Labels/mb.image-digest", image_digest),
        ("/Config/Labels/mb.config-digest", config_digest),
        (
            "/Config/Labels/mb.workspace",
            state.config.workspace_namespace.as_str(),
        ),
    ] {
        if inspect.pointer(pointer).and_then(Value::as_str) != Some(expected) {
            return Err(DriverError::internal(format!(
                "active Odoo identity mismatch at {pointer}"
            )));
        }
    }
    docker_ensure_restart_policy(state, container, DockerRestartPolicy::UnlessStopped).await?;
    if inspect.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
        docker_start_container(state, container).await?;
    }
    Ok(())
}

async fn stop_non_active_runtime(state: &DriverState, container: &str) -> Result<(), DriverError> {
    if let RuntimeBackend::Quadlet(backend) = &state.backend {
        let slot = if container.ends_with("-blue") {
            "blue"
        } else if container.ends_with("-green") {
            "green"
        } else {
            return Err(DriverError::internal("invalid Odoo slot runtime name"));
        };
        if backend
            .workspace_resources()?
            .contains(&format!("mb-odoo-{slot}"))
        {
            backend.set_odoo_boot_selected(slot, false).await?;
        }
        return Ok(());
    }
    if !docker_container_exists(state, container).await? {
        return Ok(());
    }
    docker_ensure_restart_policy(state, container, DockerRestartPolicy::No).await?;
    let inspect = docker_inspect_container(state, container).await?;
    if inspect.pointer("/State/Running").and_then(Value::as_bool) == Some(true) {
        docker_stop_container(state, container).await?;
    }
    Ok(())
}

async fn reconcile_paperless(
    state: &DriverState,
    workshop: Uuid,
    container: &str,
) -> Result<(), DriverError> {
    if let RuntimeBackend::Quadlet(backend) = &state.backend {
        let spec = sqlx::query_scalar::<_, Value>(
            "select runtime_spec
               from control.service_instances
              where workshop_id=$1 and service='paperless' and runtime_spec is not null",
        )
        .bind(workshop)
        .fetch_optional(&state.persistence.ledger)
        .await
        .map_err(DriverError::internal)?
        .ok_or_else(|| DriverError::internal("Paperless runtime specification is missing"))?;
        let image = spec
            .get("image")
            .and_then(Value::as_str)
            .ok_or_else(|| DriverError::internal("Paperless runtime image is missing"))?;
        let digest = spec
            .get("config_digest")
            .and_then(Value::as_str)
            .ok_or_else(|| DriverError::internal("Paperless runtime digest is missing"))?;
        let unit = format!("mb-paperless-{}", workshop.simple());
        if !backend.workspace_resources()?.contains(&unit) {
            reconstruct_paperless(state, workshop, container, &spec).await?;
            return Ok(());
        }
        backend
            .reconcile_persistent_unit(
                "paperless",
                &unit,
                Some(image),
                digest,
                RuntimeState::Running,
            )
            .await?;
        return Ok(());
    }
    if !docker_container_exists(state, container).await? {
        return Err(DriverError::internal("Paperless runtime is missing"));
    }
    let inspect = docker_inspect_container(state, container).await?;
    if inspect
        .pointer("/Config/Labels/mb.kind")
        .and_then(Value::as_str)
        != Some("paperless")
        || inspect
            .pointer("/Config/Labels/mb.workshop")
            .and_then(Value::as_str)
            != Some(workshop.to_string().as_str())
        || inspect
            .pointer("/Config/Labels/mb.workspace")
            .and_then(Value::as_str)
            != Some(state.config.workspace_namespace.as_str())
        || inspect
            .pointer("/Config/Labels/mb.config-digest")
            .and_then(Value::as_str)
            .is_none()
    {
        return Err(DriverError::internal("Paperless runtime identity mismatch"));
    }
    docker_ensure_restart_policy(state, container, DockerRestartPolicy::UnlessStopped).await?;
    if inspect.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
        docker_start_container(state, container).await?;
    }
    wait_for_healthy_container(state, container, "Paperless").await
}

async fn reconstruct_paperless(
    state: &DriverState,
    workshop: Uuid,
    container: &str,
    spec: &Value,
) -> Result<(), DriverError> {
    let field = |name: &str| {
        spec.get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| DriverError::internal(format!("Paperless runtime {name} is missing")))
    };
    if field("container_name")? != container {
        return Err(DriverError::internal(
            "Paperless runtime name is not deterministic",
        ));
    }
    let secret_root = runtime_secret_root(&state.config.job_secret_root)
        .expect("validated job-secret root has a parent")
        .join("paperless")
        .join(workshop.to_string());
    let read = |name: &str| -> Result<String, DriverError> {
        let value =
            std::fs::read_to_string(secret_root.join(name)).map_err(DriverError::internal)?;
        let value = value.trim().to_owned();
        if value.is_empty() {
            return Err(DriverError::internal(
                "Paperless reconstruction credential is empty",
            ));
        }
        Ok(value)
    };
    let compact = tenant_key(workshop);
    ensure_paperless(
        state,
        workshop,
        container,
        field("database_ref")?,
        field("database_role")?,
        &read("database-password")?,
        &read("admin-password")?,
        &read("secret-key")?,
        field("redis_identity")?,
        &read("redis-password")?,
        &format!("mb:{compact}:"),
        &format!("mb-paperless-{compact}"),
        &read("oidc-secret")?,
        &read("webhook-secret")?,
        field("public_hostname")?,
    )
    .await
}

pub(super) async fn verify_odoo_tenant(
    state: &DriverState,
    container: &str,
    tenant: &TenantRoute,
) -> Result<(), DriverError> {
    let token = std::fs::read_to_string(
        state
            .config
            .secret_root
            .join("docker")
            .join(tenant.workshop.to_string())
            .join("odoo"),
    )
    .map_err(DriverError::internal)?;
    let client = odoo_readiness_client()?;
    for _ in 0..3 {
        let base_url = match state.backend {
            RuntimeBackend::Docker => format!("http://{container}:8069"),
            RuntimeBackend::Quadlet(_) if container.ends_with("-blue") => {
                "http://127.0.0.1:18069".into()
            }
            RuntimeBackend::Quadlet(_) if container.ends_with("-green") => {
                "http://127.0.0.1:18070".into()
            }
            RuntimeBackend::Quadlet(_) => {
                return Err(DriverError::internal("invalid Odoo slot runtime name"));
            }
        };
        let response = odoo_readiness_request(
            &client,
            format!("{base_url}/mb_control/v1/health"),
            &tenant.database_ref,
            token.trim(),
            Some(Duration::from_secs(3)),
        )?
        .with_current_trace_context()
        .send()
        .await;
        if let Ok(response) = response
            && response.status().is_success()
            && let Ok(body) = response.json::<Value>().await
            && body.get("status").and_then(Value::as_str) == Some("ready")
            && body.get("database").and_then(Value::as_str) == Some(&tenant.database_ref)
            && body.get("workshop_id").and_then(Value::as_str)
                == Some(tenant.workshop.to_string().as_str())
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Err(DriverError::internal(
        "active Odoo runtime failed startup identity verification",
    ))
}

type StartupTenantRow = (Uuid, String, Option<String>, bool);

const STARTUP_TENANT_BATCH_SIZE: usize = 500;

#[async_trait::async_trait]
trait StartupTenantSnapshot {
    async fn read_page(
        &mut self,
        after: Option<Uuid>,
        limit: usize,
    ) -> Result<Vec<StartupTenantRow>, DriverError>;
}

#[async_trait::async_trait]
impl StartupTenantSnapshot for sqlx::Transaction<'_, sqlx::Postgres> {
    async fn read_page(
        &mut self,
        after: Option<Uuid>,
        limit: usize,
    ) -> Result<Vec<StartupTenantRow>, DriverError> {
        sqlx::query_as::<_, StartupTenantRow>(
            "select w.id,d.database_ref,
                (select s.base_url from control.service_instances s
                  where s.workshop_id=w.id and s.service='paperless'
                    and s.health not in ('suspended','failed')),
                (exists(select 1 from control.operations o
                   where o.workshop_id=w.id
                     and o.state in ('pending','in_flight','awaiting_reconciliation')
                     and o.kind in ('tenant.provision','tenant.reconcile','tenant.lifecycle','odoo.release.adopt'))
                 or exists(select 1 from control.deployment_driver_operations ddo
                   where ddo.workshop_id=w.id and ddo.state='in_progress'))
           from control.workshops w
           join control.odoo_databases d on d.workshop_id=w.id
          where w.status in ('trial','active','past_due','restricted','suspended')
            and d.kind='primary' and d.routable and d.deleted_at is null
            and d.state not in ('restoring','deleted') and d.public_hostname is not null
            and ($1::uuid is null or w.id>$1)
          order by w.id
          limit $2",
        )
        .bind(after)
        .bind(i64::try_from(limit).map_err(DriverError::internal)?)
        .fetch_all(&mut **self)
        .await
        .map_err(DriverError::internal)
    }
}

async fn collect_tenant_routes(
    snapshot: &mut impl StartupTenantSnapshot,
) -> Result<Vec<TenantRoute>, DriverError> {
    let mut after = None;
    let mut tenants = Vec::new();
    loop {
        let rows = snapshot.read_page(after, STARTUP_TENANT_BATCH_SIZE).await?;
        if rows.is_empty() {
            break;
        }
        after = rows.last().map(|row| row.0);
        let complete = rows.len() < STARTUP_TENANT_BATCH_SIZE;
        tenants.extend(rows.into_iter().map(
            |(workshop, database_ref, paperless_base_url, unresolved_operation)| TenantRoute {
                workshop,
                database_ref,
                paperless_base_url,
                unresolved_operation,
            },
        ));
        if complete {
            break;
        }
    }
    Ok(tenants)
}

async fn load_tenant_routes(state: &DriverState) -> Result<Vec<TenantRoute>, DriverError> {
    let mut transaction = state
        .persistence
        .ledger
        .begin()
        .await
        .map_err(DriverError::internal)?;
    sqlx::query("set transaction isolation level repeatable read read only")
        .execute(&mut *transaction)
        .await
        .map_err(DriverError::internal)?;
    let tenants = collect_tenant_routes(&mut transaction).await?;
    transaction.commit().await.map_err(DriverError::internal)?;
    Ok(tenants)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_without_an_active_release_is_allowed_only_for_an_empty_fleet() {
        assert!(startup_active_runtime(None, 0).unwrap().is_none());
        assert!(startup_active_runtime(None, 1).is_err());
        let runtime = startup_publication::ActiveRuntimeIdentity {
            slot: "blue".into(),
            release_id: "release-1".into(),
            subject_digest: format!("sha256:{}", "a".repeat(64)),
            deployment_ref: "odoo@sha256:abc".into(),
            config_digest: format!("sha256:{}", "b".repeat(64)),
            slot_version: 1,
        };
        assert!(startup_active_runtime(Some(&runtime), 0).unwrap().is_some());
        assert!(startup_active_runtime(Some(&runtime), 1).unwrap().is_some());
    }
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    struct CancellationGuard(Arc<AtomicBool>);

    impl Drop for CancellationGuard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn heartbeat_loss_cancels_the_startup_route_effect() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let effect_cancelled = Arc::clone(&cancelled);
        let effect = async move {
            let _guard = CancellationGuard(effect_cancelled);
            std::future::pending::<Result<(), DriverError>>().await
        };
        let heartbeat = async { DriverError::internal("simulated heartbeat loss") };

        let result = with_startup_route_heartbeat(effect, heartbeat).await;

        assert!(result.is_err());
        assert!(cancelled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn completed_startup_route_effect_cancels_its_heartbeat() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let heartbeat_cancelled = Arc::clone(&cancelled);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let heartbeat = async move {
            let _guard = CancellationGuard(heartbeat_cancelled);
            let _ = started_tx.send(());
            std::future::pending::<DriverError>().await
        };
        let effect = async move {
            started_rx.await.unwrap();
            Ok::<_, DriverError>(7)
        };

        let result = with_startup_route_heartbeat(effect, heartbeat)
            .await
            .unwrap();

        assert_eq!(result, 7);
        assert!(cancelled.load(Ordering::SeqCst));
    }

    #[test]
    fn startup_route_heartbeat_has_timeout_margin() {
        assert!(STARTUP_ROUTE_HEARTBEAT_TIMEOUT < STARTUP_ROUTE_HEARTBEAT_INTERVAL);
        assert!(
            STARTUP_ROUTE_HEARTBEAT_INTERVAL * 3
                < Duration::from_secs(ROUTE_APPLICATION_LEASE_SECONDS as u64)
        );
    }

    #[test]
    fn staged_publication_unavailability_is_low_cardinality() {
        use startup_publication::StartupPublicationUnavailable as Unavailable;

        assert_eq!(
            staged_unavailable_error_class(Unavailable::Busy),
            "route_authority_busy"
        );
        assert_eq!(
            staged_unavailable_error_class(Unavailable::Quarantined),
            "route_authority_quarantined"
        );
        assert_eq!(
            staged_unavailable_error_class(Unavailable::RuntimeIdentityMissing),
            "runtime_identity_missing"
        );
        assert_eq!(
            staged_unavailable_error_class(Unavailable::RuntimeAmbiguous),
            "runtime_identity_ambiguous"
        );
    }

    #[tokio::test]
    async fn interrupted_reconciliation_precedes_admission_and_exhausts_exact_bound() {
        let events = std::cell::RefCell::new(Vec::new());
        let admitted = reconcile_then_admit(
            || async {
                events.borrow_mut().push("reconcile");
                Ok(true)
            },
            || async {
                events.borrow_mut().push("admit");
                Ok("admitted")
            },
        )
        .await
        .unwrap();
        let quarantined = reconcile_then_admit(
            || async {
                events.borrow_mut().push("inconclusive");
                Ok(false)
            },
            || async {
                events.borrow_mut().push("forbidden-admission");
                Ok("unexpected")
            },
        )
        .await
        .unwrap();
        let mut budget = InterruptedReconciliationBudget::new();
        let accepted = (0..STARTUP_INTERRUPTED_RECONCILIATION_LIMIT)
            .filter(|_| budget.permit_attempt().is_ok())
            .count();

        assert_eq!(
            (
                admitted,
                quarantined,
                events.into_inner(),
                accepted,
                budget.permit_attempt().is_err(),
            ),
            (
                Some("admitted"),
                None,
                vec!["reconcile", "admit", "inconclusive"],
                STARTUP_INTERRUPTED_RECONCILIATION_LIMIT,
                true,
            )
        );
    }

    #[test]
    fn staging_recovery_discards_exact_unpublished_legacy_or_canonical_candidate() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        for legacy in [true, false] {
            let root =
                std::env::temp_dir().join(format!("startup-cutover-recovery-{}", Uuid::new_v4()));
            std::fs::create_dir_all(root.join("generations/boot-live")).unwrap();
            for path in [
                &root,
                &root.join("generations"),
                &root.join("generations/boot-live"),
            ] {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o750)).unwrap();
            }
            symlink("generations/boot-live", root.join("current")).unwrap();
            let prior = startup_generation_fs::observe_current_selector(&root).unwrap();
            let publication = Uuid::new_v4();
            let effect = Uuid::new_v4();
            if legacy {
                let mut generation = startup_generation_fs::StartupGenerationDirectory::create(
                    &root,
                    publication,
                    effect,
                )
                .unwrap();
                let plan = generation.begin_seal().unwrap().finish();
                let _sealed = generation.seal(plan).unwrap();
            } else {
                let intent = crate::route_set_generation_fs::RouteSetGenerationIntent::new_startup(
                    publication,
                    effect,
                    7,
                )
                .unwrap();
                let mut generation =
                    crate::route_set_generation_fs::RouteSetGenerationDirectory::create_or_open(
                        &root, intent,
                    )
                    .unwrap();
                let plan = generation.begin_seal().unwrap().finish().unwrap();
                let _sealed = generation.seal(plan).unwrap();
            }
            dispose_unpublished_startup_candidate(&root, publication, effect).unwrap();
            assert_eq!(
                startup_generation_fs::observe_current_selector(&root).unwrap(),
                prior
            );
            assert!(
                !root
                    .join(format!(
                        "generations/route-{}-startup",
                        publication.simple()
                    ))
                    .exists()
            );
            dispose_unpublished_startup_candidate(&root, publication, effect).unwrap();
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn interrupted_publication_crash_matrix_preserves_selector_evidence_order() {
        let mut evidence = InterruptedPublicationEvidence::new();
        for step in [
            InterruptedPublicationEvidenceStep::Selected,
            InterruptedPublicationEvidenceStep::Candidate,
            InterruptedPublicationEvidenceStep::Published,
            InterruptedPublicationEvidenceStep::GatewayReloaded,
            InterruptedPublicationEvidenceStep::WorkerObserved,
            InterruptedPublicationEvidenceStep::Confirmed,
        ] {
            evidence.advance(step).unwrap();
        }
        assert!(
            evidence
                .advance(InterruptedPublicationEvidenceStep::Published)
                .is_err()
        );
        let mut out_of_order = InterruptedPublicationEvidence::new();
        assert!(
            out_of_order
                .advance(InterruptedPublicationEvidenceStep::Published)
                .is_err()
        );
    }

    #[test]
    fn startup_route_page_enforces_bound_completion_and_cursor_progress() {
        let after = Some(Uuid::new_v4());
        let next = Some(Uuid::new_v4());
        let maximum = startup_publication::STARTUP_PUBLICATION_MAX_BATCH;

        assert!(!startup_route_page_is_full(after, maximum - 1, next).unwrap());
        assert!(startup_route_page_is_full(after, maximum, next).unwrap());
        assert!(startup_route_page_is_full(after, maximum, after).is_err());
        assert!(startup_route_page_is_full(after, maximum + 1, next).is_err());
    }

    struct RecordingTenantSnapshot {
        pages: std::collections::VecDeque<Vec<StartupTenantRow>>,
        calls: Vec<(Option<Uuid>, usize)>,
    }

    #[async_trait::async_trait]
    impl StartupTenantSnapshot for RecordingTenantSnapshot {
        async fn read_page(
            &mut self,
            after: Option<Uuid>,
            limit: usize,
        ) -> Result<Vec<StartupTenantRow>, DriverError> {
            self.calls.push((after, limit));
            Ok(self.pages.pop_front().unwrap_or_default())
        }
    }

    #[tokio::test]
    async fn startup_tenant_discovery_is_keyset_batched_through_one_snapshot() {
        let first_page = (1..=STARTUP_TENANT_BATCH_SIZE)
            .map(|index| {
                let workshop = Uuid::from_u128(index as u128);
                (workshop, format!("tenant_{index}"), None, false)
            })
            .collect::<Vec<_>>();
        let first_cursor = first_page.last().map(|row| row.0);
        let final_workshop = Uuid::from_u128((STARTUP_TENANT_BATCH_SIZE + 1) as u128);
        let mut snapshot = RecordingTenantSnapshot {
            pages: std::collections::VecDeque::from([
                first_page,
                vec![(final_workshop, "tenant_final".into(), None, true)],
            ]),
            calls: Vec::new(),
        };

        let tenants = collect_tenant_routes(&mut snapshot).await.unwrap();

        assert_eq!(
            (
                snapshot.calls,
                tenants.len(),
                tenants.last().map(|tenant| {
                    (
                        tenant.workshop,
                        tenant.database_ref.as_str(),
                        tenant.unresolved_operation,
                    )
                }),
            ),
            (
                vec![
                    (None, STARTUP_TENANT_BATCH_SIZE),
                    (first_cursor, STARTUP_TENANT_BATCH_SIZE),
                ],
                STARTUP_TENANT_BATCH_SIZE + 1,
                Some((final_workshop, "tenant_final", true)),
            )
        );
    }

    #[test]
    fn odoo_readiness_transport_is_reused_with_request_local_tenant_authority() {
        let first_transport = odoo_readiness_client().unwrap();
        let second_transport = odoo_readiness_client().unwrap();
        assert_eq!(
            ODOO_READINESS_HTTP_BUILDS.load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        let first = odoo_readiness_request(
            &first_transport,
            "http://odoo.example.test/mb_control/v1/health",
            "mb_00000000000000000000000000000001",
            "first-tenant-token",
            Some(Duration::from_secs(3)),
        )
        .unwrap()
        .build()
        .unwrap();
        let second = odoo_readiness_request(
            &second_transport,
            "http://odoo.example.test/mb_control/v1/health",
            "mb_00000000000000000000000000000002",
            "second-tenant-token",
            None,
        )
        .unwrap()
        .build()
        .unwrap();
        let bare = first_transport
            .get("http://odoo.example.test/mb_control/v1/health")
            .build()
            .unwrap();

        assert_eq!(
            first.headers()[reqwest::header::AUTHORIZATION],
            "Bearer first-tenant-token"
        );
        assert_eq!(
            first.headers()["x-odoo-dbfilter"],
            r"^mb_00000000000000000000000000000001\Z"
        );
        assert_eq!(
            first.headers()["x-odoo-database"],
            "mb_00000000000000000000000000000001"
        );
        assert_eq!(first.timeout(), Some(&Duration::from_secs(3)));
        assert_eq!(
            second.headers()[reqwest::header::AUTHORIZATION],
            "Bearer second-tenant-token"
        );
        assert_eq!(
            second.headers()["x-odoo-dbfilter"],
            r"^mb_00000000000000000000000000000002\Z"
        );
        assert_eq!(
            second.headers()["x-odoo-database"],
            "mb_00000000000000000000000000000002"
        );
        assert_eq!(second.timeout(), None);
        assert!(bare.headers().get(reqwest::header::AUTHORIZATION).is_none());
        assert!(bare.headers().get("x-odoo-dbfilter").is_none());
        assert!(bare.headers().get("x-odoo-database").is_none());
    }

    #[test]
    fn odoo_readiness_rejects_noncanonical_database_references() {
        let client = odoo_readiness_client().unwrap();
        for reference in [
            "mb_.*",
            "mb_0000000000000000000000000000000A",
            "^mb_00000000000000000000000000000001\\Z",
            "mb_00000000000000000000000000000001\n",
            "atelier-test-1",
        ] {
            assert!(
                odoo_readiness_request(
                    &client,
                    "http://odoo.example.test/mb_control/v1/health",
                    reference,
                    "tenant-token",
                    None
                )
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn odoo_readiness_transport_sends_its_identity_and_tenant_authority() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/mb_control/v1/health"))
            .and(header(
                "user-agent",
                "mb-control-container-driver/odoo-readiness",
            ))
            .and(header("authorization", "Bearer tenant-token"))
            .and(header(
                "x-odoo-database",
                "mb_00000000000000000000000000000001",
            ))
            .and(header(
                "x-odoo-dbfilter",
                r"^mb_00000000000000000000000000000001\Z",
            ))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;

        let response = odoo_readiness_request(
            &odoo_readiness_client().unwrap(),
            format!("{}/mb_control/v1/health", server.uri()),
            "mb_00000000000000000000000000000001",
            "tenant-token",
            Some(Duration::from_secs(2)),
        )
        .unwrap()
        .send()
        .await
        .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::NO_CONTENT);
    }

    #[test]
    fn fail_closed_cleanup_removes_only_generated_live_routes() {
        let root = std::env::temp_dir().join(format!("mb-route-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let workshop = Uuid::new_v4();
        std::fs::write(root.join(format!("{workshop}.conf")), "unsafe").unwrap();
        std::fs::write(root.join(format!("{workshop}.recovery.bak")), "saved").unwrap();
        std::fs::write(root.join("README"), "operator-owned").unwrap();

        assert_eq!(install_fail_closed_routes(&root).unwrap(), 1);
        assert!(!root.join(format!("{workshop}.conf")).exists());
        assert!(root.join(format!("{workshop}.recovery.bak")).exists());
        assert!(root.join("README").exists());
        assert_eq!(install_fail_closed_routes(&root).unwrap(), 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn two_active_slots_are_ambiguous_and_candidates_are_fenced() {
        let ambiguous = slot_startup_plan(["active", "active"]);
        assert_eq!(ambiguous.active_count, 2);
        assert!(!ambiguous.candidate_present);

        let interrupted = slot_startup_plan(["active", "prepared"]);
        assert_eq!(interrupted.active_count, 1);
        assert!(interrupted.candidate_present);
    }

    #[test]
    fn startup_planning_is_idempotent_and_unknown_resources_stay_unknown() {
        let states = ["active", "retained", "failed"];
        assert_eq!(slot_startup_plan(states), slot_startup_plan(states));
        let expected = BTreeSet::from(["mb-odoo-blue".to_owned()]);
        assert_eq!(
            unknown_resources(
                ["mb-odoo-blue".to_owned(), "operator-debug".to_owned()],
                &expected,
            ),
            vec!["operator-debug"]
        );
    }
}
