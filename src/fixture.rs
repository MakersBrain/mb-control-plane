//! Development-only deployment and mail boundary.
//!
//! Stands in for the container driver so the control plane can provision a
//! workshop without Docker, Odoo or a gateway. Replies are synthetic but
//! satisfy the worker-side validators.
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use uuid::Uuid;

/// Runtime settings for the fixture boundary.
pub struct FixtureConfig {
    token: String,
    oidc_issuer: String,
    release_id: String,
}

impl FixtureConfig {
    /// Reads the fixture settings from the process environment.
    ///
    /// # Errors
    ///
    /// Returns an error when the token is missing or a setting is invalid.
    pub fn from_env() -> anyhow::Result<Self> {
        let token = control_domain::runtime_secrets::required("FIXTURE_TOKEN")
            .map_err(anyhow::Error::msg)?;
        let oidc_issuer = control_domain::runtime_secrets::configuration("FIXTURE_OIDC_ISSUER")
            .map_err(anyhow::Error::msg)?
            .unwrap_or_else(|| "http://rauthy.localhost:8092/auth/v1".into());
        let release_id = control_domain::runtime_secrets::configuration("FIXTURE_RELEASE_ID")
            .map_err(anyhow::Error::msg)?
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").into());
        Self::new(token, oidc_issuer, release_id)
    }

    /// Builds validated fixture settings.
    ///
    /// # Errors
    ///
    /// Returns an error when the issuer is not an absolute HTTP(S) URL or the
    /// release id is blank.
    pub fn new(token: String, oidc_issuer: String, release_id: String) -> anyhow::Result<Self> {
        let issuer = url::Url::parse(&oidc_issuer)?;
        if !matches!(issuer.scheme(), "http" | "https") || issuer.host_str().is_none() {
            anyhow::bail!("FIXTURE_OIDC_ISSUER must be an absolute HTTP(S) URL");
        }
        if release_id.trim().is_empty() {
            anyhow::bail!("FIXTURE_RELEASE_ID must not be blank");
        }
        Ok(Self {
            token,
            oidc_issuer,
            release_id,
        })
    }
}

type Rejection = (StatusCode, Json<Value>);

fn reject(status: StatusCode, error_code: &str) -> Rejection {
    (status, Json(json!({ "error_code": error_code })))
}

fn authorized(headers: &HeaderMap, expected: &str) -> bool {
    headers.get("authorization").and_then(|v| v.to_str().ok())
        == Some(&format!("Bearer {expected}"))
}

/// Mirrors the driver's route answer: the gateway was regenerated from the database.
fn route_project(workshop: Uuid) -> Json<Value> {
    Json(json!({
        "outcome": "applied",
        "workshop_id": workshop,
        "route_evidence": {"fixture": true},
    }))
}

/// Mirrors the driver's maintenance answer for one workshop.
fn maintenance(workshop: Uuid, enter: bool, body: &Value) -> Result<Json<Value>, Rejection> {
    let effect_run_id = if enter {
        Uuid::new_v4()
    } else {
        body.get("effect_run_id")
            .and_then(Value::as_str)
            .and_then(|value| Uuid::parse_str(value).ok())
            .ok_or_else(|| reject(StatusCode::BAD_REQUEST, "effect_run_id_required"))?
    };
    Ok(Json(json!({
        "outcome": if enter { "maintenance" } else { "restored" },
        "workshop_id": workshop,
        "effect_run_id": effect_run_id,
        "route_present": true,
        "route_evidence": {"fixture": true},
    })))
}

fn lifecycle(
    config: &FixtureConfig,
    workshop: Uuid,
    body: &Value,
) -> Result<Json<Value>, Rejection> {
    let release_id = &config.release_id;
    let action = body
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| reject(StatusCode::BAD_REQUEST, "lifecycle_action_required"))?;
    let recovery = body
        .get("recovery_point_id")
        .and_then(Value::as_str)
        .unwrap_or("duplicate");
    let zero = "0".repeat(64);
    let components = json!([
        {"name":"odoo-database","path":"odoo/database.dump","size_bytes":524288,"sha256":zero},
        {"name":"odoo-filestore","path":"odoo/filestore","size_bytes":524288,"sha256":zero}
    ]);
    let recovery_point = |storage_ref: String| json!({"storage_ref":storage_ref,"storage_location":"local","size_bytes":1048576,"manifest_digest":zero,"format_version":"mb-workshop-recovery-v2","source_release":release_id,"paperless_version":null,"components":components});
    let result = match action {
        "snapshot" | "backup" => {
            json!({"workshop_id":workshop,"action":"lifecycle","release_id":release_id,"recovery_point":recovery_point(format!("fixture/{workshop}/{recovery}"))})
        }
        "restore" => {
            json!({"workshop_id":workshop,"action":"lifecycle","release_id":release_id,"safety_recovery_point":recovery_point(format!("fixture/{workshop}/safety"))})
        }
        "duplicate" => {
            json!({"workshop_id":workshop,"action":"lifecycle","release_id":release_id,"duplicate":{"ready":true,"routable":false}})
        }
        _ => {
            return Err(reject(
                StatusCode::BAD_REQUEST,
                "lifecycle_action_unsupported",
            ));
        }
    };
    Ok(Json(result))
}

fn provision(config: &FixtureConfig, workshop: Uuid, action: &str, body: &Value) -> Json<Value> {
    let database = json!({
        "database_ref": body.get("database_ref").and_then(Value::as_str).unwrap_or(""),
        "public_hostname": body.get("public_hostname").and_then(Value::as_str).unwrap_or("")
    });
    let mut response = json!({
        "workshop_id": workshop,
        "action": action,
        "release_id": config.release_id,
        "odoo": {"base_url":"http://odoo:8069","secret_ref":"local/odoo","database":database},
        "odoo_oidc": {"client_id":"mb-odoo-local","issuer":config.oidc_issuer}
    });
    if body.get("paperless_enabled").and_then(Value::as_bool) == Some(true) {
        response["paperless"] =
            json!({"base_url":"http://paperless:8000","secret_ref":"local/paperless"});
    }
    Json(response)
}

async fn tenant(
    State(config): State<Arc<FixtureConfig>>,
    Path((workshop, action)): Path<(Uuid, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, Rejection> {
    if !authorized(&headers, &config.token) {
        return Err(reject(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    match action.as_str() {
        "provision" | "reconcile" => Ok(provision(&config, workshop, &action, &body)),
        "route-project" | "restrict" => Ok(route_project(workshop)),
        "route-maintenance-enter" => maintenance(workshop, true, &body),
        "route-maintenance-exit" => maintenance(workshop, false, &body),
        "lifecycle" => lifecycle(&config, workshop, &body),
        _ => Err(reject(StatusCode::NOT_FOUND, "action_not_found")),
    }
}

async fn mail(
    State(config): State<Arc<FixtureConfig>>,
    headers: HeaderMap,
    Json(_body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), Rejection> {
    if !authorized(&headers, &config.token) {
        return Err(reject(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    tracing::info!("fixture mail accepted");
    Ok((StatusCode::ACCEPTED, Json(json!({"accepted":true}))))
}

/// Builds the fixture HTTP router.
pub fn router(config: Arc<FixtureConfig>) -> Router {
    Router::new()
        .route("/health/live", get(|| async { "live" }))
        .route("/v1/tenants/{workshop}/{action}", post(tenant))
        .route("/v1/mail", post(mail))
        .with_state(config)
}
