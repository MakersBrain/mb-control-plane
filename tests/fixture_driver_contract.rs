//! The development fixture must satisfy the worker-side driver validators.
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use control_persistence::route_projection::RouteProjection;
use control_worker::routes::confirm_application;
use mb_control_plane::fixture::{FixtureConfig, router};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;

const TOKEN: &str = "fixture-token";
const RELEASE: &str = "odoo-2000.01.01-0000000";

fn app() -> Router {
    router(Arc::new(
        FixtureConfig::new(
            TOKEN.into(),
            "http://rauthy.localhost:8093/auth/v1".into(),
            RELEASE.into(),
        )
        .expect("fixture configuration is valid"),
    ))
}

async fn post(
    app: &Router,
    workshop: Uuid,
    action: &str,
    key: Option<&str>,
    body: &Value,
) -> (StatusCode, Value) {
    let mut request = Request::post(format!("/v1/tenants/{workshop}/{action}"))
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", "application/json");
    if let Some(key) = key {
        request = request.header("idempotency-key", key);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn projection(generation: i64) -> RouteProjection {
    let canonical = json!({
        "database_id": Uuid::new_v4(),
        "database_ref": format!("mb_{}", "a".repeat(32)),
        "public_hostname": "atelier.localhost",
        "paperless_mode": "absent",
        "paperless_hostname": null,
        "custom_hostnames": []
    });
    let digest = format!(
        "sha256:{:x}",
        Sha256::digest(serde_jcs::to_vec(&canonical).unwrap())
    );
    let mut payload = canonical;
    payload["route_generation"] = json!(generation);
    payload["route_projection_digest"] = json!(digest);
    RouteProjection {
        payload,
        generation,
        projection_digest: digest,
        disposition: "present",
        odoo: None,
    }
}

#[tokio::test]
async fn route_project_replies_pass_the_worker_validator_and_replay_stably() {
    let app = app();
    let workshop = Uuid::new_v4();
    let route = projection(3);
    let (first_status, first) = post(
        &app,
        workshop,
        "route-project",
        Some("op:3"),
        &route.payload,
    )
    .await;
    let (second_status, second) = post(
        &app,
        workshop,
        "route-project",
        Some("op:3"),
        &route.payload,
    )
    .await;
    assert_eq!(
        (first_status, second_status),
        (StatusCode::OK, StatusCode::OK)
    );
    confirm_application(&first, workshop, &route).expect("first reply is valid evidence");
    confirm_application(&second, workshop, &route).expect("replay is valid evidence");
    assert_eq!(
        first["route_evidence"]["driver_operation_id"],
        second["route_evidence"]["driver_operation_id"]
    );
    let (_, other) = post(
        &app,
        workshop,
        "route-project",
        Some("op:4"),
        &route.payload,
    )
    .await;
    assert_ne!(
        first["route_evidence"]["driver_operation_id"],
        other["route_evidence"]["driver_operation_id"]
    );
}

#[tokio::test]
async fn route_project_rejects_a_tampered_digest_with_a_json_body() {
    let app = app();
    let mut route = projection(1);
    route.payload["public_hostname"] = json!("elsewhere.localhost");
    let (status, body) = post(
        &app,
        Uuid::new_v4(),
        "route-project",
        Some("k"),
        &route.payload,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error_code"], "route_projection_digest_mismatch");
}

#[tokio::test]
async fn route_project_requires_an_idempotency_key() {
    let app = app();
    let route = projection(1);
    let (status, body) = post(&app, Uuid::new_v4(), "route-project", None, &route.payload).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error_code"], "idempotency_key_required");
}

#[tokio::test]
async fn provision_echoes_the_database_and_reports_the_configured_release() {
    let app = app();
    let workshop = Uuid::new_v4();
    let request = json!({
        "database_ref": format!("mb_{}", "b".repeat(32)),
        "public_hostname": "atelier.localhost",
        "paperless_enabled": false
    });
    let (status, body) = post(&app, workshop, "provision", Some("p"), &request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["release_id"], RELEASE);
    assert_eq!(
        body["odoo"]["database"]["database_ref"],
        request["database_ref"]
    );
    assert_eq!(
        body["odoo"]["database"]["public_hostname"],
        request["public_hostname"]
    );
    assert!(body.get("paperless").is_none());

    let mut enabled = request;
    enabled["paperless_enabled"] = json!(true);
    let (_, body) = post(&app, workshop, "reconcile", Some("r"), &enabled).await;
    assert!(body["paperless"]["secret_ref"].is_string());
}

#[tokio::test]
async fn unknown_actions_and_bad_tokens_get_json_errors() {
    let app = app();
    let (status, body) = post(&app, Uuid::new_v4(), "release", Some("k"), &json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error_code"], "action_not_found");

    let response = app
        .oneshot(
            Request::post(format!("/v1/tenants/{}/provision", Uuid::new_v4()))
                .header("authorization", "Bearer wrong")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
