//! Public router metadata shared by executable composition and OpenAPI emission.

use async_trait::async_trait;
use axum::Json;
use axum::Router;
use axum::routing::get;
use control_domain::WorkshopPermission;
use control_persistence::Store;
use serde_json::json;
use std::sync::Arc;

use crate::authentication::{Authenticator, PlatformPermission};

/// Authentication and authorization required before a public handler runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAccess {
    /// No bearer credential is required.
    Public,
    /// A valid bearer is required, but the local principal may not exist yet.
    VerifiedBearer,
    /// A valid bearer bound to a local principal is required.
    Authenticated,
    /// Current workshop membership with the specified permission is required.
    Workshop(WorkshopPermission),
    /// Current platform authority with the specified permission is required.
    Platform(PlatformPermission),
}

impl RouteAccess {
    /// Returns the OpenAPI security scheme that mirrors this executable policy.
    #[must_use]
    pub const fn security_scheme(self) -> Option<&'static str> {
        match self {
            Self::Public => None,
            Self::VerifiedBearer | Self::Authenticated | Self::Workshop(_) => Some("rauthy"),
            Self::Platform(_) => Some("rauthyOperator"),
        }
    }
}

/// One public operation emitted by executable route composition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicRouteSpec {
    /// Axum/OpenAPI path template.
    pub path: &'static str,
    /// Lowercase HTTP method.
    pub method: &'static str,
    /// Diagnostic handler identity used by the checked-in security inventory.
    pub handler: &'static str,
    /// Executable authorization policy and OpenAPI security source.
    pub access: RouteAccess,
}

/// One operational route that is executable but deliberately excluded from OpenAPI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationalRouteSpec {
    /// Axum path template.
    pub path: &'static str,
    /// Lowercase HTTP method.
    pub method: &'static str,
    /// Diagnostic handler identity.
    pub handler: &'static str,
    /// Executable authorization policy.
    pub access: RouteAccess,
    /// Exact successful HTTP statuses emitted by the route.
    pub success_statuses: &'static [&'static str],
    /// Exact non-success HTTP statuses emitted by the route.
    pub error_statuses: &'static [&'static str],
    /// Whether the route belongs in the client-facing OpenAPI contract.
    pub include_in_openapi: bool,
}

const LIVE_ROUTE: OperationalRouteSpec = OperationalRouteSpec {
    path: "/health/live",
    method: "get",
    handler: "live",
    access: RouteAccess::Public,
    success_statuses: &["200"],
    error_statuses: &[],
    include_in_openapi: false,
};

const READY_ROUTE: OperationalRouteSpec = OperationalRouteSpec {
    path: "/health/ready",
    method: "get",
    handler: "ready",
    access: RouteAccess::Public,
    success_statuses: &["200"],
    error_statuses: &["503"],
    include_in_openapi: false,
};

const OPENAPI_ROUTE: OperationalRouteSpec = OperationalRouteSpec {
    path: "/openapi.json",
    method: "get",
    handler: "openapi",
    access: RouteAccess::Public,
    success_statuses: &["200"],
    error_statuses: &[],
    include_in_openapi: false,
};

/// Least-capability probes used by the process-readiness policy.
#[async_trait]
pub trait ReadinessCapability: Send + Sync {
    /// Returns whether durable persistence can currently serve requests.
    async fn persistence_ready(&self) -> bool;

    /// Returns whether the identity provider can currently serve requests.
    async fn identity_ready(&self) -> bool;
}

struct StoreAuthenticatorReadiness {
    store: Store,
    auth: Arc<Authenticator>,
}

#[async_trait]
impl ReadinessCapability for StoreAuthenticatorReadiness {
    async fn persistence_ready(&self) -> bool {
        self.store.ready().await
    }

    async fn identity_ready(&self) -> bool {
        self.auth.ready().await
    }
}

/// Builds the process-readiness capability for the API's durable dependencies.
///
/// The returned capability owns only clones of the shared store and
/// authenticator handles. Readiness remains a package-owned policy while the
/// executable retains ownership of the complete application state.
pub fn readiness_capability(
    store: Store,
    auth: Arc<Authenticator>,
) -> Arc<dyn ReadinessCapability> {
    Arc::new(StoreAuthenticatorReadiness { store, auth })
}

const VERSION_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/version",
    method: "get",
    handler: "version",
    access: RouteAccess::Public,
};

/// Builds the public version route owned entirely by the API application crate.
pub fn version_router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new().route(VERSION_ROUTE.path, get(version))
}

/// Returns the metadata used to mirror the executable version route in OpenAPI.
#[must_use]
pub const fn version_route_spec() -> PublicRouteSpec {
    VERSION_ROUTE
}

/// Builds the stateless process-liveness route owned by the API application crate.
pub fn live_router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new().route(LIVE_ROUTE.path, get(live))
}

/// Returns authoritative metadata for the operational liveness route.
#[must_use]
pub const fn live_route_spec() -> OperationalRouteSpec {
    LIVE_ROUTE
}

/// Builds the process-readiness route around least-capability health probes.
pub fn readiness_router<S>(readiness: std::sync::Arc<dyn ReadinessCapability>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(READY_ROUTE.path, get(ready))
        .layer(axum::Extension(readiness))
}

/// Returns authoritative metadata for the operational readiness route.
#[must_use]
pub const fn readiness_route_spec() -> OperationalRouteSpec {
    READY_ROUTE
}

/// Builds the OpenAPI document route around a minimal synchronous document supplier.
pub fn openapi_router<S, F>(document: F) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    F: Fn() -> serde_json::Value + Clone + Send + Sync + 'static,
{
    Router::new()
        .route(OPENAPI_ROUTE.path, get(openapi::<F>))
        .layer(axum::Extension(document))
}

/// Returns authoritative metadata for the operational OpenAPI document route.
#[must_use]
pub const fn openapi_route_spec() -> OperationalRouteSpec {
    OPENAPI_ROUTE
}

async fn version() -> Json<serde_json::Value> {
    Json(json!({
        "name": "mb-control-plane",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

async fn live() -> Json<serde_json::Value> {
    Json(json!({"status": "live"}))
}

async fn ready(
    axum::Extension(readiness): axum::Extension<std::sync::Arc<dyn ReadinessCapability>>,
) -> (axum::http::StatusCode, Json<serde_json::Value>) {
    if readiness.persistence_ready().await && readiness.identity_ready().await {
        (axum::http::StatusCode::OK, Json(json!({"status": "ready"})))
    } else {
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status": "unavailable"})),
        )
    }
}

async fn openapi<F>(axum::Extension(document): axum::Extension<F>) -> Json<serde_json::Value>
where
    F: Fn() -> serde_json::Value + Clone + Send + Sync + 'static,
{
    Json(document())
}

/// Derives the stable generated-client operation identifier.
#[must_use]
pub fn operation_id(method: &str, path: &str) -> String {
    let mut result = method.to_owned();
    let mut uppercase = true;
    for character in path.chars() {
        if character.is_ascii_alphanumeric() {
            if uppercase {
                result.extend(character.to_uppercase());
                uppercase = false;
            } else {
                result.push(character);
            }
        } else {
            uppercase = true;
        }
    }
    result
}

/// Returns the exact documented success statuses for a public operation.
#[must_use]
pub fn success_statuses(path: &str, method: &str) -> &'static [&'static str] {
    if method == "get" {
        return &["200"];
    }
    match (path, method) {
        ("/v1/privacy/requests/{id}/export", "post")
        | ("/v1/workshops/{id}/database/backups/{recovery_id}/download", "post")
        | ("/v1/invitations/validate", "post")
        | ("/v1/workshops/{id}/email/smtp", "post")
        | ("/v1/workshops/{id}/email/smtp", "delete") => &["200"],
        ("/v1/platform/release-builds/{id}/import", "post") => &["200", "201"],
        ("/v1/invitations/{id}", "delete") => &["202", "204"],
        ("/v1/platform/releases/{id}/retry-failed-tenants", "post") => &[],
        ("/v1/identity/link", "post") => &["200", "201", "202"],
        ("/v1/platform/roles", "post")
        | ("/v1/privacy/requests", "post")
        | ("/v1/platform/privacy/incidents", "post")
        | ("/v1/platform/privacy/legal-holds", "post")
        | ("/v1/workshops/{id}/domains", "post") => &["201", "202"],
        ("/v1/platform/roles/{id}", "delete")
        | ("/v1/platform/privacy/requests/{id}/decision", "post")
        | ("/v1/platform/privacy/processor-tasks/{id}/acknowledge", "post")
        | ("/v1/platform/privacy/incidents/{id}/assessment", "post")
        | ("/v1/platform/privacy/legal-holds/{id}/release", "post")
        | ("/v1/workshops/{id}/modules/{module_key}/enable", "post")
        | ("/v1/ownership-transfers/{id}/accept", "post")
        | ("/v1/workshops/{id}/webshop/onboarding/complete", "post")
        | ("/v1/workshops/{id}/webshop/deactivate", "post")
        | ("/v1/workshops/{id}/carrier-secrets", "post")
        | ("/v1/workshops/{id}/carrier-secrets/{secret_id}", "delete")
        | ("/v1/workshops/{id}/domains/{domain_id}/verify", "post") => &["200", "202"],
        _ => &["202"],
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use serde_json::Value;
    use tower::ServiceExt as _;

    use super::*;

    #[tokio::test]
    async fn version_family_owns_executable_route_and_openapi_metadata() {
        let response = version_router::<()>()
            .oneshot(
                Request::builder()
                    .uri(VERSION_ROUTE.path)
                    .body(Body::empty())
                    .expect("version request"),
            )
            .await
            .expect("version response");

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("version response body");
        let payload: Value = serde_json::from_slice(&body).expect("version JSON response");
        assert_eq!(
            payload,
            json!({
                "name": "mb-control-plane",
                "version": env!("CARGO_PKG_VERSION")
            })
        );

        assert_eq!(
            version_route_spec(),
            PublicRouteSpec {
                path: "/v1/version",
                method: "get",
                handler: "version",
                access: RouteAccess::Public,
            }
        );
        assert_eq!(
            operation_id(VERSION_ROUTE.method, VERSION_ROUTE.path),
            "getV1Version"
        );
        assert_eq!(
            success_statuses(VERSION_ROUTE.path, VERSION_ROUTE.method),
            &["200"]
        );
    }

    #[tokio::test]
    async fn liveness_family_owns_executable_route_and_operational_metadata() {
        let response = live_router::<()>()
            .oneshot(
                Request::builder()
                    .uri(LIVE_ROUTE.path)
                    .body(Body::empty())
                    .expect("liveness request"),
            )
            .await
            .expect("liveness response");

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("liveness response body");
        let payload: Value = serde_json::from_slice(&body).expect("liveness JSON response");
        assert_eq!(payload, json!({"status": "live"}));
        assert_eq!(
            live_route_spec(),
            OperationalRouteSpec {
                path: "/health/live",
                method: "get",
                handler: "live",
                access: RouteAccess::Public,
                success_statuses: &["200"],
                error_statuses: &[],
                include_in_openapi: false,
            }
        );
        assert_eq!(LIVE_ROUTE.access.security_scheme(), None);
    }

    struct FakeReadiness {
        persistence: bool,
        identity: bool,
        identity_calls: AtomicUsize,
    }

    #[async_trait]
    impl ReadinessCapability for FakeReadiness {
        async fn persistence_ready(&self) -> bool {
            self.persistence
        }

        async fn identity_ready(&self) -> bool {
            self.identity_calls.fetch_add(1, Ordering::SeqCst);
            self.identity
        }
    }

    async fn readiness_response(
        readiness: Arc<FakeReadiness>,
    ) -> (StatusCode, Value, Arc<FakeReadiness>) {
        let response = readiness_router::<()>(readiness.clone())
            .oneshot(
                Request::builder()
                    .uri(READY_ROUTE.path)
                    .body(Body::empty())
                    .expect("readiness request"),
            )
            .await
            .expect("readiness response");
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("readiness response body");
        let payload = serde_json::from_slice(&body).expect("readiness JSON response");
        (status, payload, readiness)
    }

    #[tokio::test]
    async fn readiness_family_owns_success_failure_and_short_circuit_policy() {
        let ready = Arc::new(FakeReadiness {
            persistence: true,
            identity: true,
            identity_calls: AtomicUsize::new(0),
        });
        let (status, payload, ready) = readiness_response(ready).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(payload, json!({"status": "ready"}));
        assert_eq!(ready.identity_calls.load(Ordering::SeqCst), 1);

        let persistence_down = Arc::new(FakeReadiness {
            persistence: false,
            identity: true,
            identity_calls: AtomicUsize::new(0),
        });
        let (status, payload, persistence_down) = readiness_response(persistence_down).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(payload, json!({"status": "unavailable"}));
        assert_eq!(persistence_down.identity_calls.load(Ordering::SeqCst), 0);

        let identity_down = Arc::new(FakeReadiness {
            persistence: true,
            identity: false,
            identity_calls: AtomicUsize::new(0),
        });
        let (status, payload, identity_down) = readiness_response(identity_down).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(payload, json!({"status": "unavailable"}));
        assert_eq!(identity_down.identity_calls.load(Ordering::SeqCst), 1);

        assert_eq!(
            readiness_route_spec(),
            OperationalRouteSpec {
                path: "/health/ready",
                method: "get",
                handler: "ready",
                access: RouteAccess::Public,
                success_statuses: &["200"],
                error_statuses: &["503"],
                include_in_openapi: false,
            }
        );
        assert_eq!(READY_ROUTE.access.security_scheme(), None);
    }

    #[tokio::test]
    async fn openapi_family_owns_wire_response_and_operational_metadata() {
        let expected = json!({
            "openapi": "3.1.0",
            "paths": {"/v1/example": {"get": {"responses": {"200": {}}}}}
        });
        let supplied = expected.clone();
        let response = openapi_router::<(), _>(move || supplied.clone())
            .oneshot(
                Request::builder()
                    .uri(OPENAPI_ROUTE.path)
                    .body(Body::empty())
                    .expect("OpenAPI request"),
            )
            .await
            .expect("OpenAPI response");

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(axum::http::header::CONTENT_TYPE),
            Some(&axum::http::HeaderValue::from_static("application/json"))
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("OpenAPI response body");
        assert_eq!(
            body.as_ref(),
            serde_json::to_vec(&expected)
                .expect("serialize expected OpenAPI response")
                .as_slice()
        );
        let payload: Value = serde_json::from_slice(&body).expect("OpenAPI JSON response");
        assert_eq!(payload, expected);
        assert_eq!(
            openapi_route_spec(),
            OperationalRouteSpec {
                path: "/openapi.json",
                method: "get",
                handler: "openapi",
                access: RouteAccess::Public,
                success_statuses: &["200"],
                error_statuses: &[],
                include_in_openapi: false,
            }
        );
        assert_eq!(OPENAPI_ROUTE.access.security_scheme(), None);
    }

    #[test]
    fn executable_access_maps_to_exact_openapi_security_domains() {
        assert_eq!(RouteAccess::Public.security_scheme(), None);
        assert_eq!(
            RouteAccess::VerifiedBearer.security_scheme(),
            Some("rauthy")
        );
        assert_eq!(RouteAccess::Authenticated.security_scheme(), Some("rauthy"));
        assert_eq!(
            RouteAccess::Workshop(WorkshopPermission::ManageDatabase).security_scheme(),
            Some("rauthy")
        );
        assert_eq!(
            RouteAccess::Platform(PlatformPermission::OperateFleet).security_scheme(),
            Some("rauthyOperator")
        );
    }

    #[test]
    fn operation_identifiers_and_success_statuses_preserve_wire_contracts() {
        assert_eq!(operation_id("get", "/v1/me"), "getV1Me");
        assert_eq!(
            operation_id("post", "/v1/workshops/{id}/database/restores"),
            "postV1WorkshopsIdDatabaseRestores"
        );
        assert_eq!(success_statuses("/v1/me", "get"), &["200"]);
        assert_eq!(
            success_statuses("/v1/identity/link", "post"),
            &["200", "201", "202"]
        );
        assert_eq!(
            success_statuses("/v1/invitations/{id}", "delete"),
            &["202", "204"]
        );
        assert!(
            success_statuses("/v1/platform/releases/{id}/retry-failed-tenants", "post").is_empty()
        );
    }
}
