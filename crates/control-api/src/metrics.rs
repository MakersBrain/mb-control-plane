//! Internal Prometheus metrics application projection.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{MatchedPath, State};
use axum::http::{HeaderMap, HeaderValue, Request, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Router};
use control_persistence::PersistenceError;
use control_persistence::api_metrics::{MetricsSnapshot, MetricsSnapshotStore};
use std::future::Future;

use crate::authentication::Authenticator;
use crate::error::{ApiErrorKind, BoundedInternalError};

/// Prometheus text exposition content type.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";
/// Cache directive for every metrics response.
pub const CACHE_CONTROL: &str = "no-store";
/// Exact live-probe metrics response body.
pub const LIVE_BODY: &str = "# TYPE mb_application_live gauge\nmb_application_live 1\n";

/// One package-owned internal metrics route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetricsRouteSpec {
    /// Exact route path.
    pub path: &'static str,
    /// Stable handler identity.
    pub handler: &'static str,
}

const METRICS_ROUTE: MetricsRouteSpec = MetricsRouteSpec {
    path: "/internal/metrics",
    handler: "metrics::metrics",
};
const LIVE_ROUTE: MetricsRouteSpec = MetricsRouteSpec {
    path: "/internal/metrics/live",
    handler: "metrics::live_metrics",
};

/// One process-local HTTP metric supplied by the application host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpMetricRow {
    /// Axum templated route, or `unmatched`.
    pub route: String,
    /// Numeric HTTP status class, such as `2` or `5`.
    pub status_class: u16,
    /// Total matching requests.
    pub requests: u64,
    /// Accumulated request latency in microseconds.
    pub latency_micros: u128,
}

/// Process-local HTTP request counters and latency totals.
///
/// The collector deliberately stores only route templates, status classes,
/// counts, and durations; request payloads and headers never enter metrics.
pub struct HttpMetrics {
    rows: Mutex<HashMap<(String, u16), (u64, u128)>>,
}

impl HttpMetrics {
    /// Creates an empty process-local collector.
    #[must_use]
    pub fn new() -> Self {
        Self {
            rows: Mutex::new(HashMap::new()),
        }
    }

    /// Returns a stable, sorted snapshot for the Prometheus renderer.
    #[must_use]
    pub fn snapshot(&self) -> Vec<HttpMetricRow> {
        let mut rows = self
            .rows
            .lock()
            .map(|metrics| {
                metrics
                    .iter()
                    .map(
                        |((route, status_class), (requests, latency_micros))| HttpMetricRow {
                            route: route.clone(),
                            status_class: *status_class,
                            requests: *requests,
                            latency_micros: *latency_micros,
                        },
                    )
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        rows.sort_by(|left, right| {
            (&left.route, left.status_class).cmp(&(&right.route, right.status_class))
        });
        rows
    }
}

impl Default for HttpMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Records one completed request in the supplied process-local collector.
pub async fn record_http_metric(
    State(metrics): State<Arc<HttpMetrics>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str)
        .to_owned();
    let started = std::time::Instant::now();
    let response = next.run(request).await;
    let status_class = response.status().as_u16() / 100;
    if let Ok(mut rows) = metrics.rows.lock() {
        let row = rows.entry((route, status_class)).or_default();
        row.0 = row.0.saturating_add(1);
        row.1 = row.1.saturating_add(started.elapsed().as_micros());
    }
    response
}

/// Process-local capabilities composed by the executable root.
#[async_trait]
pub trait MetricsRuntimeCapability: Send + Sync {
    /// Reports whether the identity provider is currently ready.
    async fn identity_available(&self) -> bool;
    /// Returns a coherent process-local HTTP metrics snapshot.
    fn http_metrics(&self) -> Vec<HttpMetricRow>;
}

/// Runtime metrics capability backed by the process authenticator and HTTP
/// request collector.  The executable supplies these two capabilities while
/// the package retains ownership of the metrics route contract.
pub struct AuthenticatorMetricsRuntime {
    auth: Arc<Authenticator>,
    http_metrics: Arc<HttpMetrics>,
}

impl AuthenticatorMetricsRuntime {
    /// Constructs the runtime metrics capability from named process services.
    #[must_use]
    pub fn new(auth: Arc<Authenticator>, http_metrics: Arc<HttpMetrics>) -> Self {
        Self { auth, http_metrics }
    }
}

#[async_trait]
impl MetricsRuntimeCapability for AuthenticatorMetricsRuntime {
    async fn identity_available(&self) -> bool {
        self.auth.ready().await
    }

    fn http_metrics(&self) -> Vec<HttpMetricRow> {
        self.http_metrics.snapshot()
    }
}

/// Least-capability state for internal metrics handlers.
pub struct MetricsState {
    store: MetricsSnapshotStore,
    runtime: Arc<dyn MetricsRuntimeCapability>,
}

impl MetricsState {
    /// Constructs package metrics state from durable and process-local capabilities.
    #[must_use]
    pub fn new(store: MetricsSnapshotStore, runtime: Arc<dyn MetricsRuntimeCapability>) -> Self {
        Self { store, runtime }
    }
}

/// Opaque proof inserted only after the root metrics credential guard succeeds.
#[derive(Clone, Copy)]
pub struct MetricsScope;

/// Builds both package-owned internal metrics routes.
pub fn router<S>(state: Arc<MetricsState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(METRICS_ROUTE.path, get(metrics_handler))
        .route(LIVE_ROUTE.path, get(live_handler))
        .layer(Extension(state))
}

/// Returns exact package-owned internal route metadata.
#[must_use]
pub const fn route_specs() -> [MetricsRouteSpec; 2] {
    [METRICS_ROUTE, LIVE_ROUTE]
}

fn response_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(CACHE_CONTROL),
    );
    headers
}

async fn metrics_handler(
    Extension(state): Extension<Arc<MetricsState>>,
    Extension(_scope): Extension<MetricsScope>,
) -> Result<(HeaderMap, String), MetricsHttpError> {
    let rows = state.runtime.http_metrics();
    let body = metrics(&state.store, state.runtime.identity_available(), &rows)
        .await
        .map_err(|_| MetricsHttpError)?;
    Ok((response_headers(), body))
}

async fn live_handler(Extension(_scope): Extension<MetricsScope>) -> (HeaderMap, &'static str) {
    (response_headers(), LIVE_BODY)
}

struct MetricsHttpError;

impl IntoResponse for MetricsHttpError {
    fn into_response(self) -> Response {
        crate::error::into_response(ApiErrorKind::Internal(BoundedInternalError::new(
            ["database"],
            false,
        )))
    }
}

/// Reads one durable snapshot and renders the complete metrics body.
pub async fn metrics(
    store: &MetricsSnapshotStore,
    identity_available: impl Future<Output = bool>,
    http_metrics: &[HttpMetricRow],
) -> Result<String, PersistenceError> {
    let snapshot = store.snapshot().await?;
    Ok(render(&snapshot, identity_available.await, http_metrics))
}

/// Deterministically renders a coherent durable snapshot and process metrics.
#[must_use]
pub fn render(
    snapshot: &MetricsSnapshot,
    identity_available: bool,
    http_metrics: &[HttpMetricRow],
) -> String {
    let mut body = String::from(
        "# HELP mb_queue_depth Due or queued durable operations.\n\
# TYPE mb_queue_depth gauge\n\
# HELP mb_queue_in_flight Durable operations with an active or expired lease.\n\
# TYPE mb_queue_in_flight gauge\n\
# HELP mb_queue_dead_letters Durable operations in the dead-letter state.\n\
# TYPE mb_queue_dead_letters gauge\n\
# HELP mb_queue_oldest_due_age_seconds Age of the oldest due durable operation.\n\
# TYPE mb_queue_oldest_due_age_seconds gauge\n",
    );
    for metric in &snapshot.queues {
        body.push_str(&format!("mb_queue_depth{{queue=\"{}\"}} {}\nmb_queue_in_flight{{queue=\"{}\"}} {}\nmb_queue_dead_letters{{queue=\"{}\"}} {}\nmb_queue_oldest_due_age_seconds{{queue=\"{}\"}} {}\n", metric.queue, metric.depth, metric.queue, metric.in_flight, metric.queue, metric.dead_letters, metric.queue, metric.oldest_due_age_seconds));
    }
    body.push_str("# HELP mb_operation_admissions_total Durable operations admitted by closed operation kind.\n# TYPE mb_operation_admissions_total counter\n# HELP mb_operation_completions_total Durable operations completed successfully by closed operation kind.\n# TYPE mb_operation_completions_total counter\n# HELP mb_operation_retries_total Durable operation retries derived from persisted attempts by closed operation kind.\n# TYPE mb_operation_retries_total counter\n# HELP mb_operation_dead_letters Durable operations in the dead-letter state by closed operation kind.\n# TYPE mb_operation_dead_letters gauge\n# HELP mb_operation_expired_leases In-flight durable operations with expired leases by closed operation kind.\n# TYPE mb_operation_expired_leases gauge\n");
    for metric in &snapshot.operation_lifecycle {
        body.push_str(&format!("mb_operation_admissions_total{{kind=\"{}\"}} {}\nmb_operation_completions_total{{kind=\"{}\"}} {}\nmb_operation_retries_total{{kind=\"{}\"}} {}\nmb_operation_dead_letters{{kind=\"{}\"}} {}\nmb_operation_expired_leases{{kind=\"{}\"}} {}\n", metric.kind, metric.admissions, metric.kind, metric.completions, metric.kind, metric.retries, metric.kind, metric.dead_letters, metric.kind, metric.expired_leases));
    }
    body.push_str(
        "# HELP mb_worker_fresh Fresh worker heartbeats by queue.\n# TYPE mb_worker_fresh gauge\n",
    );
    for metric in &snapshot.workers {
        body.push_str(&format!(
            "mb_worker_fresh{{queue=\"{}\"}} {}\n",
            metric.queue, metric.count
        ));
    }
    for metric in &snapshot.adoptions {
        body.push_str(&format!(
            "mb_release_adoptions{{state=\"{}\"}} {}\n",
            metric.state, metric.count
        ));
    }
    body.push_str("# HELP mb_integration_instances Connected integration instances by bounded integration and health.\n# TYPE mb_integration_instances gauge\n");
    for metric in &snapshot.integrations {
        body.push_str(&format!(
            "mb_integration_instances{{integration=\"{}\",health=\"{}\"}} {}\n",
            metric.service, metric.health, metric.count
        ));
    }
    let identity_health = if identity_available {
        "ready"
    } else {
        "failed"
    };
    body.push_str(&format!(
        "mb_integration_instances{{integration=\"rauthy\",health=\"{identity_health}\"}} 1\n"
    ));
    body.push_str(&format!(
        "mb_abandoned_operation_leases {}\nmb_backup_freshness_seconds {}\nmb_restore_rehearsal_age_seconds {}\n",
        snapshot.abandoned_operation_leases,
        snapshot.backup_age_seconds.unwrap_or(-1.0),
        snapshot.rehearsal_age_seconds.unwrap_or(-1.0)
    ));
    body.push_str("# HELP mb_http_requests_total HTTP requests by templated route and status class.\n# TYPE mb_http_requests_total counter\n# HELP mb_http_latency_seconds_sum Accumulated HTTP latency by templated route and status class.\n# TYPE mb_http_latency_seconds_sum counter\n");
    let mut http_metrics = http_metrics.iter().collect::<Vec<_>>();
    http_metrics.sort_by(|left, right| {
        (&left.route, left.status_class).cmp(&(&right.route, right.status_class))
    });
    for metric in http_metrics {
        body.push_str(&format!("mb_http_requests_total{{route=\"{}\",status_class=\"{}xx\"}} {}\nmb_http_latency_seconds_sum{{route=\"{}\",status_class=\"{}xx\"}} {}\n", metric.route, metric.status_class, metric.requests, metric.route, metric.status_class, metric.latency_micros as f64 / 1_000_000.0));
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_and_headers_preserve_the_exact_internal_contract() {
        assert_eq!(
            route_specs(),
            [
                MetricsRouteSpec {
                    path: "/internal/metrics",
                    handler: "metrics::metrics",
                },
                MetricsRouteSpec {
                    path: "/internal/metrics/live",
                    handler: "metrics::live_metrics",
                },
            ]
        );
        let headers = response_headers();
        assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), CONTENT_TYPE);
        assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), CACHE_CONTROL);
        assert!(!headers.contains_key(header::ETAG));
    }
}
