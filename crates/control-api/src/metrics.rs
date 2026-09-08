//! Internal Prometheus metrics application projection.

use control_persistence::PersistenceError;
use control_persistence::api_metrics::{MetricsSnapshot, MetricsSnapshotStore};
use std::future::Future;

/// Prometheus text exposition content type.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";
/// Cache directive for every metrics response.
pub const CACHE_CONTROL: &str = "no-store";
/// Exact live-probe metrics response body.
pub const LIVE_BODY: &str = "# TYPE mb_application_live gauge\nmb_application_live 1\n";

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
