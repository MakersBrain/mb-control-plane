use super::*;

use control_api::metrics::HttpMetricRow;
use control_persistence::api_metrics::MetricsSnapshotStore;

use super::routes::{InternalRouteAccess, InternalRouteAuthority};

fn response_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(control_api::metrics::CONTENT_TYPE),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(control_api::metrics::CACHE_CONTROL),
    );
    headers
}

pub(super) async fn metrics(
    State(state): State<Arc<AppState>>,
    Extension(authority): Extension<InternalRouteAuthority>,
) -> ApiResult<(HeaderMap, String)> {
    authority.require(InternalRouteAccess::MetricsReader, None)?;
    let http_metrics = HTTP_METRICS
        .get_or_init(|| Mutex::new(std::collections::HashMap::new()))
        .lock()
        .map(|metrics| {
            let mut rows = metrics
                .iter()
                .map(|((route, status_class), metric)| HttpMetricRow {
                    route: route.clone(),
                    status_class: *status_class,
                    requests: metric.requests,
                    latency_micros: metric.latency_micros,
                })
                .collect::<Vec<_>>();
            rows.sort_by(|left, right| {
                (&left.route, left.status_class).cmp(&(&right.route, right.status_class))
            });
            rows
        })
        .unwrap_or_default();
    let body = control_api::metrics::metrics(
        &MetricsSnapshotStore::new(state.store.clone()),
        state.auth.ready(),
        &http_metrics,
    )
    .await?;
    Ok((response_headers(), body))
}

pub(super) async fn live_metrics(
    Extension(authority): Extension<InternalRouteAuthority>,
) -> ApiResult<(HeaderMap, &'static str)> {
    authority.require(InternalRouteAccess::MetricsReader, None)?;
    Ok((response_headers(), control_api::metrics::LIVE_BODY))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_headers_are_exact_and_have_no_etag() {
        let headers = response_headers();
        assert_eq!(
            headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some(control_api::metrics::CONTENT_TYPE)
        );
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some(control_api::metrics::CACHE_CONTROL)
        );
        assert!(!headers.contains_key(header::ETAG));
    }
}
