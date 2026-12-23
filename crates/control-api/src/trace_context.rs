//! Validation of inbound W3C trace context headers.

use std::collections::HashMap;

use axum::http::HeaderMap;
use opentelemetry::propagation::Extractor;
use opentelemetry::trace::TraceContextExt as _;
use thiserror::Error;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;

/// Captures the current request span's validated W3C context for durable work.
pub fn current_trace_context() -> control_persistence::W3cTraceContext {
    let mut carrier = HashMap::new();
    opentelemetry::global::get_text_map_propagator(|propagator| {
        propagator.inject_context(&tracing::Span::current().context(), &mut carrier);
    });
    control_persistence::W3cTraceContext {
        trace_parent: carrier.remove("traceparent"),
        trace_state: carrier.remove("tracestate"),
    }
}

/// Converts the active span into the validated extraction-client carrier.
#[must_use]
pub fn current_extraction_trace_context() -> Option<control_domain::extraction_client::TraceContext>
{
    let context = current_trace_context();
    let parent = context.trace_parent.as_deref()?;
    control_domain::extraction_client::TraceContext::try_new(parent, context.trace_state.as_deref())
        .ok()
}

struct HeaderExtractor<'a>(&'a HeaderMap);

impl Extractor for HeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|value| value.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(axum::http::HeaderName::as_str).collect()
    }
}

/// An explicitly supplied trace context is malformed or invalid.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("inbound trace context is invalid")]
pub struct TraceContextError;

/// Extracts an optional validated remote trace context from HTTP headers.
pub fn remote_trace_context(
    headers: &HeaderMap,
) -> Result<Option<opentelemetry::Context>, TraceContextError> {
    if !headers.contains_key("traceparent") {
        return Ok(None);
    }
    let context = opentelemetry::global::get_text_map_propagator(|propagator| {
        propagator.extract(&HeaderExtractor(headers))
    });
    context
        .span()
        .span_context()
        .is_valid()
        .then_some(context)
        .ok_or(TraceContextError)
        .map(Some)
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn explicitly_supplied_context_is_validated_before_attachment() {
        opentelemetry::global::set_text_map_propagator(
            opentelemetry_sdk::propagation::TraceContextPropagator::new(),
        );
        let mut headers = HeaderMap::new();
        assert!(remote_trace_context(&headers).unwrap().is_none());
        headers.insert(
            "traceparent",
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        headers.insert("tracestate", HeaderValue::from_static("vendor=value"));
        let context = remote_trace_context(&headers).unwrap().unwrap();
        assert!(context.span().span_context().is_remote());
        assert_eq!(
            context.span().span_context().trace_id().to_string(),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        headers.insert(
            "traceparent",
            HeaderValue::from_static("subject@example.test"),
        );
        assert!(matches!(
            remote_trace_context(&headers),
            Err(TraceContextError)
        ));
    }
}
