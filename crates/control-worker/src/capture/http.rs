//! Shared transport policy for invoice provider adapters.

use std::collections::HashMap;

use reqwest::header::HeaderValue;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;

/// Adds the active W3C trace context to an outbound provider request.
pub(crate) trait TraceRequestBuilderExt: Sized {
    fn with_current_trace_context(self) -> Self;
}

impl TraceRequestBuilderExt for reqwest::RequestBuilder {
    fn with_current_trace_context(self) -> Self {
        let mut carrier = HashMap::new();
        opentelemetry::global::get_text_map_propagator(|propagator| {
            propagator.inject_context(&tracing::Span::current().context(), &mut carrier);
        });
        let mut request = self;
        let mut injected = false;
        if let Some(value) = carrier.get("traceparent") {
            match HeaderValue::from_str(value) {
                Ok(mut value) => {
                    value.set_sensitive(true);
                    request = request.header("traceparent", value);
                    injected = true;
                }
                Err(_) => tracing::warn!(
                    error_class = "outbound_trace_parent_invalid",
                    "outbound HTTP trace context was not injected"
                ),
            }
        }
        if injected && let Some(value) = carrier.get("tracestate") {
            match HeaderValue::from_str(value) {
                Ok(mut value) => {
                    value.set_sensitive(true);
                    request = request.header("tracestate", value);
                }
                Err(_) => tracing::warn!(
                    error_class = "outbound_trace_state_invalid",
                    "outbound trace state was not injected"
                ),
            }
        }
        tracing::trace!(
            trace_parent_injected = injected,
            "outbound HTTP trace context prepared"
        );
        request
    }
}
