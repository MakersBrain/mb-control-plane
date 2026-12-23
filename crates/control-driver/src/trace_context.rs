use std::collections::HashMap;

use opentelemetry::global;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;

pub(crate) fn current_extraction_trace_context()
-> Option<control_domain::extraction_client::TraceContext> {
    let mut carrier = HashMap::new();
    global::get_text_map_propagator(|propagator| {
        propagator.inject_context(&tracing::Span::current().context(), &mut carrier);
    });
    let parent = carrier.get("traceparent")?;
    control_domain::extraction_client::TraceContext::try_new(
        parent,
        carrier.get("tracestate").map(String::as_str),
    )
    .ok()
}
