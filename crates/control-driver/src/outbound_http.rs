use opentelemetry::global;
use reqwest::header::HeaderValue;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;

pub(crate) trait TraceRequestBuilderExt: Sized {
    fn with_current_trace_context(self) -> Self;
}

impl TraceRequestBuilderExt for reqwest::RequestBuilder {
    fn with_current_trace_context(self) -> Self {
        let mut headers = std::collections::HashMap::new();
        global::get_text_map_propagator(|propagator| {
            propagator.inject_context(&tracing::Span::current().context(), &mut headers);
        });
        let mut request = self;
        if let Some(value) = headers.get("traceparent") {
            if let Ok(mut header) = HeaderValue::from_str(value) {
                header.set_sensitive(true);
                request = request.header("traceparent", header);
                if let Some(state) = headers.get("tracestate")
                    && let Ok(mut header) = HeaderValue::from_str(state)
                {
                    header.set_sensitive(true);
                    request = request.header("tracestate", header);
                }
            }
        }
        request
    }
}
