use control_persistence::W3cTraceContext;
use reqwest::header::HeaderValue;
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

pub(crate) fn extraction_broker_service_client() -> Result<reqwest::Client, reqwest::Error> {
    internal_service_builder("mb-control-plane/extraction-broker").build()
}

pub(crate) fn deployment_driver_client(
    timeout: Duration,
    socket: Option<&Path>,
) -> Result<reqwest::Client, reqwest::Error> {
    let builder = internal_service_builder("mb-control-plane/deployment-driver").timeout(timeout);
    match socket {
        Some(socket) => builder.unix_socket(socket).build(),
        None => builder.build(),
    }
}

fn internal_service_builder(user_agent: &'static str) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .user_agent(user_agent)
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
}

pub(crate) struct TraceInjection {
    pub(crate) request: reqwest::RequestBuilder,
    pub(crate) parent_injected: bool,
    pub(crate) failure: Option<TraceInjectionFailure>,
}

#[derive(Clone, Copy)]
pub(crate) enum TraceInjectionFailure {
    Parent,
    State,
}

pub(crate) fn inject_trace_context(
    mut request: reqwest::RequestBuilder,
    trace: &W3cTraceContext,
) -> TraceInjection {
    let mut parent_injected = false;
    let mut failure = None;
    if let Some(parent) = trace.trace_parent.as_deref() {
        match valid_trace_parent(parent)
            .then(|| sensitive_header(parent))
            .flatten()
        {
            Some(value) => {
                request = request.header("traceparent", value);
                parent_injected = true;
            }
            None => failure = Some(TraceInjectionFailure::Parent),
        }
    }
    if parent_injected && let Some(state) = trace.trace_state.as_deref() {
        match valid_trace_state(state)
            .then(|| sensitive_header(state))
            .flatten()
        {
            Some(value) => request = request.header("tracestate", value),
            None => failure = Some(TraceInjectionFailure::State),
        }
    }
    TraceInjection {
        request,
        parent_injected,
        failure,
    }
}

pub(crate) fn inject_reported_trace_context(
    request: reqwest::RequestBuilder,
    trace: &W3cTraceContext,
) -> reqwest::RequestBuilder {
    let injection = inject_trace_context(request, trace);
    match injection.failure {
        Some(TraceInjectionFailure::Parent) => tracing::warn!(
            error_class = "outbound_trace_parent_invalid",
            "outbound trace context was not injected"
        ),
        Some(TraceInjectionFailure::State) => tracing::warn!(
            error_class = "outbound_trace_state_invalid",
            "outbound trace state was not injected"
        ),
        None => {}
    }
    tracing::trace!(
        trace_parent_injected = injection.parent_injected,
        "outbound HTTP trace context prepared"
    );
    injection.request
}

fn valid_trace_parent(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 55 || bytes[2] != b'-' {
        return false;
    }
    if bytes[35] != b'-' || bytes[52] != b'-' {
        return false;
    }

    let version = &bytes[..2];
    lowercase_hex(version)
        && version != b"ff"
        && lowercase_hex(&bytes[3..35])
        && bytes[3..35].iter().any(|byte| *byte != b'0')
        && lowercase_hex(&bytes[36..52])
        && bytes[36..52].iter().any(|byte| *byte != b'0')
        && lowercase_hex(&bytes[53..55])
        && if version == b"00" {
            bytes.len() == 55
        } else {
            bytes.len() == 55 || (bytes.get(55) == Some(&b'-') && bytes.len() > 56)
        }
}

fn lowercase_hex(value: &[u8]) -> bool {
    value
        .iter()
        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn valid_trace_state(value: &str) -> bool {
    if value.len() > 512 {
        return false;
    }
    let mut keys = HashSet::new();
    let mut count = 0;
    for member in value.split(',') {
        count += 1;
        if count > 32 {
            return false;
        }
        let member = member.trim_matches([' ', '\t']);
        if member.is_empty() {
            continue;
        }
        let Some((key, member_value)) = member.split_once('=') else {
            return false;
        };
        if !valid_trace_state_key(key)
            || !valid_trace_state_value(member_value)
            || !keys.insert(key)
        {
            return false;
        }
    }
    true
}

fn valid_trace_state_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    (1..=256).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..].iter().all(|byte| trace_key_byte(*byte))
}

fn trace_key_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase()
        || byte.is_ascii_digit()
        || matches!(byte, b'_' | b'-' | b'*' | b'/' | b'@')
}

fn valid_trace_state_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=256).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| matches!(byte, 0x20..=0x7e) && !matches!(byte, b',' | b'='))
        && matches!(bytes[bytes.len() - 1], 0x21..=0x7e)
        && !matches!(bytes[bytes.len() - 1], b',' | b'=')
}

fn sensitive_header(value: &str) -> Option<HeaderValue> {
    let mut value = HeaderValue::from_str(value).ok()?;
    value.set_sensitive(true);
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(trace_parent: &str, trace_state: Option<&str>) -> reqwest::Request {
        inject_trace_context(
            reqwest::Client::new().get("https://worker.example.test/effect"),
            &W3cTraceContext {
                trace_parent: Some(trace_parent.into()),
                trace_state: trace_state.map(str::to_owned),
            },
        )
        .request
        .build()
        .unwrap()
    }

    #[test]
    fn trace_parent_rejects_malformed_values_and_zero_ids() {
        for invalid in [
            "not-a-traceparent",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-G1",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-",
        ] {
            let request = request(invalid, Some("vendor=value"));
            assert!(!request.headers().contains_key("traceparent"));
            assert!(!request.headers().contains_key("tracestate"));
        }
    }

    #[test]
    fn trace_parent_accepts_level_two_flags_and_future_versions() {
        for valid in [
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-02",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-03",
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-fe",
            "7e-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-03-future-field",
        ] {
            let request = request(valid, None);
            assert_eq!(request.headers()["traceparent"], valid);
        }
    }

    #[test]
    fn header_safe_invalid_trace_state_is_not_sent() {
        let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        for invalid in [
            "Upper=value",
            "vendor=",
            "vendor=value=extra",
            "vendor=value,vendor=duplicate",
            "vendor=bad\tvalue",
        ] {
            let request = request(parent, Some(invalid));
            assert!(request.headers().contains_key("traceparent"));
            assert!(!request.headers().contains_key("tracestate"));
        }
    }

    #[test]
    fn trace_state_accepts_empty_members_and_preserves_ows() {
        let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        for valid in ["", " \t", ", vendor=value,\t", "1tenant@system=value"] {
            let request = request(parent, Some(valid));
            assert_eq!(request.headers()["tracestate"], valid);
        }
    }

    #[test]
    fn trace_state_enforces_member_key_value_and_total_boundaries() {
        let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let members_32 = (0..32)
            .map(|index| format!("k{index}=v"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            request(parent, Some(&members_32))
                .headers()
                .contains_key("tracestate")
        );
        let members_33 = format!("{members_32},overflow=v");
        assert!(
            !request(parent, Some(&members_33))
                .headers()
                .contains_key("tracestate")
        );

        let key_256 = format!("a{}", "k".repeat(255));
        assert!(
            request(parent, Some(&format!("{key_256}=v")))
                .headers()
                .contains_key("tracestate")
        );
        let key_257 = format!("a{}", "k".repeat(256));
        assert!(
            !request(parent, Some(&format!("{key_257}=v")))
                .headers()
                .contains_key("tracestate")
        );

        let value_256 = "v".repeat(256);
        assert!(
            request(parent, Some(&format!("a={value_256}")))
                .headers()
                .contains_key("tracestate")
        );
        let value_257 = "v".repeat(257);
        assert!(
            !request(parent, Some(&format!("a={value_257}")))
                .headers()
                .contains_key("tracestate")
        );

        let bytes_512 = format!("a={},b={}", "x".repeat(253), "y".repeat(254));
        assert_eq!(bytes_512.len(), 512);
        assert!(
            request(parent, Some(&bytes_512))
                .headers()
                .contains_key("tracestate")
        );
        let bytes_513 = format!("{bytes_512}z");
        assert!(
            !request(parent, Some(&bytes_513))
                .headers()
                .contains_key("tracestate")
        );
    }

    #[test]
    fn valid_trace_context_is_sensitive_and_request_local() {
        let request = request(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            Some("vendor=value,tenant@system=opaque-1"),
        );
        assert!(request.headers()["traceparent"].is_sensitive());
        assert!(request.headers()["tracestate"].is_sensitive());
    }
}
