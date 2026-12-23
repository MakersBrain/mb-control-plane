//! Worker-owned Rauthy identity administration capability.

use std::sync::OnceLock;
use std::time::Duration;

use control_domain::IntegrationError;
use control_persistence::W3cTraceContext;
use futures_util::StreamExt as _;
use reqwest::{StatusCode, Url};
use serde_json::Value;

use crate::config::RauthyInputs;

const MAXIMUM_RESPONSE_BYTES: usize = 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

static HTTP: OnceLock<Result<reqwest::Client, ()>> = OnceLock::new();

/// Authenticated Rauthy administration capability used by membership workers.
///
/// This type intentionally has no `Debug` implementation because it owns a
/// sensitive provider credential.
#[derive(Clone)]
pub struct RauthyClient {
    http: reqwest::Client,
    base_url: Url,
    authorization: reqwest::header::HeaderValue,
    timeout: Duration,
}

impl RauthyClient {
    /// Consumes validated startup inputs into a reusable provider capability.
    ///
    /// # Errors
    ///
    /// Returns [`IntegrationError::ContractDrift`] when the credential cannot
    /// form an HTTP header and [`IntegrationError::Unavailable`] when the
    /// process-scoped transport cannot be constructed.
    pub fn from_inputs(inputs: RauthyInputs, timeout: Duration) -> Result<Self, IntegrationError> {
        let (base_url, key) = inputs.into_parts();
        Self::from_parts(base_url, key, timeout)
    }

    fn from_parts(base_url: Url, key: String, timeout: Duration) -> Result<Self, IntegrationError> {
        if !matches!(base_url.scheme(), "http" | "https")
            || base_url.host_str().is_none()
            || !base_url.username().is_empty()
            || base_url.password().is_some()
            || base_url.query().is_some()
            || base_url.fragment().is_some()
        {
            return Err(IntegrationError::ContractDrift);
        }
        // Url::join treats a base without a trailing slash as a file. Keep the
        // slash so `users/{id}` stays below `/auth/v1/`.
        let base_url = Url::parse(&format!("{}/", base_url.as_str().trim_end_matches('/')))
            .map_err(|_| IntegrationError::ContractDrift)?;
        let mut authorization = reqwest::header::HeaderValue::from_str(&format!("API-Key {key}"))
            .map_err(|_| IntegrationError::ContractDrift)?;
        drop(key);
        authorization.set_sensitive(true);
        let http = HTTP
            .get_or_init(|| {
                reqwest::Client::builder()
                    .connect_timeout(CONNECT_TIMEOUT)
                    .redirect(reqwest::redirect::Policy::none())
                    .user_agent("mb-membership-worker")
                    .build()
                    .map_err(|_| ())
            })
            .as_ref()
            .cloned()
            .map_err(|()| IntegrationError::Unavailable)?;
        Ok(Self {
            http,
            base_url,
            authorization,
            timeout,
        })
    }

    /// Reconciles the exact durable identity snapshot with Rauthy.
    ///
    /// Active identities are observed only. Inactive identities are observed
    /// before their sessions are revoked, preserving established effect order.
    pub async fn reconcile_identity(
        &self,
        subject: &str,
        expected_email: &str,
        active: bool,
        trace: &W3cTraceContext,
    ) -> Result<(), IntegrationError> {
        self.observe_user(subject, expected_email, trace).await?;
        if !active {
            self.revoke_sessions(subject, trace).await?;
        }
        Ok(())
    }

    fn request(
        &self,
        method: reqwest::Method,
        url: Url,
        trace: &W3cTraceContext,
    ) -> reqwest::RequestBuilder {
        crate::outbound_http::inject_reported_trace_context(
            self.http
                .request(method, url)
                .header(reqwest::header::AUTHORIZATION, self.authorization.clone())
                .timeout(self.timeout),
            trace,
        )
    }

    async fn observe_user(
        &self,
        subject: &str,
        expected_email: &str,
        trace: &W3cTraceContext,
    ) -> Result<(), IntegrationError> {
        let url = self
            .base_url
            .join(&format!("users/{subject}"))
            .map_err(|_| IntegrationError::ContractDrift)?;
        let response = self
            .request(reqwest::Method::GET, url, trace)
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        let status = response.status();
        let bytes = bounded_body(response, MAXIMUM_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(classify_status(status));
        }
        let user: Value =
            serde_json::from_slice(&bytes).map_err(|_| IntegrationError::ContractDrift)?;
        if user.get("id").and_then(Value::as_str) != Some(subject)
            || user
                .get("email")
                .and_then(Value::as_str)
                .map(str::to_lowercase)
                != Some(expected_email.to_lowercase())
        {
            return Err(IntegrationError::ContractDrift);
        }
        Ok(())
    }

    async fn revoke_sessions(
        &self,
        subject: &str,
        trace: &W3cTraceContext,
    ) -> Result<(), IntegrationError> {
        let url = self
            .base_url
            .join(&format!("users/{subject}/logout"))
            .map_err(|_| IntegrationError::ContractDrift)?;
        let response = self
            .request(reqwest::Method::POST, url, trace)
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    IntegrationError::UnknownOutcome
                } else {
                    IntegrationError::Unavailable
                }
            })?;
        if response.status().is_success() || response.status() == StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(classify_status(response.status()))
        }
    }
}

fn classify_status(status: StatusCode) -> IntegrationError {
    match status.as_u16() {
        400 | 409 | 422 => IntegrationError::Rejected,
        401 | 403 => IntegrationError::Unauthorized,
        404 => IntegrationError::NotFound,
        413 => IntegrationError::TooLarge,
        429 => IntegrationError::RateLimited {
            retry_after_seconds: None,
        },
        500..=599 => IntegrationError::Unavailable,
        _ => IntegrationError::ContractDrift,
    }
}

async fn bounded_body(
    response: reqwest::Response,
    maximum: usize,
) -> Result<Vec<u8>, IntegrationError> {
    let announced = response.content_length();
    if announced.is_some_and(|size| size > maximum as u64) {
        return Err(IntegrationError::TooLarge);
    }
    let capacity = announced
        .and_then(|size| usize::try_from(size).ok())
        .unwrap_or(0)
        .min(maximum);
    let mut body = Vec::with_capacity(capacity);
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| IntegrationError::Unavailable)?;
        let next = body
            .len()
            .checked_add(chunk.len())
            .ok_or(IntegrationError::TooLarge)?;
        if next > maximum {
            return Err(IntegrationError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn client(server: &MockServer, timeout: Duration) -> RauthyClient {
        RauthyClient::from_parts(
            Url::parse(&format!("{}/auth/v1", server.uri())).unwrap(),
            "fixture-key".into(),
            timeout,
        )
        .unwrap()
    }

    fn trace() -> W3cTraceContext {
        W3cTraceContext {
            trace_parent: Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into()),
            trace_state: Some("vendor=membership".into()),
        }
    }

    #[test]
    fn construction_rejects_untrusted_origins_and_malformed_credentials() {
        for url in [
            "ftp://identity.example.test/auth/v1",
            "https://user@example.test/auth/v1",
            "https://identity.example.test/auth/v1?redirect=elsewhere",
        ] {
            assert!(matches!(
                RauthyClient::from_parts(
                    Url::parse(url).unwrap(),
                    "fixture-key".into(),
                    Duration::from_secs(2),
                ),
                Err(IntegrationError::ContractDrift)
            ));
        }
        assert!(matches!(
            RauthyClient::from_parts(
                Url::parse("https://identity.example.test/auth/v1").unwrap(),
                "malformed\nkey".into(),
                Duration::from_secs(2),
            ),
            Err(IntegrationError::ContractDrift)
        ));
    }

    #[tokio::test]
    async fn identity_reconciliation_preserves_observe_then_revoke_semantics() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/auth/v1/users/subject-1"))
            .and(header("authorization", "API-Key fixture-key"))
            .and(header("traceparent", trace().trace_parent.unwrap()))
            .and(header("tracestate", "vendor=membership"))
            .and(header("user-agent", "mb-membership-worker"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id":"subject-1","email":"Artisan@Example.Test"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/users/subject-1/logout"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        client(&server, Duration::from_secs(2))
            .reconcile_identity("subject-1", "artisan@example.test", false, &trace())
            .await
            .unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].method, reqwest::Method::GET);
        assert_eq!(requests[1].method, reqwest::Method::POST);
    }

    #[tokio::test]
    async fn user_observation_classifies_provider_failures_without_leaking_the_key() {
        for (status, expected) in [
            (401, IntegrationError::Unauthorized),
            (
                429,
                IntegrationError::RateLimited {
                    retry_after_seconds: None,
                },
            ),
            (503, IntegrationError::Unavailable),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/auth/v1/users/subject-1"))
                .and(header("authorization", "API-Key fixture-key"))
                .and(header("user-agent", "mb-membership-worker"))
                .respond_with(ResponseTemplate::new(status))
                .expect(1)
                .mount(&server)
                .await;
            assert_eq!(
                client(&server, Duration::from_secs(2))
                    .observe_user(
                        "subject-1",
                        "artisan@example.test",
                        &W3cTraceContext::default(),
                    )
                    .await,
                Err(expected)
            );
        }
    }

    #[tokio::test]
    async fn user_observation_rejects_identity_contract_drift_and_oversize() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/auth/v1/users/subject-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id":"another-subject","email":"artisan@example.test"
            })))
            .expect(1)
            .mount(&server)
            .await;
        assert_eq!(
            client(&server, Duration::from_secs(2))
                .observe_user(
                    "subject-1",
                    "artisan@example.test",
                    &W3cTraceContext::default(),
                )
                .await,
            Err(IntegrationError::ContractDrift)
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let response = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 2048];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let oversized = RauthyClient::from_parts(
            Url::parse(&format!("http://{address}/auth/v1")).unwrap(),
            "fixture-key".into(),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(
            oversized
                .observe_user(
                    "subject-1",
                    "artisan@example.test",
                    &W3cTraceContext::default(),
                )
                .await,
            Err(IntegrationError::TooLarge)
        );
        response.await.unwrap();
    }

    #[tokio::test]
    async fn session_revocation_timeout_is_unknown_and_absence_is_idempotent() {
        let absent = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&absent)
            .await;
        client(&absent, Duration::from_secs(2))
            .revoke_sessions("subject-1", &W3cTraceContext::default())
            .await
            .unwrap();

        let delayed = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(2)))
            // The client timeout must fire while the response is awaited, not
            // while connecting: a 10 ms budget could run out during the
            // connect on a loaded runner, which is a different outcome.
            .expect(0..=1)
            .mount(&delayed)
            .await;
        assert_eq!(
            client(&delayed, Duration::from_millis(250))
                .revoke_sessions("subject-1", &W3cTraceContext::default())
                .await,
            Err(IntegrationError::UnknownOutcome)
        );
    }

    #[tokio::test]
    async fn provider_redirect_is_not_followed_with_the_authorization_header() {
        let origin = MockServer::start().await;
        let credential_sink = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/auth/v1/users/subject-1"))
            .and(header("authorization", "API-Key fixture-key"))
            .respond_with(ResponseTemplate::new(302).insert_header(
                "location",
                format!("{}/credential-sink", credential_sink.uri()),
            ))
            .expect(1)
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path("/credential-sink"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&credential_sink)
            .await;

        assert_eq!(
            client(&origin, Duration::from_secs(2))
                .observe_user(
                    "subject-1",
                    "artisan@example.test",
                    &W3cTraceContext::default(),
                )
                .await,
            Err(IntegrationError::ContractDrift)
        );
    }

    #[test]
    fn pooled_transport_keeps_authorization_timeout_and_trace_request_local() {
        let base_url = Url::parse("https://identity.example.test/auth/v1").unwrap();
        let first = RauthyClient::from_parts(
            base_url.clone(),
            "first-fixture-key".into(),
            Duration::from_secs(7),
        )
        .unwrap();
        let second = RauthyClient::from_parts(
            base_url,
            "second-fixture-key".into(),
            Duration::from_secs(11),
        )
        .unwrap();
        let first_request = first
            .request(
                reqwest::Method::GET,
                first.base_url.join("users/one").unwrap(),
                &trace(),
            )
            .build()
            .unwrap();
        let second_request = second
            .request(
                reqwest::Method::GET,
                second.base_url.join("users/two").unwrap(),
                &W3cTraceContext {
                    trace_parent: Some("not-a-traceparent".into()),
                    trace_state: Some("vendor=must-not-send".into()),
                },
            )
            .build()
            .unwrap();

        assert_eq!(
            first_request.headers()[reqwest::header::AUTHORIZATION],
            "API-Key first-fixture-key"
        );
        assert_eq!(
            second_request.headers()[reqwest::header::AUTHORIZATION],
            "API-Key second-fixture-key"
        );
        assert!(first_request.headers()[reqwest::header::AUTHORIZATION].is_sensitive());
        assert!(first_request.headers()["traceparent"].is_sensitive());
        assert_eq!(first_request.timeout(), Some(&Duration::from_secs(7)));
        assert_eq!(second_request.timeout(), Some(&Duration::from_secs(11)));
        assert!(!second_request.headers().contains_key("traceparent"));
        assert!(!second_request.headers().contains_key("tracestate"));
    }
}
