//! Authenticated, bounded privacy-processor transport.

use std::sync::Arc;
use std::time::Duration;

use control_domain::IntegrationError;
use reqwest::header::HeaderValue;
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

/// Adds composition-owned trace metadata to an outbound request.
pub type RequestDecorator =
    Arc<dyn Fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder + Send + Sync>;

/// Startup validation failure for a privacy processor capability.
#[derive(Debug, Error)]
pub enum PrivacyClientConfigError {
    /// Endpoint was not an absolute HTTP(S) URL.
    #[error("privacy processor URL must be absolute HTTP(S)")]
    Endpoint,
    /// Bearer material was empty or invalid.
    #[error("privacy processor authorization is invalid")]
    Authorization,
}

/// Validated privacy processor transport. This type intentionally omits Debug.
#[derive(Clone)]
pub struct PrivacyProcessorClient {
    http: reqwest::Client,
    endpoint: Url,
    authorization: HeaderValue,
    timeout: Duration,
    decorate: RequestDecorator,
}

impl PrivacyProcessorClient {
    /// Validates composition-owned endpoint and bearer material.
    pub fn try_from_parts(
        http: reqwest::Client,
        endpoint: &str,
        token: &str,
        timeout: Duration,
        decorate: RequestDecorator,
    ) -> Result<Self, PrivacyClientConfigError> {
        let endpoint = Url::parse(endpoint.trim_end_matches('/'))
            .map_err(|_| PrivacyClientConfigError::Endpoint)?;
        if !matches!(endpoint.scheme(), "http" | "https") || endpoint.host_str().is_none() {
            return Err(PrivacyClientConfigError::Endpoint);
        }
        if token.trim().is_empty() {
            return Err(PrivacyClientConfigError::Authorization);
        }
        let mut authorization = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| PrivacyClientConfigError::Authorization)?;
        authorization.set_sensitive(true);
        Ok(Self {
            http,
            endpoint,
            authorization,
            timeout,
            decorate,
        })
    }

    /// Builds a capability from already validated sensitive parts.
    pub fn from_sensitive_parts(
        http: reqwest::Client,
        endpoint: Url,
        mut authorization: HeaderValue,
        timeout: Duration,
        decorate: RequestDecorator,
    ) -> Result<Self, PrivacyClientConfigError> {
        if !matches!(endpoint.scheme(), "http" | "https") || endpoint.host_str().is_none() {
            return Err(PrivacyClientConfigError::Endpoint);
        }
        if authorization.to_str().is_err() || authorization.as_bytes().is_empty() {
            return Err(PrivacyClientConfigError::Authorization);
        }
        authorization.set_sensitive(true);
        Ok(Self {
            http,
            endpoint,
            authorization,
            timeout,
            decorate,
        })
    }

    /// Requests one idempotent workshop-scoped processor export.
    pub async fn export(
        &self,
        workshop_id: Uuid,
        request_id: Uuid,
        maximum_bytes: usize,
    ) -> Result<Value, IntegrationError> {
        if maximum_bytes == 0 {
            return Err(IntegrationError::TooLarge);
        }
        let url = self
            .endpoint
            .join(&format!("/v1/privacy/{workshop_id}/export"))
            .map_err(|_| IntegrationError::ContractDrift)?;
        if url.origin() != self.endpoint.origin() {
            return Err(IntegrationError::ContractDrift);
        }
        let response = (self.decorate)(
            self.http
                .post(url)
                .header(reqwest::header::AUTHORIZATION, self.authorization.clone())
                .timeout(self.timeout)
                .json(&json!({"request_id":request_id})),
        )
        .send()
        .await
        .map_err(|error| {
            if error.is_connect() || error.is_builder() {
                IntegrationError::Unavailable
            } else {
                IntegrationError::UnknownOutcome
            }
        })?;
        let status = response.status();
        let bytes = bounded_body(response, maximum_bytes)
            .await
            .map_err(|_| IntegrationError::UnknownOutcome)?;
        if !status.is_success() {
            return Err(classify_status(status));
        }
        serde_json::from_slice(&bytes).map_err(|_| IntegrationError::UnknownOutcome)
    }
}

async fn bounded_body(mut response: reqwest::Response, maximum: usize) -> Result<Vec<u8>, ()> {
    if response
        .content_length()
        .is_some_and(|length| length > maximum as u64)
    {
        return Err(());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if body.len().saturating_add(chunk.len()) > maximum {
            return Err(());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn classify_status(status: reqwest::StatusCode) -> IntegrationError {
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

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn client(endpoint: &str, timeout: Duration) -> PrivacyProcessorClient {
        PrivacyProcessorClient::try_from_parts(
            reqwest::Client::new(),
            endpoint,
            "private-fixture-token",
            timeout,
            Arc::new(|request| request.header("x-trace-fixture", "present")),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn live_transport_uses_exact_auth_path_body_and_bounded_response() {
        let server = MockServer::start().await;
        let workshop = Uuid::new_v4();
        let request = Uuid::new_v4();
        Mock::given(method("POST"))
            .and(path(format!("/v1/privacy/{workshop}/export")))
            .and(header("authorization", "Bearer private-fixture-token"))
            .and(header("x-trace-fixture", "present"))
            .and(body_json(json!({"request_id":request})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"records":[]})))
            .expect(1)
            .mount(&server)
            .await;

        assert_eq!(
            client(&server.uri(), Duration::from_secs(2))
                .export(workshop, request, 1024)
                .await
                .unwrap(),
            json!({"records":[]})
        );
    }

    #[tokio::test]
    async fn ambiguous_timeout_and_success_decode_failure_are_unknown() {
        let delayed = MockServer::start().await;
        let malformed = MockServer::start().await;
        let workshop = Uuid::new_v4();
        let request = Uuid::new_v4();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(100)))
            .mount(&delayed)
            .await;
        assert_eq!(
            client(&delayed.uri(), Duration::from_millis(5))
                .export(workshop, request, 1024)
                .await,
            Err(IntegrationError::UnknownOutcome)
        );
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string("private-fixture-token"))
            .mount(&malformed)
            .await;
        assert_eq!(
            client(&malformed.uri(), Duration::from_secs(2))
                .export(workshop, request, 1024)
                .await,
            Err(IntegrationError::UnknownOutcome)
        );
    }

    #[test]
    fn sensitive_authorization_is_redacted_from_request_debug_output() {
        let client = client("https://privacy.example.test", Duration::from_secs(2));
        let request = (client.decorate)(
            client
                .http
                .post(client.endpoint.clone())
                .header(reqwest::header::AUTHORIZATION, client.authorization.clone()),
        )
        .build()
        .unwrap();
        let rendered = format!("{request:?}");
        assert!(!rendered.contains("private-fixture-token"));
    }
}
