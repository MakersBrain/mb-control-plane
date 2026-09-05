//! Authenticated extraction-broker transport owned by the worker application.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use control_contracts::{
    INVOICE_JOB_SCHEMA_VERSION, InvoiceCapabilities, InvoiceJobCreateRequest,
    InvoiceJobFailureStage, InvoiceJobStatusEnvelope, InvoiceJobTask, is_supported_schema_version,
};
use control_domain::IntegrationError;
use reqwest::header::HeaderValue;
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;

const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Adds composition-owned request metadata, such as the current trace context.
pub type RequestDecorator =
    Arc<dyn Fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder + Send + Sync>;

/// Authenticated, bounded extraction-broker capability.
#[derive(Clone)]
pub struct ExtractionBrokerClient {
    http: reqwest::Client,
    endpoint: Url,
    authorization: HeaderValue,
    timeout: Duration,
    decorate: RequestDecorator,
}

/// Concrete failure from the durable invoice-job protocol.
#[derive(Debug, PartialEq, Eq, Error)]
pub enum InvoiceJobClientError {
    /// Transport failed before any response was received.
    #[error("broker transport failed before a response was received")]
    Transport,
    /// A timed-out submission may have been accepted by the broker.
    #[error("broker request outcome is unknown")]
    UnknownOutcome,
    /// The broker returned a non-contract HTTP response.
    #[error("broker returned HTTP {0}")]
    Http(u16),
    /// A durable job reached a terminal broker failure.
    #[error("broker job failed during {stage:?}: {class}")]
    JobFailed {
        /// Pipeline stage that failed.
        stage: InvoiceJobFailureStage,
        /// Stable broker failure class.
        class: String,
        /// Whether the broker permits a retry.
        retryable: bool,
    },
    /// The broker response violated protocol v1.
    #[error("broker response violated the invoice job contract")]
    Contract,
}

/// Startup validation failure for an extraction-broker capability.
#[derive(Debug, Error)]
pub enum ExtractionClientConfigError {
    /// The endpoint was not an absolute HTTP(S) URL.
    #[error("extraction broker URL must be absolute HTTP(S)")]
    Endpoint,
    /// The bearer token was empty or could not be represented as a header.
    #[error("extraction broker token is invalid")]
    Authorization,
}

impl ExtractionBrokerClient {
    /// Validates endpoint and bearer material supplied by process composition.
    pub fn try_from_parts(
        http: reqwest::Client,
        endpoint: &str,
        token: &str,
        timeout: Duration,
        decorate: RequestDecorator,
    ) -> Result<Self, ExtractionClientConfigError> {
        let endpoint = Url::parse(endpoint.trim_end_matches('/'))
            .map_err(|_| ExtractionClientConfigError::Endpoint)?;
        if !matches!(endpoint.scheme(), "http" | "https") || endpoint.host_str().is_none() {
            return Err(ExtractionClientConfigError::Endpoint);
        }
        if token.trim().is_empty() {
            return Err(ExtractionClientConfigError::Authorization);
        }
        let mut authorization = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| ExtractionClientConfigError::Authorization)?;
        authorization.set_sensitive(true);
        Ok(Self::from_validated_parts(
            http,
            endpoint,
            authorization,
            timeout,
            decorate,
        ))
    }

    fn from_validated_parts(
        http: reqwest::Client,
        endpoint: Url,
        authorization: HeaderValue,
        timeout: Duration,
        decorate: RequestDecorator,
    ) -> Self {
        Self {
            http,
            endpoint,
            authorization,
            timeout,
            decorate,
        }
    }

    fn request(&self, method: reqwest::Method, url: Url) -> reqwest::RequestBuilder {
        (self.decorate)(
            self.http
                .request(method, url)
                .header(reqwest::header::AUTHORIZATION, self.authorization.clone())
                .timeout(self.timeout),
        )
    }

    /// Performs the legacy immediate invoice extraction request.
    pub async fn invoice(&self, source: &[u8], mimetype: &str) -> Result<Value, IntegrationError> {
        self.extract("invoice", source, mimetype, None).await
    }

    /// Reads broker capabilities and enforces the supported schema version.
    pub async fn invoice_capabilities(&self) -> Result<InvoiceCapabilities, InvoiceJobClientError> {
        let url = self
            .endpoint
            .join("/v1/invoice-capabilities")
            .map_err(|_| InvoiceJobClientError::Contract)?;
        let response = self
            .request(reqwest::Method::GET, url)
            .send()
            .await
            .map_err(|_| InvoiceJobClientError::Transport)?;
        let capabilities: InvoiceCapabilities = decode_invoice_response(response, false).await?;
        if !is_supported_schema_version(capabilities.schema_version) {
            return Err(InvoiceJobClientError::Contract);
        }
        Ok(capabilities)
    }

    /// Submits a durable protocol-v1 invoice job.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_invoice_job(
        &self,
        job_key: &str,
        source_sha256: &str,
        task: InvoiceJobTask,
        mimetype: &str,
        source: &[u8],
        pages: Option<&[u32]>,
        provider_policy: &[String],
    ) -> Result<InvoiceJobStatusEnvelope, InvoiceJobClientError> {
        let url = self
            .endpoint
            .join("/v1/invoice-jobs")
            .map_err(|_| InvoiceJobClientError::Contract)?;
        let request = InvoiceJobCreateRequest {
            schema_version: INVOICE_JOB_SCHEMA_VERSION,
            job_key: job_key.to_owned(),
            source_sha256: source_sha256.to_owned(),
            task,
            mimetype: mimetype.to_owned(),
            source_base64: base64::engine::general_purpose::STANDARD.encode(source),
            pages: pages.map(<[u32]>::to_vec),
            provider_policy: provider_policy.to_vec(),
        };
        let response = self
            .request(reqwest::Method::POST, url)
            .json(&request)
            .send()
            .await
            .map_err(map_invoice_job_post_error)?;
        decode_invoice_job_response(response, true).await
    }

    /// Reads one durable invoice job.
    pub async fn invoice_job(
        &self,
        job_key: &str,
    ) -> Result<InvoiceJobStatusEnvelope, InvoiceJobClientError> {
        let url = self.invoice_job_url(job_key)?;
        let response = self
            .request(reqwest::Method::GET, url)
            .send()
            .await
            .map_err(|_| InvoiceJobClientError::Transport)?;
        decode_invoice_job_response(response, false).await
    }

    /// Deletes one durable invoice job, returning its terminal receipt when present.
    pub async fn delete_invoice_job(
        &self,
        job_key: &str,
    ) -> Result<Option<InvoiceJobStatusEnvelope>, InvoiceJobClientError> {
        let url = self.invoice_job_url(job_key)?;
        let response = self
            .request(reqwest::Method::DELETE, url)
            .send()
            .await
            .map_err(map_invoice_job_post_error)?;
        if response.status() == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        let envelope: InvoiceJobStatusEnvelope = decode_invoice_response(response, true).await?;
        if !is_supported_schema_version(envelope.schema_version) {
            return Err(InvoiceJobClientError::UnknownOutcome);
        }
        Ok(Some(envelope))
    }

    fn invoice_job_url(&self, job_key: &str) -> Result<Url, InvoiceJobClientError> {
        let mut url = self
            .endpoint
            .join("/v1/invoice-jobs")
            .map_err(|_| InvoiceJobClientError::Contract)?;
        url.path_segments_mut()
            .map_err(|_| InvoiceJobClientError::Contract)?
            .push(job_key);
        Ok(url)
    }

    /// Checks general broker readiness.
    pub async fn ready(&self) -> Result<(), IntegrationError> {
        self.health("/health/ready").await
    }

    /// Checks optional vision-provider readiness.
    pub async fn vision_ready(&self) -> Result<(), IntegrationError> {
        self.health("/health/vision-ready").await
    }

    async fn health(&self, path: &str) -> Result<(), IntegrationError> {
        let url = self
            .endpoint
            .join(path)
            .map_err(|_| IntegrationError::ContractDrift)?;
        let response = self
            .request(reqwest::Method::GET, url)
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(classify_status(response.status()))
        }
    }

    /// Performs an inventory-label OCR request.
    pub async fn inventory_label(
        &self,
        source: &[u8],
        mimetype: &str,
        asset_id: &str,
    ) -> Result<Value, IntegrationError> {
        self.extract("inventory_label", source, mimetype, Some(asset_id))
            .await
    }

    /// Performs the optional multimodal inventory fallback request.
    pub async fn inventory_vision(
        &self,
        assets: &[(String, String, Vec<u8>)],
        ocr_tokens: &Value,
        provider_order: &[String],
    ) -> Result<Value, IntegrationError> {
        let url = self
            .endpoint
            .join("/v1/inventory-label/vision")
            .map_err(|_| IntegrationError::ContractDrift)?;
        let encoded = assets
            .iter()
            .map(|(asset_id, mimetype, source)| {
                json!({
                    "asset_id":asset_id,"mimetype":mimetype,
                    "source_base64":base64::engine::general_purpose::STANDARD.encode(source),
                })
            })
            .collect::<Vec<_>>();
        self.json_request(
            "/v1/inventory-label/vision",
            url,
            &json!({"assets":encoded,"ocr_tokens":ocr_tokens,"provider_order":provider_order}),
        )
        .await
    }

    /// Looks up one normalized product identity by GTIN.
    pub async fn product_lookup(
        &self,
        provider: &str,
        gtin14: &str,
    ) -> Result<Value, IntegrationError> {
        let url = self
            .endpoint
            .join("/v1/products/lookup")
            .map_err(|_| IntegrationError::ContractDrift)?;
        self.json_request(
            "/v1/products/lookup",
            url,
            &json!({"provider":provider,"gtin14":gtin14}),
        )
        .await
    }

    async fn json_request(
        &self,
        _path: &str,
        url: Url,
        payload: &Value,
    ) -> Result<Value, IntegrationError> {
        let response = self
            .request(reqwest::Method::POST, url)
            .json(payload)
            .send()
            .await
            .map_err(map_post_transport)?;
        decode_legacy_response(response).await
    }

    async fn extract(
        &self,
        task: &str,
        source: &[u8],
        mimetype: &str,
        asset_id: Option<&str>,
    ) -> Result<Value, IntegrationError> {
        let url = self
            .endpoint
            .join("/v1/extract")
            .map_err(|_| IntegrationError::ContractDrift)?;
        self.json_request(
            "/v1/extract",
            url,
            &json!({
                "task":task,"mimetype":mimetype,"asset_id":asset_id,
                "source_base64":base64::engine::general_purpose::STANDARD.encode(source),
            }),
        )
        .await
    }
}

fn map_post_transport(error: reqwest::Error) -> IntegrationError {
    if error.is_connect() || error.is_builder() {
        IntegrationError::Unavailable
    } else {
        IntegrationError::UnknownOutcome
    }
}

fn map_invoice_job_post_error(error: reqwest::Error) -> InvoiceJobClientError {
    if error.is_connect() || error.is_builder() {
        InvoiceJobClientError::Transport
    } else {
        InvoiceJobClientError::UnknownOutcome
    }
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

enum BodyReadError {
    TooLarge,
    Stream,
}

async fn bounded_body(
    mut response: reqwest::Response,
    maximum: usize,
) -> Result<Vec<u8>, BodyReadError> {
    let announced = response.content_length();
    if announced.is_some_and(|size| size > maximum as u64) {
        return Err(BodyReadError::TooLarge);
    }
    let capacity = announced
        .and_then(|size| usize::try_from(size).ok())
        .unwrap_or(0)
        .min(maximum);
    let mut body = Vec::with_capacity(capacity);
    while let Some(chunk) = response.chunk().await.map_err(|_| BodyReadError::Stream)? {
        let next = body
            .len()
            .checked_add(chunk.len())
            .ok_or(BodyReadError::TooLarge)?;
        if next > maximum {
            return Err(BodyReadError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn decode_legacy_response(response: reqwest::Response) -> Result<Value, IntegrationError> {
    let status = response.status();
    let body = bounded_body(response, MAX_RESPONSE_BYTES)
        .await
        .map_err(|_| IntegrationError::UnknownOutcome)?;
    if !status.is_success() {
        return Err(classify_status(status));
    }
    serde_json::from_slice(&body).map_err(|_| IntegrationError::UnknownOutcome)
}

async fn decode_invoice_response<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    effectful: bool,
) -> Result<T, InvoiceJobClientError> {
    let status = response.status();
    let body = bounded_body(response, MAX_RESPONSE_BYTES)
        .await
        .map_err(|_| {
            if effectful {
                InvoiceJobClientError::UnknownOutcome
            } else {
                InvoiceJobClientError::Contract
            }
        })?;
    if !status.is_success() {
        return Err(InvoiceJobClientError::Http(status.as_u16()));
    }
    serde_json::from_slice(&body).map_err(|_| {
        if effectful {
            InvoiceJobClientError::UnknownOutcome
        } else {
            InvoiceJobClientError::Contract
        }
    })
}

async fn decode_invoice_job_response(
    response: reqwest::Response,
    effectful: bool,
) -> Result<InvoiceJobStatusEnvelope, InvoiceJobClientError> {
    let status = response.status();
    let body = bounded_body(response, MAX_RESPONSE_BYTES)
        .await
        .map_err(|_| {
            if effectful {
                InvoiceJobClientError::UnknownOutcome
            } else {
                InvoiceJobClientError::Contract
            }
        })?;
    if let Ok(envelope) = serde_json::from_slice::<InvoiceJobStatusEnvelope>(&body) {
        if is_supported_schema_version(envelope.schema_version) {
            return Ok(envelope);
        }
        return Err(if effectful {
            InvoiceJobClientError::UnknownOutcome
        } else {
            InvoiceJobClientError::Contract
        });
    }
    if status.is_success() {
        Err(if effectful {
            InvoiceJobClientError::UnknownOutcome
        } else {
            InvoiceJobClientError::Contract
        })
    } else {
        Err(InvoiceJobClientError::Http(status.as_u16()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn live_client(endpoint: &str, timeout: Duration) -> ExtractionBrokerClient {
        ExtractionBrokerClient::try_from_parts(
            reqwest::Client::builder()
                .user_agent("mb-extraction-client")
                .build()
                .unwrap(),
            endpoint,
            "fixture-token",
            timeout,
            Arc::new(|request| request.header("x-trace-fixture", "present")),
        )
        .unwrap()
    }

    #[test]
    fn provider_statuses_have_stable_retry_and_safety_classes() {
        for (status, expected) in [
            (reqwest::StatusCode::BAD_REQUEST, IntegrationError::Rejected),
            (
                reqwest::StatusCode::UNAUTHORIZED,
                IntegrationError::Unauthorized,
            ),
            (
                reqwest::StatusCode::FORBIDDEN,
                IntegrationError::Unauthorized,
            ),
            (reqwest::StatusCode::NOT_FOUND, IntegrationError::NotFound),
            (
                reqwest::StatusCode::PAYLOAD_TOO_LARGE,
                IntegrationError::TooLarge,
            ),
            (
                reqwest::StatusCode::TOO_MANY_REQUESTS,
                IntegrationError::RateLimited {
                    retry_after_seconds: None,
                },
            ),
            (
                reqwest::StatusCode::BAD_GATEWAY,
                IntegrationError::Unavailable,
            ),
            (
                reqwest::StatusCode::IM_A_TEAPOT,
                IntegrationError::ContractDrift,
            ),
        ] {
            assert_eq!(classify_status(status), expected, "status {status}");
        }
    }

    #[test]
    fn construction_preserves_request_scoped_credentials_and_timeout() {
        let http = reqwest::Client::new();
        let endpoint = Url::parse("https://broker.example.test").unwrap();
        let mut authorization = HeaderValue::from_static("Bearer fixture-token");
        authorization.set_sensitive(true);
        let client = ExtractionBrokerClient::from_validated_parts(
            http.clone(),
            endpoint.clone(),
            authorization,
            Duration::from_secs(17),
            Arc::new(|request| request.header("x-test-context", "present")),
        );
        let request = client
            .request(
                reqwest::Method::GET,
                endpoint.join("/health/ready").unwrap(),
            )
            .build()
            .unwrap();
        let bare = http
            .get(endpoint.join("/health/ready").unwrap())
            .build()
            .unwrap();

        assert_eq!(
            request.headers()[reqwest::header::AUTHORIZATION],
            "Bearer fixture-token"
        );
        assert_eq!(request.headers()["x-test-context"], "present");
        assert_eq!(request.timeout(), Some(&Duration::from_secs(17)));
        assert!(bare.headers().get(reqwest::header::AUTHORIZATION).is_none());
    }

    #[test]
    fn canonical_v1_request_keeps_all_optional_defaults() {
        let request = InvoiceJobCreateRequest {
            schema_version: INVOICE_JOB_SCHEMA_VERSION,
            job_key: "job-1".into(),
            source_sha256: "a".repeat(64),
            task: InvoiceJobTask::Invoice,
            mimetype: "application/pdf".into(),
            source_base64: "cGRm".into(),
            pages: None,
            provider_policy: Vec::new(),
        };
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            json!({
                "schema_version":1,"job_key":"job-1","source_sha256":"a".repeat(64),
                "task":"invoice","mimetype":"application/pdf","source_base64":"cGRm",
                "pages":null,"provider_policy":[]
            })
        );
        assert!(is_supported_schema_version(1));
        assert!(!is_supported_schema_version(2));
    }

    #[tokio::test]
    async fn live_transport_preserves_authentication_and_readiness_classification() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/health/ready"))
            .and(header("authorization", "Bearer fixture-token"))
            .and(header("x-trace-fixture", "present"))
            .and(header("user-agent", "mb-extraction-client"))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&server)
            .await;

        assert_eq!(
            live_client(&server.uri(), Duration::from_secs(2))
                .ready()
                .await,
            Err(IntegrationError::Unauthorized)
        );
    }

    #[tokio::test]
    async fn live_invoice_job_transport_keeps_exact_v1_body_and_envelope() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/invoice-capabilities"))
            .and(header("authorization", "Bearer fixture-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "schema_version":1,"broker_instance_id":"instance-1",
                "providers":[],
                "limits":{"maximum_source_bytes":1024,"maximum_selected_pages":2,"maximum_provider_policy":2}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let source = b"invoice-fixture";
        let policy = vec!["fixture-provider".to_owned()];
        Mock::given(method("POST"))
            .and(path("/v1/invoice-jobs"))
            .and(header("authorization", "Bearer fixture-token"))
            .and(body_json(json!({
                "schema_version":1,"job_key":"job-1","source_sha256":"abc",
                "task":"invoice","mimetype":"image/png",
                "source_base64":base64::engine::general_purpose::STANDARD.encode(source),
                "pages":null,"provider_policy":policy
            })))
            .respond_with(ResponseTemplate::new(429).set_body_json(json!({
                "schema_version":1,"broker_instance_id":"instance-1","job_key":"job-1",
                "state":"failed","retryable":true,"retry_after_seconds":3,
                "error":{"stage":"admission","class":"queue_full","retryable":true}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let client = live_client(&server.uri(), Duration::from_secs(2));

        assert_eq!(
            client
                .invoice_capabilities()
                .await
                .unwrap()
                .broker_instance_id,
            "instance-1"
        );
        let envelope = client
            .create_invoice_job(
                "job-1",
                "abc",
                InvoiceJobTask::Invoice,
                "image/png",
                source,
                None,
                &["fixture-provider".into()],
            )
            .await
            .unwrap();
        assert_eq!(envelope.state, control_contracts::InvoiceJobState::Failed);
        assert_eq!(envelope.retry_after_seconds, Some(3));
        assert_eq!(envelope.error.unwrap().class, "queue_full");
    }

    #[tokio::test]
    async fn poll_delete_and_schema_gate_use_exact_paths() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/invoice-jobs/job-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "schema_version":2,"broker_instance_id":"instance-1","job_key":"job-1",
                "state":"succeeded","retryable":false,"result":{}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/invoice-jobs/job-1"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let client = live_client(&server.uri(), Duration::from_secs(2));

        assert!(matches!(
            client.invoice_job("job-1").await,
            Err(InvoiceJobClientError::Contract)
        ));
        assert!(client.delete_invoice_job("job-1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn ambiguous_post_timeout_and_response_body_failure_are_unknown_outcomes() {
        let server = MockServer::start().await;
        let oversized_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/products/lookup"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(100))
                    .set_body_json(json!({"product":{}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let timeout_client = live_client(&server.uri(), Duration::from_millis(10));
        assert_eq!(
            timeout_client.product_lookup("fixture", "123").await,
            Err(IntegrationError::UnknownOutcome)
        );

        Mock::given(method("POST"))
            .and(path("/v1/products/lookup"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(vec![b'x'; MAX_RESPONSE_BYTES + 1]),
            )
            .expect(1)
            .mount(&oversized_server)
            .await;
        let bounded_client = live_client(&oversized_server.uri(), Duration::from_secs(2));
        assert_eq!(
            bounded_client.product_lookup("fixture", "123").await,
            Err(IntegrationError::UnknownOutcome)
        );
    }

    #[tokio::test]
    async fn successful_effectful_post_with_invalid_body_is_an_unknown_outcome() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/extract"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not-json"))
            .expect(1)
            .mount(&server)
            .await;

        assert_eq!(
            live_client(&server.uri(), Duration::from_secs(2))
                .inventory_label(b"image", "image/png", "asset-1")
                .await,
            Err(IntegrationError::UnknownOutcome)
        );
    }

    #[tokio::test]
    async fn successful_job_post_with_unsupported_schema_is_an_unknown_outcome() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/invoice-jobs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "schema_version":2,"broker_instance_id":"instance-1","job_key":"job-1",
                "state":"succeeded","retryable":false,"result":{}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let client = live_client(&server.uri(), Duration::from_secs(2));

        assert!(matches!(
            client
                .create_invoice_job(
                    "job-1",
                    "abc",
                    InvoiceJobTask::Invoice,
                    "image/png",
                    b"image",
                    None,
                    &[],
                )
                .await,
            Err(InvoiceJobClientError::UnknownOutcome)
        ));
    }

    #[tokio::test]
    async fn successful_job_delete_with_invalid_body_is_an_unknown_outcome() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/v1/invoice-jobs/job-1"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not-json"))
            .expect(1)
            .mount(&server)
            .await;

        assert!(matches!(
            live_client(&server.uri(), Duration::from_secs(2))
                .delete_invoice_job("job-1")
                .await,
            Err(InvoiceJobClientError::UnknownOutcome)
        ));
    }
}
