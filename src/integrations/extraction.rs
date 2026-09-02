use std::sync::OnceLock;
use std::time::Duration;

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::domain::IntegrationError;
use crate::outbound_http::TraceRequestBuilderExt as _;

use super::{bounded_body, classify_status};

const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

static EXTRACTION_BROKER_HTTP: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();

#[cfg(test)]
static EXTRACTION_BROKER_HTTP_BUILDS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn shared_http() -> anyhow::Result<reqwest::Client> {
    let client = EXTRACTION_BROKER_HTTP.get_or_init(|| {
        #[cfg(test)]
        EXTRACTION_BROKER_HTTP_BUILDS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

        crate::outbound_http::internal_service_builder("mb-extraction-client")
            .build()
            .map_err(|error| error.to_string())
    });
    client
        .as_ref()
        .cloned()
        .map_err(|error| anyhow::anyhow!(error.clone()))
}

#[derive(Clone)]
pub struct ExtractionBrokerClient {
    http: reqwest::Client,
    endpoint: Url,
    authorization: reqwest::header::HeaderValue,
    timeout: Duration,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvoiceCapabilities {
    pub schema_version: u32,
    pub broker_instance_id: String,
    pub providers: Vec<InvoiceProviderCapability>,
    pub limits: InvoiceJobLimits,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InvoiceProviderCapability {
    pub id: String,
    pub model: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub supported_media: Vec<String>,
    pub maximum_source_bytes: u64,
    pub maximum_pages: u32,
    pub page_selection: bool,
    pub page_probe: bool,
    pub multi_page: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvoiceJobLimits {
    pub maximum_source_bytes: u64,
    pub maximum_selected_pages: u32,
    pub maximum_provider_policy: u32,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InvoiceJobTask {
    Invoice,
    PageProbe,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InvoiceJobState {
    Queued,
    Submitting,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    UnknownOutcome,
}

impl InvoiceJobState {
    pub fn terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::UnknownOutcome
        )
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvoiceJobStatusEnvelope {
    pub schema_version: u32,
    pub broker_instance_id: String,
    pub job_key: String,
    pub state: InvoiceJobState,
    pub retryable: bool,
    pub retry_after_seconds: Option<u64>,
    pub error: Option<InvoiceJobError>,
    pub result: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvoiceJobError {
    pub class: String,
    pub retryable: bool,
}

#[derive(Debug, Serialize)]
struct InvoiceJobCreateRequest<'a> {
    schema_version: u32,
    job_key: &'a str,
    source_sha256: &'a str,
    task: InvoiceJobTask,
    mimetype: &'a str,
    source_base64: String,
    pages: Option<&'a [u32]>,
    provider_policy: &'a [String],
}

#[derive(Debug, thiserror::Error)]
pub enum InvoiceJobClientError {
    #[error("broker transport failed before a response was received")]
    Transport,
    #[error("broker request outcome is unknown")]
    UnknownOutcome,
    #[error("broker returned HTTP {0}")]
    Http(u16),
    #[error("broker response violated the invoice job contract")]
    Contract,
}

impl ExtractionBrokerClient {
    pub fn new(endpoint: &str, token: &str, timeout: Duration) -> anyhow::Result<Self> {
        Self::with_http(shared_http()?, endpoint, token, timeout)
    }

    fn with_http(
        http: reqwest::Client,
        endpoint: &str,
        token: &str,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        let endpoint = Url::parse(endpoint.trim_end_matches('/'))?;
        if !matches!(endpoint.scheme(), "http" | "https") || endpoint.host_str().is_none() {
            anyhow::bail!("extraction broker URL must be absolute HTTP(S)");
        }
        if token.trim().is_empty() {
            anyhow::bail!("extraction broker token is empty");
        }
        let mut authorization = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))?;
        authorization.set_sensitive(true);
        Ok(Self {
            http,
            endpoint,
            authorization,
            timeout,
        })
    }

    fn request(&self, method: reqwest::Method, url: Url) -> reqwest::RequestBuilder {
        self.http
            .request(method, url)
            .header(reqwest::header::AUTHORIZATION, self.authorization.clone())
            .timeout(self.timeout)
    }

    pub async fn invoice(&self, source: &[u8], mimetype: &str) -> Result<Value, IntegrationError> {
        self.extract("invoice", source, mimetype, None).await
    }

    pub async fn invoice_capabilities(&self) -> Result<InvoiceCapabilities, InvoiceJobClientError> {
        let url = self
            .endpoint
            .join("/v1/invoice-capabilities")
            .map_err(|_| InvoiceJobClientError::Contract)?;
        let response = self
            .request(reqwest::Method::GET, url)
            .with_current_trace_context()
            .send()
            .await
            .map_err(|_| InvoiceJobClientError::Transport)?;
        decode_invoice_response(response).await
    }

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
            schema_version: 1,
            job_key,
            source_sha256,
            task,
            mimetype,
            source_base64: base64::engine::general_purpose::STANDARD.encode(source),
            pages,
            provider_policy,
        };
        let response = self
            .request(reqwest::Method::POST, url)
            .json(&request)
            .with_current_trace_context()
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    InvoiceJobClientError::UnknownOutcome
                } else {
                    InvoiceJobClientError::Transport
                }
            })?;
        let status = response.status();
        let body = bounded_body(response, MAX_RESPONSE_BYTES)
            .await
            .map_err(|_| InvoiceJobClientError::Contract)?;
        if status.is_success() || matches!(status.as_u16(), 429 | 503) {
            serde_json::from_slice(&body).map_err(|_| InvoiceJobClientError::Contract)
        } else {
            Err(InvoiceJobClientError::Http(status.as_u16()))
        }
    }

    pub async fn invoice_job(
        &self,
        job_key: &str,
    ) -> Result<InvoiceJobStatusEnvelope, InvoiceJobClientError> {
        let mut url = self
            .endpoint
            .join("/v1/invoice-jobs/")
            .map_err(|_| InvoiceJobClientError::Contract)?;
        url.path_segments_mut()
            .map_err(|_| InvoiceJobClientError::Contract)?
            .push(job_key);
        let response = self
            .request(reqwest::Method::GET, url)
            .with_current_trace_context()
            .send()
            .await
            .map_err(|_| InvoiceJobClientError::Transport)?;
        decode_invoice_response(response).await
    }

    pub async fn delete_invoice_job(
        &self,
        job_key: &str,
    ) -> Result<Option<InvoiceJobStatusEnvelope>, InvoiceJobClientError> {
        let mut url = self
            .endpoint
            .join("/v1/invoice-jobs/")
            .map_err(|_| InvoiceJobClientError::Contract)?;
        url.path_segments_mut()
            .map_err(|_| InvoiceJobClientError::Contract)?
            .push(job_key);
        let response = self
            .request(reqwest::Method::DELETE, url)
            .with_current_trace_context()
            .send()
            .await
            .map_err(|_| InvoiceJobClientError::Transport)?;
        if response.status() == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        decode_invoice_response(response).await.map(Some)
    }

    pub async fn ready(&self) -> Result<(), IntegrationError> {
        let url = self
            .endpoint
            .join("/health/ready")
            .map_err(|_| IntegrationError::ContractDrift)?;
        let response = self
            .request(reqwest::Method::GET, url)
            .with_current_trace_context()
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(classify_status(response.status()))
        }
    }

    pub async fn vision_ready(&self) -> Result<(), IntegrationError> {
        let url = self
            .endpoint
            .join("/health/vision-ready")
            .map_err(|_| IntegrationError::ContractDrift)?;
        let response = self
            .request(reqwest::Method::GET, url)
            .with_current_trace_context()
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(classify_status(response.status()))
        }
    }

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
        let response = self
            .request(reqwest::Method::POST, url)
            .json(&json!({
                "assets":encoded,"ocr_tokens":ocr_tokens,"provider_order":provider_order,
            }))
            .with_current_trace_context()
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    IntegrationError::UnknownOutcome
                } else {
                    IntegrationError::Unavailable
                }
            })?;
        let status = response.status();
        let body = bounded_body(response, MAX_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(classify_status(status));
        }
        serde_json::from_slice(&body).map_err(|_| IntegrationError::ContractDrift)
    }

    pub async fn inventory_label(
        &self,
        source: &[u8],
        mimetype: &str,
        asset_id: &str,
    ) -> Result<Value, IntegrationError> {
        self.extract("inventory_label", source, mimetype, Some(asset_id))
            .await
    }

    pub async fn product_lookup(
        &self,
        provider: &str,
        gtin14: &str,
    ) -> Result<Value, IntegrationError> {
        let url = self
            .endpoint
            .join("/v1/products/lookup")
            .map_err(|_| IntegrationError::ContractDrift)?;
        let response = self
            .request(reqwest::Method::POST, url)
            .json(&json!({"provider":provider,"gtin14":gtin14}))
            .with_current_trace_context()
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    IntegrationError::UnknownOutcome
                } else {
                    IntegrationError::Unavailable
                }
            })?;
        let status = response.status();
        let body = bounded_body(response, MAX_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(classify_status(status));
        }
        serde_json::from_slice(&body).map_err(|_| IntegrationError::ContractDrift)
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
        let response = self
            .request(reqwest::Method::POST, url)
            .json(&json!({
                "task": task,
                "mimetype": mimetype,
                "asset_id": asset_id,
                "source_base64": base64::engine::general_purpose::STANDARD.encode(source),
            }))
            .with_current_trace_context()
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    IntegrationError::UnknownOutcome
                } else {
                    IntegrationError::Unavailable
                }
            })?;
        let status = response.status();
        let body = bounded_body(response, MAX_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(classify_status(status));
        }
        serde_json::from_slice(&body).map_err(|_| IntegrationError::ContractDrift)
    }
}

async fn decode_invoice_response<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, InvoiceJobClientError> {
    let status = response.status();
    let body = bounded_body(response, MAX_RESPONSE_BYTES)
        .await
        .map_err(|_| InvoiceJobClientError::Contract)?;
    if !status.is_success() {
        return Err(InvoiceJobClientError::Http(status.as_u16()));
    }
    serde_json::from_slice(&body).map_err(|_| InvoiceJobClientError::Contract)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest as _;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn extraction_transport_is_built_once_and_credentials_are_request_scoped() {
        let first_transport = shared_http().unwrap();
        let second_transport = shared_http().unwrap();
        assert_eq!(
            EXTRACTION_BROKER_HTTP_BUILDS.load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        let first = ExtractionBrokerClient::with_http(
            first_transport.clone(),
            "https://broker.example.test",
            "first-token",
            Duration::from_secs(7),
        )
        .unwrap();
        let second = ExtractionBrokerClient::with_http(
            second_transport,
            "https://broker.example.test",
            "second-token",
            Duration::from_secs(31),
        )
        .unwrap();
        let url = Url::parse("https://broker.example.test/health/ready").unwrap();
        let first_request = first
            .request(reqwest::Method::GET, url.clone())
            .build()
            .unwrap();
        let second_request = second
            .request(reqwest::Method::GET, url.clone())
            .build()
            .unwrap();
        let bare_request = first_transport.get(url).build().unwrap();

        assert_eq!(
            first_request.headers()[reqwest::header::AUTHORIZATION],
            "Bearer first-token"
        );
        assert_eq!(first_request.timeout(), Some(&Duration::from_secs(7)));
        assert_eq!(
            second_request.headers()[reqwest::header::AUTHORIZATION],
            "Bearer second-token"
        );
        assert_eq!(second_request.timeout(), Some(&Duration::from_secs(31)));
        assert!(
            bare_request
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .is_none()
        );
        assert_eq!(bare_request.timeout(), None);
    }

    #[tokio::test]
    async fn readiness_preserves_authentication_identity_and_status_classification() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/health/ready"))
            .and(header("authorization", "Bearer fixture-token"))
            .and(header("user-agent", "mb-extraction-client"))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&server)
            .await;

        let error =
            ExtractionBrokerClient::new(&server.uri(), "fixture-token", Duration::from_secs(2))
                .unwrap()
                .ready()
                .await
                .unwrap_err();
        assert_eq!(error, IntegrationError::Unauthorized);
    }

    #[tokio::test]
    async fn invoice_job_client_preserves_typed_admission_envelopes() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/invoice-capabilities"))
            .and(header("authorization", "Bearer invoice-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "schema_version": 1,
                "broker_instance_id": "instance-1",
                "providers": [{
                    "id": "fixture-provider",
                    "model": "fixture-model",
                    "version": "1",
                    "supported_media": ["image/png"],
                    "maximum_source_bytes": 1024,
                    "maximum_pages": 1,
                    "page_selection": false,
                    "page_probe": true,
                    "multi_page": false
                }],
                "limits": {
                    "maximum_source_bytes": 1024,
                    "maximum_selected_pages": 1,
                    "maximum_provider_policy": 1
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
        let source = b"png-fixture";
        let digest = format!("{:x}", sha2::Sha256::digest(source));
        let provider_policy = vec!["fixture-provider".into()];
        Mock::given(method("POST"))
            .and(path("/v1/invoice-jobs"))
            .and(header("authorization", "Bearer invoice-token"))
            .and(body_json(json!({
                "schema_version": 1,
                "job_key": "job-1",
                "source_sha256": digest.clone(),
                "task": "invoice",
                "mimetype": "image/png",
                "source_base64": base64::engine::general_purpose::STANDARD.encode(source),
                "pages": null,
                "provider_policy": provider_policy.clone()
            })))
            .respond_with(ResponseTemplate::new(429).set_body_json(json!({
                "schema_version": 1,
                "broker_instance_id": "instance-1",
                "job_key": "job-1",
                "state": "failed",
                "retryable": true,
                "retry_after_seconds": 3,
                "error": {"class": "queue_full", "retryable": true}
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client =
            ExtractionBrokerClient::new(&server.uri(), "invoice-token", Duration::from_secs(2))
                .unwrap();
        let capabilities = client.invoice_capabilities().await.unwrap();
        assert_eq!(capabilities.broker_instance_id, "instance-1");
        let status = client
            .create_invoice_job(
                "job-1",
                &digest,
                InvoiceJobTask::Invoice,
                "image/png",
                source,
                None,
                &provider_policy,
            )
            .await
            .unwrap();
        assert_eq!(status.state, InvoiceJobState::Failed);
        assert_eq!(status.retry_after_seconds, Some(3));
        assert_eq!(status.error.unwrap().class, "queue_full");
    }
}
