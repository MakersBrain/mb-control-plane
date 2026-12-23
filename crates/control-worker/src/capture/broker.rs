use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use opentelemetry::propagation::Extractor;
use opentelemetry::trace::TraceContextExt as _;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::sync::Semaphore;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::sensitive_headers::SetSensitiveRequestHeadersLayer;
use tower_http::trace::TraceLayer;
use tracing::Instrument as _;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;

use crate::capture::integrations::azure::AzureInvoiceClient;
use crate::capture::integrations::inventory_vision::{InventoryVisionClient, VisionProviderKind};
use crate::capture::integrations::openai_document::OpenAiDocumentClient;
use crate::capture::integrations::product_lookup::UpcItemDbClient;
use control_domain::contracts::{
    INVOICE_JOB_SCHEMA_VERSION, InvoiceCapabilities, InvoiceJobCreateRequest, InvoiceJobError,
    InvoiceJobFailureStage, InvoiceJobLimits, InvoiceJobState, InvoiceJobTask,
    InvoiceProviderCapability,
};

fn safe_error_class(error: &(dyn std::error::Error + 'static)) -> &'static str {
    if let Some(error) = error.downcast_ref::<control_domain::IntegrationError>() {
        error.failure_class()
    } else if error.is::<reqwest::Error>() {
        "http_transport"
    } else if error.is::<serde_json::Error>() {
        "json_contract"
    } else if error.is::<std::io::Error>() {
        "io"
    } else if error.is::<url::ParseError>() {
        "url_contract"
    } else {
        "internal"
    }
}

/// The broker specializes the wire-neutral envelope to its typed provider result.
pub type InvoiceJobStatusEnvelope = control_domain::contracts::InvoiceJobStatusEnvelope<
    crate::capture::invoice::ProviderInvoiceResult,
>;

const MAX_SOURCE_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_AZURE_API_VERSION: &str = "2024-11-30";
const DEFAULT_AZURE_POLL_INTERVAL: Duration = Duration::from_millis(2_000);
const MAX_AZURE_POLL_INTERVAL: Duration = Duration::from_secs(300);
const MAX_INVOICE_JOB_RESULT_BYTES: usize = 4 * 1024 * 1024;

struct BrokerHeaderExtractor<'a>(&'a HeaderMap);

impl Extractor for BrokerHeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|value| value.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(header::HeaderName::as_str).collect()
    }
}

fn broker_remote_trace_context(headers: &HeaderMap) -> Result<Option<opentelemetry::Context>, ()> {
    if !headers.contains_key("traceparent") {
        return Ok(None);
    }
    let context = opentelemetry::global::get_text_map_propagator(|propagator| {
        propagator.extract(&BrokerHeaderExtractor(headers))
    });
    context
        .span()
        .span_context()
        .is_valid()
        .then_some(context)
        .ok_or(())
        .map(Some)
}

#[derive(Clone, Debug)]
struct InvoiceJobConfig {
    token: String,
    max_count: usize,
    ttl: Duration,
    max_concurrency: usize,
    min_submission_interval: Duration,
    page_budget: u32,
    page_budget_window: Duration,
}

pub struct BrokerConfig {
    pub listen: SocketAddr,
    token: String,
    azure: Option<AzureInvoiceClient>,
    openai_document: Option<OpenAiDocumentClient>,
    azure_version: String,
    vision: Vec<InventoryVisionClient>,
    product_lookup: Option<UpcItemDbClient>,
    invoice_provider_policy: Vec<String>,
    invoice_jobs: InvoiceJobConfig,
}

#[derive(Debug, Eq, PartialEq)]
struct BrokerNetworkConfig {
    listen: SocketAddr,
    azure_api_version: String,
    azure_poll_interval: Duration,
}

pub struct BrokerState {
    token: String,
    azure: Option<AzureInvoiceClient>,
    azure_version: String,
    vision: Vec<InventoryVisionClient>,
    product_lookup: Option<UpcItemDbClient>,
    metrics: Mutex<BTreeMap<ProviderMetricKey, ProviderMetric>>,
    invoice_job_token: String,
    broker_instance_id: String,
    invoice_job_config: InvoiceJobConfig,
    invoice_providers: Vec<Arc<dyn crate::capture::invoice::InvoiceExtractionProvider>>,
    invoice_provider_policy: Vec<String>,
    invoice_jobs: Mutex<BTreeMap<String, InvoiceJobEntry>>,
    invoice_job_semaphore: Arc<Semaphore>,
    invoice_admission: tokio::sync::Mutex<InvoiceAdmission>,
    invoice_submission: tokio::sync::Mutex<Option<Instant>>,
    invoice_accepting: AtomicBool,
    invoice_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

#[derive(Default)]
struct InvoiceAdmission {
    page_reservations: VecDeque<(Instant, u32, String, String)>,
}

#[derive(Clone)]
struct InvoiceJobEntry {
    source_sha256: String,
    identity: Option<InvoiceJobIdentity>,
    expires_at: Instant,
    state: InvoiceJobState,
    source: Option<Vec<u8>>,
    result: Option<crate::capture::invoice::ProviderInvoiceResult>,
    error: Option<InvoiceJobError>,
    retry_after_seconds: Option<u64>,
    tombstone: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct InvoiceJobIdentity {
    source_sha256: String,
    task: InvoiceJobTask,
    mimetype: String,
    pages: Option<Vec<u32>>,
    page_count: u32,
    provider_policy: Vec<String>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ProviderMetricKey {
    provider: String,
    operation: String,
    outcome: String,
}

#[derive(Default)]
struct ProviderMetric {
    requests: u64,
    latency_micros: u128,
}

#[derive(Deserialize)]
struct ExtractionRequest {
    task: String,
    mimetype: String,
    source_base64: String,
    asset_id: Option<String>,
}

#[derive(Deserialize)]
struct VisionRequest {
    assets: Vec<VisionAsset>,
    ocr_tokens: Value,
    #[serde(default)]
    provider_order: Vec<String>,
}

#[derive(Deserialize)]
struct VisionAsset {
    asset_id: String,
    mimetype: String,
    source_base64: String,
}

#[derive(Deserialize)]
struct ProductLookupRequest {
    provider: String,
    gtin14: String,
}

impl BrokerConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let network = broker_network_config_with(|name| {
            control_domain::runtime_secrets::configuration(name).map_err(anyhow::Error::msg)
        })?;
        let token = control_domain::runtime_secrets::required("BROKER_TOKEN")
            .map_err(anyhow::Error::msg)?;
        let endpoint = control_domain::runtime_secrets::configuration("BROKER_AZURE_ENDPOINT")?
            .unwrap_or_default();
        let key =
            control_domain::runtime_secrets::environment("BROKER_AZURE_KEY")?.unwrap_or_default();
        if endpoint.trim().is_empty() != key.trim().is_empty() {
            anyhow::bail!("both Azure endpoint and key must be configured together");
        }
        let azure = if endpoint.trim().is_empty() {
            None
        } else {
            Some(AzureInvoiceClient::new(
                &endpoint,
                &key,
                &network.azure_api_version,
                Duration::from_secs(45),
                network.azure_poll_interval,
            )?)
        };
        let vision = vision_clients_from_env()?;
        let openai_document_endpoint =
            control_domain::runtime_secrets::configuration("BROKER_DOCUMENT_OPENAI_ENDPOINT")?
                .unwrap_or_default();
        let openai_document_key =
            control_domain::runtime_secrets::environment("BROKER_DOCUMENT_OPENAI_KEY")?
                .unwrap_or_default();
        let openai_document_model =
            control_domain::runtime_secrets::configuration("BROKER_DOCUMENT_OPENAI_MODEL")?
                .unwrap_or_default();
        let openai_document_project_id =
            control_domain::runtime_secrets::configuration("BROKER_DOCUMENT_OPENAI_PROJECT_ID")?
                .unwrap_or_default();
        let document_values = [
            openai_document_endpoint.trim(),
            openai_document_key.trim(),
            openai_document_model.trim(),
            openai_document_project_id.trim(),
        ];
        if document_values.iter().any(|value| !value.is_empty())
            && document_values.iter().any(|value| value.is_empty())
        {
            anyhow::bail!(
                "OpenAI document endpoint, key, model, and project ID must be configured together"
            );
        }
        let openai_document = if openai_document_endpoint.trim().is_empty() {
            None
        } else {
            Some(OpenAiDocumentClient::new(
                &openai_document_endpoint,
                &openai_document_key,
                &openai_document_model,
                &openai_document_project_id,
            )?)
        };
        let lookup_endpoint =
            control_domain::runtime_secrets::configuration("BROKER_UPCITEMDB_ENDPOINT")?
                .unwrap_or_default();
        let product_lookup = if lookup_endpoint.trim().is_empty() {
            None
        } else {
            let lookup_key = control_domain::runtime_secrets::environment("BROKER_UPCITEMDB_KEY")?;
            Some(UpcItemDbClient::new(
                &lookup_endpoint,
                lookup_key.as_deref(),
            )?)
        };
        let invoice_primary =
            control_domain::runtime_secrets::configuration("BROKER_INVOICE_PROVIDER_PRIMARY")?
                .unwrap_or_else(|| "azure-document-intelligence".into());
        let invoice_fallbacks =
            control_domain::runtime_secrets::configuration("BROKER_INVOICE_PROVIDER_FALLBACKS")?
                .unwrap_or_default();
        let mut invoice_provider_policy = vec![invoice_primary];
        invoice_provider_policy.extend(
            invoice_fallbacks
                .split(',')
                .map(str::trim)
                .filter(|provider| !provider.is_empty())
                .map(str::to_owned),
        );
        if invoice_provider_policy.len() > 4 {
            anyhow::bail!("invoice provider policy may contain at most four providers");
        }
        let mut configured = Vec::new();
        if azure.is_some() {
            configured.push("azure-document-intelligence");
        }
        if openai_document.is_some() {
            configured.push("openai-document-understanding");
        }
        if configured.is_empty() {
            // No document provider (local development): invoice capture is
            // reported unavailable instead of the broker refusing to start.
            invoice_provider_policy.clear();
        }
        let mut unique = std::collections::BTreeSet::new();
        if invoice_provider_policy
            .iter()
            .any(|provider| !configured.contains(&provider.as_str()) || !unique.insert(provider))
        {
            anyhow::bail!("invoice provider policy contains an unavailable or duplicate provider");
        }
        let invoice_jobs = InvoiceJobConfig {
            token: control_domain::runtime_secrets::required("BROKER_INVOICE_CLI_TOKEN")
                .map_err(anyhow::Error::msg)?,
            max_count: bounded_env_usize("BROKER_INVOICE_JOB_MAX_COUNT", 128, 1, 4096)?,
            ttl: Duration::from_secs(bounded_env_u64(
                "BROKER_INVOICE_JOB_TTL_SECONDS",
                3600,
                60,
                86400,
            )?),
            max_concurrency: bounded_env_usize("BROKER_INVOICE_MAX_CONCURRENCY", 1, 1, 32)?,
            min_submission_interval: Duration::from_millis(bounded_env_u64(
                "BROKER_INVOICE_MIN_SUBMISSION_INTERVAL_MS",
                0,
                0,
                300_000,
            )?),
            page_budget: bounded_env_u64("BROKER_INVOICE_PAGE_BUDGET", 1000, 1, 1_000_000)? as u32,
            page_budget_window: Duration::from_secs(bounded_env_u64(
                "BROKER_INVOICE_PAGE_BUDGET_WINDOW_SECONDS",
                3600,
                60,
                86400,
            )?),
        };
        Ok(Self {
            listen: network.listen,
            token,
            azure,
            openai_document,
            azure_version: network.azure_api_version,
            vision,
            product_lookup,
            invoice_provider_policy,
            invoice_jobs,
        })
    }
}

fn bounded_env_u64(name: &str, default: u64, minimum: u64, maximum: u64) -> anyhow::Result<u64> {
    let value = control_domain::runtime_secrets::configuration(name)?
        .filter(|value| !value.trim().is_empty())
        .map(|value| value.parse::<u64>())
        .transpose()
        .map_err(|error| anyhow::anyhow!("{name} must be an integer: {error}"))?
        .unwrap_or(default);
    if !(minimum..=maximum).contains(&value) {
        anyhow::bail!("{name} must be between {minimum} and {maximum}");
    }
    Ok(value)
}

fn bounded_env_usize(
    name: &str,
    default: usize,
    minimum: usize,
    maximum: usize,
) -> anyhow::Result<usize> {
    let value = bounded_env_u64(name, default as u64, minimum as u64, maximum as u64)?;
    usize::try_from(value).map_err(anyhow::Error::new)
}

impl From<BrokerConfig> for BrokerState {
    fn from(config: BrokerConfig) -> Self {
        let max_concurrency = config.invoice_jobs.max_concurrency;
        let mut invoice_providers =
            Vec::<Arc<dyn crate::capture::invoice::InvoiceExtractionProvider>>::new();
        if let Some(provider) = config.azure.as_ref().cloned() {
            invoice_providers.push(Arc::new(provider));
        }
        if let Some(provider) = config.openai_document.as_ref().cloned() {
            invoice_providers.push(Arc::new(provider));
        }
        Self {
            token: config.token,
            azure: config.azure,
            azure_version: config.azure_version,
            vision: config.vision,
            product_lookup: config.product_lookup,
            metrics: Mutex::new(BTreeMap::new()),
            invoice_job_token: config.invoice_jobs.token.clone(),
            broker_instance_id: uuid::Uuid::new_v4().to_string(),
            invoice_job_config: config.invoice_jobs,
            invoice_providers,
            invoice_provider_policy: config.invoice_provider_policy,
            invoice_jobs: Mutex::new(BTreeMap::new()),
            invoice_job_semaphore: Arc::new(Semaphore::new(max_concurrency)),
            invoice_admission: tokio::sync::Mutex::new(InvoiceAdmission::default()),
            invoice_submission: tokio::sync::Mutex::new(None),
            invoice_accepting: AtomicBool::new(true),
            invoice_tasks: Mutex::new(Vec::new()),
        }
    }
}

fn broker_network_config_with(
    lookup: impl Fn(&str) -> anyhow::Result<Option<String>>,
) -> anyhow::Result<BrokerNetworkConfig> {
    let listen = lookup("BROKER_LISTEN")?
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("BROKER_LISTEN is required"))?
        .parse::<SocketAddr>()
        .map_err(|error| anyhow::anyhow!("BROKER_LISTEN must be a socket address: {error}"))?;

    let azure_api_version = lookup("BROKER_AZURE_API_VERSION")?
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_AZURE_API_VERSION.into());
    if !valid_api_version(&azure_api_version) {
        anyhow::bail!("BROKER_AZURE_API_VERSION must use YYYY-MM-DD format");
    }

    let azure_poll_interval = match lookup("BROKER_AZURE_POLL_INTERVAL_MS")?
        .filter(|value| !value.trim().is_empty())
    {
        Some(value) => {
            let milliseconds = value.parse::<u64>().map_err(|error| {
                anyhow::anyhow!(
                    "BROKER_AZURE_POLL_INTERVAL_MS must be an integer number of milliseconds: {error}"
                )
            })?;
            let interval = Duration::from_millis(milliseconds);
            if !(DEFAULT_AZURE_POLL_INTERVAL..=MAX_AZURE_POLL_INTERVAL).contains(&interval) {
                anyhow::bail!("BROKER_AZURE_POLL_INTERVAL_MS must be between 2000 and 300000");
            }
            interval
        }
        None => DEFAULT_AZURE_POLL_INTERVAL,
    };

    Ok(BrokerNetworkConfig {
        listen,
        azure_api_version,
        azure_poll_interval,
    })
}

fn valid_api_version(value: &str) -> bool {
    value.len() == 10
        && value.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 => byte == b'-',
            _ => byte.is_ascii_digit(),
        })
}

pub fn app(state: BrokerState) -> Router {
    app_shared(Arc::new(state))
}

pub fn app_shared(state: Arc<BrokerState>) -> Router {
    Router::new()
        .route(
            "/health/live",
            get(|| async { Json(json!({"status":"live"})) }),
        )
        .route("/health/ready", get(ready))
        .route("/health/vision-ready", get(vision_ready))
        .route("/internal/metrics", get(metrics))
        .route("/v1/extract", post(extract))
        .route("/v1/invoice-capabilities", get(invoice_capabilities))
        .route("/v1/invoice-jobs", post(create_invoice_job))
        .route(
            "/v1/invoice-jobs/{job_key}",
            get(get_invoice_job).delete(delete_invoice_job),
        )
        .route("/v1/inventory-label/vision", post(inventory_vision))
        .route("/v1/products/lookup", post(product_lookup))
        .layer(RequestBodyLimitLayer::new(45 * 1024 * 1024))
        .layer(SetSensitiveRequestHeadersLayer::new([
            header::AUTHORIZATION,
        ]))
        .layer(TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<axum::body::Body>| {
                let span = tracing::info_span!(
                    "broker_http_request",
                    http_request_method = http_method_label(request.method()),
                    http_route = broker_route_label(request.uri().path()),
                    trace_id = tracing::field::Empty
                );
                match broker_remote_trace_context(request.headers()) {
                    Ok(Some(parent)) => {
                        let _ = span.set_parent(parent);
                    }
                    Ok(None) => {}
                    Err(()) => tracing::warn!(
                        parent: &span,
                        error_class = "trace_parent_rejected",
                        "inbound broker trace context was rejected"
                    ),
                }
                let context = span.context();
                let context_span = context.span();
                let span_context = context_span.span_context();
                if span_context.is_valid() {
                    span.record("trace_id", span_context.trace_id().to_string());
                }
                span
            },
        ))
        .with_state(state)
}

pub async fn shutdown_invoice_jobs(state: &Arc<BrokerState>, drain_timeout: Duration) {
    state.invoice_accepting.store(false, Ordering::Release);
    if let Ok(mut jobs) = state.invoice_jobs.lock() {
        for entry in jobs.values_mut() {
            if entry.state == InvoiceJobState::Queued {
                entry.state = InvoiceJobState::Cancelled;
                entry.source = None;
            }
        }
    }
    let handles = state
        .invoice_tasks
        .lock()
        .map(|mut tasks| std::mem::take(&mut *tasks))
        .unwrap_or_default();
    let abort_handles = handles
        .iter()
        .map(tokio::task::JoinHandle::abort_handle)
        .collect::<Vec<_>>();
    let drain = async {
        for handle in handles {
            let _ = handle.await;
        }
    };
    if tokio::time::timeout(drain_timeout, drain).await.is_err() {
        for handle in abort_handles {
            handle.abort();
        }
    }
    if let Ok(mut jobs) = state.invoice_jobs.lock() {
        for entry in jobs.values_mut() {
            if matches!(
                entry.state,
                InvoiceJobState::Submitting | InvoiceJobState::Running
            ) {
                entry.state = InvoiceJobState::UnknownOutcome;
                entry.source = None;
                entry.error = Some(InvoiceJobError {
                    stage: InvoiceJobFailureStage::Lifecycle,
                    class: "broker_shutdown".into(),
                    retryable: false,
                });
            }
        }
    }
}

fn http_method_label(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::DELETE => "DELETE",
        _ => "other",
    }
}

fn broker_route_label(path: &str) -> &'static str {
    match path {
        "/health/live" => "/health/live",
        "/health/ready" => "/health/ready",
        "/health/vision-ready" => "/health/vision-ready",
        "/internal/metrics" => "/internal/metrics",
        "/v1/extract" => "/v1/extract",
        "/v1/invoice-capabilities" => "/v1/invoice-capabilities",
        "/v1/inventory-label/vision" => "/v1/inventory-label/vision",
        "/v1/products/lookup" => "/v1/products/lookup",
        _ if path.starts_with("/v1/invoice-jobs/") => "/v1/invoice-jobs/{job_key}",
        "/v1/invoice-jobs" => "/v1/invoice-jobs",
        _ => "unmatched",
    }
}

fn public_provider_descriptor(
    descriptor: &crate::capture::invoice::InvoiceProviderDescriptor,
) -> InvoiceProviderCapability {
    InvoiceProviderCapability {
        id: descriptor.id.to_string(),
        model: descriptor.model.clone(),
        version: descriptor.adapter_version.clone(),
        supported_media: descriptor
            .supported_media
            .iter()
            .map(|media| match media {
                crate::capture::invoice::InvoiceMediaType::Pdf => "application/pdf".into(),
                crate::capture::invoice::InvoiceMediaType::Png => "image/png".into(),
                crate::capture::invoice::InvoiceMediaType::Jpeg => "image/jpeg".into(),
                crate::capture::invoice::InvoiceMediaType::Eml => "message/rfc822".into(),
            })
            .collect(),
        maximum_source_bytes: descriptor.maximum_source_size,
        maximum_pages: descriptor.maximum_pages,
        page_selection: descriptor.supports_page_selection,
        page_probe: descriptor.supports_page_probes,
        multi_page: descriptor.supports_multi_page,
    }
}

async fn invoice_capabilities(
    State(state): State<Arc<BrokerState>>,
    headers: HeaderMap,
) -> Result<Json<InvoiceCapabilities>, StatusCode> {
    if !authorized(&headers, &state.invoice_job_token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(Json(InvoiceCapabilities {
        schema_version: INVOICE_JOB_SCHEMA_VERSION,
        broker_instance_id: state.broker_instance_id.clone(),
        providers: state
            .invoice_provider_policy
            .iter()
            .filter_map(|provider_id| {
                state
                    .invoice_providers
                    .iter()
                    .find(|provider| provider.descriptor().id.as_str() == provider_id)
            })
            .map(|provider| public_provider_descriptor(provider.descriptor()))
            .collect(),
        limits: InvoiceJobLimits {
            maximum_source_bytes: MAX_SOURCE_BYTES as u64,
            maximum_selected_pages: 100,
            maximum_provider_policy: u32::try_from(state.invoice_provider_policy.len())
                .unwrap_or(u32::MAX),
        },
    }))
}

async fn create_invoice_job(
    State(state): State<Arc<BrokerState>>,
    headers: HeaderMap,
    Json(request): Json<InvoiceJobCreateRequest>,
) -> Response {
    if !authorized(&headers, &state.invoice_job_token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if !state.invoice_accepting.load(Ordering::Acquire) {
        return admission_response_with_status(
            &state,
            &request.job_key,
            "broker_draining",
            1,
            StatusCode::SERVICE_UNAVAILABLE,
        );
    }
    let (identity, source, page_count) =
        match validate_invoice_job_request(&request, &state.invoice_provider_policy) {
            Ok(validated) => validated,
            Err(status) => {
                let class = match status {
                    StatusCode::PAYLOAD_TOO_LARGE => "source_too_large",
                    StatusCode::UNPROCESSABLE_ENTITY => "invalid_source",
                    StatusCode::BAD_REQUEST => "invalid_request",
                    _ => "request_rejected",
                };
                return failure_response(
                    &state,
                    &request.job_key,
                    InvoiceJobFailureStage::Validation,
                    class,
                    false,
                    None,
                    status,
                );
            }
        };
    if state.invoice_providers.is_empty() {
        return admission_response_with_status(
            &state,
            &request.job_key,
            "provider_unavailable",
            1,
            StatusCode::SERVICE_UNAVAILABLE,
        );
    }

    let now = Instant::now();
    let mut jobs = match state.invoice_jobs.lock() {
        Ok(jobs) => jobs,
        Err(_) => {
            return failure_response(
                &state,
                &request.job_key,
                InvoiceJobFailureStage::Lifecycle,
                "broker_unavailable",
                true,
                Some(1),
                StatusCode::SERVICE_UNAVAILABLE,
            );
        }
    };
    jobs.retain(|_, entry| invoice_job_is_retained(entry, now));
    if let Some(existing) = jobs.get(&request.job_key) {
        // Tombstones intentionally retain only the key and digest; both a
        // matching retry and a changed payload remain conflicts after delete.
        let _digest_matches = existing.source_sha256 == request.source_sha256;
        if existing.tombstone || existing.identity.as_ref() != Some(&identity) {
            return failure_response(
                &state,
                &request.job_key,
                InvoiceJobFailureStage::Validation,
                "job_conflict",
                false,
                None,
                StatusCode::CONFLICT,
            );
        }
        return (
            StatusCode::ACCEPTED,
            Json(job_envelope(&state, &request.job_key, existing)),
        )
            .into_response();
    }
    if jobs.len() >= state.invoice_job_config.max_count {
        return admission_response(&state, &request.job_key, "queue_full", 1);
    }
    {
        let mut admission = match state.invoice_admission.try_lock() {
            Ok(admission) => admission,
            Err(_) => return admission_response(&state, &request.job_key, "admission_busy", 1),
        };
        while admission
            .page_reservations
            .front()
            .is_some_and(|(at, _, _, _)| {
                now.saturating_duration_since(*at) >= state.invoice_job_config.page_budget_window
            })
        {
            admission.page_reservations.pop_front();
        }
        for provider in &identity.provider_policy {
            let reserved = admission
                .page_reservations
                .iter()
                .filter(|(_, _, _, reserved_provider)| reserved_provider == provider)
                .map(|(_, pages, _, _)| u64::from(*pages))
                .sum::<u64>();
            if reserved.saturating_add(u64::from(page_count))
                > u64::from(state.invoice_job_config.page_budget)
            {
                let retry_after = admission
                    .page_reservations
                    .iter()
                    .find(|(_, _, _, reserved_provider)| reserved_provider == provider)
                    .map_or(1, |(at, _, _, _)| {
                        state
                            .invoice_job_config
                            .page_budget_window
                            .saturating_sub(now.saturating_duration_since(*at))
                            .as_secs()
                            .max(1)
                    });
                return admission_response(
                    &state,
                    &request.job_key,
                    "page_budget_exhausted",
                    retry_after,
                );
            }
        }
        for provider in &identity.provider_policy {
            admission.page_reservations.push_back((
                now,
                page_count,
                request.job_key.clone(),
                provider.clone(),
            ));
        }
    }
    let entry = InvoiceJobEntry {
        source_sha256: identity.source_sha256.clone(),
        identity: Some(identity),
        expires_at: now + state.invoice_job_config.ttl,
        state: InvoiceJobState::Queued,
        source: Some(source),
        result: None,
        error: None,
        retry_after_seconds: None,
        tombstone: false,
    };
    let envelope = job_envelope(&state, &request.job_key, &entry);
    jobs.insert(request.job_key.clone(), entry);
    drop(jobs);
    let span = tracing::info_span!(
        "invoice_broker_job",
        job_key = %request.job_key,
        broker_instance_id = %state.broker_instance_id,
        task = invoice_job_task_label(request.task),
        job_state = "queued"
    );
    let mut tasks = match state.invoice_tasks.lock() {
        Ok(tasks) => tasks,
        Err(_) => {
            return failure_response(
                &state,
                &request.job_key,
                InvoiceJobFailureStage::Lifecycle,
                "broker_unavailable",
                true,
                Some(1),
                StatusCode::SERVICE_UNAVAILABLE,
            );
        }
    };
    if !state.invoice_accepting.load(Ordering::Acquire) {
        if let Ok(mut jobs) = state.invoice_jobs.lock()
            && let Some(entry) = jobs.get_mut(&request.job_key)
        {
            entry.state = InvoiceJobState::Cancelled;
            entry.source = None;
        }
        return admission_response_with_status(
            &state,
            &request.job_key,
            "broker_draining",
            1,
            StatusCode::SERVICE_UNAVAILABLE,
        );
    }
    let task = tokio::spawn(run_invoice_job(Arc::clone(&state), request.job_key).instrument(span));
    tasks.retain(|task| !task.is_finished());
    tasks.push(task);
    drop(tasks);
    (StatusCode::ACCEPTED, Json(envelope)).into_response()
}

fn admission_response(
    state: &BrokerState,
    job_key: &str,
    class: &str,
    retry_after: u64,
) -> Response {
    admission_response_with_status(
        state,
        job_key,
        class,
        retry_after,
        StatusCode::TOO_MANY_REQUESTS,
    )
}

fn admission_response_with_status(
    state: &BrokerState,
    job_key: &str,
    class: &str,
    retry_after: u64,
    status: StatusCode,
) -> Response {
    failure_response(
        state,
        job_key,
        InvoiceJobFailureStage::Admission,
        class,
        true,
        Some(retry_after),
        status,
    )
}

fn failure_response(
    state: &BrokerState,
    job_key: &str,
    stage: InvoiceJobFailureStage,
    class: &str,
    retryable: bool,
    retry_after: Option<u64>,
    status: StatusCode,
) -> Response {
    let body = InvoiceJobStatusEnvelope {
        schema_version: INVOICE_JOB_SCHEMA_VERSION,
        broker_instance_id: state.broker_instance_id.clone(),
        job_key: if job_key.len() <= 128
            && job_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            job_key.to_owned()
        } else {
            String::new()
        },
        state: InvoiceJobState::Failed,
        retryable,
        retry_after_seconds: retry_after,
        error: Some(InvoiceJobError {
            stage,
            class: class.into(),
            retryable,
        }),
        result: None,
    };
    let mut response = (status, Json(body)).into_response();
    if let Some(retry_after) = retry_after
        && let Ok(value) = retry_after.to_string().parse()
    {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

async fn get_invoice_job(
    State(state): State<Arc<BrokerState>>,
    headers: HeaderMap,
    Path(job_key): Path<String>,
) -> Response {
    if !authorized(&headers, &state.invoice_job_token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let now = Instant::now();
    let mut jobs = match state.invoice_jobs.lock() {
        Ok(jobs) => jobs,
        Err(_) => {
            return failure_response(
                &state,
                &job_key,
                InvoiceJobFailureStage::Lifecycle,
                "broker_unavailable",
                true,
                Some(1),
                StatusCode::SERVICE_UNAVAILABLE,
            );
        }
    };
    jobs.retain(|_, entry| invoice_job_is_retained(entry, now));
    match jobs.get(&job_key) {
        Some(entry) if !entry.tombstone => {
            Json(job_envelope(&state, &job_key, entry)).into_response()
        }
        _ => failure_response(
            &state,
            &job_key,
            InvoiceJobFailureStage::Lifecycle,
            "job_not_found",
            false,
            None,
            StatusCode::NOT_FOUND,
        ),
    }
}

async fn delete_invoice_job(
    State(state): State<Arc<BrokerState>>,
    headers: HeaderMap,
    Path(job_key): Path<String>,
) -> Response {
    if !authorized(&headers, &state.invoice_job_token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut jobs = match state.invoice_jobs.lock() {
        Ok(jobs) => jobs,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let Some(entry) = jobs.get_mut(&job_key) else {
        return StatusCode::NO_CONTENT.into_response();
    };
    if entry.tombstone {
        return StatusCode::NO_CONTENT.into_response();
    }
    match entry.state {
        InvoiceJobState::Queued => {
            entry.state = InvoiceJobState::Cancelled;
            entry.source = None;
            entry.result = None;
            entry.error = None;
            if let Ok(mut admission) = state.invoice_admission.try_lock() {
                admission
                    .page_reservations
                    .retain(|(_, _, reserved_job, _)| reserved_job != &job_key);
            }
            (StatusCode::OK, Json(job_envelope(&state, &job_key, entry))).into_response()
        }
        InvoiceJobState::Submitting
        | InvoiceJobState::Running
        | InvoiceJobState::UnknownOutcome => (
            StatusCode::CONFLICT,
            Json(job_envelope(&state, &job_key, entry)),
        )
            .into_response(),
        InvoiceJobState::Succeeded | InvoiceJobState::Failed | InvoiceJobState::Cancelled => {
            entry.tombstone = true;
            entry.identity = None;
            entry.source = None;
            entry.result = None;
            entry.error = None;
            StatusCode::NO_CONTENT.into_response()
        }
    }
}

fn record_provider_failure(
    provider: &'static str,
    operation: &'static str,
    error: &control_domain::IntegrationError,
) {
    tracing::warn!(
        provider,
        operation,
        outcome = "failure",
        error_class = safe_error_class(error),
        "extraction provider call failed"
    );
}

fn validate_invoice_job_request(
    request: &InvoiceJobCreateRequest,
    configured_provider_policy: &[String],
) -> Result<(InvoiceJobIdentity, Vec<u8>, u32), StatusCode> {
    if request.schema_version != INVOICE_JOB_SCHEMA_VERSION
        || request.job_key.is_empty()
        || request.job_key.len() > 128
        || !request
            .job_key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || request.source_sha256.len() != 64
        || !request
            .source_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        || !matches!(
            request.mimetype.as_str(),
            "image/jpeg" | "image/png" | "application/pdf" | "message/rfc822"
        )
        || !provider_policy_is_ordered_subset(&request.provider_policy, configured_provider_policy)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if request.pages.as_ref().is_some_and(|pages| {
        request.mimetype != "application/pdf"
            || pages.is_empty()
            || pages.len() > 100
            || pages.contains(&0)
            || pages.windows(2).any(|pair| pair[0] >= pair[1])
    }) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let source = base64::engine::general_purpose::STANDARD
        .decode(&request.source_base64)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if source.is_empty() || source.len() > MAX_SOURCE_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let actual_digest = format!("{:x}", Sha256::digest(&source));
    if actual_digest != request.source_sha256 {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let available_page_count = match request.mimetype.as_str() {
        "application/pdf" => {
            let options = lopdf::LoadOptions::with_max_decompressed_size(MAX_SOURCE_BYTES);
            let document = lopdf::Document::load_mem_with_options(&source, options)
                .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
            u32::try_from(document.get_pages().len())
                .ok()
                .filter(|pages| (1..=100).contains(pages))
                .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?
        }
        _ => 1,
    };
    if request.pages.as_ref().is_some_and(|pages| {
        pages
            .last()
            .is_some_and(|page| *page > available_page_count)
    }) {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let page_count = request
        .pages
        .as_ref()
        .and_then(|pages| u32::try_from(pages.len()).ok())
        .unwrap_or(available_page_count);
    let provider_policy = if request.provider_policy.is_empty() {
        configured_provider_policy.to_vec()
    } else {
        request.provider_policy.clone()
    };
    if request.task == InvoiceJobTask::PageProbe && page_count != 1 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let identity = InvoiceJobIdentity {
        source_sha256: request.source_sha256.clone(),
        task: request.task,
        mimetype: request.mimetype.clone(),
        pages: request.pages.clone(),
        page_count,
        provider_policy,
    };
    Ok((identity, source, page_count))
}

fn provider_policy_is_ordered_subset(requested: &[String], configured: &[String]) -> bool {
    let mut search_from = 0;
    for provider in requested {
        let Some(relative_index) = configured[search_from..]
            .iter()
            .position(|candidate| candidate == provider)
        else {
            return false;
        };
        search_from = search_from.saturating_add(relative_index).saturating_add(1);
    }
    true
}

fn job_envelope(
    state: &BrokerState,
    job_key: &str,
    entry: &InvoiceJobEntry,
) -> InvoiceJobStatusEnvelope {
    InvoiceJobStatusEnvelope {
        schema_version: INVOICE_JOB_SCHEMA_VERSION,
        broker_instance_id: state.broker_instance_id.clone(),
        job_key: job_key.to_owned(),
        state: entry.state,
        retryable: entry.error.as_ref().is_some_and(|error| error.retryable),
        retry_after_seconds: entry.retry_after_seconds,
        error: entry.error.clone(),
        result: entry.result.clone(),
    }
}

fn invoice_job_is_retained(entry: &InvoiceJobEntry, now: Instant) -> bool {
    entry.expires_at > now
        || matches!(
            entry.state,
            InvoiceJobState::Queued | InvoiceJobState::Submitting | InvoiceJobState::Running
        )
}

async fn run_invoice_job(state: Arc<BrokerState>, job_key: String) {
    let (identity, source) = {
        let mut jobs = match state.invoice_jobs.lock() {
            Ok(jobs) => jobs,
            Err(_) => return,
        };
        let Some(entry) = jobs.get_mut(&job_key) else {
            return;
        };
        if entry.state != InvoiceJobState::Queued {
            return;
        }
        entry.state = InvoiceJobState::Submitting;
        let Some(source) = entry.source.take() else {
            return;
        };
        let Some(identity) = entry.identity.clone() else {
            return;
        };
        (identity, source)
    };
    if let Ok(mut jobs) = state.invoice_jobs.lock()
        && let Some(entry) = jobs.get_mut(&job_key)
    {
        entry.state = InvoiceJobState::Running;
    }
    let page_ranges = identity
        .pages
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter_map(|page| {
            let page = crate::capture::invoice::PageNumber::new(*page).ok()?;
            crate::capture::invoice::PageRange::new(page, page).ok()
        })
        .collect::<Vec<_>>();
    let page_identity = if identity.task == InvoiceJobTask::PageProbe {
        let page = identity
            .pages
            .as_ref()
            .and_then(|pages| pages.first().copied())
            .unwrap_or(1);
        crate::capture::invoice::PageNumber::new(page)
            .ok()
            .map(|page| crate::capture::invoice::PageIdentity {
                source: job_key.clone(),
                page,
            })
    } else {
        None
    };
    let media_type = match identity.mimetype.as_str() {
        "application/pdf" => crate::capture::invoice::InvoiceMediaType::Pdf,
        "image/png" => crate::capture::invoice::InvoiceMediaType::Png,
        "image/jpeg" => crate::capture::invoice::InvoiceMediaType::Jpeg,
        "message/rfc822" => crate::capture::invoice::InvoiceMediaType::Eml,
        _ => return,
    };
    let invoice_task = match identity.task {
        InvoiceJobTask::Invoice => crate::capture::invoice::InvoiceTask::Extract,
        InvoiceJobTask::PageProbe => crate::capture::invoice::InvoiceTask::PageProbe,
    };
    let page_count = identity.page_count;
    let mut selected_provider = None;
    let mut outcome = None;
    for provider_id in &identity.provider_policy {
        let Some(provider) = state
            .invoice_providers
            .iter()
            .find(|provider| provider.descriptor().id.as_str() == provider_id)
            .cloned()
        else {
            continue;
        };
        let descriptor = provider.descriptor();
        if source.len() as u64 > descriptor.maximum_source_size
            || !descriptor.supports(media_type, invoice_task, page_count)
            || (identity.pages.is_some() && !descriptor.supports_page_selection)
        {
            continue;
        }
        let mut attempt = Err(crate::capture::invoice::InvoiceProviderError::Unavailable);
        for provider_attempt in 0..3_u32 {
            wait_for_invoice_submission_slot(&state).await;
            let permit = match Arc::clone(&state.invoice_job_semaphore)
                .acquire_owned()
                .await
            {
                Ok(permit) => permit,
                Err(_) => break,
            };
            let started = Instant::now();
            attempt = provider
                .analyze(crate::capture::invoice::ProviderInvoiceRequest {
                    source: &source,
                    media_type,
                    task: invoice_task,
                    page_selection: &page_ranges,
                    page_identity: page_identity.as_ref(),
                    content_digest: &identity.source_sha256,
                })
                .await;
            drop(permit);
            record_provider_metric(
                &state,
                descriptor.id.as_str(),
                match identity.task {
                    InvoiceJobTask::Invoice => "invoice-job",
                    InvoiceJobTask::PageProbe => "invoice-page-probe",
                },
                if attempt.is_ok() {
                    "success"
                } else {
                    "failure"
                },
                started.elapsed(),
            );
            let retry_delay = match &attempt {
                Err(crate::capture::invoice::InvoiceProviderError::RateLimited {
                    retry_after_seconds,
                }) if provider_attempt < 2 => Some(
                    retry_after_seconds
                        .map(Duration::from_secs)
                        .unwrap_or(Duration::from_secs(2))
                        .min(Duration::from_secs(30)),
                ),
                Err(crate::capture::invoice::InvoiceProviderError::Unavailable)
                    if provider_attempt < 2 =>
                {
                    Some(Duration::from_millis(
                        250_u64.saturating_mul(1_u64 << provider_attempt),
                    ))
                }
                _ => None,
            };
            let Some(delay) = retry_delay else {
                break;
            };
            // Provider errors in this branch are known pre-acceptance. Release
            // the concurrency permit before bounded backoff.
            tokio::time::sleep(delay).await;
        }
        let may_fallback = attempt
            .as_ref()
            .is_err_and(crate::capture::invoice::InvoiceProviderError::safe_to_fallback);
        selected_provider = Some(provider_id.clone());
        outcome = Some(attempt);
        if !may_fallback {
            break;
        }
    }
    let selected_provider = selected_provider.unwrap_or_else(|| "none".into());
    let outcome = outcome.unwrap_or(Err(
        crate::capture::invoice::InvoiceProviderError::ContractDrift,
    ));
    drop(source);
    let completed = match outcome {
        Ok(result)
            if serde_json::to_vec(&result)
                .is_ok_and(|bytes| bytes.len() <= MAX_INVOICE_JOB_RESULT_BYTES) =>
        {
            Ok(result)
        }
        Ok(_) => Err((
            InvoiceJobFailureStage::Result,
            "result_too_large",
            false,
            None,
            InvoiceJobState::Failed,
        )),
        Err(error) => {
            let class = invoice_provider_error_class(&error);
            tracing::warn!(provider = %selected_provider, operation = "invoice-job", outcome = "failure", error_class = class, "invoice provider call failed");
            let retry_after = match &error {
                crate::capture::invoice::InvoiceProviderError::RateLimited {
                    retry_after_seconds,
                } => *retry_after_seconds,
                _ => None,
            };
            let retryable = error.retryable();
            let terminal_state = if class == "unknown_outcome" {
                InvoiceJobState::UnknownOutcome
            } else {
                InvoiceJobState::Failed
            };
            Err((
                InvoiceJobFailureStage::Provider,
                class,
                retryable,
                retry_after,
                terminal_state,
            ))
        }
    };
    if let Ok(mut jobs) = state.invoice_jobs.lock()
        && let Some(entry) = jobs.get_mut(&job_key)
    {
        if entry.state == InvoiceJobState::UnknownOutcome {
            return;
        }
        entry.source = None;
        entry.expires_at = Instant::now() + state.invoice_job_config.ttl;
        match completed {
            Ok(result) => {
                entry.state = InvoiceJobState::Succeeded;
                entry.result = Some(result);
            }
            Err((stage, class, retryable, retry_after_seconds, terminal_state)) => {
                entry.state = terminal_state;
                entry.error = Some(InvoiceJobError {
                    stage,
                    class: class.into(),
                    retryable,
                });
                entry.retry_after_seconds = retry_after_seconds;
            }
        }
    }
}

fn invoice_job_task_label(task: InvoiceJobTask) -> &'static str {
    match task {
        InvoiceJobTask::Invoice => "invoice",
        InvoiceJobTask::PageProbe => "page_probe",
    }
}

fn invoice_provider_error_class(
    error: &crate::capture::invoice::InvoiceProviderError,
) -> &'static str {
    match error {
        crate::capture::invoice::InvoiceProviderError::Rejected => "rejected",
        crate::capture::invoice::InvoiceProviderError::Unauthorized => "unauthorized",
        crate::capture::invoice::InvoiceProviderError::RateLimited { .. } => "rate_limited",
        crate::capture::invoice::InvoiceProviderError::Unavailable => "upstream_unavailable",
        crate::capture::invoice::InvoiceProviderError::UnknownOutcome => "unknown_outcome",
        crate::capture::invoice::InvoiceProviderError::TooLarge => "document_too_large",
        crate::capture::invoice::InvoiceProviderError::ContractDrift => "contract_drift",
    }
}

async fn wait_for_invoice_submission_slot(state: &BrokerState) {
    let mut last_submission = state.invoice_submission.lock().await;
    let now = Instant::now();
    let delay = last_submission.map_or(Duration::ZERO, |last| {
        state
            .invoice_job_config
            .min_submission_interval
            .saturating_sub(now.saturating_duration_since(last))
    });
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    *last_submission = Some(Instant::now());
}

fn record_provider_metric(
    state: &BrokerState,
    provider: &str,
    operation: &str,
    outcome: &str,
    elapsed: Duration,
) {
    if let Ok(mut metrics) = state.metrics.lock() {
        let metric = metrics
            .entry(ProviderMetricKey {
                provider: provider.into(),
                operation: operation.into(),
                outcome: outcome.into(),
            })
            .or_default();
        metric.requests = metric.requests.saturating_add(1);
        metric.latency_micros = metric.latency_micros.saturating_add(elapsed.as_micros());
    }
}

async fn metrics(
    State(state): State<Arc<BrokerState>>,
    headers: HeaderMap,
) -> Result<(HeaderMap, String), StatusCode> {
    if !authorized(&headers, &state.token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let metrics = state
        .metrics
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let mut body = String::from(
        "# HELP mb_provider_requests_total Provider calls by bounded provider, operation and outcome.\n\
# TYPE mb_provider_requests_total counter\n\
# HELP mb_provider_latency_seconds_sum Accumulated provider latency by bounded provider, operation and outcome.\n\
# TYPE mb_provider_latency_seconds_sum counter\n",
    );
    for (key, metric) in metrics.iter() {
        let labels = format!(
            "provider=\"{}\",operation=\"{}\",outcome=\"{}\"",
            key.provider, key.operation, key.outcome
        );
        body.push_str(&format!(
            "mb_provider_requests_total{{{labels}}} {}\nmb_provider_latency_seconds_sum{{{labels}}} {}\n",
            metric.requests,
            metric.latency_micros as f64 / 1_000_000.0
        ));
    }
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        header::CONTENT_TYPE,
        "text/plain; version=0.0.4; charset=utf-8"
            .parse()
            .expect("static metrics content type"),
    );
    response_headers.insert(
        header::CACHE_CONTROL,
        "no-store".parse().expect("static header"),
    );
    Ok((response_headers, body))
}

async fn ready(State(state): State<Arc<BrokerState>>) -> Response {
    if state.azure.is_some() && state.invoice_accepting.load(Ordering::Acquire) {
        (
            StatusCode::OK,
            Json(json!({
                "status": "ready",
                "broker_instance_id": state.broker_instance_id.as_str(),
            })),
        )
            .into_response()
    } else {
        StatusCode::SERVICE_UNAVAILABLE.into_response()
    }
}

async fn vision_ready(State(state): State<Arc<BrokerState>>) -> StatusCode {
    if !state.vision.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

fn authorized(headers: &HeaderMap, expected: &str) -> bool {
    let Some(supplied) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return false;
    };
    let supplied = supplied.as_bytes();
    let expected = expected.as_bytes();
    let mut difference = supplied.len() ^ expected.len();
    for index in 0..supplied.len().max(expected.len()) {
        difference |= usize::from(
            supplied.get(index).copied().unwrap_or_default()
                ^ expected.get(index).copied().unwrap_or_default(),
        );
    }
    difference == 0
}

async fn extract(
    State(state): State<Arc<BrokerState>>,
    headers: HeaderMap,
    Json(request): Json<ExtractionRequest>,
) -> Result<Json<Value>, StatusCode> {
    if !authorized(&headers, &state.token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if !matches!(
        request.mimetype.as_str(),
        "image/jpeg" | "image/png" | "application/pdf"
    ) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let source = base64::engine::general_purpose::STANDARD
        .decode(request.source_base64)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if source.is_empty() || source.len() > MAX_SOURCE_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let azure = state
        .azure
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let response = match request.task.as_str() {
        "invoice" => {
            let started = Instant::now();
            let result = azure
                .analyze_model("prebuilt-invoice", &source, &request.mimetype)
                .await;
            record_provider_metric(
                &state,
                "azure-document-intelligence",
                "invoice",
                if result.is_ok() { "success" } else { "failure" },
                started.elapsed(),
            );
            if let Err(error) = &result {
                record_provider_failure("azure-document-intelligence", "invoice", error);
            }
            let result = result.map_err(|_| StatusCode::BAD_GATEWAY)?;
            let (invoice, confidence, pages) = crate::capture::invoice::normalize_azure(&result)
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
            json!({"provider":"azure-document-intelligence","model":"prebuilt-invoice","version":state.azure_version.as_str(),
                   "invoice":invoice,"confidence":confidence,"pages":pages})
        }
        "inventory_label" => {
            if !matches!(request.mimetype.as_str(), "image/jpeg" | "image/png") {
                return Err(StatusCode::BAD_REQUEST);
            }
            let asset_id = request
                .asset_id
                .as_deref()
                .filter(|value| !value.is_empty() && value.len() <= 64)
                .ok_or(StatusCode::BAD_REQUEST)?;
            let started = Instant::now();
            let result = azure
                .analyze_model("prebuilt-read", &source, &request.mimetype)
                .await;
            record_provider_metric(
                &state,
                "azure-document-intelligence",
                "inventory-ocr",
                if result.is_ok() { "success" } else { "failure" },
                started.elapsed(),
            );
            if let Err(error) = &result {
                record_provider_failure("azure-document-intelligence", "inventory-ocr", error);
            }
            let result = result.map_err(|_| StatusCode::BAD_GATEWAY)?;
            let normalized =
                crate::capture::inventory_label::normalize_azure_read(&result, asset_id)
                    .map_err(|_| StatusCode::BAD_GATEWAY)?;
            json!({"provider":"azure-document-intelligence","model":"prebuilt-read","version":state.azure_version.as_str(),
                   "normalized":normalized})
        }
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    Ok(Json(response))
}

async fn inventory_vision(
    State(state): State<Arc<BrokerState>>,
    headers: HeaderMap,
    Json(request): Json<VisionRequest>,
) -> Result<Json<Value>, StatusCode> {
    if !authorized(&headers, &state.token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if request.assets.is_empty() || request.assets.len() > 2 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut assets = Vec::with_capacity(request.assets.len());
    for asset in request.assets {
        if asset.asset_id.is_empty()
            || asset.asset_id.len() > 64
            || !matches!(asset.mimetype.as_str(), "image/jpeg" | "image/png")
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let source = base64::engine::general_purpose::STANDARD
            .decode(asset.source_base64)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if source.is_empty() || source.len() > 15 * 1024 * 1024 {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        assets.push((asset.asset_id, asset.mimetype, source));
    }
    if state.vision.is_empty()
        || request.provider_order.is_empty()
        || request.provider_order.len() > 2
        || request
            .provider_order
            .iter()
            .any(|name| !matches!(name.as_str(), "azure" | "gemini" | "openai" | "claude"))
        || (request.provider_order.len() == 2
            && request.provider_order[0] == request.provider_order[1])
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let requested = request.provider_order;
    let vision_order = requested
        .iter()
        .filter_map(|name| state.vision.iter().find(|client| client.provider() == name))
        .collect::<Vec<_>>();
    if vision_order.len() != requested.len() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut last_status = StatusCode::BAD_GATEWAY;
    for vision in vision_order {
        let started = Instant::now();
        let result = vision.analyze(&assets, &request.ocr_tokens).await;
        record_provider_metric(
            &state,
            vision.provider(),
            "inventory-vision",
            if result.is_ok() { "success" } else { "failure" },
            started.elapsed(),
        );
        if let Err(error) = &result {
            record_provider_failure(vision.provider(), "inventory-vision", error);
        }
        let analysis = match result {
            Ok(result) => result,
            Err(error @ control_domain::IntegrationError::TooLarge) => {
                last_status = StatusCode::PAYLOAD_TOO_LARGE;
                if vision_failover_allowed(error) {
                    continue;
                }
                return Err(last_status);
            }
            Err(error) if vision_failover_allowed(error) => {
                last_status = StatusCode::BAD_GATEWAY;
                continue;
            }
            Err(_) => return Err(StatusCode::BAD_GATEWAY),
        };
        let normalized = match crate::capture::inventory_label::normalize_vision(
            &analysis.result,
            &request.ocr_tokens,
        ) {
            Ok(normalized) => normalized,
            Err(_) => {
                last_status = StatusCode::BAD_GATEWAY;
                continue;
            }
        };
        let mut usage = analysis.usage;
        if let Some(object) = usage.as_object_mut() {
            object.insert("latency_ms".into(), json!(analysis.latency_ms));
        }
        return Ok(Json(json!({
            "provider":vision.provider(),"model":vision.model(),"version":"broker-v2",
            "request_id":analysis.request_id,"latency_ms":analysis.latency_ms,
            "usage":usage,"normalized":normalized
        })));
    }
    Err(last_status)
}

async fn product_lookup(
    State(state): State<Arc<BrokerState>>,
    headers: HeaderMap,
    Json(request): Json<ProductLookupRequest>,
) -> Result<Json<Value>, StatusCode> {
    if !authorized(&headers, &state.token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if request.provider != "upcitemdb"
        || request.gtin14.len() != 14
        || !request.gtin14.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let provider = state
        .product_lookup
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let started = Instant::now();
    let result = provider.lookup(&request.gtin14).await;
    record_provider_metric(
        &state,
        "upcitemdb",
        "product-lookup",
        if result.is_ok() { "success" } else { "failure" },
        started.elapsed(),
    );
    if let Err(error) = &result {
        record_provider_failure("upcitemdb", "product-lookup", error);
    }
    let candidates = result.map_err(|error| match error {
        control_domain::IntegrationError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
        control_domain::IntegrationError::Unauthorized => StatusCode::BAD_GATEWAY,
        _ => StatusCode::BAD_GATEWAY,
    })?;
    Ok(Json(json!({
        "provider":"upcitemdb","schema_version":1,
        "gtin14":request.gtin14,"candidates":candidates
    })))
}

fn vision_clients_from_env() -> anyhow::Result<Vec<InventoryVisionClient>> {
    let primary = control_domain::runtime_secrets::configuration("BROKER_VISION_PRIMARY")?
        .unwrap_or_default();
    let secondary = control_domain::runtime_secrets::configuration("BROKER_VISION_SECONDARY")?
        .unwrap_or_default();
    if primary.trim().is_empty() && !secondary.trim().is_empty() {
        anyhow::bail!("vision secondary requires a configured primary");
    }
    vision_provider_order(&primary, &secondary)?
        .into_iter()
        .map(vision_client_from_env)
        .collect()
}

fn vision_provider_order(
    primary: &str,
    secondary: &str,
) -> anyhow::Result<Vec<VisionProviderKind>> {
    if primary.trim().is_empty() && !secondary.trim().is_empty() {
        anyhow::bail!("vision secondary requires a configured primary");
    }
    let providers = [primary.trim(), secondary.trim()]
        .into_iter()
        .filter(|name| !name.is_empty())
        .map(str::parse::<VisionProviderKind>)
        .collect::<anyhow::Result<Vec<_>>>()?;
    if providers.len() == 2 && providers[0] == providers[1] {
        anyhow::bail!("vision primary and secondary must be different providers");
    }
    Ok(providers)
}

fn vision_failover_allowed(error: control_domain::IntegrationError) -> bool {
    error.retryable()
        || matches!(
            error,
            control_domain::IntegrationError::ContractDrift
                | control_domain::IntegrationError::TooLarge
        )
}

fn vision_client_from_env(provider: VisionProviderKind) -> anyhow::Result<InventoryVisionClient> {
    let prefix = match provider {
        VisionProviderKind::OpenAi => "BROKER_OPENAI",
        VisionProviderKind::Azure => "BROKER_AZURE_MULTIMODAL",
        VisionProviderKind::Gemini => "BROKER_GEMINI",
        VisionProviderKind::Claude => "BROKER_CLAUDE",
    };
    let endpoint =
        control_domain::runtime_secrets::required_configuration(&format!("{prefix}_ENDPOINT"))
            .map_err(anyhow::Error::msg)?;
    let key = control_domain::runtime_secrets::required(&format!("{prefix}_KEY"))
        .map_err(anyhow::Error::msg)?;
    let model = control_domain::runtime_secrets::required_configuration(&format!("{prefix}_MODEL"))
        .map_err(anyhow::Error::msg)?;
    InventoryVisionClient::new(provider, &endpoint, &key, &model)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;
    use tracing::field::{Field, Visit};
    use tracing::instrument::WithSubscriber as _;
    use tracing::{Event, Subscriber};
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt as _;

    #[derive(Clone, Default)]
    struct RecordedLogs(Arc<std::sync::Mutex<Vec<String>>>);

    struct LogVisitor<'a>(&'a mut String);

    impl Visit for LogVisitor<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, "{}={value:?};", field.name());
        }
    }

    impl<S: Subscriber> Layer<S> for RecordedLogs {
        fn on_new_span(
            &self,
            attributes: &tracing::span::Attributes<'_>,
            _id: &tracing::span::Id,
            _context: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut rendered = format!("span={};", attributes.metadata().name());
            attributes.record(&mut LogVisitor(&mut rendered));
            self.0.lock().unwrap().push(rendered);
        }

        fn on_event(&self, event: &Event<'_>, _context: tracing_subscriber::layer::Context<'_, S>) {
            let mut rendered = String::new();
            event.record(&mut LogVisitor(&mut rendered));
            self.0.lock().unwrap().push(rendered);
        }
    }

    fn network_config(values: &[(&str, &str)]) -> anyhow::Result<BrokerNetworkConfig> {
        broker_network_config_with(|name| {
            Ok(values
                .iter()
                .find_map(|(candidate, value)| (*candidate == name).then(|| (*value).into())))
        })
    }

    fn test_state(token: &str) -> BrokerState {
        let invoice_job_config = InvoiceJobConfig {
            token: "invoice-cli-secret".into(),
            max_count: 8,
            ttl: Duration::from_secs(60),
            max_concurrency: 1,
            min_submission_interval: Duration::ZERO,
            page_budget: 100,
            page_budget_window: Duration::from_secs(60),
        };
        BrokerState {
            token: token.into(),
            azure: None,
            azure_version: "fixture".into(),
            vision: Vec::new(),
            product_lookup: None,
            metrics: Mutex::new(BTreeMap::new()),
            invoice_job_token: invoice_job_config.token.clone(),
            broker_instance_id: "fixture-instance".into(),
            invoice_job_config,
            invoice_providers: Vec::new(),
            invoice_provider_policy: vec!["azure-document-intelligence".into()],
            invoice_jobs: Mutex::new(BTreeMap::new()),
            invoice_job_semaphore: Arc::new(Semaphore::new(1)),
            invoice_admission: tokio::sync::Mutex::new(InvoiceAdmission::default()),
            invoice_submission: tokio::sync::Mutex::new(None),
            invoice_accepting: AtomicBool::new(true),
            invoice_tasks: Mutex::new(Vec::new()),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn request_tracing_never_records_broker_secrets_or_model_content() {
        const TOKEN: &str = "broker-bearer-canary-never-log";
        const EMAIL: &str = "private-broker-canary@example.test";
        const PAYLOAD: &str = "prompt-and-model-result-payload-canary";
        const SECRET_PATH: &str = "/run/secrets/broker-provider-key-canary";

        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::registry().with(tracing_subscriber::filter::LevelFilter::TRACE),
        );
        let recorded = RecordedLogs::default();
        let subscriber = tracing_subscriber::registry()
            .with(recorded.clone())
            .with(tracing_subscriber::filter::LevelFilter::TRACE);
        async {
            tracing::callsite::rebuild_interest_cache();
            let router = app(test_state(TOKEN));
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/extract")
                        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "task": "invoice",
                                "mimetype": "image/png",
                                "source_base64": "cGF5bG9hZA==",
                                "asset_id": EMAIL,
                                "prompt": PAYLOAD,
                                "secret_path": SECRET_PATH
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let unmatched = router
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(SECRET_PATH)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(unmatched.status(), StatusCode::NOT_FOUND);
        }
        .with_subscriber(subscriber)
        .await;

        let rendered = recorded.0.lock().unwrap().join("\n");
        assert!(rendered.contains("broker_http_request"));
        assert!(rendered.contains("/v1/extract"));
        assert!(rendered.contains("unmatched"));
        for canary in [TOKEN, EMAIL, PAYLOAD, SECRET_PATH] {
            assert!(
                !rendered.contains(canary),
                "logged private canary: {canary}"
            );
        }
    }

    #[test]
    fn broker_network_configuration_has_typed_documented_defaults() {
        let config = network_config(&[("BROKER_LISTEN", "127.0.0.1:8080")]).unwrap();
        assert_eq!(config.listen, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(config.azure_api_version, DEFAULT_AZURE_API_VERSION);
        assert_eq!(config.azure_poll_interval, Duration::from_millis(2_000));
    }

    #[test]
    fn broker_network_configuration_rejects_invalid_values_at_startup() {
        assert!(network_config(&[]).is_err());
        assert!(network_config(&[("BROKER_LISTEN", "localhost:8080")]).is_err());
        assert!(
            network_config(&[
                ("BROKER_LISTEN", "127.0.0.1:8080"),
                ("BROKER_AZURE_API_VERSION", "latest"),
            ])
            .is_err()
        );
        for interval in ["fast", "1999", "300001"] {
            assert!(
                network_config(&[
                    ("BROKER_LISTEN", "127.0.0.1:8080"),
                    ("BROKER_AZURE_POLL_INTERVAL_MS", interval),
                ])
                .is_err(),
                "accepted invalid interval {interval}"
            );
        }
    }

    #[test]
    fn broker_network_configuration_accepts_explicit_tuning() {
        let config = network_config(&[
            ("BROKER_LISTEN", "0.0.0.0:9080"),
            ("BROKER_AZURE_API_VERSION", "2025-05-01"),
            ("BROKER_AZURE_POLL_INTERVAL_MS", "5000"),
        ])
        .unwrap();
        assert_eq!(config.listen, "0.0.0.0:9080".parse().unwrap());
        assert_eq!(config.azure_api_version, "2025-05-01");
        assert_eq!(config.azure_poll_interval, Duration::from_secs(5));
    }

    fn requested_vision<'a>(
        configured: &'a [InventoryVisionClient],
        requested: &[String],
    ) -> Result<Vec<&'a InventoryVisionClient>, StatusCode> {
        if configured.is_empty()
            || requested.is_empty()
            || requested.len() > 2
            || requested
                .iter()
                .any(|name| !matches!(name.as_str(), "azure" | "gemini" | "openai" | "claude"))
            || (requested.len() == 2 && requested[0] == requested[1])
        {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let ordered = requested
            .iter()
            .filter_map(|name| configured.iter().find(|client| client.provider() == name))
            .collect::<Vec<_>>();
        (ordered.len() == requested.len())
            .then_some(ordered)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)
    }

    #[test]
    fn bearer_auth_requires_an_exact_token() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            "Bearer exact-secret".parse().unwrap(),
        );
        assert!(authorized(&headers, "exact-secret"));
        assert!(!authorized(&headers, "exact-secreu"));
        assert!(!authorized(&headers, "exact-secret-longer"));
        assert!(!authorized(&HeaderMap::new(), "exact-secret"));
    }

    #[test]
    fn provider_metrics_have_only_bounded_privacy_safe_dimensions() {
        let state = test_state("secret");
        record_provider_metric(
            &state,
            "upcitemdb",
            "product-lookup",
            "success",
            Duration::from_millis(125),
        );
        let metrics = state.metrics.lock().unwrap();
        let (key, metric) = metrics.first_key_value().unwrap();
        assert_eq!(key.provider, "upcitemdb");
        assert_eq!(key.operation, "product-lookup");
        assert_eq!(key.outcome, "success");
        assert_eq!(metric.requests, 1);
        assert_eq!(metric.latency_micros, 125_000);
    }

    #[test]
    fn provider_order_is_explicit_distinct_and_bounded() {
        assert_eq!(
            vision_provider_order("gemini", "openai").unwrap(),
            vec![VisionProviderKind::Gemini, VisionProviderKind::OpenAi]
        );
        assert!(vision_provider_order("gemini", "google").is_err());
        assert!(vision_provider_order("", "openai").is_err());
        assert!(vision_provider_order("openai-compatible", "").is_err());
    }

    #[test]
    fn failover_does_not_hide_authentication_or_rejected_requests() {
        use control_domain::IntegrationError;
        assert!(vision_failover_allowed(IntegrationError::Unavailable));
        assert!(vision_failover_allowed(IntegrationError::ContractDrift));
        assert!(vision_failover_allowed(IntegrationError::TooLarge));
        assert!(!vision_failover_allowed(IntegrationError::Unauthorized));
        assert!(!vision_failover_allowed(IntegrationError::Rejected));
    }

    #[test]
    fn tenant_provider_order_is_explicit_and_must_be_available() {
        let clients = [
            InventoryVisionClient::new(
                VisionProviderKind::OpenAi,
                "https://openai.example/v1/responses",
                "secret",
                "fixture-openai",
            )
            .unwrap(),
            InventoryVisionClient::new(
                VisionProviderKind::Gemini,
                "https://gemini.example/v1/interactions",
                "secret",
                "fixture-gemini",
            )
            .unwrap(),
        ];
        let order = requested_vision(&clients, &["gemini".into(), "openai".into()]).unwrap();
        assert_eq!(
            order
                .iter()
                .map(|client| client.provider())
                .collect::<Vec<_>>(),
            vec!["gemini", "openai"]
        );
        assert!(requested_vision(&clients, &[]).is_err());
        assert!(requested_vision(&clients, &["claude".into()]).is_err());
    }

    fn fixture_identity() -> InvoiceJobIdentity {
        InvoiceJobIdentity {
            source_sha256: "00".repeat(32),
            task: InvoiceJobTask::Invoice,
            mimetype: "image/png".into(),
            pages: None,
            page_count: 1,
            provider_policy: vec!["azure-document-intelligence".into()],
        }
    }

    struct FakeInvoiceProvider {
        descriptor: crate::capture::invoice::InvoiceProviderDescriptor,
        error: crate::capture::invoice::InvoiceProviderError,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl crate::capture::invoice::InvoiceExtractionProvider for FakeInvoiceProvider {
        fn descriptor(&self) -> &crate::capture::invoice::InvoiceProviderDescriptor {
            &self.descriptor
        }

        async fn analyze(
            &self,
            _request: crate::capture::invoice::ProviderInvoiceRequest<'_>,
        ) -> Result<
            crate::capture::invoice::ProviderInvoiceResult,
            crate::capture::invoice::InvoiceProviderError,
        > {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Err(self.error.clone())
        }
    }

    fn fake_invoice_provider(
        id: &str,
        error: crate::capture::invoice::InvoiceProviderError,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    ) -> Arc<dyn crate::capture::invoice::InvoiceExtractionProvider> {
        Arc::new(FakeInvoiceProvider {
            descriptor: crate::capture::invoice::InvoiceProviderDescriptor {
                id: crate::capture::invoice::InvoiceProviderId::new(id).unwrap(),
                model: "fixture".into(),
                adapter_version: "fixture".into(),
                schema_version: "1".into(),
                supported_media: vec![crate::capture::invoice::InvoiceMediaType::Png],
                maximum_source_size: 1024,
                maximum_pages: 1,
                supports_page_selection: false,
                supports_page_probes: true,
                supports_multi_page: false,
            },
            error,
            calls,
        })
    }

    async fn run_fake_provider_policy(
        first_error: crate::capture::invoice::InvoiceProviderError,
    ) -> (InvoiceJobError, usize, usize) {
        let first_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let second_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut state = test_state("worker-secret");
        state.invoice_provider_policy = vec!["first".into(), "second".into()];
        state.invoice_providers = vec![
            fake_invoice_provider("first", first_error, Arc::clone(&first_calls)),
            fake_invoice_provider(
                "second",
                crate::capture::invoice::InvoiceProviderError::Unauthorized,
                Arc::clone(&second_calls),
            ),
        ];
        let mut identity = fixture_identity();
        identity.provider_policy = state.invoice_provider_policy.clone();
        state.invoice_jobs.lock().unwrap().insert(
            "fallback-job".into(),
            InvoiceJobEntry {
                source_sha256: identity.source_sha256.clone(),
                identity: Some(identity),
                expires_at: Instant::now() + Duration::from_secs(60),
                state: InvoiceJobState::Queued,
                source: Some(vec![1]),
                result: None,
                error: None,
                retry_after_seconds: None,
                tombstone: false,
            },
        );
        let state = Arc::new(state);
        run_invoice_job(Arc::clone(&state), "fallback-job".into()).await;
        let error = state
            .invoice_jobs
            .lock()
            .unwrap()
            .get("fallback-job")
            .and_then(|job| job.error.clone())
            .unwrap();
        (
            error,
            first_calls.load(Ordering::Relaxed),
            second_calls.load(Ordering::Relaxed),
        )
    }

    #[tokio::test(flavor = "current_thread")]
    async fn provider_fallback_occurs_only_after_safe_known_failure() {
        let (error, first_calls, second_calls) =
            run_fake_provider_policy(crate::capture::invoice::InvoiceProviderError::Unavailable)
                .await;
        assert_eq!(error.stage, InvoiceJobFailureStage::Provider);
        assert_eq!(error.class, "unauthorized");
        assert_eq!((first_calls, second_calls), (3, 1));

        let (error, first_calls, second_calls) =
            run_fake_provider_policy(crate::capture::invoice::InvoiceProviderError::UnknownOutcome)
                .await;
        assert_eq!(error.stage, InvoiceJobFailureStage::Provider);
        assert_eq!(error.class, "unknown_outcome");
        assert_eq!((first_calls, second_calls), (1, 0));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn invoice_capabilities_require_only_the_scoped_cli_token() {
        let router = app(test_state("worker-secret"));
        let request = |token: &str| {
            Request::builder()
                .uri("/v1/invoice-capabilities")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(
            router
                .clone()
                .oneshot(request("worker-secret"))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let response = router.oneshot(request("invoice-cli-secret")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn invoice_capabilities_follow_configured_policy_order() {
        let mut state = test_state("worker-secret");
        let first_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let second_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        state.invoice_providers = vec![
            fake_invoice_provider(
                "azure-provider",
                crate::capture::invoice::InvoiceProviderError::Unavailable,
                first_calls,
            ),
            fake_invoice_provider(
                "openai-provider",
                crate::capture::invoice::InvoiceProviderError::Unavailable,
                second_calls,
            ),
        ];
        state.invoice_provider_policy = vec!["openai-provider".into(), "azure-provider".into()];
        let response = app(state)
            .oneshot(
                Request::builder()
                    .uri("/v1/invoice-capabilities")
                    .header(header::AUTHORIZATION, "Bearer invoice-cli-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let capabilities: InvoiceCapabilities = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            capabilities
                .providers
                .iter()
                .map(|provider| provider.id.as_str())
                .collect::<Vec<_>>(),
            vec!["openai-provider", "azure-provider"]
        );
    }

    #[test]
    fn invoice_job_validation_binds_the_digest_and_pages_to_pdf_inputs() {
        let providers = vec!["azure-document-intelligence".into()];
        let source = b"bounded-image-fixture";
        let digest = format!("{:x}", Sha256::digest(source));
        let mut request = InvoiceJobCreateRequest {
            schema_version: 1,
            job_key: "run_1-group_1-invoice".into(),
            source_sha256: digest,
            task: InvoiceJobTask::Invoice,
            mimetype: "image/png".into(),
            source_base64: base64::engine::general_purpose::STANDARD.encode(source),
            pages: None,
            provider_policy: vec!["azure-document-intelligence".into()],
        };
        let (_, decoded, pages) = validate_invoice_job_request(&request, &providers).unwrap();
        assert_eq!(decoded, source);
        assert_eq!(pages, 1);
        let email = b"From: sender@example.test\r\nSubject: invoice\r\n\r\nBody";
        request.mimetype = "message/rfc822".into();
        request.source_base64 = base64::engine::general_purpose::STANDARD.encode(email);
        request.source_sha256 = format!("{:x}", Sha256::digest(email));
        let (_, decoded, pages) = validate_invoice_job_request(&request, &providers).unwrap();
        assert_eq!(decoded, email);
        assert_eq!(pages, 1);

        request.source_sha256 = "00".repeat(32);
        assert_eq!(
            validate_invoice_job_request(&request, &providers).unwrap_err(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        request.source_sha256 = format!("{:x}", Sha256::digest(source));
        request.pages = Some(vec![1]);
        assert_eq!(
            validate_invoice_job_request(&request, &providers).unwrap_err(),
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn authenticated_validation_failures_expose_only_stage_and_closed_class() {
        let router = app(test_state("worker-secret"));
        let response = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/invoice-jobs")
                    .header(header::AUTHORIZATION, "Bearer invoice-cli-secret")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "schema_version": 1,
                            "job_key": "validation-job",
                            "source_sha256": "00".repeat(32),
                            "task": "invoice",
                            "mimetype": "image/png",
                            "source_base64": base64::engine::general_purpose::STANDARD
                                .encode(b"bounded-image-fixture"),
                            "pages": null,
                            "provider_policy": ["azure-document-intelligence"]
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let envelope: InvoiceJobStatusEnvelope = serde_json::from_slice(&body).unwrap();
        let error = envelope.error.unwrap();
        assert_eq!(error.stage, InvoiceJobFailureStage::Validation);
        assert_eq!(error.class, "invalid_source");
        assert!(!error.retryable);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn terminal_deletion_keeps_a_digest_only_tombstone_and_is_idempotent() {
        let state = test_state("worker-secret");
        state.invoice_jobs.lock().unwrap().insert(
            "stable-job".into(),
            InvoiceJobEntry {
                source_sha256: "00".repeat(32),
                identity: Some(fixture_identity()),
                expires_at: Instant::now() + Duration::from_secs(60),
                state: InvoiceJobState::Succeeded,
                source: None,
                result: None,
                error: None,
                retry_after_seconds: None,
                tombstone: false,
            },
        );
        let router = app(state);
        let delete_request = || {
            Request::builder()
                .method(Method::DELETE)
                .uri("/v1/invoice-jobs/stable-job")
                .header(header::AUTHORIZATION, "Bearer invoice-cli-secret")
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(
            router
                .clone()
                .oneshot(delete_request())
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            router.oneshot(delete_request()).await.unwrap().status(),
            StatusCode::NO_CONTENT
        );
    }
}
