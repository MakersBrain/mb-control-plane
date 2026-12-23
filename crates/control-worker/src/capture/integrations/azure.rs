use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use url::Url;

use crate::capture::http::TraceRequestBuilderExt as _;
use crate::capture::invoice::{
    InvoiceExtractionProvider, InvoiceMediaType, InvoiceProviderDescriptor, InvoiceProviderError,
    InvoiceProviderId, InvoiceTask, ProviderExtractResult, ProviderInvoiceRequest,
    ProviderInvoiceResult, ProviderMetadata, ProviderPageProbeResult, normalize_azure_documents,
    normalize_azure_page_probe,
};
use control_domain::IntegrationError;

use super::{bounded_body, classify_status};

const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SOURCE_BYTES: usize = 32 * 1024 * 1024;
const MAX_POLLS: usize = 120;
const MIN_POLL_INTERVAL: Duration = Duration::from_secs(2);
const MAX_PROVIDER_DELAY: Duration = Duration::from_secs(900);
pub const MAX_AZURE_SELECTED_PAGES: usize = 2_000;

/// An inclusive Azure Document Intelligence page range.
///
/// Construction is deliberately the only way to create a range so callers
/// cannot pass an unchecked provider query fragment through this adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AzurePageRange {
    first: u32,
    last: u32,
}

impl AzurePageRange {
    pub fn new(first: u32, last: u32) -> Result<Self, IntegrationError> {
        if first == 0 || last < first {
            return Err(IntegrationError::Rejected);
        }
        Ok(Self { first, last })
    }

    pub fn first(self) -> u32 {
        self.first
    }

    pub fn last(self) -> u32 {
        self.last
    }

    fn len(self) -> u64 {
        u64::from(self.last) - u64::from(self.first) + 1
    }
}

/// A non-empty, ordered, non-overlapping, bounded page selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzurePageSelection {
    ranges: Vec<AzurePageRange>,
    selected_pages: usize,
}

impl AzurePageSelection {
    pub fn new(ranges: Vec<AzurePageRange>) -> Result<Self, IntegrationError> {
        if ranges.is_empty() {
            return Err(IntegrationError::Rejected);
        }
        let mut selected_pages = 0_u64;
        let mut previous_last = None;
        for range in &ranges {
            if previous_last.is_some_and(|last| range.first <= last) {
                return Err(IntegrationError::Rejected);
            }
            selected_pages = selected_pages
                .checked_add(range.len())
                .ok_or(IntegrationError::Rejected)?;
            if selected_pages > MAX_AZURE_SELECTED_PAGES as u64 {
                return Err(IntegrationError::Rejected);
            }
            previous_last = Some(range.last);
        }
        Ok(Self {
            ranges,
            selected_pages: selected_pages as usize,
        })
    }

    pub fn ranges(&self) -> &[AzurePageRange] {
        &self.ranges
    }

    pub fn selected_pages(&self) -> usize {
        self.selected_pages
    }

    fn query_value(&self) -> String {
        self.ranges
            .iter()
            .map(|range| {
                if range.first == range.last {
                    range.first.to_string()
                } else {
                    format!("{}-{}", range.first, range.last)
                }
            })
            .collect::<Vec<_>>()
            .join(",")
    }
}

#[derive(Clone)]
pub struct AzureInvoiceClient {
    http: reqwest::Client,
    endpoint: Url,
    api_version: String,
    poll_interval: Duration,
    descriptor: InvoiceProviderDescriptor,
}

#[derive(Deserialize)]
struct Operation {
    status: String,
    #[serde(rename = "analyzeResult")]
    result: Option<Value>,
}

impl AzureInvoiceClient {
    pub fn new(
        endpoint: &str,
        key: &str,
        api_version: &str,
        timeout: Duration,
        poll_interval: Duration,
    ) -> anyhow::Result<Self> {
        let endpoint = Url::parse(endpoint.trim_end_matches('/'))?;
        if endpoint.scheme() != "https" || endpoint.host_str().is_none() {
            anyhow::bail!("Azure endpoint must be absolute HTTPS");
        }
        if key.trim().is_empty() || api_version.trim().is_empty() {
            anyhow::bail!("Azure key and API version are required");
        }
        let mut key_header = reqwest::header::HeaderValue::from_str(key)?;
        key_header.set_sensitive(true);
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("ocp-apim-subscription-key", key_header);
        let http = control_domain::http_client::external_api_builder("mb-invoice-worker")
            .default_headers(headers)
            .timeout(timeout)
            .build()?;
        Ok(Self {
            http,
            endpoint,
            api_version: api_version.into(),
            poll_interval,
            descriptor: InvoiceProviderDescriptor {
                id: InvoiceProviderId::new("azure-document-intelligence")
                    .expect("static Azure provider id is valid"),
                model: "prebuilt-invoice".into(),
                adapter_version: env!("CARGO_PKG_VERSION").into(),
                schema_version: "invoice-provider-v1".into(),
                supported_media: vec![
                    InvoiceMediaType::Pdf,
                    InvoiceMediaType::Png,
                    InvoiceMediaType::Jpeg,
                ],
                maximum_source_size: MAX_SOURCE_BYTES as u64,
                maximum_pages: MAX_AZURE_SELECTED_PAGES as u32,
                supports_page_selection: true,
                supports_page_probes: true,
                supports_multi_page: true,
            },
        })
    }

    fn operation_url(&self, value: &str) -> Result<Url, IntegrationError> {
        let url = Url::parse(value).map_err(|_| IntegrationError::ContractDrift)?;
        if url.origin() != self.endpoint.origin() {
            return Err(IntegrationError::ContractDrift);
        }
        Ok(url)
    }

    pub async fn analyze(&self, source: &[u8], mimetype: &str) -> Result<Value, IntegrationError> {
        self.analyze_model("prebuilt-invoice", source, mimetype)
            .await
    }

    pub async fn analyze_with_pages(
        &self,
        source: &[u8],
        mimetype: &str,
        pages: Option<&AzurePageSelection>,
    ) -> Result<Value, IntegrationError> {
        self.analyze_model_with_pages("prebuilt-invoice", source, mimetype, pages)
            .await
    }

    pub async fn analyze_model(
        &self,
        model: &str,
        source: &[u8],
        mimetype: &str,
    ) -> Result<Value, IntegrationError> {
        self.analyze_model_with_pages(model, source, mimetype, None)
            .await
    }

    pub async fn analyze_model_with_pages(
        &self,
        model: &str,
        source: &[u8],
        mimetype: &str,
        pages: Option<&AzurePageSelection>,
    ) -> Result<Value, IntegrationError> {
        let url = self.analyze_url(model, mimetype, pages)?;
        let response = self
            .http
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, mimetype)
            .body(source.to_vec())
            .with_current_trace_context()
            .send()
            .await
            .map_err(|error| {
                if error.is_connect() {
                    IntegrationError::Unavailable
                } else {
                    // Once request transmission may have started, absence of
                    // a response cannot prove that Azure rejected the work.
                    IntegrationError::UnknownOutcome
                }
            })?;
        self.poll_analysis(response).await
    }

    fn analyze_url(
        &self,
        model: &str,
        mimetype: &str,
        pages: Option<&AzurePageSelection>,
    ) -> Result<Url, IntegrationError> {
        if !matches!(model, "prebuilt-invoice" | "prebuilt-read") {
            return Err(IntegrationError::ContractDrift);
        }
        if pages.is_some() && !is_pdf_mimetype(mimetype) {
            return Err(IntegrationError::Rejected);
        }
        let mut url = self
            .endpoint
            .join(&format!(
                "/documentintelligence/documentModels/{model}:analyze"
            ))
            .map_err(|_| IntegrationError::ContractDrift)?;
        url.query_pairs_mut()
            .append_pair("_overload", "analyzeDocument")
            .append_pair("api-version", &self.api_version);
        if let Some(pages) = pages {
            url.query_pairs_mut()
                .append_pair("pages", &pages.query_value());
        }
        Ok(url)
    }

    async fn poll_analysis(&self, response: reqwest::Response) -> Result<Value, IntegrationError> {
        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(rate_limited(response.headers()));
        }
        if !response.status().is_success() {
            return Err(classify_status(response.status()));
        }
        let mut next_poll =
            retry_after(response.headers()).unwrap_or(self.poll_interval.max(MIN_POLL_INTERVAL));
        let location = response
            .headers()
            .get("operation-location")
            .and_then(|value| value.to_str().ok())
            .ok_or(IntegrationError::ContractDrift)?;
        let operation_url = self.operation_url(location)?;
        let mut throttled_polls = 0_u32;
        for _ in 0..MAX_POLLS {
            tokio::time::sleep(next_poll).await;
            let response = self
                .http
                .get(operation_url.clone())
                .with_current_trace_context()
                .send()
                .await
                // Submission has already been accepted. Losing the operation
                // poll is an unknown outcome, not a safe pre-acceptance retry.
                .map_err(|_| IntegrationError::UnknownOutcome)?;
            let status = response.status();
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                throttled_polls = throttled_polls.saturating_add(1);
                next_poll = retry_after(response.headers()).unwrap_or_else(|| {
                    Duration::from_secs(
                        2_u64
                            .saturating_mul(2_u64.saturating_pow(throttled_polls.min(4)))
                            .min(34),
                    )
                });
                continue;
            }
            throttled_polls = 0;
            next_poll = retry_after(response.headers())
                .unwrap_or(self.poll_interval.max(MIN_POLL_INTERVAL));
            let body =
                bounded_body(response, MAX_RESPONSE_BYTES)
                    .await
                    .map_err(|error| match error {
                        IntegrationError::Unavailable => IntegrationError::UnknownOutcome,
                        IntegrationError::TooLarge => IntegrationError::ContractDrift,
                        other => other,
                    })?;
            if !status.is_success() {
                if status == reqwest::StatusCode::NOT_FOUND || status.is_server_error() {
                    return Err(IntegrationError::UnknownOutcome);
                }
                if status == reqwest::StatusCode::PAYLOAD_TOO_LARGE {
                    return Err(IntegrationError::ContractDrift);
                }
                return Err(classify_status(status));
            }
            let operation: Operation =
                serde_json::from_slice(&body).map_err(|_| IntegrationError::ContractDrift)?;
            match operation.status.as_str() {
                "notStarted" | "running" => continue,
                "succeeded" => {
                    let result = operation.result.ok_or(IntegrationError::ContractDrift)?;
                    // Cleanup must not turn an already successful, billable
                    // analysis into a retryable failure and invite resubmission.
                    let _ = self.delete_analyze_result(operation_url.clone()).await;
                    return Ok(result);
                }
                "failed" => return Err(IntegrationError::Rejected),
                _ => return Err(IntegrationError::ContractDrift),
            }
        }
        // The operation was accepted but did not reach a terminal state within
        // this client's bounded polling window. It must never be resubmitted.
        Err(IntegrationError::UnknownOutcome)
    }

    async fn delete_analyze_result(&self, operation_url: Url) -> Result<(), IntegrationError> {
        for retry in 0..3 {
            let response = self
                .http
                .delete(operation_url.clone())
                .with_current_trace_context()
                .send()
                .await
                .map_err(|_| IntegrationError::Unavailable)?;
            if response.status().is_success() || response.status() == reqwest::StatusCode::NOT_FOUND
            {
                return Ok(());
            }
            if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS && retry < 2 {
                let delay = retry_after(response.headers())
                    .unwrap_or(Duration::from_secs(2))
                    .min(Duration::from_secs(30));
                tokio::time::sleep(delay).await;
                continue;
            }
            return Err(classify_status(response.status()));
        }
        Err(IntegrationError::Unavailable)
    }
}

#[async_trait::async_trait]
impl InvoiceExtractionProvider for AzureInvoiceClient {
    fn descriptor(&self) -> &InvoiceProviderDescriptor {
        &self.descriptor
    }

    #[tracing::instrument(
        skip_all,
        name = "invoice_provider_call",
        fields(
            provider = %self.descriptor.id,
            model = %self.descriptor.model,
            operation = ?request.task,
            outcome = tracing::field::Empty,
            retry_class = tracing::field::Empty
        )
    )]
    async fn analyze(
        &self,
        request: ProviderInvoiceRequest<'_>,
    ) -> Result<ProviderInvoiceResult, InvoiceProviderError> {
        if request.source.is_empty() {
            return Err(InvoiceProviderError::Rejected);
        }
        if request.source.len() > MAX_SOURCE_BYTES {
            return Err(InvoiceProviderError::TooLarge);
        }
        let digest = format!("{:x}", Sha256::digest(request.source));
        if request.content_digest != digest {
            return Err(InvoiceProviderError::Rejected);
        }

        let selection = if request.page_selection.is_empty() {
            None
        } else {
            let ranges = request
                .page_selection
                .iter()
                .map(|range| AzurePageRange::new(range.first.get(), range.last.get()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(map_provider_error)?;
            Some(AzurePageSelection::new(ranges).map_err(map_provider_error)?)
        };
        let selected_pages = selection
            .as_ref()
            .map_or(1, AzurePageSelection::selected_pages);
        if matches!(request.task, InvoiceTask::PageProbe)
            && (selected_pages != 1
                || matches!(request.media_type, InvoiceMediaType::Pdf) && selection.is_none())
        {
            return Err(InvoiceProviderError::Rejected);
        }

        let mimetype = match request.media_type {
            InvoiceMediaType::Pdf => "application/pdf",
            InvoiceMediaType::Png => "image/png",
            InvoiceMediaType::Jpeg => "image/jpeg",
            InvoiceMediaType::Eml => return Err(InvoiceProviderError::Rejected),
        };
        let result = self
            .analyze_with_pages(request.source, mimetype, selection.as_ref())
            .await
            .map_err(map_provider_error);
        match &result {
            Ok(_) => {
                tracing::Span::current().record("outcome", "success");
            }
            Err(error) => {
                tracing::Span::current().record("outcome", "failure");
                tracing::Span::current().record("retry_class", tracing::field::display(error));
            }
        }
        let result = result?;
        let metadata = self.provider_metadata();

        match request.task {
            InvoiceTask::Extract => {
                let mut documents =
                    normalize_azure_documents(&result).map_err(map_provider_error)?;
                if documents.len() != 1 {
                    return Err(InvoiceProviderError::ContractDrift);
                }
                let document = documents.pop().expect("length checked");
                Ok(ProviderInvoiceResult::Invoice(Box::new(
                    ProviderExtractResult {
                        invoice: document.invoice,
                        field_confidence: document.field_confidence,
                        requires_review: document.requires_review,
                        provider: metadata,
                    },
                )))
            }
            InvoiceTask::PageProbe => {
                let page_identity = request
                    .page_identity
                    .ok_or(InvoiceProviderError::Rejected)?;
                if let Some(pages) = &selection
                    && page_identity.page.get() != pages.ranges()[0].first()
                {
                    return Err(InvoiceProviderError::Rejected);
                }
                let (candidate, probe) = normalize_azure_page_probe(
                    &result,
                    page_identity.clone(),
                    request.content_digest.into(),
                )
                .map_err(map_provider_error)?;
                Ok(ProviderInvoiceResult::PageProbe(Box::new(
                    ProviderPageProbeResult {
                        candidate: ProviderExtractResult {
                            invoice: candidate.invoice,
                            field_confidence: candidate.field_confidence,
                            requires_review: candidate.requires_review,
                            provider: metadata,
                        },
                        probe,
                    },
                )))
            }
        }
    }
}

impl AzureInvoiceClient {
    fn provider_metadata(&self) -> ProviderMetadata {
        ProviderMetadata {
            id: self.descriptor.id.clone(),
            model: self.descriptor.model.clone(),
            adapter_version: self.descriptor.adapter_version.clone(),
            prompt_version: None,
            schema_version: self.descriptor.schema_version.clone(),
        }
    }
}

fn map_provider_error(error: IntegrationError) -> InvoiceProviderError {
    match error {
        IntegrationError::Unauthorized => InvoiceProviderError::Unauthorized,
        IntegrationError::RateLimited {
            retry_after_seconds,
        } => InvoiceProviderError::RateLimited {
            retry_after_seconds,
        },
        IntegrationError::Unavailable => InvoiceProviderError::Unavailable,
        IntegrationError::UnknownOutcome => InvoiceProviderError::UnknownOutcome,
        IntegrationError::TooLarge => InvoiceProviderError::TooLarge,
        IntegrationError::Rejected => InvoiceProviderError::Rejected,
        IntegrationError::NotFound | IntegrationError::ContractDrift => {
            InvoiceProviderError::ContractDrift
        }
    }
}

fn is_pdf_mimetype(mimetype: &str) -> bool {
    mimetype
        .split_once(';')
        .map_or(mimetype, |(media_type, _)| media_type)
        .trim()
        .eq_ignore_ascii_case("application/pdf")
}

fn retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
        .map(|duration| duration.min(MAX_PROVIDER_DELAY))
}

fn rate_limited(headers: &reqwest::header::HeaderMap) -> IntegrationError {
    IntegrationError::RateLimited {
        retry_after_seconds: retry_after(headers).map(|duration| duration.as_secs()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> AzureInvoiceClient {
        AzureInvoiceClient::new(
            "https://fixture.cognitiveservices.azure.com",
            "secret",
            "2024-11-30",
            Duration::from_secs(2),
            Duration::ZERO,
        )
        .unwrap()
    }

    #[test]
    fn page_ranges_are_positive_inclusive_and_ordered() {
        assert_eq!(AzurePageRange::new(0, 1), Err(IntegrationError::Rejected));
        assert_eq!(AzurePageRange::new(2, 1), Err(IntegrationError::Rejected));

        let range = AzurePageRange::new(2, 4).unwrap();
        assert_eq!(range.first(), 2);
        assert_eq!(range.last(), 4);
    }

    #[test]
    fn page_selections_reject_empty_overlapping_and_unbounded_inputs() {
        assert_eq!(
            AzurePageSelection::new(Vec::new()),
            Err(IntegrationError::Rejected)
        );
        assert_eq!(
            AzurePageSelection::new(vec![
                AzurePageRange::new(1, 3).unwrap(),
                AzurePageRange::new(3, 4).unwrap(),
            ]),
            Err(IntegrationError::Rejected)
        );
        assert_eq!(
            AzurePageSelection::new(vec![
                AzurePageRange::new(5, 5).unwrap(),
                AzurePageRange::new(2, 2).unwrap(),
            ]),
            Err(IntegrationError::Rejected)
        );
        assert_eq!(
            AzurePageSelection::new(vec![
                AzurePageRange::new(1, MAX_AZURE_SELECTED_PAGES as u32 + 1).unwrap(),
            ]),
            Err(IntegrationError::Rejected)
        );
    }

    #[test]
    fn typed_page_selection_generates_the_azure_query() {
        let pages = AzurePageSelection::new(vec![
            AzurePageRange::new(1, 2).unwrap(),
            AzurePageRange::new(4, 4).unwrap(),
        ])
        .unwrap();
        assert_eq!(pages.selected_pages(), 3);
        assert_eq!(pages.ranges().len(), 2);

        let url = client()
            .analyze_url(
                "prebuilt-invoice",
                "APPLICATION/PDF; charset=binary",
                Some(&pages),
            )
            .unwrap();
        let query = url
            .query_pairs()
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(
            query.get("pages").map(|value| value.as_ref()),
            Some("1-2,4")
        );
        assert_eq!(
            query.get("api-version").map(|value| value.as_ref()),
            Some("2024-11-30")
        );
    }

    #[test]
    fn page_selection_is_only_valid_for_pdf_analysis() {
        let pages = AzurePageSelection::new(vec![AzurePageRange::new(1, 1).unwrap()]).unwrap();
        assert_eq!(
            client()
                .analyze_url("prebuilt-invoice", "image/png", Some(&pages))
                .unwrap_err(),
            IntegrationError::Rejected
        );
        assert!(
            client()
                .analyze_url("prebuilt-invoice", "image/png", None)
                .is_ok()
        );
    }

    #[test]
    fn provider_descriptor_advertises_typed_page_support() {
        let client = client();
        let descriptor = InvoiceExtractionProvider::descriptor(&client);
        assert_eq!(descriptor.id.as_str(), "azure-document-intelligence");
        assert!(descriptor.supports_page_selection);
        assert!(descriptor.supports_page_probes);
        assert_eq!(descriptor.maximum_pages, MAX_AZURE_SELECTED_PAGES as u32);
    }

    #[tokio::test]
    async fn provider_rejects_pdf_probe_without_selection_before_submission() {
        let source = b"%PDF-fixture";
        let digest = format!("{:x}", Sha256::digest(source));
        let identity = crate::capture::invoice::PageIdentity {
            source: "fixture.pdf".into(),
            page: crate::capture::invoice::PageNumber::new(1).unwrap(),
        };
        let result = InvoiceExtractionProvider::analyze(
            &client(),
            ProviderInvoiceRequest {
                source,
                media_type: InvoiceMediaType::Pdf,
                task: InvoiceTask::PageProbe,
                page_selection: &[],
                page_identity: Some(&identity),
                content_digest: &digest,
            },
        )
        .await;
        assert_eq!(result, Err(InvoiceProviderError::Rejected));
    }

    #[tokio::test]
    async fn provider_rejects_a_mismatched_digest_before_submission() {
        let result = InvoiceExtractionProvider::analyze(
            &client(),
            ProviderInvoiceRequest {
                source: b"image",
                media_type: InvoiceMediaType::Png,
                task: InvoiceTask::Extract,
                page_selection: &[],
                page_identity: None,
                content_digest: "not-the-source-digest",
            },
        )
        .await;
        assert_eq!(result, Err(InvoiceProviderError::Rejected));
    }

    #[test]
    fn polling_never_sends_the_key_to_another_origin() {
        let client = client();
        assert_eq!(
            client
                .operation_url("https://attacker.invalid/steal")
                .unwrap_err(),
            IntegrationError::ContractDrift
        );
    }

    #[test]
    fn retry_after_seconds_are_bounded() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::RETRY_AFTER, "17".parse().unwrap());
        assert_eq!(retry_after(&headers), Some(Duration::from_secs(17)));
        headers.insert(reqwest::header::RETRY_AFTER, "99999".parse().unwrap());
        assert_eq!(retry_after(&headers), Some(MAX_PROVIDER_DELAY));
    }
}
