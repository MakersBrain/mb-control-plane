use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{InvoicePageProbe, NormalizedInvoice, PageIdentity, PageRange};
use crate::capture::document::{ClassifiedDocument, DocumentPageProbe};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct InvoiceProviderId(String);

impl InvoiceProviderId {
    pub fn new(value: impl Into<String>) -> Result<Self, InvoiceProviderIdError> {
        let value = value.into();
        let valid = !value.is_empty()
            && value.len() <= 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        valid.then_some(Self(value)).ok_or(InvoiceProviderIdError)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for InvoiceProviderId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for InvoiceProviderId {
    type Err = InvoiceProviderIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl<'de> Deserialize<'de> for InvoiceProviderId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("provider id must contain 1-64 lowercase ASCII letters, digits, or hyphens")]
pub struct InvoiceProviderIdError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvoiceMediaType {
    Pdf,
    Png,
    Jpeg,
    Eml,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvoiceProviderDescriptor {
    pub id: InvoiceProviderId,
    pub model: String,
    pub adapter_version: String,
    pub schema_version: String,
    pub supported_media: Vec<InvoiceMediaType>,
    pub maximum_source_size: u64,
    pub maximum_pages: u32,
    pub supports_page_selection: bool,
    pub supports_page_probes: bool,
    pub supports_multi_page: bool,
}

impl InvoiceProviderDescriptor {
    pub fn supports(&self, media: InvoiceMediaType, task: InvoiceTask, page_count: u32) -> bool {
        self.supported_media.contains(&media)
            && page_count > 0
            && page_count <= self.maximum_pages
            && (!matches!(task, InvoiceTask::PageProbe) || self.supports_page_probes)
            && (page_count == 1 || self.supports_multi_page)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvoiceTask {
    Extract,
    PageProbe,
}

#[derive(Debug, Clone, Copy)]
pub struct ProviderInvoiceRequest<'a> {
    pub source: &'a [u8],
    pub media_type: InvoiceMediaType,
    pub task: InvoiceTask,
    pub page_selection: &'a [PageRange],
    /// Required for page-probe tasks so provenance is never reconstructed by
    /// a provider adapter. It is absent for consolidated extraction.
    pub page_identity: Option<&'a PageIdentity>,
    /// Caller-computed SHA-256 of the submitted source bytes.
    pub content_digest: &'a str,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderMetadata {
    pub id: InvoiceProviderId,
    pub model: String,
    pub adapter_version: String,
    pub prompt_version: Option<String>,
    pub schema_version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderExtractResult {
    pub invoice: NormalizedInvoice,
    pub field_confidence: super::FieldConfidence,
    pub requires_review: bool,
    pub provider: ProviderMetadata,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderPageProbeResult {
    pub candidate: ProviderExtractResult,
    pub probe: InvoicePageProbe,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderDocumentResult {
    pub document: ClassifiedDocument,
    pub field_confidence: super::FieldConfidence,
    pub provider: ProviderMetadata,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderDocumentPageProbeResult {
    pub probe: DocumentPageProbe,
    pub provider: ProviderMetadata,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "result", rename_all = "snake_case")]
pub enum ProviderInvoiceResult {
    Invoice(Box<ProviderExtractResult>),
    PageProbe(Box<ProviderPageProbeResult>),
    Document(Box<ProviderDocumentResult>),
    DocumentPageProbe(Box<ProviderDocumentPageProbeResult>),
}

#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(tag = "class", rename_all = "snake_case")]
pub enum InvoiceProviderError {
    #[error("provider rejected the request")]
    Rejected,
    #[error("provider authentication failed")]
    Unauthorized,
    #[error("provider rate limited the request")]
    RateLimited { retry_after_seconds: Option<u64> },
    #[error("provider is unavailable before acceptance")]
    Unavailable,
    #[error("provider outcome is unknown")]
    UnknownOutcome,
    #[error("document exceeds provider limits")]
    TooLarge,
    #[error("provider contract drift")]
    ContractDrift,
}

impl InvoiceProviderError {
    pub fn safe_to_fallback(&self) -> bool {
        // A generic rejection may be a terminal operation observed after
        // acceptance, so it cannot authorize failover.
        matches!(
            self,
            Self::RateLimited { .. } | Self::Unavailable | Self::TooLarge
        )
    }

    pub fn retryable(&self) -> bool {
        matches!(self, Self::RateLimited { .. } | Self::Unavailable)
    }
}

#[async_trait::async_trait]
pub trait InvoiceExtractionProvider: Send + Sync {
    fn descriptor(&self) -> &InvoiceProviderDescriptor;

    async fn analyze(
        &self,
        request: ProviderInvoiceRequest<'_>,
    ) -> Result<ProviderInvoiceResult, InvoiceProviderError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_ids_are_bounded_and_safe() {
        assert!(InvoiceProviderId::new("azure-document-intelligence").is_ok());
        assert!(InvoiceProviderId::new("Azure").is_err());
        assert!(InvoiceProviderId::new("").is_err());
        assert!(serde_json::from_str::<InvoiceProviderId>(r#""Azure""#).is_err());
    }

    #[test]
    fn unknown_outcomes_never_fall_back() {
        assert!(!InvoiceProviderError::UnknownOutcome.safe_to_fallback());
        assert!(!InvoiceProviderError::Rejected.safe_to_fallback());
        assert!(
            InvoiceProviderError::RateLimited {
                retry_after_seconds: Some(1)
            }
            .safe_to_fallback()
        );
        assert!(InvoiceProviderError::Unavailable.safe_to_fallback());
    }
}
