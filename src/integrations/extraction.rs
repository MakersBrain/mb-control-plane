use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde_json::Value;

use crate::domain::IntegrationError;
use crate::outbound_http::TraceRequestBuilderExt as _;

pub use crate::extraction_contract::{
    InvoiceCapabilities, InvoiceJobError, InvoiceJobFailureStage, InvoiceJobLimits,
    InvoiceJobState, InvoiceJobStatusEnvelope, InvoiceJobTask, InvoiceProviderCapability,
};
pub use control_worker::extraction_client::InvoiceJobClientError;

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

/// Root compatibility facade for the worker-owned extraction transport.
#[derive(Clone)]
pub struct ExtractionBrokerClient(control_worker::extraction_client::ExtractionBrokerClient);

impl ExtractionBrokerClient {
    pub fn new(endpoint: &str, token: &str, timeout: Duration) -> anyhow::Result<Self> {
        let client = control_worker::extraction_client::ExtractionBrokerClient::try_from_parts(
            shared_http()?,
            endpoint,
            token,
            timeout,
            Arc::new(|request| request.with_current_trace_context()),
        )?;
        Ok(Self(client))
    }

    pub async fn invoice(&self, source: &[u8], mimetype: &str) -> Result<Value, IntegrationError> {
        self.0.invoice(source, mimetype).await
    }

    pub async fn invoice_capabilities(&self) -> Result<InvoiceCapabilities, InvoiceJobClientError> {
        self.0.invoice_capabilities().await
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
        self.0
            .create_invoice_job(
                job_key,
                source_sha256,
                task,
                mimetype,
                source,
                pages,
                provider_policy,
            )
            .await
    }

    pub async fn invoice_job(
        &self,
        job_key: &str,
    ) -> Result<InvoiceJobStatusEnvelope, InvoiceJobClientError> {
        self.0.invoice_job(job_key).await
    }

    pub async fn delete_invoice_job(
        &self,
        job_key: &str,
    ) -> Result<Option<InvoiceJobStatusEnvelope>, InvoiceJobClientError> {
        self.0.delete_invoice_job(job_key).await
    }

    pub async fn ready(&self) -> Result<(), IntegrationError> {
        self.0.ready().await
    }

    pub async fn vision_ready(&self) -> Result<(), IntegrationError> {
        self.0.vision_ready().await
    }

    pub async fn inventory_vision(
        &self,
        assets: &[(String, String, Vec<u8>)],
        ocr_tokens: &Value,
        provider_order: &[String],
    ) -> Result<Value, IntegrationError> {
        self.0
            .inventory_vision(assets, ocr_tokens, provider_order)
            .await
    }

    pub async fn inventory_label(
        &self,
        source: &[u8],
        mimetype: &str,
        asset_id: &str,
    ) -> Result<Value, IntegrationError> {
        self.0.inventory_label(source, mimetype, asset_id).await
    }

    pub async fn product_lookup(
        &self,
        provider: &str,
        gtin14: &str,
    ) -> Result<Value, IntegrationError> {
        self.0.product_lookup(provider, gtin14).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extraction_transport_is_built_once_and_invalid_configuration_is_rejected() {
        let first = ExtractionBrokerClient::new(
            "https://broker.example.test",
            "first-token",
            Duration::from_secs(7),
        )
        .unwrap();
        let second = ExtractionBrokerClient::new(
            "https://broker.example.test",
            "second-token",
            Duration::from_secs(31),
        )
        .unwrap();
        assert_eq!(
            EXTRACTION_BROKER_HTTP_BUILDS.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(ExtractionBrokerClient::new("relative", "token", Duration::ZERO).is_err());
        assert!(
            ExtractionBrokerClient::new("https://broker.example.test", " ", Duration::ZERO)
                .is_err()
        );
        drop((first, second));
    }
}
