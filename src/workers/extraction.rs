use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use control_worker::extraction::{
    ExtractionEffects, InventoryAsset, InventoryExtractionPolicy, InvoiceExtractionPolicy,
    InvoiceSource,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;
use uuid::Uuid;

use crate::integrations::extraction::ExtractionBrokerClient;
use crate::integrations::odoo::OdooClient;
use crate::integrations::paperless::PaperlessClient;
use crate::worker_config::{InventoryExtractionConfig, InvoiceExtractionConfig};
use control_domain::IntegrationError;
use control_persistence::{LeasedOperation, Store, service_instances};

use super::{OperationExecutionError, resolve_service_secret};

struct RootExtractionEffects<'a> {
    store: &'a Store,
    broker: &'a ExtractionBrokerClient,
    paperless: OnceCell<PaperlessClient>,
    odoo: OnceCell<OdooClient>,
}

impl<'a> RootExtractionEffects<'a> {
    fn new(store: &'a Store, broker: &'a ExtractionBrokerClient) -> Self {
        Self {
            store,
            broker,
            paperless: OnceCell::new(),
            odoo: OnceCell::new(),
        }
    }

    async fn paperless(&self, workshop: Uuid) -> Result<&PaperlessClient, IntegrationError> {
        self.paperless
            .get_or_try_init(|| async {
                let endpoint = service_instances::find(self.store, workshop, "paperless")
                    .await
                    .map_err(|_| IntegrationError::Unavailable)?
                    .ok_or(IntegrationError::NotFound)?;
                PaperlessClient::new(
                    &endpoint.base_url,
                    &resolve_service_secret(&endpoint.secret_reference)?,
                    Duration::from_secs(30),
                )
                .map_err(|_| IntegrationError::ContractDrift)
            })
            .await
    }

    async fn odoo(&self, workshop: Uuid) -> Result<&OdooClient, IntegrationError> {
        self.odoo
            .get_or_try_init(|| async {
                let endpoint = service_instances::find(self.store, workshop, "odoo")
                    .await
                    .map_err(|_| IntegrationError::Unavailable)?
                    .ok_or(IntegrationError::NotFound)?;
                OdooClient::new(
                    &endpoint.base_url,
                    &resolve_service_secret(&endpoint.secret_reference)?,
                    endpoint.database_reference.as_deref(),
                    Duration::from_secs(45),
                )
                .map_err(|_| IntegrationError::ContractDrift)
            })
            .await
    }
}

#[async_trait]
impl ExtractionEffects for RootExtractionEffects<'_> {
    async fn wait(&self, delay: Duration) {
        tokio::time::sleep(delay).await;
    }

    async fn invoice_source(
        &self,
        workshop: Uuid,
        document_id: i64,
    ) -> Result<InvoiceSource, IntegrationError> {
        let paperless = self.paperless(workshop).await?;
        let metadata = paperless.document(document_id).await?;
        let (mimetype, source) = paperless.original(document_id).await?;
        Ok(InvoiceSource {
            filename: metadata.filename,
            mimetype: mimetype.clone(),
            content_digest: format!("{:x}", Sha256::digest(&source)),
            source_base64: base64::engine::general_purpose::STANDARD.encode(&source),
            estimated_pages: estimated_pages(&source, &mimetype),
            structured_invoice: crate::invoice::structured(&source),
            tags: metadata.tags,
        })
    }

    async fn extract_invoice(&self, source: &InvoiceSource) -> Result<Value, IntegrationError> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&source.source_base64)
            .map_err(|_| IntegrationError::ContractDrift)?;
        self.broker.invoice(&bytes, &source.mimetype).await
    }

    fn invoice_requires_review(&self, invoice: &Value, confidence: &Value) -> bool {
        crate::invoice::requires_review(invoice, confidence)
    }

    async fn capture_invoice(
        &self,
        workshop: Uuid,
        payload: &Value,
    ) -> Result<(), IntegrationError> {
        self.odoo(workshop).await?.capture_invoice(payload).await?;
        Ok(())
    }

    async fn mark_invoice_captured(
        &self,
        workshop: Uuid,
        document_id: i64,
        tags: &[i64],
    ) -> Result<(), IntegrationError> {
        self.paperless(workshop)
            .await?
            .mark_capture(document_id, tags)
            .await
    }

    async fn inventory_asset(
        &self,
        workshop: Uuid,
        capture_id: Uuid,
        asset_id: Uuid,
    ) -> Result<InventoryAsset, IntegrationError> {
        let asset = self
            .odoo(workshop)
            .await?
            .inventory_asset(capture_id, asset_id)
            .await?;
        Ok(InventoryAsset {
            id: asset_id,
            computed_digest: format!("{:x}", Sha256::digest(&asset.content)),
            declared_digest: asset.sha256,
            mimetype: asset.mimetype,
            content: asset.content,
        })
    }

    async fn extract_inventory_label(
        &self,
        asset: &InventoryAsset,
    ) -> Result<Value, IntegrationError> {
        self.broker
            .inventory_label(&asset.content, &asset.mimetype, &asset.id.to_string())
            .await
    }

    async fn extract_inventory_vision(
        &self,
        assets: &[&InventoryAsset],
        ocr_tokens: &Value,
        provider_order: &[String],
    ) -> Result<Value, IntegrationError> {
        let assets = assets
            .iter()
            .map(|asset| {
                (
                    asset.id.to_string(),
                    asset.mimetype.clone(),
                    asset.content.clone(),
                )
            })
            .collect::<Vec<_>>();
        self.broker
            .inventory_vision(&assets, ocr_tokens, provider_order)
            .await
    }

    async fn capture_inventory_result(
        &self,
        workshop: Uuid,
        callback: &Value,
    ) -> Result<(), IntegrationError> {
        self.odoo(workshop)
            .await?
            .capture_inventory_result(callback)
            .await?;
        Ok(())
    }
}

pub(crate) async fn invoice(
    store: &Store,
    operation: &LeasedOperation,
    tenant_domain: &str,
    config: &InvoiceExtractionConfig,
    extraction_broker: &ExtractionBrokerClient,
) -> Result<(), IntegrationError> {
    let effects = RootExtractionEffects::new(store, extraction_broker);
    control_worker::extraction::invoice(
        store,
        operation,
        InvoiceExtractionPolicy {
            tenant_domain,
            captured_tag_ids: config.captured_tag_ids(),
            monthly_page_limit: config.monthly_page_limit(),
            azure_min_interval: config.azure_min_interval(),
        },
        &effects,
    )
    .await
}

pub(crate) async fn inventory_capture(
    store: &Store,
    operation: &LeasedOperation,
    config: &InventoryExtractionConfig,
    extraction_broker: &ExtractionBrokerClient,
) -> Result<(), OperationExecutionError> {
    let effects = RootExtractionEffects::new(store, extraction_broker);
    control_worker::extraction::inventory_capture(
        store,
        operation,
        &InventoryExtractionPolicy {
            azure_monthly_image_limit: config.azure_monthly_image_limit(),
            ai_monthly_image_limit: config.ai_monthly_image_limit(),
            azure_min_interval: config.azure_min_interval(),
        },
        &effects,
    )
    .await
}

#[cfg(test)]
pub(crate) use control_worker::extraction::inventory_needs_vision;

pub(crate) fn estimated_pages(source: &[u8], mimetype: &str) -> i64 {
    if mimetype == "application/pdf" {
        source
            .windows(11)
            .filter(|window| *window == b"/Type /Page")
            .count()
            .max(1) as i64
    } else {
        1
    }
}
