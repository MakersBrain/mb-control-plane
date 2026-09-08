//! Invoice and inventory extraction orchestration.

use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use control_domain::IntegrationError;
use control_extraction_client::{ExtractionBrokerClient, TraceContextProvider};
use control_odoo_client::OdooClient;
use control_paperless_client::PaperlessClient;
use control_persistence::worker_extraction::{
    self, ExtractionModule, ExtractionPersistenceError, ExtractionUsage, InventoryAdmission,
};
use control_persistence::{
    CheckpointSaveError, LeasedOperation, PersistenceError, Store, service_instances,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;
use uuid::Uuid;

use crate::config::{InventoryExtractionInputs, InvoiceExtractionInputs};
use crate::operation_policy::OperationExecutionError;
use crate::service_secret::WorkerSecretResolver;

/// Invoice source loaded from the workshop's document service.
struct InvoiceSource {
    /// Original filename.
    pub filename: String,
    /// Source media type.
    pub mimetype: String,
    /// Lowercase hexadecimal SHA-256 digest.
    pub content_digest: String,
    /// Base64-encoded source bytes.
    pub source_base64: String,
    /// Page estimate used for quota reservation.
    pub estimated_pages: i64,
    /// Locally parsed invoice, when the source is already structured.
    pub structured_invoice: Option<Value>,
    /// Tags already attached to the Paperless source.
    pub tags: Vec<i64>,
}

/// Inventory image loaded from the workshop application.
struct InventoryAsset {
    /// Stable asset identifier.
    pub id: Uuid,
    /// Media type supplied to extraction providers.
    pub mimetype: String,
    /// Original source bytes.
    pub content: Vec<u8>,
    /// Digest declared by the workshop application.
    pub declared_digest: String,
    /// Digest independently computed by the adapter.
    pub computed_digest: String,
}

/// Estimates invoice pages using the legacy bounded PDF marker probe.
#[must_use]
fn estimated_pages(source: &[u8], mimetype: &str) -> i64 {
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

/// Extracts the legacy normalized invoice projection from raw UBL/CII XML or
/// an embedded XML stream in a PDF.
#[must_use]
pub fn structured_invoice(source: &[u8]) -> Option<Value> {
    if source.starts_with(b"%PDF-") {
        let options = lopdf::LoadOptions::with_max_decompressed_size(4 * 1024 * 1024);
        let document = lopdf::Document::load_mem_with_options(source, options).ok()?;
        for object in document.objects.values() {
            let lopdf::Object::Stream(stream) = object else {
                continue;
            };
            let Ok(candidate) = stream.decompressed_content_with_limit(4 * 1024 * 1024) else {
                continue;
            };
            if let Some(invoice) = structured_xml(&candidate) {
                return Some(invoice);
            }
        }
        return None;
    }
    structured_xml(source)
}

fn structured_xml(source: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(source).ok()?;
    let is_ubl = text.contains("Invoice")
        && (text.contains("urn:oasis:names:specification:ubl") || text.contains("<Invoice"));
    let is_cii = text.contains("CrossIndustryInvoice") || text.contains("CrossIndustryDocument");
    if !is_ubl && !is_cii {
        return None;
    }
    let supplier_name = first(text, &["RegistrationName", "Name", "SellerTradeParty"]);
    let supplier_vat = first(text, &["CompanyID", "SpecifiedTaxRegistration"]);
    let invoice_number = first(text, &["ID"]);
    let invoice_date = first(text, &["IssueDate", "IssueDateTime"]);
    let currency = first(text, &["DocumentCurrencyCode", "InvoiceCurrencyCode"])
        .unwrap_or_else(|| "EUR".into());
    let untaxed = decimal(first(text, &["TaxExclusiveAmount", "LineTotalAmount"]));
    let tax = decimal(first(text, &["TaxAmount"]));
    let total = decimal(first(
        text,
        &["TaxInclusiveAmount", "GrandTotalAmount", "PayableAmount"],
    ));
    Some(
        json!({"supplier_name":supplier_name,"supplier_vat":supplier_vat,"invoice_number":invoice_number,
        "invoice_date":normalize_date(invoice_date),"currency":currency,"untaxed_amount":untaxed,"tax_amount":tax,"total_amount":total,
        "lines":[{"description":"Structured supplier invoice","quantity":"1","unit_price":untaxed,"account_code":""}]}),
    )
}

fn decimal(value: Option<String>) -> String {
    value
        .and_then(|value| {
            value
                .replace(',', ".")
                .parse::<rust_decimal::Decimal>()
                .ok()
        })
        .unwrap_or(rust_decimal::Decimal::ZERO)
        .to_string()
}

fn normalize_date(value: Option<String>) -> Option<String> {
    value
        .map(|value| {
            value
                .chars()
                .filter(char::is_ascii_digit)
                .collect::<String>()
        })
        .and_then(|value| {
            (value.len() >= 8)
                .then(|| format!("{}-{}-{}", &value[0..4], &value[4..6], &value[6..8]))
        })
}

fn first(text: &str, names: &[&str]) -> Option<String> {
    for name in names {
        let needle = format!("{name}>");
        let mut from = 0;
        while let Some(relative) = text[from..].find(&needle) {
            let marker = from + relative;
            let open = text[..marker].rfind('<')?;
            if text.as_bytes().get(open + 1) != Some(&b'/') {
                let start = marker + needle.len();
                if let Some(close) = text[start..].find('<') {
                    let value = text[start..start + close].trim();
                    if !value.is_empty() {
                        return Some(value.into());
                    }
                }
            }
            from = marker + needle.len();
        }
    }
    None
}

/// Startup-validated invoice extraction policy.
struct InvoiceExtractionPolicy<'a> {
    /// Public tenant-domain suffix.
    pub tenant_domain: &'a str,
    /// Optional Paperless tags added after successful capture.
    pub captured_tag_ids: Option<&'a [i64]>,
    /// Maximum Azure pages per workshop and month.
    pub monthly_page_limit: i64,
    /// Minimum delay between Azure submissions.
    pub azure_min_interval: Duration,
}

/// Startup-validated inventory extraction policy.
struct InventoryExtractionPolicy {
    /// Maximum Azure OCR images per workshop and month.
    pub azure_monthly_image_limit: i64,
    /// Maximum multimodal images per workshop and month.
    pub ai_monthly_image_limit: i64,
    /// Minimum delay between Azure submissions.
    pub azure_min_interval: Duration,
}

/// External service capability injected by process composition.
#[async_trait]
trait ExtractionEffects: Sync {
    /// Waits before a rate-limited provider submission.
    async fn wait(&self, delay: Duration);
    /// Loads and normalizes one Paperless invoice source.
    async fn invoice_source(
        &self,
        workshop: Uuid,
        document_id: i64,
    ) -> Result<InvoiceSource, IntegrationError>;
    /// Submits an unstructured invoice to the broker.
    async fn extract_invoice(&self, source: &InvoiceSource) -> Result<Value, IntegrationError>;
    /// Applies the stable invoice-review policy.
    fn invoice_requires_review(&self, invoice: &Value, confidence: &Value) -> bool;
    /// Delivers one normalized invoice to Odoo.
    async fn capture_invoice(
        &self,
        workshop: Uuid,
        payload: &Value,
    ) -> Result<(), IntegrationError>;
    /// Marks the Paperless source after successful Odoo capture.
    async fn mark_invoice_captured(
        &self,
        workshop: Uuid,
        document_id: i64,
        tags: &[i64],
    ) -> Result<(), IntegrationError>;
    /// Loads one inventory asset and both digest observations.
    async fn inventory_asset(
        &self,
        workshop: Uuid,
        capture_id: Uuid,
        asset_id: Uuid,
    ) -> Result<InventoryAsset, IntegrationError>;
    /// Runs OCR/label extraction for one asset.
    async fn extract_inventory_label(
        &self,
        asset: &InventoryAsset,
    ) -> Result<Value, IntegrationError>;
    /// Runs the optional multimodal fallback.
    async fn extract_inventory_vision(
        &self,
        assets: &[&InventoryAsset],
        ocr_tokens: &Value,
        provider_order: &[String],
    ) -> Result<Value, IntegrationError>;
    /// Delivers one immutable inventory callback to Odoo.
    async fn capture_inventory_result(
        &self,
        workshop: Uuid,
        callback: &Value,
    ) -> Result<(), IntegrationError>;
}

struct ProductionExtractionEffects<'a> {
    store: &'a Store,
    broker: &'a ExtractionBrokerClient,
    secrets: &'a WorkerSecretResolver,
    trace_context: TraceContextProvider,
    paperless: OnceCell<PaperlessClient>,
    odoo: OnceCell<OdooClient>,
}

impl<'a> ProductionExtractionEffects<'a> {
    fn new(
        store: &'a Store,
        broker: &'a ExtractionBrokerClient,
        secrets: &'a WorkerSecretResolver,
        trace_context: TraceContextProvider,
    ) -> Self {
        Self {
            store,
            broker,
            secrets,
            trace_context,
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
                let secret = self.secrets.resolve(&endpoint.secret_reference)?;
                let client = PaperlessClient::new(
                    &endpoint.base_url,
                    &secret,
                    Duration::from_secs(30),
                    self.trace_context.clone(),
                )
                .map_err(|_| IntegrationError::ContractDrift)?;
                drop(secret);
                Ok(client)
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
                let secret = self.secrets.resolve(&endpoint.secret_reference)?;
                let client = OdooClient::new(
                    &endpoint.base_url,
                    &secret,
                    endpoint.database_reference.as_deref(),
                    Duration::from_secs(45),
                )
                .map_err(|_| IntegrationError::ContractDrift)?;
                drop(secret);
                Ok(client)
            })
            .await
    }
}

#[async_trait]
impl ExtractionEffects for ProductionExtractionEffects<'_> {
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
            structured_invoice: structured_invoice(&source),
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
        control_domain::invoice::requires_review(invoice, confidence)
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

#[async_trait]
trait ExtractionPersistence: Sync {
    async fn primary_database_ready(&self, workshop: Uuid) -> Result<bool, IntegrationError>;
    async fn workshop_slug(&self, workshop: Uuid) -> Result<String, IntegrationError>;
    async fn module_enabled(
        &self,
        workshop: Uuid,
        module: ExtractionModule,
    ) -> Result<bool, IntegrationError>;
    async fn reserve(
        &self,
        operation: Uuid,
        workshop: Uuid,
        usage: ExtractionUsage,
        quantity: i64,
        limit: i64,
    ) -> Result<(), IntegrationError>;
    async fn claim_submission_delay(
        &self,
        interval: Duration,
    ) -> Result<Duration, IntegrationError>;
    async fn checkpoint(
        &self,
        operation: &LeasedOperation,
    ) -> Result<Option<Value>, OperationExecutionError>;
    async fn resolve_inventory_admission(
        &self,
        operation: &LeasedOperation,
        admission: InventoryAdmission,
        observed: bool,
    ) -> Result<bool, OperationExecutionError>;
    async fn record_inventory_result(
        &self,
        operation: &LeasedOperation,
        result_key: &str,
        result: &Value,
    ) -> Result<(), OperationExecutionError>;
    async fn finalize_inventory_checkpoint(
        &self,
        operation: &LeasedOperation,
        callbacks: &Value,
    ) -> Result<Value, OperationExecutionError>;
}

struct DurableExtraction<'a>(&'a Store);

fn persistence_error(error: PersistenceError) -> IntegrationError {
    match error {
        PersistenceError::NotFound => IntegrationError::NotFound,
        PersistenceError::AmbiguousCommit => IntegrationError::UnknownOutcome,
        PersistenceError::Constraint
        | PersistenceError::Authorization
        | PersistenceError::Serialization
        | PersistenceError::Unavailable => IntegrationError::Unavailable,
    }
}

fn checkpoint_error(error: CheckpointSaveError) -> OperationExecutionError {
    match error {
        CheckpointSaveError::Database(PersistenceError::AmbiguousCommit) => {
            IntegrationError::UnknownOutcome.into()
        }
        error => error.into(),
    }
}

#[async_trait]
impl ExtractionPersistence for DurableExtraction<'_> {
    async fn primary_database_ready(&self, workshop: Uuid) -> Result<bool, IntegrationError> {
        worker_extraction::primary_database_ready(self.0, workshop)
            .await
            .map_err(persistence_error)
    }

    async fn workshop_slug(&self, workshop: Uuid) -> Result<String, IntegrationError> {
        worker_extraction::workshop_slug(self.0, workshop)
            .await
            .map_err(persistence_error)
    }

    async fn module_enabled(
        &self,
        workshop: Uuid,
        module: ExtractionModule,
    ) -> Result<bool, IntegrationError> {
        worker_extraction::module_enabled(self.0, workshop, module)
            .await
            .map_err(persistence_error)
    }

    async fn reserve(
        &self,
        operation: Uuid,
        workshop: Uuid,
        usage: ExtractionUsage,
        quantity: i64,
        limit: i64,
    ) -> Result<(), IntegrationError> {
        worker_extraction::reserve_usage(self.0, operation, workshop, usage, quantity, limit)
            .await
            .map_err(|error| match error {
                ExtractionPersistenceError::LimitExceeded => IntegrationError::Rejected,
                ExtractionPersistenceError::ReservationMismatch => IntegrationError::ContractDrift,
                ExtractionPersistenceError::Persistence(error) => persistence_error(error),
            })
    }

    async fn claim_submission_delay(
        &self,
        interval: Duration,
    ) -> Result<Duration, IntegrationError> {
        worker_extraction::claim_azure_submission_slot(self.0, interval)
            .await
            .map_err(persistence_error)
    }

    async fn checkpoint(
        &self,
        operation: &LeasedOperation,
    ) -> Result<Option<Value>, OperationExecutionError> {
        worker_extraction::inventory_checkpoint(self.0, operation)
            .await
            .map_err(checkpoint_error)
    }

    async fn resolve_inventory_admission(
        &self,
        operation: &LeasedOperation,
        admission: InventoryAdmission,
        observed: bool,
    ) -> Result<bool, OperationExecutionError> {
        worker_extraction::resolve_inventory_admission(self.0, operation, admission, observed)
            .await
            .map_err(checkpoint_error)
    }

    async fn record_inventory_result(
        &self,
        operation: &LeasedOperation,
        result_key: &str,
        result: &Value,
    ) -> Result<(), OperationExecutionError> {
        worker_extraction::record_inventory_result(self.0, operation, result_key, result)
            .await
            .map_err(checkpoint_error)
    }

    async fn finalize_inventory_checkpoint(
        &self,
        operation: &LeasedOperation,
        callbacks: &Value,
    ) -> Result<Value, OperationExecutionError> {
        worker_extraction::finalize_inventory_checkpoint(self.0, operation, callbacks)
            .await
            .map_err(checkpoint_error)
    }
}

/// Runs one invoice-capture operation.
pub async fn invoice(
    store: &Store,
    operation: &LeasedOperation,
    tenant_domain: &str,
    config: &InvoiceExtractionInputs,
    broker: &ExtractionBrokerClient,
    secrets: &WorkerSecretResolver,
    trace_context: TraceContextProvider,
) -> Result<(), IntegrationError> {
    let effects = ProductionExtractionEffects::new(store, broker, secrets, trace_context);
    invoice_with(
        &DurableExtraction(store),
        operation,
        InvoiceExtractionPolicy {
            tenant_domain,
            captured_tag_ids: config.captured_tag_ids.as_deref(),
            monthly_page_limit: config.monthly_page_limit,
            azure_min_interval: config.azure_min_interval,
        },
        &effects,
    )
    .await
}

async fn invoice_with(
    persistence: &impl ExtractionPersistence,
    operation: &LeasedOperation,
    policy: InvoiceExtractionPolicy<'_>,
    effects: &impl ExtractionEffects,
) -> Result<(), IntegrationError> {
    let workshop = operation
        .workshop_id
        .ok_or(IntegrationError::ContractDrift)?;
    if !persistence.primary_database_ready(workshop).await? {
        return Err(IntegrationError::Unavailable);
    }
    let document_id = operation
        .payload
        .get("document_id")
        .and_then(Value::as_i64)
        .ok_or(IntegrationError::ContractDrift)?;
    let source = effects.invoice_source(workshop, document_id).await?;
    let slug = persistence.workshop_slug(workshop).await?;
    let public_url = format!(
        "https://docs-{slug}.{}/documents/{document_id}/details",
        policy.tenant_domain
    );
    let (provider, invoice, confidence, pages) = if let Some(invoice) =
        source.structured_invoice.clone()
    {
        ("structured", invoice, json!({}), 1_i64)
    } else {
        if !persistence
            .module_enabled(workshop, ExtractionModule::AzureInvoice)
            .await?
        {
            tracing::info!(workshop = %workshop, "unstructured invoice retained because extraction is disabled");
            return Ok(());
        }
        persistence
            .reserve(
                operation.id,
                workshop,
                ExtractionUsage::AzureInvoicePages,
                source.estimated_pages,
                policy.monthly_page_limit,
            )
            .await?;
        let delay = persistence
            .claim_submission_delay(policy.azure_min_interval)
            .await?;
        if !delay.is_zero() {
            effects.wait(delay).await;
        }
        let result = effects.extract_invoice(&source).await?;
        let invoice = result
            .get("invoice")
            .cloned()
            .ok_or(IntegrationError::UnknownOutcome)?;
        let confidence = result
            .get("confidence")
            .cloned()
            .ok_or(IntegrationError::UnknownOutcome)?;
        let pages = result
            .get("pages")
            .and_then(Value::as_i64)
            .ok_or(IntegrationError::UnknownOutcome)?;
        ("azure", invoice, confidence, pages)
    };
    let requires_review = effects.invoice_requires_review(&invoice, &confidence);
    effects
        .capture_invoice(
            workshop,
            &json!({
                "operation_key":format!("invoice:{workshop}:{document_id}:{}", source.content_digest),
                "workshop_id":workshop,
                "external_document_id":format!("paperless:{document_id}"),
                "source_document_url":public_url,
                "content_digest":source.content_digest,
                "source_filename":source.filename,
                "source_mimetype":source.mimetype,
                "source_base64":source.source_base64,
                "provider":provider,
                "model":if provider == "azure" { "prebuilt-invoice" } else { "structured" },
                "page_count":pages,
                "requires_review":requires_review,
                "field_confidence":confidence,
                "invoice":invoice
            }),
        )
        .await?;
    if let Some(tags) = policy.captured_tag_ids {
        let mut tags = tags.to_vec();
        tags.extend(source.tags);
        tags.sort_unstable();
        tags.dedup();
        if !tags.is_empty() {
            effects
                .mark_invoice_captured(workshop, document_id, &tags)
                .await?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AssetRole {
    Overview,
    LotFocused,
    OcrVariant,
}

fn descriptors(
    operation: &LeasedOperation,
) -> Result<Vec<(Uuid, AssetRole, String)>, IntegrationError> {
    operation
        .payload
        .get("assets")
        .and_then(Value::as_array)
        .filter(|assets| !assets.is_empty() && assets.len() <= 2)
        .ok_or(IntegrationError::ContractDrift)?
        .iter()
        .map(|descriptor| {
            let id = descriptor
                .get("asset_id")
                .and_then(Value::as_str)
                .and_then(|value| Uuid::parse_str(value).ok())
                .ok_or(IntegrationError::ContractDrift)?;
            let digest = descriptor
                .get("content_sha256")
                .and_then(Value::as_str)
                .ok_or(IntegrationError::ContractDrift)?
                .to_ascii_lowercase();
            let role = match descriptor.get("role").and_then(Value::as_str) {
                Some("lot_detail" | "crop") => AssetRole::LotFocused,
                Some("ocr_variant") => AssetRole::OcrVariant,
                Some(_) | None => AssetRole::Overview,
            };
            Ok((id, role, digest))
        })
        .collect()
}

/// Runs one inventory-capture extraction operation.
pub async fn inventory_capture(
    store: &Store,
    operation: &LeasedOperation,
    config: &InventoryExtractionInputs,
    broker: &ExtractionBrokerClient,
    secrets: &WorkerSecretResolver,
    trace_context: TraceContextProvider,
) -> Result<(), OperationExecutionError> {
    let effects = ProductionExtractionEffects::new(store, broker, secrets, trace_context);
    inventory_with(
        &DurableExtraction(store),
        operation,
        &InventoryExtractionPolicy {
            azure_monthly_image_limit: config.azure_monthly_image_limit,
            ai_monthly_image_limit: config.ai_monthly_image_limit,
            azure_min_interval: config.azure_min_interval,
        },
        &effects,
    )
    .await
}

async fn inventory_with(
    persistence: &impl ExtractionPersistence,
    operation: &LeasedOperation,
    policy: &InventoryExtractionPolicy,
    effects: &impl ExtractionEffects,
) -> Result<(), OperationExecutionError> {
    let workshop = operation
        .workshop_id
        .ok_or(IntegrationError::ContractDrift)?;
    let capture_id = operation
        .payload
        .get("capture_id")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or(IntegrationError::ContractDrift)?;
    let descriptors = descriptors(operation)?;
    let existing_checkpoint = persistence.checkpoint(operation).await?;
    if let Some(checkpoint) = existing_checkpoint
        .as_ref()
        .filter(|checkpoint| checkpoint.get("callbacks").is_some())
    {
        return deliver_inventory_checkpoint(effects, workshop, checkpoint)
            .await
            .map_err(Into::into);
    }
    let mut saved_results = match existing_checkpoint.as_ref() {
        Some(checkpoint) => checkpoint
            .get("inventory_results")
            .and_then(Value::as_object)
            .cloned()
            .ok_or(IntegrationError::ContractDrift)?,
        None => serde_json::Map::new(),
    };
    if saved_results.keys().any(|key| {
        key != "vision"
            && !descriptors
                .iter()
                .any(|(asset, _, _)| key == &asset.to_string())
    }) {
        return Err(IntegrationError::ContractDrift.into());
    }
    let mut assets = Vec::with_capacity(descriptors.len());
    for (asset_id, role, expected) in &descriptors {
        let asset = effects
            .inventory_asset(workshop, capture_id, *asset_id)
            .await?;
        if asset.id != *asset_id
            || asset.declared_digest.to_ascii_lowercase() != *expected
            || asset.computed_digest.to_ascii_lowercase() != *expected
        {
            return Err(IntegrationError::ContractDrift.into());
        }
        assets.push((*role, asset));
    }
    let input_digests = descriptors
        .iter()
        .map(|(_, _, digest)| digest.clone())
        .collect::<Vec<_>>();
    let attempt_id = Uuid::new_v4();
    let operation_key = format!("inventory:{capture_id}:{}", operation.id);
    let azure_enabled = persistence
        .resolve_inventory_admission(
            operation,
            InventoryAdmission::AzureLabel,
            persistence
                .module_enabled(workshop, ExtractionModule::AzureInventoryLabel)
                .await?,
        )
        .await?;
    if !azure_enabled {
        let callbacks = json!([{
            "operation_key":operation_key,"capture_id":capture_id,"attempt_id":attempt_id,
            "kind":"ocr","provider":"manual-only","model":"none","version":env!("CARGO_PKG_VERSION"),
            "state":"failed","input_digests":input_digests,
            "normalized_response":{"candidates":[],"warnings":["label extraction is not enabled"]},
            "raw_response":{},"usage":{"images":0},"failure_code":"provider_disabled"
        }]);
        let checkpoint = persistence
            .finalize_inventory_checkpoint(operation, &callbacks)
            .await?;
        return deliver_inventory_checkpoint(effects, workshop, &checkpoint)
            .await
            .map_err(Into::into);
    }
    persistence
        .reserve(
            operation.id,
            workshop,
            ExtractionUsage::AzureInventoryImages,
            i64::try_from(assets.len()).map_err(|_| IntegrationError::ContractDrift)?,
            policy.azure_monthly_image_limit,
        )
        .await?;
    let mut tokens = Vec::new();
    let mut codes = Vec::new();
    let mut candidates = Vec::new();
    for (_, asset) in &assets {
        let result_key = asset.id.to_string();
        let normalized = if let Some(normalized) = saved_results.get(&result_key) {
            normalized.clone()
        } else {
            let delay = persistence
                .claim_submission_delay(policy.azure_min_interval)
                .await?;
            if !delay.is_zero() {
                effects.wait(delay).await;
            }
            let result = effects.extract_inventory_label(asset).await?;
            let normalized = result
                .get("normalized")
                .cloned()
                .ok_or(IntegrationError::UnknownOutcome)?;
            persistence
                .record_inventory_result(operation, &result_key, &normalized)
                .await?;
            saved_results.insert(result_key, normalized.clone());
            normalized
        };
        tokens.extend(
            normalized["ocr_tokens"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
        );
        codes.extend(normalized["codes"].as_array().cloned().unwrap_or_default());
        candidates.extend(
            normalized["candidates"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
        );
    }
    let ocr_tokens = Value::Array(tokens.clone());
    let mut callbacks = vec![json!({
        "operation_key":operation_key,"capture_id":capture_id,"attempt_id":attempt_id,
        "kind":"ocr","provider":"azure-document-intelligence","model":"prebuilt-read",
        "version":"broker-v1","state":"succeeded","input_digests":input_digests,
        "normalized_response":{"ocr_tokens":tokens,"codes":codes,"candidates":candidates},
        "raw_response":{"retained":false},"usage":{"images":assets.len()}
    })];
    let lot_focused = assets
        .iter()
        .all(|(role, _)| matches!(role, AssetRole::LotFocused | AssetRole::OcrVariant));
    let needs_vision = inventory_needs_vision(
        lot_focused,
        !callbacks[0]["normalized_response"]["codes"]
            .as_array()
            .is_none_or(Vec::is_empty),
        !callbacks[0]["normalized_response"]["candidates"]
            .as_array()
            .is_none_or(Vec::is_empty),
    );
    let tenant_allows_ai = operation
        .payload
        .pointer("/hints/allow_ai")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let ai_enabled = if needs_vision && tenant_allows_ai {
        persistence
            .resolve_inventory_admission(
                operation,
                InventoryAdmission::AiFallback,
                persistence
                    .module_enabled(workshop, ExtractionModule::InventoryAiFallback)
                    .await?,
            )
            .await?
    } else {
        false
    };
    if ai_enabled {
        let vision_assets = assets
            .iter()
            .filter(|(role, _)| *role != AssetRole::OcrVariant)
            .map(|(_, asset)| asset)
            .collect::<Vec<_>>();
        persistence
            .reserve(
                operation.id,
                workshop,
                ExtractionUsage::InventoryAiImages,
                i64::try_from(vision_assets.len()).map_err(|_| IntegrationError::ContractDrift)?,
                policy.ai_monthly_image_limit,
            )
            .await?;
        let provider_order: Vec<String> = operation
            .payload
            .pointer("/hints/provider_order")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let vision = if let Some(vision) = saved_results.get("vision") {
            vision.clone()
        } else {
            let response = effects
                .extract_inventory_vision(&vision_assets, &ocr_tokens, &provider_order)
                .await?;
            let vision = json!({
                "provider":response.get("provider").and_then(Value::as_str).unwrap_or("multimodal-vision"),
                "model":response.get("model").and_then(Value::as_str).unwrap_or("configured"),
                "version":response.get("version").and_then(Value::as_str).unwrap_or("broker-v1"),
                "request_id":response.get("request_id").and_then(Value::as_str).unwrap_or(""),
                "normalized":response.get("normalized").cloned().ok_or(IntegrationError::UnknownOutcome)?,
                "usage":response.get("usage").cloned().unwrap_or_else(||json!({"images":vision_assets.len()})),
                "latency_ms":response.get("latency_ms").and_then(Value::as_u64),
            });
            persistence
                .record_inventory_result(operation, "vision", &vision)
                .await?;
            saved_results.insert("vision".into(), vision.clone());
            vision
        };
        callbacks.push(json!({
            "operation_key":format!("inventory:{capture_id}:{}:vision",operation.id),
            "capture_id":capture_id,"attempt_id":Uuid::new_v4(),"parent_attempt_id":attempt_id,
            "kind":"multimodal","provider":vision.get("provider").and_then(Value::as_str).unwrap_or("multimodal-vision"),
            "model":vision.get("model").and_then(Value::as_str).unwrap_or("configured"),
            "version":vision.get("version").and_then(Value::as_str).unwrap_or("broker-v1"),
            "request_id":vision.get("request_id").and_then(Value::as_str).unwrap_or(""),
            "state":"succeeded","input_digests":vision_assets.iter().map(|asset|asset.declared_digest.clone()).collect::<Vec<_>>(),
            "normalized_response":vision.get("normalized").cloned().ok_or(IntegrationError::ContractDrift)?,
            "raw_response":{"retained":false},
            "usage":vision.get("usage").cloned().unwrap_or_else(||json!({"images":vision_assets.len()})),
            "latency_ms":vision.get("latency_ms").and_then(Value::as_u64)
        }));
    }
    let checkpoint = persistence
        .finalize_inventory_checkpoint(operation, &Value::Array(callbacks))
        .await?;
    deliver_inventory_checkpoint(effects, workshop, &checkpoint)
        .await
        .map_err(Into::into)
}

async fn deliver_inventory_checkpoint(
    effects: &impl ExtractionEffects,
    workshop: Uuid,
    checkpoint: &Value,
) -> Result<(), IntegrationError> {
    let callbacks = checkpoint
        .get("callbacks")
        .and_then(Value::as_array)
        .filter(|callbacks| !callbacks.is_empty() && callbacks.len() <= 2)
        .ok_or(IntegrationError::ContractDrift)?;
    for callback in callbacks {
        effects.capture_inventory_result(workshop, callback).await?;
    }
    Ok(())
}

/// Returns whether inventory OCR evidence requires multimodal fallback.
#[must_use]
pub const fn inventory_needs_vision(
    lot_focused: bool,
    has_codes: bool,
    has_lot_candidates: bool,
) -> bool {
    !has_lot_candidates || (!lot_focused && !has_codes)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn page_estimate_preserves_legacy_pdf_marker_semantics() {
        assert_eq!(estimated_pages(b"", "application/pdf"), 1);
        assert_eq!(
            estimated_pages(b"/Type /Page anything /Type /Page", "application/pdf"),
            2
        );
        assert_eq!(
            estimated_pages(b"/Type /Pages anything /Type /Pages", "application/pdf"),
            2
        );
        assert_eq!(
            estimated_pages(b"/Type /Page anything /Type /Page", "image/png"),
            1
        );
    }

    fn pdf_with_streams(streams: impl IntoIterator<Item = lopdf::Stream>) -> Vec<u8> {
        use lopdf::{Document, Object, Stream, dictionary};

        let mut document = Document::with_version("1.7");
        let pages = document.new_object_id();
        let content = document.add_object(Stream::new(dictionary! {}, Vec::new()));
        let page = document.add_object(dictionary! {
            "Type" => "Page", "Parent" => pages,
            "MediaBox" => vec![0.into(), 0.into(), 10.into(), 10.into()],
            "Contents" => content,
        });
        document.objects.insert(
            pages,
            Object::Dictionary(dictionary! {
                "Type" => "Pages", "Kids" => vec![Object::Reference(page)], "Count" => 1,
            }),
        );
        for stream in streams {
            document.add_object(stream);
        }
        let catalog = document.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
        document.trailer.set("Root", catalog);
        let mut bytes = Vec::new();
        document.save_to(&mut bytes).expect("serialize PDF fixture");
        bytes
    }

    #[test]
    fn structured_ubl_projection_preserves_exact_legacy_defaults_and_precedence() {
        let invoice = structured_invoice(
            br#"<Invoice xmlns="urn:oasis:names:specification:ubl"><RegistrationName>Supplier</RegistrationName><Name>Ignored</Name><CompanyID>FR123</CompanyID><ID>INV-1</ID><IssueDate>2026-08-01</IssueDate><DocumentCurrencyCode>USD</DocumentCurrencyCode><TaxExclusiveAmount>10,50</TaxExclusiveAmount><TaxAmount>2.10</TaxAmount><TaxInclusiveAmount>12.60</TaxInclusiveAmount></Invoice>"#,
        )
        .expect("structured UBL invoice");
        assert_eq!(
            invoice,
            json!({
                "supplier_name":"Supplier",
                "supplier_vat":"FR123",
                "invoice_number":"FR123",
                "invoice_date":"2026-08-01",
                "currency":"USD",
                "untaxed_amount":"10.50",
                "tax_amount":"2.10",
                "total_amount":"12.60",
                "lines":[{
                    "description":"Structured supplier invoice",
                    "quantity":"1",
                    "unit_price":"10.50",
                    "account_code":""
                }]
            })
        );
    }

    #[test]
    fn structured_cii_and_fail_closed_inputs_preserve_legacy_behavior() {
        let invoice = structured_invoice(br#"<rsm:CrossIndustryInvoice><rsm:ID>FX-1</rsm:ID><rsm:IssueDateTime>20260902</rsm:IssueDateTime><rsm:GrandTotalAmount>12.00</rsm:GrandTotalAmount></rsm:CrossIndustryInvoice>"#)
            .expect("structured CII invoice");
        assert_eq!(invoice["invoice_number"], "FX-1");
        assert_eq!(invoice["invoice_date"], "2026-09-02");
        assert_eq!(invoice["currency"], "EUR");
        assert_eq!(invoice["untaxed_amount"], "0");
        assert_eq!(invoice["total_amount"], "12.00");
        assert!(structured_invoice(b"<document>not an invoice</document>").is_none());
        assert!(structured_invoice(&[0xff, 0xfe]).is_none());
        assert!(structured_invoice(b"%PDF-not-a-document").is_none());
    }

    #[test]
    fn structured_pdf_skips_bad_stream_and_accepts_later_embedded_invoice() {
        use lopdf::{Stream, dictionary};

        let bad = Stream::new(
            dictionary! { "Filter" => "FlateDecode" },
            b"not-deflate-data".to_vec(),
        );
        let xml = br#"<Invoice xmlns="urn:oasis:names:specification:ubl"><ID>PDF-1</ID><PayableAmount>9.00</PayableAmount></Invoice>"#;
        let good = Stream::new(dictionary! { "Type" => "EmbeddedFile" }, xml.to_vec());
        let invoice =
            structured_invoice(&pdf_with_streams([bad, good])).expect("later embedded invoice");
        assert_eq!(invoice["invoice_number"], "PDF-1");
    }

    #[test]
    fn structured_pdf_rejects_stream_beyond_decompression_limit() {
        use lopdf::{Stream, dictionary};

        let mut oversized = vec![b' '; 4 * 1024 * 1024 + 1];
        oversized.extend_from_slice(
            br#"<Invoice xmlns="urn:oasis:names:specification:ubl"><ID>TOO-LARGE</ID></Invoice>"#,
        );
        let pdf = pdf_with_streams([Stream::new(
            dictionary! { "Type" => "EmbeddedFile" },
            oversized,
        )]);
        assert!(structured_invoice(&pdf).is_none());
    }

    struct RecordingPersistence {
        events: Arc<Mutex<Vec<&'static str>>>,
        checkpoint: Mutex<Option<Value>>,
        modules_enabled: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl ExtractionPersistence for RecordingPersistence {
        async fn primary_database_ready(&self, _: Uuid) -> Result<bool, IntegrationError> {
            self.events.lock().unwrap().push("database_ready");
            Ok(true)
        }

        async fn workshop_slug(&self, _: Uuid) -> Result<String, IntegrationError> {
            self.events.lock().unwrap().push("workshop_slug");
            Ok("fixture".into())
        }

        async fn module_enabled(
            &self,
            _: Uuid,
            _: ExtractionModule,
        ) -> Result<bool, IntegrationError> {
            self.events.lock().unwrap().push("module_enabled");
            Ok(self.modules_enabled.load(Ordering::SeqCst))
        }

        async fn reserve(
            &self,
            _: Uuid,
            _: Uuid,
            _: ExtractionUsage,
            _: i64,
            _: i64,
        ) -> Result<(), IntegrationError> {
            self.events.lock().unwrap().push("reserve");
            Ok(())
        }

        async fn claim_submission_delay(&self, _: Duration) -> Result<Duration, IntegrationError> {
            self.events.lock().unwrap().push("claim_delay");
            Ok(Duration::ZERO)
        }

        async fn checkpoint(
            &self,
            _: &LeasedOperation,
        ) -> Result<Option<Value>, OperationExecutionError> {
            self.events.lock().unwrap().push("read_checkpoint");
            Ok(self.checkpoint.lock().unwrap().clone())
        }

        async fn resolve_inventory_admission(
            &self,
            _: &LeasedOperation,
            admission: InventoryAdmission,
            observed: bool,
        ) -> Result<bool, OperationExecutionError> {
            self.events.lock().unwrap().push("resolve_admission");
            let key = match admission {
                InventoryAdmission::AzureLabel => "azure_label",
                InventoryAdmission::AiFallback => "ai_fallback",
            };
            let mut checkpoint = self.checkpoint.lock().unwrap();
            let value = checkpoint.get_or_insert_with(|| json!({"inventory_results":{}}));
            match value
                .pointer(&format!("/inventory_admissions/{key}"))
                .and_then(Value::as_bool)
            {
                Some(saved) => Ok(saved),
                None => {
                    value["inventory_admissions"][key] = Value::Bool(observed);
                    Ok(observed)
                }
            }
        }

        async fn record_inventory_result(
            &self,
            _: &LeasedOperation,
            result_key: &str,
            result: &Value,
        ) -> Result<(), OperationExecutionError> {
            self.events.lock().unwrap().push("record_result");
            let mut checkpoint = self.checkpoint.lock().unwrap();
            let value = checkpoint.get_or_insert_with(|| json!({"inventory_results":{}}));
            value["inventory_results"][result_key] = result.clone();
            Ok(())
        }

        async fn finalize_inventory_checkpoint(
            &self,
            _: &LeasedOperation,
            callbacks: &Value,
        ) -> Result<Value, OperationExecutionError> {
            self.events.lock().unwrap().push("finalize_checkpoint");
            let mut checkpoint = self.checkpoint.lock().unwrap();
            let value = checkpoint.get_or_insert_with(|| json!({}));
            value["callbacks"] = callbacks.clone();
            Ok(value.clone())
        }
    }

    struct RecordingEffects {
        events: Arc<Mutex<Vec<&'static str>>>,
        label_error_at: Option<usize>,
        malformed_label_at: Option<usize>,
        label_calls: AtomicUsize,
    }

    #[async_trait]
    impl ExtractionEffects for RecordingEffects {
        async fn wait(&self, _: Duration) {
            self.events.lock().unwrap().push("wait");
        }

        async fn invoice_source(&self, _: Uuid, _: i64) -> Result<InvoiceSource, IntegrationError> {
            panic!("invoice source is outside this fixture")
        }

        async fn extract_invoice(&self, _: &InvoiceSource) -> Result<Value, IntegrationError> {
            panic!("invoice extraction is outside this fixture")
        }

        fn invoice_requires_review(&self, _: &Value, _: &Value) -> bool {
            panic!("invoice review is outside this fixture")
        }

        async fn capture_invoice(&self, _: Uuid, _: &Value) -> Result<(), IntegrationError> {
            panic!("invoice capture is outside this fixture")
        }

        async fn mark_invoice_captured(
            &self,
            _: Uuid,
            _: i64,
            _: &[i64],
        ) -> Result<(), IntegrationError> {
            panic!("invoice marking is outside this fixture")
        }

        async fn inventory_asset(
            &self,
            _: Uuid,
            _: Uuid,
            asset_id: Uuid,
        ) -> Result<InventoryAsset, IntegrationError> {
            self.events.lock().unwrap().push("asset");
            Ok(InventoryAsset {
                id: asset_id,
                mimetype: "image/png".into(),
                content: vec![1, 2, 3],
                declared_digest: "abc".into(),
                computed_digest: "abc".into(),
            })
        }

        async fn extract_inventory_label(
            &self,
            _: &InventoryAsset,
        ) -> Result<Value, IntegrationError> {
            self.events.lock().unwrap().push("label");
            let call = self.label_calls.fetch_add(1, Ordering::SeqCst);
            if self.label_error_at == Some(call) {
                return Err(IntegrationError::UnknownOutcome);
            }
            if self.malformed_label_at == Some(call) {
                return Ok(json!({}));
            }
            Ok(json!({"normalized":{"ocr_tokens":[],"codes":[],"candidates":[]}}))
        }

        async fn extract_inventory_vision(
            &self,
            _: &[&InventoryAsset],
            _: &Value,
            _: &[String],
        ) -> Result<Value, IntegrationError> {
            self.events.lock().unwrap().push("vision");
            Ok(json!({"normalized":{}}))
        }

        async fn capture_inventory_result(
            &self,
            _: Uuid,
            _: &Value,
        ) -> Result<(), IntegrationError> {
            self.events.lock().unwrap().push("deliver");
            Ok(())
        }
    }

    fn operation_with_assets(asset_count: usize) -> LeasedOperation {
        let assets = (0..asset_count)
            .map(|_| {
                json!({
                    "asset_id":Uuid::new_v4(),
                    "content_sha256":"abc",
                    "role":"overview"
                })
            })
            .collect::<Vec<_>>();
        LeasedOperation {
            id: Uuid::new_v4(),
            kind: "inventory.capture.extract".into(),
            workshop_id: Some(Uuid::new_v4()),
            target_user_id: None,
            desired_epoch: None,
            payload: json!({
                "capture_id":Uuid::new_v4(),
                "assets":assets
            }),
            attempt: 1,
            max_attempts: 3,
            leased_by: "fixture-worker".into(),
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        }
    }

    fn operation() -> LeasedOperation {
        operation_with_assets(1)
    }

    const POLICY: InventoryExtractionPolicy = InventoryExtractionPolicy {
        azure_monthly_image_limit: 10,
        ai_monthly_image_limit: 10,
        azure_min_interval: Duration::ZERO,
    };

    #[test]
    fn inventory_fallback_policy_is_exhaustive() {
        for lot_focused in [false, true] {
            for has_codes in [false, true] {
                for has_candidates in [false, true] {
                    assert_eq!(
                        inventory_needs_vision(lot_focused, has_codes, has_candidates),
                        !has_candidates || (!lot_focused && !has_codes)
                    );
                }
            }
        }
    }

    #[test]
    fn ambiguous_persistence_commit_is_an_unknown_outcome() {
        assert_eq!(
            persistence_error(PersistenceError::AmbiguousCommit),
            IntegrationError::UnknownOutcome
        );
        assert_eq!(
            checkpoint_error(CheckpointSaveError::Database(
                PersistenceError::AmbiguousCommit
            ))
            .integration(),
            Some(IntegrationError::UnknownOutcome)
        );
    }

    #[tokio::test]
    async fn durable_checkpoint_replay_delivers_without_repeating_external_extraction() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let persistence = RecordingPersistence {
            events: events.clone(),
            checkpoint: Mutex::new(Some(json!({"callbacks":[{"kind":"ocr"}]}))),
            modules_enabled: std::sync::atomic::AtomicBool::new(true),
        };
        let effects = RecordingEffects {
            events: events.clone(),
            label_error_at: None,
            malformed_label_at: None,
            label_calls: AtomicUsize::new(0),
        };

        inventory_with(&persistence, &operation(), &POLICY, &effects)
            .await
            .unwrap();

        assert_eq!(*events.lock().unwrap(), ["read_checkpoint", "deliver"]);
    }

    #[tokio::test]
    async fn immutable_checkpoint_is_saved_before_delivery() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let persistence = RecordingPersistence {
            events: events.clone(),
            checkpoint: Mutex::new(None),
            modules_enabled: std::sync::atomic::AtomicBool::new(false),
        };
        let effects = RecordingEffects {
            events: events.clone(),
            label_error_at: None,
            malformed_label_at: None,
            label_calls: AtomicUsize::new(0),
        };

        inventory_with(&persistence, &operation(), &POLICY, &effects)
            .await
            .unwrap();

        assert_eq!(
            *events.lock().unwrap(),
            [
                "read_checkpoint",
                "asset",
                "module_enabled",
                "resolve_admission",
                "finalize_checkpoint",
                "deliver"
            ]
        );
    }

    #[tokio::test]
    async fn uncertain_provider_submission_never_creates_a_success_checkpoint() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let persistence = RecordingPersistence {
            events: events.clone(),
            checkpoint: Mutex::new(None),
            modules_enabled: std::sync::atomic::AtomicBool::new(true),
        };
        let effects = RecordingEffects {
            events: events.clone(),
            label_error_at: Some(0),
            malformed_label_at: None,
            label_calls: AtomicUsize::new(0),
        };

        let error = inventory_with(&persistence, &operation(), &POLICY, &effects)
            .await
            .unwrap_err();

        assert_eq!(error.integration(), Some(IntegrationError::UnknownOutcome));
        assert_eq!(
            *events.lock().unwrap(),
            [
                "read_checkpoint",
                "asset",
                "module_enabled",
                "resolve_admission",
                "reserve",
                "claim_delay",
                "label"
            ]
        );
    }

    #[tokio::test]
    async fn successful_provider_response_with_invalid_schema_is_an_unknown_outcome() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let persistence = RecordingPersistence {
            events: events.clone(),
            checkpoint: Mutex::new(None),
            modules_enabled: std::sync::atomic::AtomicBool::new(true),
        };
        let effects = RecordingEffects {
            events,
            label_error_at: None,
            malformed_label_at: Some(0),
            label_calls: AtomicUsize::new(0),
        };

        let error = inventory_with(&persistence, &operation(), &POLICY, &effects)
            .await
            .unwrap_err();

        assert_eq!(error.integration(), Some(IntegrationError::UnknownOutcome));
        assert!(
            persistence
                .checkpoint
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|checkpoint| checkpoint.get("callbacks").is_none())
        );
    }

    #[tokio::test]
    async fn partial_success_and_admission_survive_a_module_flip_without_repeating_effects() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let persistence = RecordingPersistence {
            events: events.clone(),
            checkpoint: Mutex::new(None),
            modules_enabled: std::sync::atomic::AtomicBool::new(true),
        };
        let operation = operation_with_assets(2);
        let first_attempt = RecordingEffects {
            events: events.clone(),
            label_error_at: Some(1),
            malformed_label_at: None,
            label_calls: AtomicUsize::new(0),
        };

        let error = inventory_with(&persistence, &operation, &POLICY, &first_attempt)
            .await
            .unwrap_err();
        assert_eq!(error.integration(), Some(IntegrationError::UnknownOutcome));
        assert_eq!(first_attempt.label_calls.load(Ordering::SeqCst), 2);
        let first_events = events.lock().unwrap().clone();
        assert!(
            first_events
                .windows(2)
                .any(|events| events == ["label", "record_result"]),
            "the first result must be durable before the second provider call"
        );
        assert!(!first_events.contains(&"finalize_checkpoint"));
        assert_eq!(
            persistence
                .checkpoint
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|checkpoint| checkpoint.pointer("/inventory_admissions/azure_label")),
            Some(&Value::Bool(true))
        );

        events.lock().unwrap().clear();
        persistence.modules_enabled.store(false, Ordering::SeqCst);
        let retry = RecordingEffects {
            events: events.clone(),
            label_error_at: None,
            malformed_label_at: None,
            label_calls: AtomicUsize::new(0),
        };
        inventory_with(&persistence, &operation, &POLICY, &retry)
            .await
            .unwrap();

        assert_eq!(retry.label_calls.load(Ordering::SeqCst), 1);
        assert!(events.lock().unwrap().contains(&"resolve_admission"));
        assert_eq!(
            events
                .lock()
                .unwrap()
                .iter()
                .filter(|event| **event == "record_result")
                .count(),
            1
        );
        assert!(events.lock().unwrap().contains(&"finalize_checkpoint"));
        assert!(events.lock().unwrap().contains(&"deliver"));
    }
}
