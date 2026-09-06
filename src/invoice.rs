//! Provider-neutral invoice extraction and automatic page grouping.

mod grouping;
mod provider;
pub use grouping::*;
pub use provider::*;

use control_domain::IntegrationError;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

pub type FieldConfidence = BTreeMap<String, Option<f64>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractionSource {
    Structured,
    Azure,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvoiceLine {
    pub description: String,
    #[serde(with = "rust_decimal::serde::str")]
    pub quantity: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub unit_price: Decimal,
    #[serde(with = "rust_decimal::serde::str_option")]
    pub line_amount: Option<Decimal>,
    pub account_code: String,
    pub product_default_code: Option<String>,
    #[serde(with = "rust_decimal::serde::str_option")]
    pub tax_rate: Option<Decimal>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormalizedInvoice {
    pub supplier_name: Option<String>,
    pub supplier_vat: Option<String>,
    pub invoice_number: Option<String>,
    pub invoice_date: Option<String>,
    pub due_date: Option<String>,
    pub currency: String,
    #[serde(with = "rust_decimal::serde::str")]
    pub untaxed_amount: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub tax_amount: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub total_amount: Decimal,
    pub lines: Vec<InvoiceLine>,
}

impl NormalizedInvoice {
    pub fn requires_review(&self, confidence: &FieldConfidence) -> bool {
        self.supplier_name.is_none()
            || self.invoice_number.is_none()
            || self.invoice_date.is_none()
            || self.currency.trim().is_empty()
            || confidence.values().flatten().any(|score| *score < 0.75)
            || (self.untaxed_amount + self.tax_amount - self.total_amount).abs()
                > Decimal::new(2, 2)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct PageNumber(u32);
impl PageNumber {
    pub fn new(value: u32) -> Result<Self, PageValidationError> {
        (value > 0)
            .then_some(Self(value))
            .ok_or(PageValidationError::Zero)
    }
    pub const fn get(self) -> u32 {
        self.0
    }
}
impl fmt::Display for PageNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl<'de> Deserialize<'de> for PageNumber {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = u32::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PageRange {
    pub first: PageNumber,
    pub last: PageNumber,
}
impl<'de> Deserialize<'de> for PageRange {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireRange {
            first: PageNumber,
            last: PageNumber,
        }
        let wire = WireRange::deserialize(deserializer)?;
        Self::new(wire.first, wire.last).map_err(serde::de::Error::custom)
    }
}
impl PageRange {
    pub fn new(first: PageNumber, last: PageNumber) -> Result<Self, PageValidationError> {
        (first <= last)
            .then_some(Self { first, last })
            .ok_or(PageValidationError::Descending)
    }
    pub fn page_count(self) -> u32 {
        self.last.0 - self.first.0 + 1
    }
    pub fn contains(self, page: PageNumber) -> bool {
        page >= self.first && page <= self.last
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PageValidationError {
    #[error("page numbers start at one")]
    Zero,
    #[error("page range is descending")]
    Descending,
    #[error("page ranges overlap or are not ascending")]
    Overlap,
}

pub fn validate_page_selection(ranges: &[PageRange]) -> Result<u32, PageValidationError> {
    let mut previous = None;
    let mut count = 0_u32;
    for range in ranges {
        if previous.is_some_and(|last| range.first <= last) {
            return Err(PageValidationError::Overlap);
        }
        count = count
            .checked_add(range.page_count())
            .ok_or(PageValidationError::Overlap)?;
        previous = Some(range.last);
    }
    Ok(count)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageIdentity {
    pub source: String,
    pub page: PageNumber,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageMarker {
    pub current: u16,
    pub total: u16,
}
impl PageMarker {
    pub fn new(current: u16, total: u16) -> Option<Self> {
        (current > 0 && current <= total && total <= 100).then_some(Self { current, total })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvoicePageProbe {
    #[serde(default)]
    pub document_type: Option<crate::document::DocumentKind>,
    #[serde(default)]
    pub document_references: Vec<crate::document::DocumentReference>,
    pub supplier_name: Option<String>,
    pub supplier_vat: Option<String>,
    pub invoice_number: Option<String>,
    pub invoice_date: Option<String>,
    pub due_date: Option<String>,
    pub currency: Option<String>,
    #[serde(with = "rust_decimal::serde::str_option")]
    pub untaxed_amount: Option<Decimal>,
    #[serde(with = "rust_decimal::serde::str_option")]
    pub tax_amount: Option<Decimal>,
    #[serde(with = "rust_decimal::serde::str_option")]
    pub total_amount: Option<Decimal>,
    pub provider_item_count: usize,
    pub field_confidence: FieldConfidence,
    pub page_marker: Option<PageMarker>,
    pub has_total_label: bool,
    pub new_invoice_heading: bool,
    pub source: PageIdentity,
    pub content_digest: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageAwareInvoice {
    pub invoice: NormalizedInvoice,
    pub field_confidence: FieldConfidence,
    pub pages: Vec<PageRange>,
    pub requires_review: bool,
}

pub fn structured(source: &[u8]) -> Option<Value> {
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

/// Validates and normalizes every returned document, including page attribution.
pub fn normalize_azure_documents(
    result: &Value,
) -> Result<Vec<PageAwareInvoice>, IntegrationError> {
    let documents = result
        .get("documents")
        .and_then(Value::as_array)
        .ok_or(IntegrationError::ContractDrift)?;
    let response_pages = response_page_numbers(result)?;
    let mut claimed = BTreeSet::new();
    let mut normalized = Vec::with_capacity(documents.len());
    for document in documents {
        let fields = document
            .get("fields")
            .and_then(Value::as_object)
            .ok_or(IntegrationError::ContractDrift)?;
        let pages = document_pages(document, documents.len(), &response_pages)?;
        for range in &pages {
            for page in range.first.get()..=range.last.get() {
                let page_number =
                    PageNumber::new(page).map_err(|_| IntegrationError::ContractDrift)?;
                if (!response_pages.is_empty() && !response_pages.contains(&page_number))
                    || !claimed.insert(page)
                {
                    return Err(IntegrationError::ContractDrift);
                }
            }
        }
        let (invoice, field_confidence) = normalize_fields(fields);
        let requires_review = invoice.requires_review(&field_confidence);
        normalized.push(PageAwareInvoice {
            invoice,
            field_confidence,
            pages,
            requires_review,
        });
    }
    Ok(normalized)
}

/// Builds the normalized singleton candidate and grouping probe from the same
/// native response. Probe-only facts are captured before a fallback line is
/// inserted by normalization.
pub fn normalize_azure_page_probe(
    result: &Value,
    source: PageIdentity,
    content_digest: String,
) -> Result<(PageAwareInvoice, InvoicePageProbe), IntegrationError> {
    let documents = result
        .get("documents")
        .and_then(Value::as_array)
        .ok_or(IntegrationError::ContractDrift)?;
    if documents.len() != 1 {
        return Err(IntegrationError::ContractDrift);
    }
    let fields = documents[0]
        .get("fields")
        .and_then(Value::as_object)
        .ok_or(IntegrationError::ContractDrift)?;
    let provider_item_count = fields
        .get("Items")
        .and_then(|v| v.get("valueArray"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let field_text = fields
        .values()
        .filter_map(|field| field.get("content").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join(" ");
    let mut raw_text = String::with_capacity(field_text.len().min(16 * 1024));
    push_bounded(&mut raw_text, &field_text, 16 * 1024);
    if let Some(pages) = result.get("pages").and_then(Value::as_array) {
        for line in pages
            .iter()
            .filter_map(|page| page.get("lines").and_then(Value::as_array))
            .flatten()
            .filter_map(|line| line.get("content").and_then(Value::as_str))
        {
            push_bounded(&mut raw_text, line, 16 * 1024);
        }
    }
    let lower = raw_text.to_lowercase();
    let page_marker = parse_page_marker(&lower);
    let has_total_label = ["total", "amount due", "net à payer", "montant dû"]
        .iter()
        .any(|label| lower.contains(label));
    let new_invoice_heading = ["invoice", "facture", "rechnung"]
        .iter()
        .any(|label| lower.contains(label));
    let mut normalized = normalize_azure_documents(result)?;
    let candidate = normalized.pop().ok_or(IntegrationError::ContractDrift)?;
    let invoice = &candidate.invoice;
    let probe = InvoicePageProbe {
        document_type: Some(crate::document::DocumentKind::Invoice),
        document_references: invoice
            .invoice_number
            .as_ref()
            .map(|value| crate::document::DocumentReference {
                kind: "invoice_number".into(),
                value: value.clone(),
            })
            .into_iter()
            .collect(),
        supplier_name: invoice.supplier_name.clone(),
        supplier_vat: invoice.supplier_vat.clone(),
        invoice_number: invoice.invoice_number.clone(),
        invoice_date: invoice.invoice_date.clone(),
        due_date: invoice.due_date.clone(),
        currency: Some(invoice.currency.clone()),
        untaxed_amount: Some(invoice.untaxed_amount),
        tax_amount: Some(invoice.tax_amount),
        total_amount: Some(invoice.total_amount),
        provider_item_count,
        field_confidence: candidate.field_confidence.clone(),
        page_marker,
        has_total_label,
        new_invoice_heading,
        source,
        content_digest,
    };
    Ok((candidate, probe))
}

fn push_bounded(target: &mut String, value: &str, limit: usize) {
    if target.len() >= limit {
        return;
    }
    if !target.is_empty() {
        target.push(' ');
    }
    let remaining = limit.saturating_sub(target.len());
    let boundary = value
        .char_indices()
        .map(|(index, _)| index)
        .take_while(|index| *index <= remaining)
        .last()
        .unwrap_or(0);
    if value.len() <= remaining {
        target.push_str(value);
    } else {
        target.push_str(&value[..boundary]);
    }
}

fn parse_page_marker(text: &str) -> Option<PageMarker> {
    for token in text.split_whitespace() {
        let token = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '/');
        if let Some((current, total)) = token.split_once('/')
            && let (Ok(current), Ok(total)) = (current.parse(), total.parse())
            && let Some(marker) = PageMarker::new(current, total)
        {
            return Some(marker);
        }
    }
    None
}

fn document_pages(
    document: &Value,
    document_count: usize,
    response_pages: &BTreeSet<PageNumber>,
) -> Result<Vec<PageRange>, IntegrationError> {
    let Some(regions) = document.get("boundingRegions") else {
        if document_count != 1 {
            return Err(IntegrationError::ContractDrift);
        }
        let pages = if response_pages.is_empty() {
            BTreeSet::from([PageNumber::new(1).map_err(|_| IntegrationError::ContractDrift)?])
        } else {
            response_pages.clone()
        };
        return Ok(collapse_pages(pages));
    };
    let regions = regions
        .as_array()
        .filter(|regions| !regions.is_empty())
        .ok_or(IntegrationError::ContractDrift)?;
    let mut set = BTreeSet::new();
    for region in regions {
        let raw = region
            .get("pageNumber")
            .and_then(Value::as_u64)
            .and_then(|p| u32::try_from(p).ok())
            .ok_or(IntegrationError::ContractDrift)?;
        set.insert(PageNumber::new(raw).map_err(|_| IntegrationError::ContractDrift)?);
    }
    Ok(collapse_pages(set))
}

fn response_page_numbers(result: &Value) -> Result<BTreeSet<PageNumber>, IntegrationError> {
    let Some(pages) = result.get("pages").and_then(Value::as_array) else {
        return Ok(BTreeSet::new());
    };
    pages
        .iter()
        .enumerate()
        .map(|(index, page)| {
            let fallback = u64::try_from(index)
                .ok()
                .and_then(|index| index.checked_add(1))
                .ok_or(IntegrationError::ContractDrift)?;
            let raw = page
                .get("pageNumber")
                .and_then(Value::as_u64)
                .unwrap_or(fallback);
            let raw = u32::try_from(raw).map_err(|_| IntegrationError::ContractDrift)?;
            PageNumber::new(raw).map_err(|_| IntegrationError::ContractDrift)
        })
        .collect()
}

fn collapse_pages(set: BTreeSet<PageNumber>) -> Vec<PageRange> {
    let mut ranges: Vec<PageRange> = Vec::new();
    for page in set {
        if let Some(last) = ranges
            .last_mut()
            .filter(|range| range.last.get().checked_add(1) == Some(page.get()))
        {
            last.last = page;
        } else {
            ranges.push(PageRange {
                first: page,
                last: page,
            });
        }
    }
    ranges
}

/// Compatibility wrapper for the current exactly-one-invoice worker contract.
pub fn normalize_azure(result: &Value) -> Result<(Value, Value, i64), IntegrationError> {
    let mut documents = normalize_azure_documents(result)?;
    if documents.len() != 1 {
        return Err(IntegrationError::ContractDrift);
    }
    let document = documents.pop().ok_or(IntegrationError::ContractDrift)?;
    // Preserve the current worker contract: it reports every response page,
    // independently of the new per-document attribution.
    let page_count = result
        .get("pages")
        .and_then(Value::as_array)
        .map_or(1_usize, |pages| pages.len().max(1));
    let mut invoice =
        serde_json::to_value(document.invoice).map_err(|_| IntegrationError::ContractDrift)?;
    let native_items = result
        .pointer("/documents/0/fields/Items/valueArray")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    if native_items == 0
        && let Some(fallback) = invoice
            .pointer_mut("/lines/0")
            .and_then(Value::as_object_mut)
    {
        fallback.remove("line_amount");
        fallback.remove("product_default_code");
        fallback.remove("tax_rate");
    }
    let confidence = Value::Object(
        document
            .field_confidence
            .into_iter()
            .map(|(key, score)| (key, score.map_or(Value::Null, Value::from)))
            .collect(),
    );
    Ok((
        invoice,
        confidence,
        i64::try_from(page_count).map_err(|_| IntegrationError::ContractDrift)?,
    ))
}

fn normalize_fields(
    fields: &serde_json::Map<String, Value>,
) -> (NormalizedInvoice, FieldConfidence) {
    let get = |name: &str| fields.get(name);
    let (total_amount, currency) = currency_field(get("InvoiceTotal"));
    let (untaxed_amount, _) = currency_field(get("SubTotal"));
    let (tax_amount, _) = currency_field(get("TotalTax"));
    let mut lines = Vec::new();
    if let Some(items) = get("Items")
        .and_then(|v| v.get("valueArray"))
        .and_then(Value::as_array)
    {
        for item in items {
            let object = item.get("valueObject").and_then(Value::as_object);
            let field = |name| object.and_then(|o| o.get(name));
            let (unit_price, _) = currency_field(field("UnitPrice"));
            let line_amount = Some(currency_field(field("Amount")).0);
            lines.push(InvoiceLine {
                description: string_field(field("Description"))
                    .unwrap_or_else(|| "Invoice line".into()),
                quantity: number_field(field("Quantity")).unwrap_or(Decimal::ONE),
                unit_price,
                line_amount,
                account_code: String::new(),
                product_default_code: string_field(field("ProductCode")),
                tax_rate: number_field(field("TaxRate")),
            });
        }
    }
    if lines.is_empty() {
        lines.push(InvoiceLine {
            description: "Captured supplier invoice".into(),
            quantity: Decimal::ONE,
            unit_price: untaxed_amount,
            line_amount: None,
            account_code: String::new(),
            product_default_code: None,
            tax_rate: None,
        });
    }
    let confidence = fields
        .iter()
        .map(|(name, value)| {
            (
                name.clone(),
                value.get("confidence").and_then(Value::as_f64),
            )
        })
        .collect();
    (
        NormalizedInvoice {
            supplier_name: string_field(get("VendorName")),
            supplier_vat: string_field(get("VendorTaxId")),
            invoice_number: string_field(get("InvoiceId")),
            invoice_date: string_field(get("InvoiceDate")),
            due_date: string_field(get("DueDate")),
            currency: currency.unwrap_or_else(|| "EUR".into()),
            untaxed_amount,
            tax_amount,
            total_amount,
            lines,
        },
        confidence,
    )
}

pub fn requires_review(invoice: &Value, confidence: &Value) -> bool {
    let required = [
        "supplier_name",
        "invoice_number",
        "invoice_date",
        "currency",
        "total_amount",
    ];
    required
        .iter()
        .any(|key| invoice.get(key).is_none_or(Value::is_null))
        || confidence.as_object().is_some_and(|map| {
            map.values()
                .filter_map(Value::as_f64)
                .any(|score| score < 0.75)
        })
}

fn string_field(value: Option<&Value>) -> Option<String> {
    let value = value?;
    for key in ["valueString", "valueDate", "content"] {
        if let Some(text) = value
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            return Some(text.trim().into());
        }
    }
    None
}
fn number_field(value: Option<&Value>) -> Option<Decimal> {
    let value = value?;
    content_decimal(value)
        .or_else(|| {
            value
                .get("valueNumber")
                .and_then(Value::as_f64)
                .and_then(Decimal::from_f64_retain)
        })
        .or_else(|| string_field(Some(value)).and_then(|s| s.replace(',', ".").parse().ok()))
}
fn currency_field(value: Option<&Value>) -> (Decimal, Option<String>) {
    optional_currency_field(value).unwrap_or((Decimal::ZERO, None))
}
fn optional_currency_field(value: Option<&Value>) -> Option<(Decimal, Option<String>)> {
    let value = value?;
    let object = value.get("valueCurrency").unwrap_or(value);
    let amount = content_decimal(value).or_else(|| {
        object
            .get("amount")
            .and_then(Value::as_f64)
            .and_then(Decimal::from_f64_retain)
    })?;
    Some((
        amount,
        object
            .get("currencyCode")
            .and_then(Value::as_str)
            .map(str::to_owned),
    ))
}
fn content_decimal(value: &Value) -> Option<Decimal> {
    let mut numeric = value
        .get("content")?
        .as_str()?
        .trim()
        .chars()
        .filter(|c| c.is_ascii_digit() || matches!(c, '-' | ',' | '.'))
        .collect::<String>();
    if numeric.is_empty() {
        return None;
    }
    match (numeric.rfind(','), numeric.rfind('.')) {
        (Some(c), Some(d)) if c > d => numeric = numeric.replace('.', "").replace(',', "."),
        (Some(_), Some(_)) => numeric = numeric.replace(',', ""),
        (Some(_), None) => numeric = numeric.replace(',', "."),
        _ => {}
    }
    numeric.parse().ok()
}
fn decimal(value: Option<String>) -> String {
    value
        .and_then(|v| v.replace(',', ".").parse::<Decimal>().ok())
        .unwrap_or(Decimal::ZERO)
        .to_string()
}
fn normalize_date(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.chars().filter(char::is_ascii_digit).collect::<String>())
        .and_then(|v| (v.len() >= 8).then(|| format!("{}-{}-{}", &v[0..4], &v[4..6], &v[6..8])))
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

#[cfg(test)]
mod tests {
    use super::*;
    fn azure_document(id: &str, page: u32) -> Value {
        json!({"fields":{"VendorName":{"content":"Fournisseur","confidence":0.99},"InvoiceId":{"content":id,"confidence":0.99},"InvoiceDate":{"valueDate":"2026-08-08","confidence":0.99},"InvoiceTotal":{"content":"64,55 EUR","valueCurrency":{"amount":64.55,"currencyCode":"EUR"}},"SubTotal":{"content":"53,79 EUR"},"TotalTax":{"content":"10,76 EUR"},"Items":{"valueArray":[{"valueObject":{"Description":{"content":"Grès"},"Quantity":{"content":"12,500","valueNumber":12500},"UnitPrice":{"content":"1,170 EUR"},"Amount":{"content":"14,63 EUR"}}}]}},"boundingRegions":[{"pageNumber":page}]})
    }
    #[test]
    fn ubl_is_detected() {
        let value=structured(br#"<Invoice xmlns="urn:oasis:names:specification:ubl"><ID>INV-1</ID><IssueDate>2026-08-01</IssueDate><PayableAmount>12.00</PayableAmount></Invoice>"#).unwrap();
        assert_eq!(value["invoice_number"], "INV-1");
    }
    #[test]
    fn french_decimal_content_wins() {
        let result = json!({"documents":[azure_document("FA-1",1)],"pages":[{}]});
        let (invoice, _, _) = normalize_azure(&result).unwrap();
        assert_eq!(invoice["lines"][0]["quantity"], "12.500");
        assert_eq!(invoice["lines"][0]["unit_price"], "1.170");
    }
    #[test]
    fn multiple_documents_are_typed_but_not_legacy() {
        let result =
            json!({"documents":[azure_document("A",1),azure_document("B",2)],"pages":[{},{}]});
        assert_eq!(normalize_azure_documents(&result).unwrap().len(), 2);
        assert!(normalize_azure(&result).is_err());
    }

    #[test]
    fn selected_original_page_number_is_not_compared_to_response_length() {
        let result = json!({"documents":[azure_document("A",3)],"pages":[{"pageNumber":3}]});
        let documents = normalize_azure_documents(&result).unwrap();
        assert_eq!(documents[0].pages[0].first.get(), 3);
    }
    #[test]
    fn overlap_and_invalid_pages_fail() {
        let overlap =
            json!({"documents":[azure_document("A",1),azure_document("B",1)],"pages":[{}]});
        assert!(normalize_azure_documents(&overlap).is_err());
        let invalid = json!({"documents":[azure_document("A",0)],"pages":[{}]});
        assert!(normalize_azure_documents(&invalid).is_err());
    }

    #[test]
    fn page_probe_counts_native_items_before_fallback_normalization() {
        let result = json!({"documents":[{"fields":{
            "VendorName":{"content":"Supplier"}, "InvoiceId":{"content":"INV-9"},
            "InvoiceDate":{"content":"2026-08-08"}, "InvoiceTotal":{"content":"0 EUR"}
        },"boundingRegions":[{"pageNumber":1}]}],"pages":[{}]});
        let source = PageIdentity {
            source: "scan.pdf".into(),
            page: PageNumber::new(1).unwrap(),
        };
        let (candidate, probe) = normalize_azure_page_probe(&result, source, "abc".into()).unwrap();
        assert_eq!(probe.provider_item_count, 0);
        assert_eq!(candidate.invoice.lines.len(), 1);
    }

    #[test]
    fn page_probe_derives_bounded_page_signals() {
        let mut document = azure_document("A", 1);
        document["fields"]["Items"] = json!({"valueArray": []});
        let result = json!({"documents":[document],"pages":[{
            "pageNumber":1,"lines":[{"content":"FACTURE page 1/2"},{"content":"continued"}]
        }]});
        let source = PageIdentity {
            source: "scan.pdf".into(),
            page: PageNumber::new(1).unwrap(),
        };
        let (_, probe) = normalize_azure_page_probe(&result, source, "abc".into()).unwrap();
        assert_eq!(probe.page_marker, PageMarker::new(1, 2));
        assert!(probe.new_invoice_heading);
        assert!(!probe.has_total_label);
    }
    #[test]
    fn page_selection_is_disjoint() {
        let one = PageNumber::new(1).unwrap();
        let two = PageNumber::new(2).unwrap();
        assert_eq!(
            validate_page_selection(&[PageRange::new(one, two).unwrap()]),
            Ok(2)
        );
        assert_eq!(
            validate_page_selection(&[
                PageRange::new(one, two).unwrap(),
                PageRange::new(two, two).unwrap()
            ]),
            Err(PageValidationError::Overlap)
        );
        assert!(serde_json::from_str::<PageNumber>("0").is_err());
        assert!(serde_json::from_str::<PageRange>(r#"{"first":2,"last":1}"#).is_err());
    }
}
