use serde::{Deserialize, Serialize};

/// Closed document taxonomy returned by document-understanding providers.
/// `Other` preserves documents outside the known set without inventing an
/// invoice-shaped result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocumentKind {
    Invoice,
    CreditNote,
    Receipt,
    UtilityBill,
    Quote,
    DeliveryOrder,
    PurchaseOrder,
    Contract,
    TermsAndConditions,
    Statement,
    Correspondence,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentReference {
    /// Provider-neutral reference class, for example `invoice_number`,
    /// `contract_number`, `order_number`, or `customer_number`.
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentParty {
    /// Role as printed or inferred from the document, such as `supplier`,
    /// `customer`, `buyer`, `seller`, or `carrier`.
    pub role: String,
    pub name: String,
    pub identifiers: Vec<DocumentReference>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentDate {
    /// Semantic date class, for example `issued`, `due`, `effective`, or
    /// `delivery`.
    pub kind: String,
    /// ISO-8601 date when the source is unambiguous; otherwise the exact text.
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassifiedDocument {
    pub document_type: DocumentKind,
    pub title: Option<String>,
    pub language: Option<String>,
    pub references: Vec<DocumentReference>,
    pub parties: Vec<DocumentParty>,
    pub dates: Vec<DocumentDate>,
    pub payload: DocumentPayload,
    pub requires_review: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum DocumentPayload {
    Invoice(crate::capture::invoice::NormalizedInvoice),
    CreditNote(FinancialDocument),
    Receipt(FinancialDocument),
    UtilityBill(UtilityBillDocument),
    Quote(FinancialDocument),
    DeliveryOrder(DeliveryDocument),
    PurchaseOrder(OrderDocument),
    Contract(ContractDocument),
    TermsAndConditions(TermsDocument),
    Statement(StatementDocument),
    Correspondence(CorrespondenceDocument),
    Other(OtherDocument),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinancialDocument {
    pub currency: Option<String>,
    pub subtotal: Option<String>,
    pub tax: Option<String>,
    pub total: Option<String>,
    pub items: Vec<DocumentLine>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentLine {
    pub description: String,
    pub quantity: Option<String>,
    pub unit_price: Option<String>,
    pub amount: Option<String>,
    pub reference: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UtilityBillDocument {
    pub service_type: Option<String>,
    pub service_period_start: Option<String>,
    pub service_period_end: Option<String>,
    pub meter_or_account_number: Option<String>,
    pub consumption: Option<String>,
    pub currency: Option<String>,
    pub total: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryDocument {
    pub delivery_date: Option<String>,
    pub origin: Option<String>,
    pub destination: Option<String>,
    pub carrier: Option<String>,
    pub items: Vec<DocumentLine>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderDocument {
    pub currency: Option<String>,
    pub total: Option<String>,
    pub items: Vec<DocumentLine>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractDocument {
    pub effective_date: Option<String>,
    pub end_date: Option<String>,
    pub subject: Option<String>,
    pub governing_law: Option<String>,
    pub renewal_terms: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TermsDocument {
    pub version: Option<String>,
    pub effective_date: Option<String>,
    pub issuer: Option<String>,
    pub subject: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatementDocument {
    pub period_start: Option<String>,
    pub period_end: Option<String>,
    pub opening_balance: Option<String>,
    pub closing_balance: Option<String>,
    pub currency: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrespondenceDocument {
    pub subject: Option<String>,
    pub sender: Option<String>,
    pub recipient: Option<String>,
    pub summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtherDocument {
    pub label: String,
    pub summary: Option<String>,
    pub fields: Vec<DocumentReference>,
}

/// Minimal page-level identity used before pages are grouped. References are
/// compared across adjacent pages; they are not assumed to be invoice numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentPageProbe {
    pub document_type: DocumentKind,
    pub references: Vec<DocumentReference>,
    pub party_keys: Vec<String>,
    pub page_current: Option<u16>,
    pub page_total: Option<u16>,
    pub starts_document: bool,
    pub ends_document: bool,
}

impl DocumentPageProbe {
    pub fn shared_reference(&self, other: &Self) -> bool {
        self.references.iter().any(|left| {
            other.references.iter().any(|right| {
                left.kind.eq_ignore_ascii_case(&right.kind)
                    && left.value.trim().eq_ignore_ascii_case(right.value.trim())
                    && !left.value.trim().is_empty()
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_match_on_typed_reference_not_document_label() {
        let probe = |value: &str| DocumentPageProbe {
            document_type: DocumentKind::Contract,
            references: vec![DocumentReference {
                kind: "contract_number".into(),
                value: value.into(),
            }],
            party_keys: Vec::new(),
            page_current: None,
            page_total: None,
            starts_document: false,
            ends_document: false,
        };
        assert!(probe("C-123").shared_reference(&probe("c-123")));
        assert!(!probe("C-123").shared_reference(&probe("C-124")));
    }
}
