//! Provider-neutral invoice and page-identity policy.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One-based page number used by provider-neutral extraction contracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct PageNumber(u32);

impl PageNumber {
    /// Constructs a page number, rejecting zero.
    pub fn new(value: u32) -> Result<Self, PageValidationError> {
        (value > 0)
            .then_some(Self(value))
            .ok_or(PageValidationError::Zero)
    }

    /// Returns the one-based numeric page value.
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

/// Inclusive, ascending page range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PageRange {
    /// First page in the range.
    pub first: PageNumber,
    /// Last page in the range.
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
    /// Constructs an inclusive ascending range.
    pub fn new(first: PageNumber, last: PageNumber) -> Result<Self, PageValidationError> {
        (first <= last)
            .then_some(Self { first, last })
            .ok_or(PageValidationError::Descending)
    }

    /// Returns the number of pages in this range.
    pub fn page_count(self) -> u32 {
        self.last.0 - self.first.0 + 1
    }

    /// Returns whether the page belongs to this range.
    pub fn contains(self, page: PageNumber) -> bool {
        page >= self.first && page <= self.last
    }
}

/// Page-selection validation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PageValidationError {
    /// A page number was zero.
    #[error("page numbers start at one")]
    Zero,
    /// A range's last page precedes its first page.
    #[error("page range is descending")]
    Descending,
    /// Ranges overlap or are not strictly ascending.
    #[error("page ranges overlap or are not ascending")]
    Overlap,
}

/// Validates sorted, disjoint page ranges and returns their total coverage.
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

/// Stable source/page identity for provider results.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageIdentity {
    /// Provider-neutral source identifier.
    pub source: String,
    /// One-based page within the source.
    pub page: PageNumber,
}

/// Optional one-based page marker found in document text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageMarker {
    /// Current page number.
    pub current: u16,
    /// Total page count.
    pub total: u16,
}

impl PageMarker {
    /// Constructs a marker when its values are bounded and ordered.
    pub fn new(current: u16, total: u16) -> Option<Self> {
        (current > 0 && current <= total && total <= 100).then_some(Self { current, total })
    }
}

/// Returns whether a legacy JSON invoice candidate requires manual review.
///
/// Missing or null required fields require review. Confidence entries affect
/// the decision only when they are numeric; legacy empty strings and malformed
/// confidence shapes remain accepted for compatibility.
#[must_use]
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn complete_invoice() -> Value {
        json!({
            "supplier_name":"Supplier",
            "invoice_number":"INV-1",
            "invoice_date":"2026-09-08",
            "currency":"EUR",
            "total_amount":"12.00"
        })
    }

    #[test]
    fn every_missing_or_null_required_field_requires_review() {
        for field in [
            "supplier_name",
            "invoice_number",
            "invoice_date",
            "currency",
            "total_amount",
        ] {
            let mut missing = complete_invoice();
            missing
                .as_object_mut()
                .expect("invoice object")
                .remove(field);
            assert!(requires_review(&missing, &json!({})), "missing {field}");

            let mut null = complete_invoice();
            null[field] = Value::Null;
            assert!(requires_review(&null, &json!({})), "null {field}");
        }
    }

    #[test]
    fn numeric_confidence_uses_the_exact_legacy_threshold() {
        let invoice = complete_invoice();
        assert!(!requires_review(&invoice, &json!({"field":0.75})));
        assert!(requires_review(&invoice, &json!({"field":0.749999})));
    }

    #[test]
    fn legacy_empty_fields_and_malformed_confidence_are_accepted() {
        let invoice = json!({
            "supplier_name":"",
            "invoice_number":"",
            "invoice_date":"",
            "currency":"",
            "total_amount":""
        });
        for confidence in [json!(null), json!([]), json!({"field":"low"})] {
            assert!(!requires_review(&invoice, &confidence));
        }
    }
}
