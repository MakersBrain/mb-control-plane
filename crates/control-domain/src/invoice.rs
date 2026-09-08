//! Provider-neutral invoice review policy.

use serde_json::Value;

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
