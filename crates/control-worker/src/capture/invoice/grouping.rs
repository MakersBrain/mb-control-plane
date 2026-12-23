use serde::{Deserialize, Serialize};

use super::InvoicePageProbe;

pub const MERGE_THRESHOLD: i32 = 8;
pub const AMBIGUOUS_THRESHOLD: i32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupingEvidence {
    SameDocumentType,
    DifferentDocumentType,
    SameDocumentReference,
    DifferentDocumentReference,
    SameInvoiceNumber,
    DifferentInvoiceNumber,
    SameSupplierVat,
    DifferentSupplierVat,
    CompatibleSupplier,
    IncompatibleSupplier,
    PageSequence,
    HeaderThenContinuation,
    BothInvoicesComplete,
    NewInvoiceHeading,
    GroupingAmbiguous,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairScore {
    pub score: i32,
    pub hard_split: bool,
    pub contradictory: bool,
    pub evidence: Vec<GroupingEvidence>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupingDecision {
    /// Zero-based inclusive index into the supplied probe sequence.
    pub start: usize,
    /// Number of pages in this group (one or two).
    pub page_count: u8,
    pub score: i32,
    pub confidence: f64,
    pub evidence: Vec<GroupingEvidence>,
    pub requires_review: bool,
}

pub fn score_adjacent(first: &InvoicePageProbe, second: &InvoicePageProbe) -> PairScore {
    let mut score = 0;
    let mut hard_split = false;
    let mut positive = false;
    let mut negative = false;
    let mut evidence = Vec::new();

    if let (Some(left), Some(right)) = (first.document_type, second.document_type) {
        if left == right {
            score += 3;
            positive = true;
            evidence.push(GroupingEvidence::SameDocumentType);
        } else {
            score -= 12;
            hard_split = true;
            negative = true;
            evidence.push(GroupingEvidence::DifferentDocumentType);
        }
    }
    let shared_reference = first.document_references.iter().any(|left| {
        second.document_references.iter().any(|right| {
            left.kind.eq_ignore_ascii_case(&right.kind)
                && left.value.trim().eq_ignore_ascii_case(right.value.trim())
                && !left.value.trim().is_empty()
        })
    });
    if shared_reference {
        score += 10;
        positive = true;
        evidence.push(GroupingEvidence::SameDocumentReference);
    } else if !first.document_references.is_empty() && !second.document_references.is_empty() {
        score -= 10;
        hard_split = true;
        negative = true;
        evidence.push(GroupingEvidence::DifferentDocumentReference);
    }

    compare_exact(
        first.invoice_number.as_deref(),
        second.invoice_number.as_deref(),
        9,
        -12,
        GroupingEvidence::SameInvoiceNumber,
        GroupingEvidence::DifferentInvoiceNumber,
        &mut score,
        &mut hard_split,
        &mut positive,
        &mut negative,
        &mut evidence,
    );
    compare_exact(
        first.supplier_vat.as_deref(),
        second.supplier_vat.as_deref(),
        5,
        -10,
        GroupingEvidence::SameSupplierVat,
        GroupingEvidence::DifferentSupplierVat,
        &mut score,
        &mut hard_split,
        &mut positive,
        &mut negative,
        &mut evidence,
    );

    if let (Some(left), Some(right)) = (&first.supplier_name, &second.supplier_name) {
        if supplier_key(left) == supplier_key(right) {
            score += 2;
            positive = true;
            evidence.push(GroupingEvidence::CompatibleSupplier);
        } else {
            score -= 7;
            negative = true;
            evidence.push(GroupingEvidence::IncompatibleSupplier);
        }
    }

    if first
        .page_marker
        .is_some_and(|marker| marker.current == 1 && marker.total == 2)
        && second
            .page_marker
            .is_some_and(|marker| marker.current == 2 && marker.total == 2)
    {
        score += 12;
        positive = true;
        evidence.push(GroupingEvidence::PageSequence);
    }

    if first.new_invoice_heading
        && !first.has_total_label
        && !second.new_invoice_heading
        && (second.has_total_label || second.provider_item_count > 0)
    {
        score += 6;
        positive = true;
        evidence.push(GroupingEvidence::HeaderThenContinuation);
    }

    if first.new_invoice_heading
        && first.has_total_label
        && second.new_invoice_heading
        && second.has_total_label
    {
        score -= 12;
        hard_split = true;
        negative = true;
        evidence.push(GroupingEvidence::BothInvoicesComplete);
    } else if second.new_invoice_heading {
        score -= 8;
        negative = true;
        evidence.push(GroupingEvidence::NewInvoiceHeading);
    }

    evidence.sort();
    evidence.dedup();
    PairScore {
        score,
        hard_split,
        contradictory: positive && negative,
        evidence,
    }
}

/// Selects deterministic, non-overlapping one- and two-page groups.
/// Ties resolve to singleton groups, which is the conservative choice.
pub fn optimize_groups(probes: &[InvoicePageProbe]) -> Vec<GroupingDecision> {
    let mut best = vec![0_i32; probes.len() + 1];
    let mut pair_at = vec![None; probes.len()];
    for index in 1..=probes.len() {
        best[index] = best[index - 1];
        if index >= 2 {
            let pair = score_adjacent(&probes[index - 2], &probes[index - 1]);
            if !pair.hard_split && pair.score >= AMBIGUOUS_THRESHOLD {
                let candidate = best[index - 2] + pair.score;
                if candidate > best[index] {
                    best[index] = candidate;
                    pair_at[index - 1] = Some(pair);
                }
            }
        }
    }

    let mut reversed = Vec::new();
    let mut end = probes.len();
    while end > 0 {
        if let Some(pair) = pair_at[end - 1]
            .clone()
            .filter(|pair| end >= 2 && best[end] == best[end - 2] + pair.score)
        {
            let ambiguous = pair.score < MERGE_THRESHOLD || pair.contradictory;
            let mut evidence = pair.evidence;
            if ambiguous {
                evidence.push(GroupingEvidence::GroupingAmbiguous);
                evidence.sort();
            }
            reversed.push(GroupingDecision {
                start: end - 2,
                page_count: 2,
                score: pair.score,
                confidence: score_confidence(pair.score),
                evidence,
                requires_review: ambiguous,
            });
            end -= 2;
        } else {
            reversed.push(GroupingDecision {
                start: end - 1,
                page_count: 1,
                score: 0,
                confidence: 1.0,
                evidence: Vec::new(),
                requires_review: false,
            });
            end -= 1;
        }
    }
    reversed.reverse();
    reversed
}

fn score_confidence(score: i32) -> f64 {
    (0.5 + f64::from(score.clamp(0, 20)) / 40.0).min(0.99)
}

#[allow(clippy::too_many_arguments)]
fn compare_exact(
    left: Option<&str>,
    right: Option<&str>,
    same: i32,
    different: i32,
    same_evidence: GroupingEvidence,
    different_evidence: GroupingEvidence,
    score: &mut i32,
    hard_split: &mut bool,
    positive: &mut bool,
    negative: &mut bool,
    evidence: &mut Vec<GroupingEvidence>,
) {
    let (Some(left), Some(right)) = (
        left.map(str::trim).filter(|v| !v.is_empty()),
        right.map(str::trim).filter(|v| !v.is_empty()),
    ) else {
        return;
    };
    if left.eq_ignore_ascii_case(right) {
        *score += same;
        *positive = true;
        evidence.push(same_evidence);
    } else {
        *score += different;
        *hard_split = true;
        *negative = true;
        evidence.push(different_evidence);
    }
}

fn supplier_key(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::invoice::{PageIdentity, PageMarker, PageNumber};

    fn probe(index: u32) -> InvoicePageProbe {
        InvoicePageProbe {
            document_type: None,
            document_references: Vec::new(),
            source: PageIdentity {
                source: "batch.pdf".into(),
                page: PageNumber::new(index).unwrap(),
            },
            content_digest: format!("digest-{index}"),
            supplier_name: None,
            supplier_vat: None,
            invoice_number: None,
            invoice_date: None,
            due_date: None,
            currency: None,
            untaxed_amount: None,
            tax_amount: None,
            total_amount: None,
            provider_item_count: 0,
            field_confidence: Default::default(),
            page_marker: None,
            has_total_label: false,
            new_invoice_heading: false,
        }
    }

    #[test]
    fn explicit_page_sequence_is_a_strong_merge() {
        let mut first = probe(1);
        let mut second = probe(2);
        first.page_marker = Some(PageMarker {
            current: 1,
            total: 2,
        });
        second.page_marker = Some(PageMarker {
            current: 2,
            total: 2,
        });
        let score = score_adjacent(&first, &second);
        assert!(score.score >= MERGE_THRESHOLD);
        assert!(!score.hard_split);
    }

    #[test]
    fn generic_document_references_merge_and_type_changes_split() {
        let mut first = probe(1);
        let mut second = probe(2);
        first.document_type = Some(crate::capture::document::DocumentKind::Contract);
        second.document_type = Some(crate::capture::document::DocumentKind::Contract);
        first.document_references = vec![crate::capture::document::DocumentReference {
            kind: "contract_number".into(),
            value: "C-123".into(),
        }];
        second.document_references = first.document_references.clone();
        assert!(score_adjacent(&first, &second).score >= MERGE_THRESHOLD);

        second.document_type = Some(crate::capture::document::DocumentKind::DeliveryOrder);
        assert!(score_adjacent(&first, &second).hard_split);
    }

    #[test]
    fn different_invoice_numbers_are_a_hard_split_even_with_page_markers() {
        let mut first = probe(1);
        let mut second = probe(2);
        first.invoice_number = Some("A".into());
        second.invoice_number = Some("B".into());
        first.page_marker = Some(PageMarker {
            current: 1,
            total: 2,
        });
        second.page_marker = Some(PageMarker {
            current: 2,
            total: 2,
        });
        assert!(score_adjacent(&first, &second).hard_split);
        assert_eq!(optimize_groups(&[first, second]).len(), 2);
    }

    #[test]
    fn missing_fields_are_neutral() {
        let first = probe(1);
        let second = probe(2);
        assert_eq!(score_adjacent(&first, &second).score, 0);
    }

    #[test]
    fn dynamic_programming_selects_non_overlapping_pairs() {
        let mut probes = (1..=4).map(probe).collect::<Vec<_>>();
        for (index, probe) in probes.iter_mut().enumerate() {
            probe.invoice_number = Some(if index < 2 { "A" } else { "B" }.into());
        }
        let decisions = optimize_groups(&probes);
        assert_eq!(
            decisions
                .iter()
                .map(|group| group.page_count)
                .collect::<Vec<_>>(),
            [2, 2]
        );
        assert_eq!(
            decisions
                .iter()
                .map(|group| group.start)
                .collect::<Vec<_>>(),
            [0, 2]
        );
    }

    #[test]
    fn threshold_merges_are_marked_for_review() {
        let mut first = probe(1);
        let mut second = probe(2);
        first.supplier_vat = Some("FR1".into());
        second.supplier_vat = Some("FR1".into());
        let groups = optimize_groups(&[first, second]);
        assert_eq!(groups.len(), 1);
        assert!(groups[0].requires_review);
    }
}
