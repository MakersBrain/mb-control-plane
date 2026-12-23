//! Independent production reader/writer checks against the frozen extraction-v1 corpus.

use std::fs;
use std::path::{Path, PathBuf};

use control_domain::contracts::{
    INVOICE_JOB_SCHEMA_VERSION, InvoiceJobCreateRequest, InvoiceJobError, InvoiceJobFailureStage,
    InvoiceJobState, InvoiceJobStatusEnvelope, InvoiceJobTask, is_supported_schema_version,
};
use serde::Serialize;
use serde_json::Value;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/extraction/v1")
        .join(name)
}

fn frozen_bytes(name: &str) -> Vec<u8> {
    fs::read(fixture(name)).unwrap()
}

fn frozen_value(name: &str) -> Value {
    serde_json::from_slice(&frozen_bytes(name)).unwrap()
}

fn reviewed_writer_bytes(value: &impl Serialize) -> Vec<u8> {
    // The checked-in documents use serde_json's stable pretty layout plus the
    // repository's final newline. The value is independently constructed below.
    let mut bytes = serde_json::to_vec_pretty(value).unwrap();
    bytes.push(b'\n');
    bytes
}

fn status(
    stage: Option<InvoiceJobFailureStage>,
    class: Option<&str>,
    retryable: bool,
    retry_after_seconds: Option<u64>,
    result: Option<Value>,
) -> InvoiceJobStatusEnvelope {
    InvoiceJobStatusEnvelope {
        schema_version: INVOICE_JOB_SCHEMA_VERSION,
        broker_instance_id: "broker-a".into(),
        job_key: "invoice-2026-0001".into(),
        state: if result.is_some() {
            InvoiceJobState::Succeeded
        } else {
            InvoiceJobState::Failed
        },
        retryable,
        retry_after_seconds,
        error: stage.map(|stage| InvoiceJobError {
            stage,
            class: class.unwrap().into(),
            retryable,
        }),
        result,
    }
}

#[derive(Serialize)]
struct ReviewedInvoiceResult {
    invoice_id: &'static str,
    currency: &'static str,
    total: &'static str,
}

#[test]
fn production_request_reader_accepts_the_reviewed_frozen_v1_document() {
    let request: InvoiceJobCreateRequest =
        serde_json::from_slice(&frozen_bytes("create-request.json")).unwrap();

    assert_eq!(request.schema_version, 1);
    assert_eq!(request.job_key, "invoice-2026-0001");
    assert_eq!(
        request.source_sha256,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
    assert_eq!(request.task, InvoiceJobTask::Invoice);
    assert_eq!(request.mimetype, "application/pdf");
    assert_eq!(request.source_base64, "JVBERi0xLjQKJUVPRgo=");
    assert_eq!(request.pages, Some(vec![1, 3]));
    assert_eq!(request.provider_policy, vec!["azure-document-intelligence"]);
}

#[test]
fn production_request_writer_matches_the_reviewed_frozen_v1_bytes() {
    let request = InvoiceJobCreateRequest {
        schema_version: 1,
        job_key: "invoice-2026-0001".into(),
        source_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        task: InvoiceJobTask::Invoice,
        mimetype: "application/pdf".into(),
        source_base64: "JVBERi0xLjQKJUVPRgo=".into(),
        pages: Some(vec![1, 3]),
        provider_policy: vec!["azure-document-intelligence".into()],
    };

    assert_eq!(
        reviewed_writer_bytes(&request),
        frozen_bytes("create-request.json")
    );
}

#[test]
fn production_status_reader_accepts_every_reviewed_frozen_v1_document() {
    let expected = [
        ("succeeded.json", InvoiceJobState::Succeeded, None),
        (
            "failed-admission.json",
            InvoiceJobState::Failed,
            Some(InvoiceJobFailureStage::Admission),
        ),
        (
            "failed-validation.json",
            InvoiceJobState::Failed,
            Some(InvoiceJobFailureStage::Validation),
        ),
        (
            "failed-provider.json",
            InvoiceJobState::Failed,
            Some(InvoiceJobFailureStage::Provider),
        ),
        (
            "failed-result.json",
            InvoiceJobState::Failed,
            Some(InvoiceJobFailureStage::Result),
        ),
        (
            "failed-lifecycle.json",
            InvoiceJobState::Failed,
            Some(InvoiceJobFailureStage::Lifecycle),
        ),
    ];

    for (name, expected_state, expected_stage) in expected {
        let status: InvoiceJobStatusEnvelope = serde_json::from_slice(&frozen_bytes(name)).unwrap();
        assert_eq!(status.schema_version, 1, "fixture differs: {name}");
        assert_eq!(status.state, expected_state, "fixture differs: {name}");
        assert_eq!(
            status.error.as_ref().map(|error| error.stage),
            expected_stage,
            "fixture differs: {name}"
        );
    }
}

#[test]
fn production_status_writer_matches_every_reviewed_frozen_v1_byte_document() {
    let succeeded = InvoiceJobStatusEnvelope {
        schema_version: 1,
        broker_instance_id: "broker-a".into(),
        job_key: "invoice-2026-0001".into(),
        state: InvoiceJobState::Succeeded,
        retryable: false,
        retry_after_seconds: None,
        error: None,
        result: Some(ReviewedInvoiceResult {
            invoice_id: "inv-2026-0001",
            currency: "EUR",
            total: "123.45",
        }),
    };
    assert_eq!(
        reviewed_writer_bytes(&succeeded),
        frozen_bytes("succeeded.json")
    );

    let cases = [
        (
            "failed-admission.json",
            status(
                Some(InvoiceJobFailureStage::Admission),
                Some("queue_full"),
                true,
                Some(5),
                None,
            ),
        ),
        (
            "failed-validation.json",
            status(
                Some(InvoiceJobFailureStage::Validation),
                Some("invalid_request"),
                false,
                None,
                None,
            ),
        ),
        (
            "failed-provider.json",
            status(
                Some(InvoiceJobFailureStage::Provider),
                Some("upstream_unavailable"),
                true,
                None,
                None,
            ),
        ),
        (
            "failed-result.json",
            status(
                Some(InvoiceJobFailureStage::Result),
                Some("result_too_large"),
                false,
                None,
                None,
            ),
        ),
        (
            "failed-lifecycle.json",
            status(
                Some(InvoiceJobFailureStage::Lifecycle),
                Some("broker_shutdown"),
                false,
                None,
                None,
            ),
        ),
    ];

    for (name, status) in cases {
        assert_eq!(
            reviewed_writer_bytes(&status),
            frozen_bytes(name),
            "fixture differs: {name}"
        );
    }
}

#[test]
fn new_reader_accepts_old_request_writer_defaults_and_version_gate_rejects_v2() {
    let mut old_request = frozen_value("create-request.json");
    old_request.as_object_mut().unwrap().remove("pages");
    old_request
        .as_object_mut()
        .unwrap()
        .remove("provider_policy");
    let request: InvoiceJobCreateRequest = serde_json::from_value(old_request).unwrap();
    assert!(request.pages.is_none());
    assert!(request.provider_policy.is_empty());

    let future = frozen_value("unsupported-version.json");
    let version = future["schema_version"].as_u64().unwrap() as u32;
    assert!(!is_supported_schema_version(version));
}

#[test]
fn old_reader_accepts_newer_v1_writer_optional_response_field() {
    let newer = frozen_value("succeeded-newer-optional.json");
    assert_eq!(newer["provider_receipt"], "azure:operation-42");
    let status: InvoiceJobStatusEnvelope = serde_json::from_value(newer.clone()).unwrap();
    let old_view = serde_json::to_value(status).unwrap();
    assert!(old_view.get("provider_receipt").is_none());
    let mut expected_old_view = newer;
    expected_old_view
        .as_object_mut()
        .unwrap()
        .remove("provider_receipt");
    assert_eq!(old_view, expected_old_view);
}

#[test]
fn new_reader_accepts_old_writer_that_omits_optional_response_fields() {
    let old = frozen_value("succeeded.json");
    assert!(old.get("retry_after_seconds").is_none());
    assert!(old.get("error").is_none());
    let status: InvoiceJobStatusEnvelope = serde_json::from_value(old).unwrap();
    assert!(status.retry_after_seconds.is_none());
    assert!(status.error.is_none());
}

#[test]
fn request_rejects_unknown_fields_while_response_accepts_additive_fields() {
    let mut request = frozen_value("create-request.json");
    request["future_request_field"] = Value::Bool(true);
    assert!(serde_json::from_value::<InvoiceJobCreateRequest>(request).is_err());

    let mut response = frozen_value("failed-provider.json");
    response["future_response_field"] = Value::Bool(true);
    response["error"]["future_error_field"] = Value::Bool(true);
    assert!(serde_json::from_value::<InvoiceJobStatusEnvelope>(response).is_ok());
}
