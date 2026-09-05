//! Production reader/writer checks against the independent extraction-v1 corpus.

use std::fs;
use std::path::{Path, PathBuf};

use control_contracts::{
    InvoiceJobCreateRequest, InvoiceJobStatusEnvelope, is_supported_schema_version,
};
use serde_json::Value;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/extraction/v1")
        .join(name)
}

fn frozen_value(name: &str) -> Value {
    serde_json::from_slice(&fs::read(fixture(name)).unwrap()).unwrap()
}

#[test]
fn production_request_reader_and_writer_match_the_frozen_v1_value() {
    let frozen = frozen_value("create-request.json");
    let request: InvoiceJobCreateRequest = serde_json::from_value(frozen.clone()).unwrap();
    let written = serde_json::to_value(request).unwrap();
    assert_eq!(written, frozen);
}

#[test]
fn production_status_reader_and_writer_match_every_frozen_v1_value() {
    for name in [
        "succeeded.json",
        "failed-admission.json",
        "failed-validation.json",
        "failed-provider.json",
        "failed-result.json",
        "failed-lifecycle.json",
    ] {
        let frozen = frozen_value(name);
        let status: InvoiceJobStatusEnvelope = serde_json::from_value(frozen.clone()).unwrap();
        let written = serde_json::to_value(status).unwrap();
        assert_eq!(written, frozen, "fixture differs: {name}");
    }
}

#[test]
fn old_writer_defaults_remain_accepted_and_unsupported_version_fails_the_gate() {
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
