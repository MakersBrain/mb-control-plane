//! Stable wire contracts shared by the control plane and extraction clients.
//!
//! Version 1 may gain optional fields only when their absence has an explicit
//! default. New required fields, renamed fields, semantic changes, or new
//! closed-enum variants require a new schema version. Consumers must reject
//! unsupported versions.
#![deny(missing_docs)]

use serde::{Deserialize, Serialize};

/// The only extraction job schema version supported by this release.
pub const INVOICE_JOB_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
/// The bounded operation requested from the extraction broker.
pub enum InvoiceJobTask {
    /// Extract structured invoice data.
    Invoice,
    /// Probe the source for page metadata.
    PageProbe,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
/// A broker job's lifecycle state.
pub enum InvoiceJobState {
    /// Waiting for execution capacity.
    Queued,
    /// Being submitted to a provider.
    Submitting,
    /// Running at a provider.
    Running,
    /// Completed with a result.
    Succeeded,
    /// Completed with a classified failure.
    Failed,
    /// Cancelled before completion.
    Cancelled,
    /// Completion could not be established.
    UnknownOutcome,
}

impl InvoiceJobState {
    /// Returns whether no further lifecycle transition is expected.
    #[must_use]
    pub fn terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::UnknownOutcome
        )
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
/// A versioned request to create an extraction job.
pub struct InvoiceJobCreateRequest {
    /// Wire schema version.
    pub schema_version: u32,
    /// Caller-selected idempotency key.
    pub job_key: String,
    /// Hexadecimal SHA-256 digest of the source bytes.
    pub source_sha256: String,
    /// Extraction operation to perform.
    pub task: InvoiceJobTask,
    /// Media type of the source bytes.
    pub mimetype: String,
    /// Base64-encoded source bytes.
    pub source_base64: String,
    /// Optional page selection.
    #[serde(default)]
    pub pages: Option<Vec<u32>>,
    /// Ordered provider identifiers allowed by caller policy.
    #[serde(default)]
    pub provider_policy: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
/// A stable, machine-readable extraction failure.
pub struct InvoiceJobError {
    /// Processing boundary at which the failure occurred.
    pub stage: InvoiceJobFailureStage,
    /// Stable failure class within the stage.
    pub class: String,
    /// Whether retrying may succeed.
    pub retryable: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
/// Processing boundary responsible for an extraction failure.
pub enum InvoiceJobFailureStage {
    /// Broker admission failed.
    Admission,
    /// Request validation failed.
    Validation,
    /// Provider execution failed.
    Provider,
    /// Result handling failed.
    Result,
    /// Broker lifecycle handling failed.
    Lifecycle,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
/// Versioned status response with a caller-selected successful result type.
pub struct InvoiceJobStatusEnvelope<R = serde_json::Value> {
    /// Wire schema version.
    pub schema_version: u32,
    /// Broker instance producing the response.
    pub broker_instance_id: String,
    /// Job idempotency key.
    pub job_key: String,
    /// Current lifecycle state.
    pub state: InvoiceJobState,
    /// Whether retrying may succeed.
    pub retryable: bool,
    /// Suggested minimum retry delay.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    /// Failure details for an unsuccessful terminal job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<InvoiceJobError>,
    /// Successful provider result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<R>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
/// A provider advertised by the extraction broker.
pub struct InvoiceProviderCapability {
    /// Stable provider identifier.
    pub id: String,
    /// Provider model identifier.
    pub model: String,
    /// Advertised provider or model version.
    #[serde(default)]
    pub version: String,
    /// Media types accepted by the provider.
    #[serde(default)]
    pub supported_media: Vec<String>,
    /// Largest accepted source payload in bytes.
    pub maximum_source_bytes: u64,
    /// Largest accepted source page count.
    pub maximum_pages: u32,
    /// Whether callers may select individual pages.
    pub page_selection: bool,
    /// Whether page-probe jobs are supported.
    pub page_probe: bool,
    /// Whether one job may process multiple pages.
    pub multi_page: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
/// Broker-wide extraction request limits.
pub struct InvoiceJobLimits {
    /// Largest accepted source payload in bytes.
    pub maximum_source_bytes: u64,
    /// Maximum explicitly selected pages.
    pub maximum_selected_pages: u32,
    /// Maximum provider-policy entries.
    pub maximum_provider_policy: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
/// Versioned provider and limit advertisement from the broker.
pub struct InvoiceCapabilities {
    /// Wire schema version.
    pub schema_version: u32,
    /// Broker instance producing the response.
    pub broker_instance_id: String,
    /// Available providers and their capabilities.
    pub providers: Vec<InvoiceProviderCapability>,
    /// Broker-wide request limits.
    pub limits: InvoiceJobLimits,
}

/// Returns whether this release supports `schema_version`.
#[must_use]
pub const fn is_supported_schema_version(schema_version: u32) -> bool {
    schema_version == INVOICE_JOB_SCHEMA_VERSION
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const SUCCESS: &str = r#"{"schema_version":1,"broker_instance_id":"broker-a","job_key":"job-a","state":"succeeded","retryable":false,"result":{"invoice_id":"inv-a"}}"#;
    const FAILURES: [&str; 5] = [
        r#"{"schema_version":1,"broker_instance_id":"broker-a","job_key":"job-a","state":"failed","retryable":true,"retry_after_seconds":5,"error":{"stage":"admission","class":"queue_full","retryable":true}}"#,
        r#"{"schema_version":1,"broker_instance_id":"broker-a","job_key":"job-a","state":"failed","retryable":false,"error":{"stage":"validation","class":"invalid_request","retryable":false}}"#,
        r#"{"schema_version":1,"broker_instance_id":"broker-a","job_key":"job-a","state":"failed","retryable":true,"error":{"stage":"provider","class":"upstream_unavailable","retryable":true}}"#,
        r#"{"schema_version":1,"broker_instance_id":"broker-a","job_key":"job-a","state":"failed","retryable":false,"error":{"stage":"result","class":"result_too_large","retryable":false}}"#,
        r#"{"schema_version":1,"broker_instance_id":"broker-a","job_key":"job-a","state":"failed","retryable":false,"error":{"stage":"lifecycle","class":"broker_shutdown","retryable":false}}"#,
    ];

    #[test]
    fn success_fixture_round_trips_without_value_changes() {
        let envelope: InvoiceJobStatusEnvelope = serde_json::from_str(SUCCESS).unwrap();
        let actual = serde_json::to_value(envelope).unwrap();
        let expected: Value = serde_json::from_str(SUCCESS).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn every_failure_stage_has_the_stable_v1_shape() {
        for fixture in FAILURES {
            let envelope: InvoiceJobStatusEnvelope = serde_json::from_str(fixture).unwrap();
            assert_eq!(
                serde_json::to_value(envelope).unwrap(),
                serde_json::from_str::<Value>(fixture).unwrap()
            );
        }
    }

    #[test]
    fn create_request_defaults_optional_v1_fields() {
        let request: InvoiceJobCreateRequest = serde_json::from_value(json!({
            "schema_version": 1,
            "job_key": "job-a",
            "source_sha256": "abc",
            "task": "invoice",
            "mimetype": "application/pdf",
            "source_base64": "AA=="
        }))
        .unwrap();
        assert_eq!((request.pages, request.provider_policy), (None, Vec::new()));
    }

    #[test]
    fn request_unknown_fields_and_closed_enum_variants_are_rejected() {
        let unknown_request = json!({
            "schema_version": 1,
            "job_key": "job-a",
            "source_sha256": "abc",
            "task": "invoice",
            "mimetype": "application/pdf",
            "source_base64": "AA==",
            "future": true
        });
        assert!(serde_json::from_value::<InvoiceJobCreateRequest>(unknown_request).is_err());

        let unknown_field = SUCCESS.replace("\"result\":", "\"future\":true,\"result\":");
        assert!(serde_json::from_str::<InvoiceJobStatusEnvelope>(&unknown_field).is_ok());
        let unknown_state = SUCCESS.replace("succeeded", "future_state");
        assert!(serde_json::from_str::<InvoiceJobStatusEnvelope>(&unknown_state).is_err());
    }

    #[test]
    fn response_objects_ignore_additive_v1_fields() {
        let status = FAILURES[0].replace(
            "\"retryable\":true}}",
            "\"retryable\":true,\"provider_code\":\"busy\"},\"trace_id\":\"t-1\"}",
        );
        assert!(serde_json::from_str::<InvoiceJobStatusEnvelope>(&status).is_ok());

        let capabilities = json!({
            "schema_version": 1,
            "broker_instance_id": "broker-a",
            "providers": [{
                "id": "provider-a",
                "model": "model-a",
                "maximum_source_bytes": 1024,
                "maximum_pages": 2,
                "page_selection": true,
                "page_probe": false,
                "multi_page": true,
                "future_provider_field": true
            }],
            "limits": {
                "maximum_source_bytes": 1024,
                "maximum_selected_pages": 2,
                "maximum_provider_policy": 1,
                "future_limit_field": true
            },
            "future_capability_field": true
        });
        assert!(serde_json::from_value::<InvoiceCapabilities>(capabilities).is_ok());
    }

    #[test]
    fn unsupported_versions_fail_the_explicit_version_gate() {
        assert!(!is_supported_schema_version(2));
    }
}
