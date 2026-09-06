//! Webshop email-domain reconciliation application workflow.

use std::future::Future;
use std::sync::OnceLock;
use std::time::Duration;

use control_domain::IntegrationError;
use control_persistence::email_domains::{self, EmailDomainObservationUpdate};
use control_persistence::{LeasedOperation, PersistenceError, Store, TenantStore, W3cTraceContext};
use futures_util::StreamExt as _;
use reqwest::{StatusCode, Url};
use serde_json::Value;
use serde_json::json;
use uuid::Uuid;

use crate::config::EmailDomainProviderInputs;

const SCALEWAY_DOMAIN_ROOT: &str =
    "https://api.scaleway.com/transactional-email/v1alpha1/regions/fr-par/domains";
const SCALEWAY_WEBHOOK_ROOT: &str =
    "https://api.scaleway.com/transactional-email/v1alpha1/regions/fr-par/webhooks";
const MAXIMUM_PROVIDER_RESPONSE: usize = 256 * 1024;
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(20);
const PROVIDER_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

static SCALEWAY_HTTP: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();

/// Provider-neutral email-domain observation.
pub struct EmailDomainObservation {
    /// Provider domain identifier.
    pub id: Uuid,
    /// Observed domain name.
    pub name: String,
    /// Provider state.
    pub status: String,
    /// Required DNS records.
    pub records: Value,
    /// DNS verification results.
    pub verification: Value,
}

/// Narrow outbound provider capability for email-domain lifecycle operations.
pub trait EmailDomainProvider: Sync {
    /// Creates a provider domain.
    fn create(
        &self,
        name: &str,
        trace: &W3cTraceContext,
    ) -> impl Future<Output = Result<EmailDomainObservation, IntegrationError>> + Send;
    /// Requests a fresh provider verification.
    fn check(
        &self,
        id: Uuid,
        trace: &W3cTraceContext,
    ) -> impl Future<Output = Result<(), IntegrationError>> + Send;
    /// Loads the latest provider observation.
    fn observe(
        &self,
        id: Uuid,
        trace: &W3cTraceContext,
    ) -> impl Future<Output = Result<EmailDomainObservation, IntegrationError>> + Send;
    /// Revokes a provider domain.
    fn revoke(
        &self,
        id: Uuid,
        trace: &W3cTraceContext,
    ) -> impl Future<Output = Result<(), IntegrationError>> + Send;
    /// Deletes an existing provider webhook.
    fn delete_webhook(
        &self,
        id: Uuid,
        trace: &W3cTraceContext,
    ) -> impl Future<Output = Result<(), IntegrationError>> + Send;
    /// Ensures the provider event webhook exists.
    fn ensure_webhook(
        &self,
        domain: Uuid,
        name: &str,
        trace: &W3cTraceContext,
    ) -> impl Future<Output = Result<Uuid, IntegrationError>> + Send;
}

fn record_status<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_object)
        .and_then(|value| value.get("status"))
        .and_then(Value::as_str)
}

fn dns_ready(observation: &EmailDomainObservation) -> bool {
    ["spf_record", "dkim_record", "dmarc_record"]
        .iter()
        .all(|key| record_status(&observation.verification, key) == Some("valid"))
}

/// Authenticated Scaleway Transactional Email domain capability.
///
/// This type intentionally has no `Debug` implementation because it owns a
/// sensitive provider credential.
#[derive(Clone)]
pub struct ScalewayEmailDomains {
    http: reqwest::Client,
    token: reqwest::header::HeaderValue,
    project_id: Uuid,
    topic_arn: String,
    domain_root: Url,
    webhook_root: Url,
    timeout: Duration,
}

impl ScalewayEmailDomains {
    /// Consumes validated startup inputs into the provider capability.
    ///
    /// # Errors
    ///
    /// Returns [`IntegrationError::ContractDrift`] when a credential or
    /// static provider endpoint cannot form a request, and
    /// [`IntegrationError::Unavailable`] when the process transport cannot be
    /// constructed.
    pub fn from_inputs(inputs: EmailDomainProviderInputs) -> Result<Self, IntegrationError> {
        let token = inputs.token.expose_for_construction();
        if !(16..=512).contains(&token.len()) || token.chars().any(char::is_whitespace) {
            return Err(IntegrationError::ContractDrift);
        }
        let mut token = reqwest::header::HeaderValue::from_str(&token)
            .map_err(|_| IntegrationError::ContractDrift)?;
        token.set_sensitive(true);
        let http = SCALEWAY_HTTP
            .get_or_init(|| {
                reqwest::Client::builder()
                    .connect_timeout(PROVIDER_CONNECT_TIMEOUT)
                    .redirect(reqwest::redirect::Policy::none())
                    .user_agent("mb-email-domain-worker")
                    .build()
                    .map_err(|error| error.to_string())
            })
            .as_ref()
            .cloned()
            .map_err(|_| IntegrationError::Unavailable)?;
        Ok(Self {
            http,
            token,
            project_id: inputs.project_id,
            topic_arn: inputs.topic_arn,
            domain_root: Url::parse(SCALEWAY_DOMAIN_ROOT)
                .map_err(|_| IntegrationError::ContractDrift)?,
            webhook_root: Url::parse(SCALEWAY_WEBHOOK_ROOT)
                .map_err(|_| IntegrationError::ContractDrift)?,
            timeout: PROVIDER_TIMEOUT,
        })
    }

    fn request(
        &self,
        method: reqwest::Method,
        url: Url,
        trace: &W3cTraceContext,
    ) -> reqwest::RequestBuilder {
        let mut request = self
            .http
            .request(method, url)
            .header("X-Auth-Token", self.token.clone())
            .timeout(self.timeout);
        let mut trace_parent_injected = false;
        if let Some(trace_parent) = trace.trace_parent.as_deref() {
            match sensitive_header(trace_parent) {
                Some(value) => {
                    request = request.header("traceparent", value);
                    trace_parent_injected = true;
                }
                None => tracing::warn!(
                    error_class = "outbound_trace_parent_invalid",
                    "outbound trace context was not injected"
                ),
            }
        }
        if trace_parent_injected && let Some(trace_state) = trace.trace_state.as_deref() {
            match sensitive_header(trace_state) {
                Some(value) => request = request.header("tracestate", value),
                None => tracing::warn!(
                    error_class = "outbound_trace_state_invalid",
                    "outbound trace context was not injected"
                ),
            }
        }
        request
    }

    fn domain_endpoint(&self, id: Uuid, suffix: Option<&str>) -> Url {
        let mut endpoint = self.domain_root.clone();
        if let Ok(mut segments) = endpoint.path_segments_mut() {
            segments.push(&id.to_string());
            if let Some(suffix) = suffix {
                segments.push(suffix);
            }
        }
        endpoint
    }

    fn webhook_endpoint(&self, id: Uuid) -> Url {
        let mut endpoint = self.webhook_root.clone();
        if let Ok(mut segments) = endpoint.path_segments_mut() {
            segments.push(&id.to_string());
        }
        endpoint
    }
}

impl EmailDomainProvider for ScalewayEmailDomains {
    async fn create(
        &self,
        name: &str,
        trace: &W3cTraceContext,
    ) -> Result<EmailDomainObservation, IntegrationError> {
        let response = self
            .request(reqwest::Method::POST, self.domain_root.clone(), trace)
            .json(&json!({
                "project_id": self.project_id,
                "domain_name": name,
                "autoconfig": false,
            }))
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        parse_domain(response, None).await
    }

    async fn check(&self, id: Uuid, trace: &W3cTraceContext) -> Result<(), IntegrationError> {
        let response = self
            .request(
                reqwest::Method::POST,
                self.domain_endpoint(id, Some("check")),
                trace,
            )
            .json(&json!({}))
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        classify_empty_response(response.status(), false)
    }

    async fn observe(
        &self,
        id: Uuid,
        trace: &W3cTraceContext,
    ) -> Result<EmailDomainObservation, IntegrationError> {
        let response = self
            .request(reqwest::Method::GET, self.domain_endpoint(id, None), trace)
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        let mut domain = parse_domain(response, None).await?;
        let verification = self
            .request(
                reqwest::Method::GET,
                self.domain_endpoint(id, Some("verification")),
                trace,
            )
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        let status = verification.status();
        let body = bounded_body(verification, MAXIMUM_PROVIDER_RESPONSE).await?;
        if status != StatusCode::OK {
            return Err(classify_status(status));
        }
        domain.verification =
            serde_json::from_slice(&body).map_err(|_| IntegrationError::ContractDrift)?;
        Ok(domain)
    }

    async fn revoke(&self, id: Uuid, trace: &W3cTraceContext) -> Result<(), IntegrationError> {
        let response = self
            .request(
                reqwest::Method::POST,
                self.domain_endpoint(id, Some("revoke")),
                trace,
            )
            .json(&json!({}))
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        classify_empty_response(response.status(), true)
    }

    async fn delete_webhook(
        &self,
        id: Uuid,
        trace: &W3cTraceContext,
    ) -> Result<(), IntegrationError> {
        let response = self
            .request(reqwest::Method::DELETE, self.webhook_endpoint(id), trace)
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        classify_empty_response(response.status(), true)
    }

    async fn ensure_webhook(
        &self,
        domain_id: Uuid,
        name: &str,
        trace: &W3cTraceContext,
    ) -> Result<Uuid, IntegrationError> {
        if self.topic_arn.len() > 512
            || !self.topic_arn.starts_with("arn:scw:sns:fr-par:")
            || name.len() > 100
        {
            return Err(IntegrationError::ContractDrift);
        }
        let mut list = self.webhook_root.clone();
        let domain = domain_id.to_string();
        list.query_pairs_mut()
            .append_pair("project_id", &self.project_id.to_string())
            .append_pair("domain_id", &domain);
        let response = self
            .request(reqwest::Method::GET, list, trace)
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        let status = response.status();
        let body = bounded_body(response, MAXIMUM_PROVIDER_RESPONSE).await?;
        if status != StatusCode::OK {
            return Err(classify_status(status));
        }
        let value: Value =
            serde_json::from_slice(&body).map_err(|_| IntegrationError::ContractDrift)?;
        let mut matches = value
            .get("webhooks")
            .and_then(Value::as_array)
            .ok_or(IntegrationError::ContractDrift)?
            .iter()
            .filter(|item| {
                item.get("domain_id").and_then(Value::as_str) == Some(domain.as_str())
                    && item.get("name").and_then(Value::as_str) == Some(name)
                    && item.get("sns_arn").and_then(Value::as_str) == Some(self.topic_arn.as_str())
            });
        let existing = matches.next();
        if matches.next().is_some() {
            return Err(IntegrationError::ContractDrift);
        }
        if let Some(item) = existing {
            return parse_uuid_field(item, "id");
        }
        let response = self
            .request(reqwest::Method::POST, self.webhook_root.clone(), trace)
            .json(&json!({
                "domain_id": domain_id,
                "project_id": self.project_id,
                "name": name,
                "event_types": [
                    "email_queued", "email_dropped", "email_deferred", "email_delivered",
                    "email_spam", "email_mailbox_not_found", "email_blocklisted"
                ],
                "sns_arn": self.topic_arn,
            }))
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        let status = response.status();
        let body = bounded_body(response, MAXIMUM_PROVIDER_RESPONSE).await?;
        if !status.is_success() {
            return Err(classify_status(status));
        }
        let value: Value =
            serde_json::from_slice(&body).map_err(|_| IntegrationError::ContractDrift)?;
        parse_uuid_field(&value, "id")
    }
}

fn sensitive_header(value: &str) -> Option<reqwest::header::HeaderValue> {
    let mut header = reqwest::header::HeaderValue::from_str(value).ok()?;
    header.set_sensitive(true);
    Some(header)
}

fn classify_empty_response(
    status: StatusCode,
    absent_is_success: bool,
) -> Result<(), IntegrationError> {
    if status.is_success() || absent_is_success && status == StatusCode::NOT_FOUND {
        Ok(())
    } else {
        Err(classify_status(status))
    }
}

fn classify_status(status: StatusCode) -> IntegrationError {
    match status.as_u16() {
        400 | 409 | 422 => IntegrationError::Rejected,
        401 | 403 => IntegrationError::Unauthorized,
        404 => IntegrationError::NotFound,
        413 => IntegrationError::TooLarge,
        429 => IntegrationError::RateLimited {
            retry_after_seconds: None,
        },
        500..=599 => IntegrationError::Unavailable,
        _ => IntegrationError::ContractDrift,
    }
}

async fn bounded_body(
    response: reqwest::Response,
    maximum: usize,
) -> Result<Vec<u8>, IntegrationError> {
    let announced = response.content_length();
    if announced.is_some_and(|size| size > maximum as u64) {
        return Err(IntegrationError::TooLarge);
    }
    let capacity = announced
        .and_then(|size| usize::try_from(size).ok())
        .unwrap_or(0)
        .min(maximum);
    let mut body = Vec::with_capacity(capacity);
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| IntegrationError::Unavailable)?;
        let next = body
            .len()
            .checked_add(chunk.len())
            .ok_or(IntegrationError::TooLarge)?;
        if next > maximum {
            return Err(IntegrationError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn parse_domain(
    response: reqwest::Response,
    verification: Option<Value>,
) -> Result<EmailDomainObservation, IntegrationError> {
    let status = response.status();
    let body = bounded_body(response, MAXIMUM_PROVIDER_RESPONSE).await?;
    if !status.is_success() {
        return Err(classify_status(status));
    }
    parse_domain_value(
        &serde_json::from_slice(&body).map_err(|_| IntegrationError::ContractDrift)?,
        verification.unwrap_or_else(|| json!({})),
    )
}

fn parse_domain_value(
    value: &Value,
    verification: Value,
) -> Result<EmailDomainObservation, IntegrationError> {
    let id = parse_uuid_field(value, "id")?;
    let name = value
        .get("name")
        .or_else(|| value.get("domain_name"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 253)
        .ok_or(IntegrationError::ContractDrift)?
        .to_owned();
    let status = value
        .get("status")
        .and_then(Value::as_str)
        .filter(|value| {
            matches!(
                *value,
                "unknown"
                    | "checked"
                    | "unchecked"
                    | "invalid"
                    | "locked"
                    | "revoked"
                    | "pending"
                    | "autoconfiguring"
            )
        })
        .ok_or(IntegrationError::ContractDrift)?
        .to_owned();
    let records = value.get("records").cloned().unwrap_or_else(|| json!({}));
    if !records.is_object() {
        return Err(IntegrationError::ContractDrift);
    }
    Ok(EmailDomainObservation {
        id,
        name,
        status,
        records,
        verification,
    })
}

fn parse_uuid_field(value: &Value, field: &str) -> Result<Uuid, IntegrationError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or(IntegrationError::ContractDrift)
}

/// Reconciles one operation-owned email domain.
pub async fn run(
    store: &Store,
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
    provider: &impl EmailDomainProvider,
    trace: W3cTraceContext,
) -> Result<(), IntegrationError> {
    let workshop_id = operation
        .workshop_id
        .ok_or(IntegrationError::ContractDrift)?;
    let domain_id = crate::payload_uuid(&operation.payload, "email_domain_id")?;
    let work = email_domains::load(tenant_store, workshop_id, domain_id, operation.id)
        .await
        .map_err(map_persistence_error)?
        .ok_or(IntegrationError::NotFound)?;
    if work.desired_state == "disconnected" {
        if let Some(webhook) = work.webhook_ref {
            provider.delete_webhook(webhook, &trace).await?;
        }
        if let Some(reference) = work.provider_ref {
            provider.revoke(reference, &trace).await?;
        }
        email_domains::record_disconnected(tenant_store, workshop_id, domain_id, operation.id)
            .await
            .map_err(map_persistence_error)?;
        return Ok(());
    }
    let observation = match work.provider_ref {
        Some(reference) => {
            provider.check(reference, &trace).await?;
            provider.observe(reference, &trace).await?
        }
        None => provider.create(&work.domain_name, &trace).await?,
    };
    if observation.name != work.domain_name {
        return Err(IntegrationError::ContractDrift);
    }
    let ready = observation.status == "checked" && dns_ready(&observation);
    let next = if ready {
        "testing"
    } else if matches!(
        observation.status.as_str(),
        "invalid" | "locked" | "revoked"
    ) {
        "action_required"
    } else {
        "dns_pending"
    };
    email_domains::record_observation(
        tenant_store,
        workshop_id,
        EmailDomainObservationUpdate {
            domain_id,
            operation_id: operation.id,
            provider_ref: observation.id,
            provider_status: &observation.status,
            dns_records: &observation.records,
            verification: &observation.verification,
            next_state: next,
        },
    )
    .await
    .map_err(map_persistence_error)?;
    if !ready {
        return Ok(());
    }
    let webhook = provider
        .ensure_webhook(observation.id, &format!("mb-{domain_id}"), &trace)
        .await?;
    email_domains::record_webhook(tenant_store, workshop_id, domain_id, operation.id, webhook)
        .await
        .map_err(map_persistence_error)?;
    if work.test_delivered_at.is_some() {
        email_domains::activate_if_test_delivered(
            tenant_store,
            workshop_id,
            domain_id,
            operation.id,
        )
        .await
        .map_err(map_persistence_error)?;
    } else if work.test_outbox_id.is_none() {
        email_domains::create_test_delivery(
            store,
            tenant_store,
            workshop_id,
            domain_id,
            operation.id,
            work.created_by,
            trace,
        )
        .await
        .map_err(map_persistence_error)?;
    }
    Ok(())
}

/// Records the terminal state for a failed reconciliation.
pub async fn failed(
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    let domain_id = crate::payload_uuid(&operation.payload, "email_domain_id")?;
    if !email_domains::record_failure(tenant_store, operation, domain_id)
        .await
        .map_err(map_persistence_error)?
    {
        return Err(IntegrationError::ContractDrift);
    }
    Ok(())
}

fn map_persistence_error(error: PersistenceError) -> IntegrationError {
    match error {
        PersistenceError::AmbiguousCommit => IntegrationError::UnknownOutcome,
        PersistenceError::Unavailable
        | PersistenceError::Constraint
        | PersistenceError::Authorization
        | PersistenceError::Serialization
        | PersistenceError::NotFound => IntegrationError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use control_runtime_secrets::SecretString;
    use serde_json::json;

    fn provider() -> ScalewayEmailDomains {
        ScalewayEmailDomains::from_inputs(EmailDomainProviderInputs {
            token: SecretString::new("a-valid-transactional-email-token".into()),
            project_id: Uuid::nil(),
            topic_arn: "arn:scw:sns:fr-par:project:topic".into(),
        })
        .expect("provider configuration")
    }

    #[test]
    fn required_dns_records_gate_activation() {
        let observation = EmailDomainObservation {
            id: Uuid::nil(),
            name: "a.fr".into(),
            status: "checked".into(),
            records: json!({}),
            verification: json!({"spf_record":{"status":"valid"},"dkim_record":{"status":"valid"},"dmarc_record":{"status":"valid"}}),
        };
        assert!(dns_ready(&observation));
    }

    #[test]
    fn ambiguous_commit_requires_reconciliation() {
        assert_eq!(
            map_persistence_error(PersistenceError::AmbiguousCommit),
            IntegrationError::UnknownOutcome
        );
    }

    #[test]
    fn provider_contract_parses_only_supported_states() {
        let value = json!({
            "id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "name":"atelier.fr",
            "status":"pending",
            "records":{"spf":{"name":"atelier.fr","value":"v=spf1"}}
        });
        let parsed = parse_domain_value(&value, json!({})).expect("valid observation");
        assert_eq!(parsed.name, "atelier.fr");
        assert_eq!(parsed.status, "pending");

        let mut unsupported = value;
        unsupported["status"] = json!("provider-added-state");
        assert!(parse_domain_value(&unsupported, json!({})).is_err());
    }

    #[test]
    fn provider_member_routes_retain_collection_segments() {
        let provider = provider();
        let id = Uuid::parse_str("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").expect("fixture UUID");
        assert_eq!(
            provider.domain_endpoint(id, None).as_str(),
            "https://api.scaleway.com/transactional-email/v1alpha1/regions/fr-par/domains/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        );
        assert_eq!(
            provider.domain_endpoint(id, Some("verification")).as_str(),
            "https://api.scaleway.com/transactional-email/v1alpha1/regions/fr-par/domains/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/verification"
        );
        assert_eq!(
            provider.webhook_endpoint(id).as_str(),
            "https://api.scaleway.com/transactional-email/v1alpha1/regions/fr-par/webhooks/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        );
    }

    #[test]
    fn provider_request_keeps_credentials_timeout_and_trace_request_local() {
        let provider = provider();
        let request = provider
            .request(
                reqwest::Method::GET,
                provider.domain_root.clone(),
                &W3cTraceContext {
                    trace_parent: Some(
                        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into(),
                    ),
                    trace_state: Some("vendor=value".into()),
                },
            )
            .build()
            .expect("provider request");

        assert_eq!(
            request.headers()["x-auth-token"],
            "a-valid-transactional-email-token"
        );
        assert!(request.headers()["x-auth-token"].is_sensitive());
        assert!(request.headers()["traceparent"].is_sensitive());
        assert!(request.headers()["tracestate"].is_sensitive());
        assert_eq!(request.timeout(), Some(&PROVIDER_TIMEOUT));
    }
}
