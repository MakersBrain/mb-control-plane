//! Webshop custom-domain reconciliation application workflow.

use std::sync::OnceLock;
use std::time::Duration;

use async_trait::async_trait;
use control_domain::IntegrationError;
use control_persistence::domains::{
    self, DomainAction, DomainObservation, DomainPersistenceError, DomainSnapshot,
    ProviderDeletionAction, ProviderDeletionState,
};
use control_persistence::route_projection::CommittedRouteProjection;
use control_persistence::service_instances::ServiceEndpoint;
use control_persistence::{LeasedOperation, PersistenceError, TenantStore, W3cTraceContext};
use futures_util::StreamExt as _;
use reqwest::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tracing::field;
use uuid::Uuid;

const CLOUDFLARE_MAXIMUM_RESPONSE: usize = 256 * 1024;
const CLOUDFLARE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const ODOO_PROJECTION_TIMEOUT: Duration = Duration::from_secs(20);

static CLOUDFLARE_HTTP: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();

/// One provider DNS validation record.
pub struct ValidationRecord {
    /// DNS record type.
    pub record_type: String,
    /// DNS owner name.
    pub name: String,
    /// DNS record value.
    pub value: String,
}

/// Provider-neutral custom-hostname observation.
pub struct CustomHostnameObservation {
    /// Stable provider identifier.
    pub provider_ref: String,
    /// Observed hostname.
    pub hostname: String,
    /// Provider hostname status.
    pub hostname_status: String,
    /// Provider certificate status.
    pub certificate_status: String,
    /// DNS validation records.
    pub validation_records: Vec<ValidationRecord>,
    /// Bounded provider error class.
    pub error_class: Option<String>,
}

/// Provider-neutral deletion observation.
pub enum CustomHostnameDeletionObservation {
    /// The provider confirms the hostname is absent.
    Absent,
    /// The provider still exposes the hostname.
    Present(CustomHostnameObservation),
}

/// Narrow custom-hostname provider capability.
#[async_trait]
pub trait CustomHostnameProvider: Sync {
    /// Creates a hostname.
    async fn create(
        &self,
        hostname: &str,
        workshop_id: Uuid,
        domain_id: Uuid,
    ) -> Result<CustomHostnameObservation, IntegrationError>;
    /// Finds a hostname by its exact name.
    async fn find(
        &self,
        hostname: &str,
    ) -> Result<Option<CustomHostnameObservation>, IntegrationError>;
    /// Observes a hostname by provider identifier.
    async fn observe(
        &self,
        provider_ref: &str,
    ) -> Result<CustomHostnameObservation, IntegrationError>;
    /// Observes deletion by provider identifier.
    async fn observe_deletion(
        &self,
        provider_ref: &str,
    ) -> Result<CustomHostnameDeletionObservation, IntegrationError>;
    /// Deletes a hostname by provider identifier.
    async fn delete(&self, provider_ref: &str) -> Result<(), IntegrationError>;
}

/// Narrow route-application capability requiring committed projection evidence.
#[async_trait]
pub trait RouteApplication: Sync {
    /// Applies the exact committed projection and validates driver evidence.
    async fn apply(
        &self,
        operation: &LeasedOperation,
        workshop_id: Uuid,
        key_prefix: &str,
        route: &CommittedRouteProjection,
    ) -> Result<crate::routes::ConfirmedRouteApplication, IntegrationError>;
}

/// Narrow Odoo projection capability used only after matching route evidence.
#[async_trait]
pub trait OdooDomainProjection: Sync {
    /// Projects the selected hostname into Odoo.
    async fn project(
        &self,
        workshop_id: Uuid,
        domain_id: Uuid,
        hostname: String,
        provider_ref: &str,
        service: ServiceEndpoint,
    ) -> Result<(), IntegrationError>;
}

/// Authenticated Cloudflare custom-hostname capability.
///
/// Authentication remains request-local and the process-scoped transport
/// never follows redirects, preventing provider credentials from crossing to
/// a redirect-selected origin.
#[derive(Clone)]
pub struct CloudflareCustomHostnameClient {
    http: reqwest::Client,
    authorization: reqwest::header::HeaderValue,
    zone_id: String,
    timeout: Duration,
}

impl CloudflareCustomHostnameClient {
    /// Constructs a provider capability from validated startup secrets.
    ///
    /// # Errors
    ///
    /// Returns [`IntegrationError::ContractDrift`] for malformed credentials
    /// and [`IntegrationError::Unavailable`] when the shared transport cannot
    /// be constructed.
    pub fn new(
        token: String,
        zone_id: String,
        timeout: Duration,
    ) -> Result<Self, IntegrationError> {
        let valid = |value: &str, maximum: usize| {
            (16..=maximum).contains(&value.len())
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        };
        if !valid(&token, 512) || !valid(&zone_id, 64) {
            return Err(IntegrationError::ContractDrift);
        }
        let mut authorization = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| IntegrationError::ContractDrift)?;
        authorization.set_sensitive(true);
        Ok(Self {
            http: cloudflare_http()?,
            authorization,
            zone_id,
            timeout,
        })
    }

    fn request<U>(
        &self,
        method: reqwest::Method,
        url: U,
        trace: &W3cTraceContext,
    ) -> reqwest::RequestBuilder
    where
        U: reqwest::IntoUrl,
    {
        crate::outbound_http::inject_reported_trace_context(
            self.http
                .request(method, url)
                .header(reqwest::header::AUTHORIZATION, self.authorization.clone())
                .timeout(self.timeout),
            trace,
        )
    }

    fn endpoint(&self, provider_ref: Option<&str>) -> String {
        let root = format!(
            "https://api.cloudflare.com/client/v4/zones/{}/custom_hostnames",
            self.zone_id
        );
        provider_ref.map_or_else(|| root.clone(), |id| format!("{root}/{id}"))
    }

    async fn create(
        &self,
        hostname: &str,
        workshop: Uuid,
        domain_id: Uuid,
        trace: &W3cTraceContext,
    ) -> Result<CustomHostnameObservation, IntegrationError> {
        let response = self
            .request(reqwest::Method::POST, self.endpoint(None), trace)
            .json(&json!({
                "hostname":hostname,
                "custom_metadata":{"workshop_id":workshop,"domain_id":domain_id},
                "ssl":{
                    "method":"txt","type":"dv","bundle_method":"ubiquitous",
                    "settings":{"min_tls_version":"1.2","http2":"on","tls_1_3":"on"}
                }
            }))
            .send()
            .await
            .map_err(|_| IntegrationError::UnknownOutcome)?;
        parse_cloudflare_response(response).await
    }

    async fn find(
        &self,
        hostname: &str,
        trace: &W3cTraceContext,
    ) -> Result<Option<CustomHostnameObservation>, IntegrationError> {
        let mut endpoint =
            url::Url::parse(&self.endpoint(None)).map_err(|_| IntegrationError::ContractDrift)?;
        endpoint.query_pairs_mut().append_pair("hostname", hostname);
        let response = self
            .request(reqwest::Method::GET, endpoint, trace)
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        let status = response.status();
        let body = bounded_cloudflare_body(response).await?;
        if status != StatusCode::OK {
            return Err(classify_cloudflare_status(status));
        }
        let envelope: Value =
            serde_json::from_slice(&body).map_err(|_| IntegrationError::ContractDrift)?;
        if envelope.get("success").and_then(Value::as_bool) != Some(true) {
            return Err(IntegrationError::Rejected);
        }
        let matches = envelope
            .get("result")
            .and_then(Value::as_array)
            .ok_or(IntegrationError::ContractDrift)?;
        if matches.len() > 1 {
            return Err(IntegrationError::ContractDrift);
        }
        matches
            .first()
            .map(|result| parse_cloudflare_envelope(&json!({"success":true,"result":result})))
            .transpose()
    }

    async fn observe(
        &self,
        provider_ref: &str,
        trace: &W3cTraceContext,
    ) -> Result<CustomHostnameObservation, IntegrationError> {
        validate_provider_ref(provider_ref)?;
        let response = self
            .request(
                reqwest::Method::GET,
                self.endpoint(Some(provider_ref)),
                trace,
            )
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        parse_cloudflare_response(response).await
    }

    async fn observe_deletion(
        &self,
        provider_ref: &str,
        trace: &W3cTraceContext,
    ) -> Result<CustomHostnameDeletionObservation, IntegrationError> {
        validate_provider_ref(provider_ref)?;
        let response = self
            .request(
                reqwest::Method::GET,
                self.endpoint(Some(provider_ref)),
                trace,
            )
            .send()
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        if response.status() == StatusCode::NOT_FOUND {
            let _ = bounded_cloudflare_body(response).await?;
            return Ok(CustomHostnameDeletionObservation::Absent);
        }
        parse_cloudflare_response(response)
            .await
            .map(CustomHostnameDeletionObservation::Present)
    }

    async fn delete(
        &self,
        provider_ref: &str,
        trace: &W3cTraceContext,
    ) -> Result<(), IntegrationError> {
        validate_provider_ref(provider_ref)?;
        let response = self
            .request(
                reqwest::Method::DELETE,
                self.endpoint(Some(provider_ref)),
                trace,
            )
            .send()
            .await
            .map_err(|_| IntegrationError::UnknownOutcome)?;
        match response.status() {
            StatusCode::OK | StatusCode::NO_CONTENT | StatusCode::NOT_FOUND => Ok(()),
            status => Err(classify_cloudflare_status(status)),
        }
    }
}

fn cloudflare_http() -> Result<reqwest::Client, IntegrationError> {
    CLOUDFLARE_HTTP
        .get_or_init(|| {
            reqwest::Client::builder()
                .connect_timeout(CLOUDFLARE_CONNECT_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .user_agent("mb-domain-worker")
                .build()
                .map_err(|error| error.to_string())
        })
        .as_ref()
        .cloned()
        .map_err(|_| IntegrationError::Unavailable)
}

fn validate_provider_ref(provider_ref: &str) -> Result<(), IntegrationError> {
    if !(1..=128).contains(&provider_ref.len())
        || !provider_ref
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(IntegrationError::ContractDrift);
    }
    Ok(())
}

fn classify_cloudflare_status(status: StatusCode) -> IntegrationError {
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

async fn bounded_cloudflare_body(response: reqwest::Response) -> Result<Vec<u8>, IntegrationError> {
    let announced = response.content_length();
    if announced.is_some_and(|size| size > CLOUDFLARE_MAXIMUM_RESPONSE as u64) {
        return Err(IntegrationError::TooLarge);
    }
    let capacity = announced
        .and_then(|size| usize::try_from(size).ok())
        .unwrap_or(0)
        .min(CLOUDFLARE_MAXIMUM_RESPONSE);
    let mut body = Vec::with_capacity(capacity);
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| IntegrationError::Unavailable)?;
        let next = body
            .len()
            .checked_add(chunk.len())
            .ok_or(IntegrationError::TooLarge)?;
        if next > CLOUDFLARE_MAXIMUM_RESPONSE {
            return Err(IntegrationError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn parse_cloudflare_response(
    response: reqwest::Response,
) -> Result<CustomHostnameObservation, IntegrationError> {
    let status = response.status();
    let body = bounded_cloudflare_body(response).await?;
    if !matches!(status, StatusCode::OK | StatusCode::CREATED) {
        return Err(classify_cloudflare_status(status));
    }
    let envelope: Value =
        serde_json::from_slice(&body).map_err(|_| IntegrationError::ContractDrift)?;
    parse_cloudflare_envelope(&envelope)
}

fn parse_cloudflare_envelope(
    envelope: &Value,
) -> Result<CustomHostnameObservation, IntegrationError> {
    if envelope.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(IntegrationError::Rejected);
    }
    let result = envelope
        .get("result")
        .and_then(Value::as_object)
        .ok_or(IntegrationError::ContractDrift)?;
    let required = |key: &str| {
        result
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty() && value.len() <= 253)
            .map(str::to_owned)
            .ok_or(IntegrationError::ContractDrift)
    };
    let provider_ref = required("id")?;
    validate_provider_ref(&provider_ref)?;
    let hostname = required("hostname")?;
    let hostname_status = required("status")?;
    let ssl = result
        .get("ssl")
        .and_then(Value::as_object)
        .ok_or(IntegrationError::ContractDrift)?;
    let certificate_status = ssl
        .get("status")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 64)
        .ok_or(IntegrationError::ContractDrift)?
        .to_owned();
    let mut validation_records = Vec::new();
    if let Some(ownership) = result
        .get("ownership_verification")
        .and_then(Value::as_object)
        && let (Some(name), Some(value)) = (
            ownership.get("name").and_then(Value::as_str),
            ownership.get("value").and_then(Value::as_str),
        )
        && let Some(record) = validation_record("TXT", name, value)
    {
        validation_records.push(record);
    }
    for record in ssl
        .get("validation_records")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (record_type, name, value) = if let (Some(name), Some(value)) = (
            record.get("cname").and_then(Value::as_str),
            record.get("cname_target").and_then(Value::as_str),
        ) {
            ("CNAME", name, value)
        } else if let (Some(name), Some(value)) = (
            record.get("txt_name").and_then(Value::as_str),
            record.get("txt_value").and_then(Value::as_str),
        ) {
            ("TXT", name, value)
        } else {
            continue;
        };
        if let Some(record) = validation_record(record_type, name, value) {
            validation_records.push(record);
        }
    }
    validation_records.truncate(8);
    let has_errors = result
        .get("verification_errors")
        .and_then(Value::as_array)
        .is_some_and(|errors| !errors.is_empty())
        || ssl
            .get("validation_errors")
            .and_then(Value::as_array)
            .is_some_and(|errors| !errors.is_empty());
    Ok(CustomHostnameObservation {
        provider_ref,
        hostname,
        hostname_status,
        certificate_status,
        validation_records,
        error_class: has_errors.then(|| "edge_validation_failed".into()),
    })
}

fn validation_record(record_type: &str, name: &str, value: &str) -> Option<ValidationRecord> {
    (!name.is_empty() && name.len() <= 253 && !value.is_empty() && value.len() <= 1024).then(|| {
        ValidationRecord {
            record_type: record_type.into(),
            name: name.into(),
            value: value.into(),
        }
    })
}

struct TracedCloudflare<'a> {
    client: &'a CloudflareCustomHostnameClient,
    trace: &'a W3cTraceContext,
}

#[async_trait]
impl CustomHostnameProvider for TracedCloudflare<'_> {
    async fn create(
        &self,
        hostname: &str,
        workshop_id: Uuid,
        domain_id: Uuid,
    ) -> Result<CustomHostnameObservation, IntegrationError> {
        self.client
            .create(hostname, workshop_id, domain_id, self.trace)
            .await
    }

    async fn find(
        &self,
        hostname: &str,
    ) -> Result<Option<CustomHostnameObservation>, IntegrationError> {
        self.client.find(hostname, self.trace).await
    }

    async fn observe(
        &self,
        provider_ref: &str,
    ) -> Result<CustomHostnameObservation, IntegrationError> {
        self.client.observe(provider_ref, self.trace).await
    }

    async fn observe_deletion(
        &self,
        provider_ref: &str,
    ) -> Result<CustomHostnameDeletionObservation, IntegrationError> {
        self.client.observe_deletion(provider_ref, self.trace).await
    }

    async fn delete(&self, provider_ref: &str) -> Result<(), IntegrationError> {
        self.client.delete(provider_ref, self.trace).await
    }
}

struct DriverRoutes<'a> {
    driver: &'a crate::deployment_driver::DeploymentDriverConfig,
    trace: &'a W3cTraceContext,
}

#[async_trait]
impl RouteApplication for DriverRoutes<'_> {
    async fn apply(
        &self,
        operation: &LeasedOperation,
        workshop_id: Uuid,
        key_prefix: &str,
        route: &CommittedRouteProjection,
    ) -> Result<crate::routes::ConfirmedRouteApplication, IntegrationError> {
        crate::routes::apply_with_driver(
            operation,
            workshop_id,
            key_prefix,
            route,
            self.driver,
            self.trace,
        )
        .await
    }
}

struct OdooProjection;

#[async_trait]
impl OdooDomainProjection for OdooProjection {
    async fn project(
        &self,
        workshop_id: Uuid,
        domain_id: Uuid,
        hostname: String,
        provider_ref: &str,
        service: ServiceEndpoint,
    ) -> Result<(), IntegrationError> {
        let digest = format!(
            "{:x}",
            Sha256::digest(format!("{hostname}\0{provider_ref}").as_bytes())
        );
        let secret =
            crate::service_secret::resolve_service_secret_value(&service.secret_reference)?
                .expose_for_construction();
        let client = control_odoo_client::OdooClient::new(
            &service.base_url,
            &secret,
            service.database_reference.as_deref(),
            ODOO_PROJECTION_TIMEOUT,
        );
        drop(secret);
        let client = client.map_err(|_| IntegrationError::ContractDrift)?;
        client
            .project_webshop_domain(&control_odoo_client::WebshopDomainCommand {
                operation_key: format!("webshop-domain:{domain_id}:{digest}"),
                workshop_id,
                hostname,
            })
            .await
            .map(|_| ())
    }
}

/// Reconciles one custom-domain operation through production providers.
///
/// The durable trace carrier is applied independently to Cloudflare and route
/// requests, while Odoo credentials are resolved only for the projection call.
#[tracing::instrument(
    name = "worker.webshop_domain.reconcile",
    skip_all,
    fields(
        operation_id = %operation.id,
        operation_attempt = operation.attempt,
        workshop_id = %workshop_id,
        domain_id = field::Empty,
        outcome = field::Empty,
        error_class = field::Empty
    )
)]
pub async fn run_with_providers(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    tenant_domain: &str,
    deployment_driver: &crate::deployment_driver::DeploymentDriverConfig,
    provider: &CloudflareCustomHostnameClient,
    trace: &W3cTraceContext,
) -> Result<(), IntegrationError> {
    if let Ok(domain_id) = crate::payload_uuid(&operation.payload, "domain_id") {
        tracing::Span::current().record("domain_id", field::display(domain_id));
    }
    let result = run(
        tenant_store,
        workshop_id,
        operation,
        tenant_domain,
        &TracedCloudflare {
            client: provider,
            trace,
        },
        &DriverRoutes {
            driver: deployment_driver,
            trace,
        },
        &OdooProjection,
    )
    .await;
    match &result {
        Ok(()) => {
            tracing::Span::current().record("outcome", "succeeded");
        }
        Err(error) => {
            tracing::Span::current().record(
                "outcome",
                if error.retryable() {
                    "retryable"
                } else {
                    "terminal"
                },
            );
            tracing::Span::current().record("error_class", error.failure_class());
        }
    }
    result
}

fn map_domain_error(error: DomainPersistenceError) -> IntegrationError {
    match error {
        DomainPersistenceError::LeaseLost => IntegrationError::UnknownOutcome,
        DomainPersistenceError::ContractDrift => IntegrationError::ContractDrift,
        DomainPersistenceError::NotFound => IntegrationError::NotFound,
        DomainPersistenceError::Persistence(PersistenceError::AmbiguousCommit) => {
            IntegrationError::UnknownOutcome
        }
        DomainPersistenceError::Persistence(
            PersistenceError::Unavailable
            | PersistenceError::Constraint
            | PersistenceError::Authorization
            | PersistenceError::Serialization
            | PersistenceError::NotFound,
        ) => IntegrationError::Unavailable,
    }
}

fn certificate_state(status: &str) -> &'static str {
    match status {
        "active" | "staging_active" | "backup_issued" => "active",
        "expired" | "pending_expiration" => "expired",
        value if value.ends_with("_timed_out") || matches!(value, "inactive" | "deleted") => {
            "failed"
        }
        "initializing" | "pending_validation" => "pending",
        _ => "provisioning",
    }
}

async fn action_required(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    domain_id: Uuid,
    class: &str,
) -> Result<(), IntegrationError> {
    domains::record_action_required(tenant_store, workshop_id, operation, domain_id, class)
        .await
        .map_err(map_domain_error)
}

async fn advance(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    snapshot: &DomainSnapshot,
    reference: &str,
    action: ProviderDeletionAction,
) -> Result<domains::ProviderDeletionAdvance, IntegrationError> {
    domains::advance_provider_deletion(
        tenant_store,
        workshop_id,
        operation,
        snapshot,
        reference,
        action,
    )
    .await
    .map_err(map_domain_error)
}

async fn delete_provider(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    snapshot: &DomainSnapshot,
    _route_confirmation: &crate::routes::ConfirmedRouteApplication,
    provider: &impl CustomHostnameProvider,
) -> Result<bool, IntegrationError> {
    let Some(reference) = snapshot.provider_ref.as_deref() else {
        return Ok(true);
    };
    let intent = advance(
        tenant_store,
        workshop_id,
        operation,
        snapshot,
        reference,
        ProviderDeletionAction::Begin,
    )
    .await?;
    if intent.state == ProviderDeletionState::BudgetExhausted {
        action_required(
            tenant_store,
            workshop_id,
            operation,
            snapshot.id,
            "provider_deletion_budget_exhausted",
        )
        .await?;
        return Ok(false);
    }
    if intent.state == ProviderDeletionState::AbsenceConfirmed {
        return Ok(true);
    }
    match provider.observe_deletion(reference).await? {
        CustomHostnameDeletionObservation::Absent => {
            return Ok(advance(
                tenant_store,
                workshop_id,
                operation,
                snapshot,
                reference,
                ProviderDeletionAction::ObserveAbsent,
            )
            .await?
            .state
                == ProviderDeletionState::AbsenceConfirmed);
        }
        CustomHostnameDeletionObservation::Present(observation)
            if observation.provider_ref == reference
                && observation.hostname == snapshot.hostname => {}
        CustomHostnameDeletionObservation::Present(_) => {
            return Err(IntegrationError::ContractDrift);
        }
    }
    let observed = advance(
        tenant_store,
        workshop_id,
        operation,
        snapshot,
        reference,
        ProviderDeletionAction::ObservePresent,
    )
    .await?;
    if observed.state == ProviderDeletionState::BudgetExhausted {
        action_required(
            tenant_store,
            workshop_id,
            operation,
            snapshot.id,
            "provider_deletion_budget_exhausted",
        )
        .await?;
        return Ok(false);
    }
    let dispatch = advance(
        tenant_store,
        workshop_id,
        operation,
        snapshot,
        reference,
        ProviderDeletionAction::DispatchDelete,
    )
    .await?;
    if dispatch.state == ProviderDeletionState::BudgetExhausted {
        action_required(
            tenant_store,
            workshop_id,
            operation,
            snapshot.id,
            "provider_deletion_budget_exhausted",
        )
        .await?;
        return Ok(false);
    }
    if !dispatch.dispatch_authorized {
        return Ok(false);
    }
    match provider.delete(reference).await {
        Ok(()) => {}
        // The durable dispatch claim is the recovery boundary. An ambiguous
        // provider result must be reconciled by a later lease, not converted
        // into another effect or observation in this execution.
        Err(IntegrationError::UnknownOutcome) => return Ok(false),
        Err(error) => return Err(error),
    }
    match provider.observe_deletion(reference).await? {
        CustomHostnameDeletionObservation::Absent => {
            if advance(
                tenant_store,
                workshop_id,
                operation,
                snapshot,
                reference,
                ProviderDeletionAction::ObserveAbsent,
            )
            .await?
            .state
                != ProviderDeletionState::AbsenceConfirmed
            {
                return Err(IntegrationError::UnknownOutcome);
            }
            Ok(true)
        }
        CustomHostnameDeletionObservation::Present(observation)
            if observation.provider_ref == reference
                && observation.hostname == snapshot.hostname =>
        {
            let observed = advance(
                tenant_store,
                workshop_id,
                operation,
                snapshot,
                reference,
                ProviderDeletionAction::ObservePresent,
            )
            .await?;
            if observed.state == ProviderDeletionState::BudgetExhausted {
                action_required(
                    tenant_store,
                    workshop_id,
                    operation,
                    snapshot.id,
                    "provider_deletion_budget_exhausted",
                )
                .await?;
            }
            Ok(false)
        }
        CustomHostnameDeletionObservation::Present(_) => Err(IntegrationError::ContractDrift),
    }
}

async fn finalize_after_route_confirmation(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    domain_id: Uuid,
    action: DomainAction,
    _confirmation: crate::routes::ConfirmedRouteApplication,
) -> Result<(), IntegrationError> {
    domains::finalize(tenant_store, workshop_id, operation, domain_id, action)
        .await
        .map_err(map_domain_error)
}

/// Reconciles one operation-owned custom domain.
pub async fn run(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    tenant_domain: &str,
    provider: &impl CustomHostnameProvider,
    routes: &impl RouteApplication,
    odoo: &impl OdooDomainProjection,
) -> Result<(), IntegrationError> {
    let domain_id = crate::payload_uuid(&operation.payload, "domain_id")?;
    let snapshot = domains::load_snapshot(
        tenant_store,
        workshop_id,
        operation,
        domain_id,
        tenant_domain,
    )
    .await
    .map_err(map_domain_error)?;
    match snapshot.action {
        DomainAction::Disconnect => {
            let committed = snapshot
                .route
                .as_ref()
                .ok_or(IntegrationError::ContractDrift)?;
            let confirmation = routes
                .apply(
                    operation,
                    workshop_id,
                    &format!("webshop-domain-disconnect-route:{domain_id}"),
                    committed,
                )
                .await?;
            let route = committed.projection();
            if let Some(service) = route.odoo.clone() {
                let hostname = route
                    .payload
                    .get("public_hostname")
                    .and_then(Value::as_str)
                    .ok_or(IntegrationError::ContractDrift)?
                    .to_owned();
                odoo.project(
                    workshop_id,
                    domain_id,
                    hostname,
                    "restore-platform",
                    service,
                )
                .await?;
            }
            if !delete_provider(
                tenant_store,
                workshop_id,
                operation,
                &snapshot,
                &confirmation,
                provider,
            )
            .await?
            {
                return Ok(());
            }
            finalize_after_route_confirmation(
                tenant_store,
                workshop_id,
                operation,
                domain_id,
                DomainAction::Disconnect,
                confirmation,
            )
            .await
        }
        DomainAction::Activate => {
            let observation = match snapshot.provider_ref.as_deref() {
                Some(reference) => provider.observe(reference).await,
                None => match provider.find(&snapshot.hostname).await? {
                    Some(value) => Ok(value),
                    None => {
                        provider
                            .create(&snapshot.hostname, workshop_id, domain_id)
                            .await
                    }
                },
            };
            let observation = match observation {
                Ok(value) if value.hostname == snapshot.hostname => value,
                Ok(_) => return Err(IntegrationError::ContractDrift),
                Err(error) if !error.retryable() => {
                    action_required(
                        tenant_store,
                        workshop_id,
                        operation,
                        domain_id,
                        error.failure_class(),
                    )
                    .await?;
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            let hostname_ready = matches!(
                observation.hostname_status.as_str(),
                "active"
                    | "active_redeploying"
                    | "provisioned"
                    | "test_active"
                    | "test_active_apex"
            );
            let certificate = certificate_state(&observation.certificate_status);
            let ready = hostname_ready && certificate == "active";
            let next_state = if ready {
                "testing"
            } else if observation.error_class.is_some() || certificate == "failed" {
                "action_required"
            } else if hostname_ready {
                "certificate_pending"
            } else {
                "dns_pending"
            };
            let records = Value::Array(observation.validation_records.iter().map(|record| json!({"type":record.record_type,"name":record.name,"value":record.value})).collect());
            let Some(route) = domains::record_observation(
                tenant_store,
                workshop_id,
                operation,
                &snapshot,
                DomainObservation {
                    provider_ref: &observation.provider_ref,
                    next_state,
                    hostname_ready,
                    certificate_state: certificate,
                    validation_records: records,
                    error_class: observation.error_class.as_deref(),
                },
                tenant_domain,
            )
            .await
            .map_err(map_domain_error)?
            else {
                return Ok(());
            };
            let confirmation = routes
                .apply(
                    operation,
                    workshop_id,
                    &format!("webshop-domain-route:{domain_id}"),
                    &route,
                )
                .await?;
            let projection = route.projection();
            if let Some(service) = projection.odoo.clone() {
                odoo.project(
                    workshop_id,
                    domain_id,
                    snapshot.hostname,
                    &observation.provider_ref,
                    service,
                )
                .await?;
            }
            finalize_after_route_confirmation(
                tenant_store,
                workshop_id,
                operation,
                domain_id,
                DomainAction::Activate,
                confirmation,
            )
            .await
        }
    }
}

/// Records a bounded terminal domain failure.
#[tracing::instrument(name = "worker.webshop_domain.fail", skip_all, fields(operation_id = %operation.id, operation_attempt = operation.attempt, workshop_id = %workshop_id))]
pub async fn failed(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    action_required(
        tenant_store,
        workshop_id,
        operation,
        crate::payload_uuid(&operation.payload, "domain_id")?,
        "reconciliation_failed",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_certificate_states_are_fail_closed() {
        assert_eq!(certificate_state("active"), "active");
        assert_eq!(certificate_state("pending_issuance"), "provisioning");
        assert_eq!(certificate_state("validation_timed_out"), "failed");
        assert_eq!(certificate_state("unknown_new_state"), "provisioning");
    }

    #[test]
    fn ambiguous_commits_require_reconciliation() {
        assert_eq!(
            map_domain_error(DomainPersistenceError::Persistence(
                PersistenceError::AmbiguousCommit
            )),
            IntegrationError::UnknownOutcome
        );
    }

    #[test]
    fn cloudflare_observation_retains_only_actionable_bounded_dns_records() {
        let observation = parse_cloudflare_envelope(&json!({
            "success":true,"result":{
                "id":"023e105f4ecef8ad9ca31a8372d0c353","hostname":"www.atelier-luna.fr",
                "status":"pending","ownership_verification":{"name":"_cf-custom-hostname.www.atelier-luna.fr","value":"host-token"},
                "ssl":{"status":"pending_validation","validation_records":[
                    {"txt_name":"_acme-challenge.www.atelier-luna.fr","txt_value":"cert-token"}
                ],"validation_errors":[]},"verification_errors":[]
            }
        }))
        .unwrap();
        assert_eq!(observation.validation_records.len(), 2);
        assert_eq!(observation.validation_records[0].record_type, "TXT");
        assert_eq!(observation.error_class, None);
    }

    #[test]
    fn cloudflare_error_messages_are_never_projected_into_safe_state() {
        let observation = parse_cloudflare_envelope(&json!({
            "success":true,"result":{
                "id":"023e105f4ecef8ad9ca31a8372d0c353","hostname":"www.atelier-luna.fr",
                "status":"pending","verification_errors":["customer private detail"],
                "ssl":{"status":"validation_timed_out","validation_errors":[{"message":"private provider detail"}]}
            }
        }))
        .unwrap();
        assert_eq!(
            observation.error_class.as_deref(),
            Some("edge_validation_failed")
        );
    }

    #[test]
    fn cloudflare_returned_provider_reference_uses_the_durable_exact_grammar() {
        for invalid in [String::new(), "provider/ref".into(), "p".repeat(129)] {
            let result = parse_cloudflare_envelope(&json!({
                "success":true,"result":{
                    "id":invalid,"hostname":"www.atelier-luna.fr","status":"pending",
                    "ssl":{"status":"pending_validation"}
                }
            }));
            assert_eq!(result.err(), Some(IntegrationError::ContractDrift));
        }
    }

    #[test]
    fn cloudflare_ownership_records_omit_empty_or_oversize_values() {
        for (name, value) in [
            (String::new(), "token".into()),
            ("_ownership.example.test".into(), String::new()),
            ("n".repeat(254), "token".into()),
            ("_ownership.example.test".into(), "v".repeat(1025)),
        ] {
            let observation = parse_cloudflare_envelope(&json!({
                "success":true,"result":{
                    "id":"023e105f4ecef8ad9ca31a8372d0c353",
                    "hostname":"www.atelier-luna.fr","status":"pending",
                    "ownership_verification":{"name":name,"value":value},
                    "ssl":{"status":"pending_validation"}
                }
            }))
            .unwrap();
            assert!(observation.validation_records.is_empty());
        }
    }

    #[test]
    fn cloudflare_ownership_record_accepts_exact_name_and_value_limits() {
        let observation = parse_cloudflare_envelope(&json!({
            "success":true,"result":{
                "id":"023e105f4ecef8ad9ca31a8372d0c353",
                "hostname":"www.atelier-luna.fr","status":"pending",
                "ownership_verification":{"name":"n".repeat(253),"value":"v".repeat(1024)},
                "ssl":{"status":"pending_validation"}
            }
        }))
        .unwrap();
        assert_eq!(observation.validation_records.len(), 1);
    }

    #[test]
    fn cloudflare_transport_keeps_bearer_timeout_and_trace_request_local() {
        let client = CloudflareCustomHostnameClient::new(
            "cloudflare-token-one".into(),
            "023e105f4ecef8ad9ca31a8372d0c353".into(),
            Duration::from_secs(19),
        )
        .unwrap();
        let request = client
            .request(
                reqwest::Method::GET,
                client.endpoint(None),
                &W3cTraceContext {
                    trace_parent: Some(
                        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-03".into(),
                    ),
                    trace_state: Some("vendor=value".into()),
                },
            )
            .build()
            .unwrap();

        assert_eq!(
            request.headers()[reqwest::header::AUTHORIZATION],
            "Bearer cloudflare-token-one"
        );
        assert!(request.headers()[reqwest::header::AUTHORIZATION].is_sensitive());
        assert!(request.headers()["traceparent"].is_sensitive());
        assert!(request.headers()["tracestate"].is_sensitive());
        assert_eq!(request.timeout(), Some(&Duration::from_secs(19)));
    }

    #[test]
    fn cloudflare_provider_reference_is_fail_closed_before_transport() {
        assert_eq!(
            validate_provider_ref("provider/ref"),
            Err(IntegrationError::ContractDrift)
        );
    }
}
