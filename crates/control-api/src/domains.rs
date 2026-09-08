//! Custom-domain application workflows, wire contracts, and safe projection.

use std::sync::Arc;

use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use control_domain::{WorkshopPermission, WorkshopRole};
use control_persistence::W3cTraceContext;
use control_persistence::api_domains::{ApiDomainList, ApiDomainRecord};
use control_persistence::api_domains::{
    CreateDomainInput, DomainMutationInput, DomainObservationEvidence, DomainPersistence,
    DomainWorkflowError, VerifyDomainPreparation,
};
use rand::distr::{Alphanumeric, SampleString};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use url::Host;
use url::Url;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{ApiErrorKind, BoundedInternalError};
use crate::router::{PublicRouteSpec, RouteAccess};
use crate::timestamp::{TimestampError, format_api_timestamp};

const LIST_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/domains",
    method: "get",
    handler: "domains::list",
    access: RouteAccess::Workshop(WorkshopPermission::ViewWorkshop),
};
const CREATE_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/domains",
    method: "post",
    handler: "domains::create",
    access: RouteAccess::Workshop(WorkshopPermission::ManageModules),
};
const VERIFY_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/domains/{domain_id}/verify",
    method: "post",
    handler: "domains::verify",
    access: RouteAccess::Workshop(WorkshopPermission::ManageModules),
};
const MAKE_CANONICAL_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/domains/{domain_id}/canonical",
    method: "post",
    handler: "domains::make_canonical",
    access: RouteAccess::Workshop(WorkshopPermission::ManageModules),
};
const DISCONNECT_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/domains/{domain_id}",
    method: "delete",
    handler: "domains::disconnect",
    access: RouteAccess::Workshop(WorkshopPermission::ManageModules),
};

/// Least-capability state for custom-domain application workflows.
#[derive(Clone)]
pub struct DomainsState {
    persistence: DomainPersistence,
    tenant_domain: String,
    dns_client: reqwest::Client,
}

impl DomainsState {
    /// Constructs custom-domain state from its persistence capability and tenant suffix.
    #[must_use]
    pub fn new(
        persistence: DomainPersistence,
        tenant_domain: String,
        dns_client: reqwest::Client,
    ) -> Self {
        Self {
            persistence,
            tenant_domain,
            dns_client,
        }
    }

    pub(crate) fn dns_client(&self) -> &reqwest::Client {
        &self.dns_client
    }
}

/// Request-time trace context supplier.
pub type TraceContextSupplier = Arc<dyn Fn() -> W3cTraceContext + Send + Sync>;

/// Builds package-owned read routes.
pub fn list_router<S>(state: Arc<DomainsState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(LIST_ROUTE.path, get(list_handler))
        .layer(Extension(state))
}

/// Builds package-owned mutation routes.
pub fn mutation_router<S>(state: Arc<DomainsState>, trace: TraceContextSupplier) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(CREATE_ROUTE.path, post(create_handler))
        .route(VERIFY_ROUTE.path, post(verify_handler))
        .route(MAKE_CANONICAL_ROUTE.path, post(make_canonical_handler))
        .route(DISCONNECT_ROUTE.path, delete(disconnect_handler))
        .layer(Extension(state))
        .layer(Extension(trace))
}

/// Returns exact public route metadata.
#[must_use]
pub const fn route_specs() -> [PublicRouteSpec; 5] {
    [
        LIST_ROUTE,
        CREATE_ROUTE,
        VERIFY_ROUTE,
        MAKE_CANONICAL_ROUTE,
        DISCONNECT_ROUTE,
    ]
}

/// Exact route authority observed by workshop middleware.
#[derive(Clone, Copy)]
pub struct DomainsScope {
    /// Authorized workshop.
    pub workshop_id: Uuid,
    /// Authenticated principal.
    pub principal_id: Uuid,
    /// Role observed by middleware.
    pub role: WorkshopRole,
    /// Authority epoch observed by middleware.
    pub authority_epoch: i32,
    /// Permission required by the route.
    pub permission: WorkshopPermission,
}

#[derive(Clone)]
struct CloudflareDnsOwnershipObserver {
    client: reqwest::Client,
}

impl CloudflareDnsOwnershipObserver {
    fn new(client: reqwest::Client) -> Self {
        Self { client }
    }
}

impl control_persistence::api_domains::DomainOwnershipObserver for CloudflareDnsOwnershipObserver {
    type Error = DnsObservationError;

    fn ownership_txt_present(
        &self,
        name: String,
        expected: String,
    ) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send {
        let client = self.client.clone();
        async move {
            let mut endpoint = Url::parse("https://cloudflare-dns.com/dns-query")
                .map_err(|_| DnsObservationError::Unavailable)?;
            endpoint
                .query_pairs_mut()
                .append_pair("name", &name)
                .append_pair("type", "TXT");
            let response = client
                .get(endpoint)
                .header(header::ACCEPT, "application/dns-json")
                .send()
                .await
                .map_err(|_| DnsObservationError::Unavailable)?;
            if !response.status().is_success() {
                return Err(DnsObservationError::Unavailable);
            }
            let payload = response
                .json::<Value>()
                .await
                .map_err(|_| DnsObservationError::InvalidResponse)?;
            Ok(txt_answer_matches(&payload, &expected))
        }
    }
}

/// Successful status and JSON body from a domain mutation.
pub struct DomainsReply {
    /// Exact new or replayed HTTP status.
    pub status: StatusCode,
    /// Exact new or replayed body.
    pub body: Value,
}

/// Closed DNS observation failure classes exposed to the HTTP adapter.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum DnsObservationError {
    /// The resolver transport or upstream service is unavailable.
    #[error("DNS verification is temporarily unavailable")]
    Unavailable,
    /// The resolver returned a successful but invalid response.
    #[error("DNS verification returned an invalid response")]
    InvalidResponse,
}

/// Narrow external capability used only after durable verification preflight commits.
pub trait DnsOwnershipObserver:
    control_persistence::api_domains::DomainOwnershipObserver<Error = DnsObservationError>
{
}

impl<T> DnsOwnershipObserver for T where
    T: control_persistence::api_domains::DomainOwnershipObserver<Error = DnsObservationError>
{
}

/// Bounded custom-domain application failures.
#[derive(Debug, Error)]
pub enum DomainsError {
    /// Untrusted request data failed validation.
    #[error("custom-domain validation failed")]
    Validation(&'static str),
    /// Current authorization is absent or the resource is hidden.
    #[error("custom-domain resource was not found")]
    NotFound,
    /// Current durable authority is stale.
    #[error("custom-domain action is forbidden")]
    Forbidden,
    /// The webshop capability must be enabled first.
    #[error("webshop capability is disabled")]
    WebshopDisabled,
    /// The requested hostname is already owned.
    #[error("custom hostname is already claimed")]
    HostnameConflict,
    /// Optimistic version or DNS challenge is stale.
    #[error("custom-domain precondition failed")]
    PreconditionFailed(&'static str),
    /// A required precondition header is missing.
    #[error("custom-domain precondition is missing")]
    Precondition(&'static str),
    /// External DNS verification is unavailable.
    #[error(transparent)]
    Dns(#[from] DnsObservationError),
    /// Durable command admission failed.
    #[error(transparent)]
    Command(#[from] control_persistence::api_commands::CommandError),
    /// Persistence failed.
    #[error(transparent)]
    Persistence(#[from] control_persistence::PersistenceError),
    /// A closed durable or projection contract returned impossible data.
    #[error("custom-domain contract drift")]
    ContractDrift,
}

impl IntoResponse for DomainsError {
    fn into_response(self) -> Response {
        let kind = match self {
            Self::Validation(message) => ApiErrorKind::Validation(message),
            Self::Precondition(message) => ApiErrorKind::Precondition(message),
            Self::NotFound | Self::Persistence(control_persistence::PersistenceError::NotFound) => {
                ApiErrorKind::NotFound
            }
            Self::Forbidden => ApiErrorKind::Forbidden,
            Self::WebshopDisabled => ApiErrorKind::Conflict("The webshop must be enabled first"),
            Self::HostnameConflict => ApiErrorKind::Conflict("This hostname is already claimed"),
            Self::PreconditionFailed(message) => ApiErrorKind::PreconditionFailed(message),
            Self::Dns(DnsObservationError::Unavailable) => {
                ApiErrorKind::Conflict("DNS verification is temporarily unavailable")
            }
            Self::Dns(DnsObservationError::InvalidResponse) => {
                ApiErrorKind::Conflict("DNS verification returned an invalid response")
            }
            Self::Command(error) => match error {
                control_persistence::api_commands::CommandError::InvalidIdempotencyKey => {
                    ApiErrorKind::Validation("Idempotency-Key contains invalid characters")
                }
                control_persistence::api_commands::CommandError::PayloadMismatch => {
                    ApiErrorKind::Conflict("Idempotency-Key was already used for another request")
                }
                control_persistence::api_commands::CommandError::Persistence(
                    control_persistence::PersistenceError::NotFound,
                ) => ApiErrorKind::NotFound,
                control_persistence::api_commands::CommandError::Persistence(_) => {
                    internal("database")
                }
                control_persistence::api_commands::CommandError::Canonicalization => {
                    internal("command")
                }
            },
            Self::Persistence(_) => internal("database"),
            Self::ContractDrift => internal("contract_drift"),
        };
        crate::error::into_response(kind)
    }
}

fn internal(class: &'static str) -> ApiErrorKind {
    ApiErrorKind::Internal(BoundedInternalError::new([class], false))
}

async fn list_handler(
    Extension(state): Extension<Arc<DomainsState>>,
    Extension(scope): Extension<DomainsScope>,
) -> Result<Json<Vec<WebshopDomainResponse>>, DomainsError> {
    list(&state, scope).await.map(Json)
}

async fn create_handler(
    Extension(state): Extension<Arc<DomainsState>>,
    Extension(scope): Extension<DomainsScope>,
    headers: HeaderMap,
    Json(body): Json<CustomDomainCreateBody>,
) -> Result<(StatusCode, Json<Value>), DomainsError> {
    let _ = normalize_custom_hostname(&body.hostname, &state.tenant_domain)
        .map_err(DomainsError::Validation)?;
    let key = http_idempotency_key(&headers)?;
    let result = create(&state, scope, key, body).await?;
    Ok((result.status, Json(result.body)))
}

async fn verify_handler(
    Extension(state): Extension<Arc<DomainsState>>,
    Extension(trace): Extension<TraceContextSupplier>,
    Extension(scope): Extension<DomainsScope>,
    headers: HeaderMap,
    Path((_workshop, domain_id)): Path<(Uuid, Uuid)>,
) -> Result<(StatusCode, Json<Value>), DomainsError> {
    let key = http_idempotency_key(&headers)?;
    let observer = CloudflareDnsOwnershipObserver::new(state.dns_client().clone());
    let result = verify(&state, &observer, scope, domain_id, key, trace()).await?;
    Ok((result.status, Json(result.body)))
}

async fn make_canonical_handler(
    Extension(state): Extension<Arc<DomainsState>>,
    Extension(trace): Extension<TraceContextSupplier>,
    Extension(scope): Extension<DomainsScope>,
    headers: HeaderMap,
    Path((_workshop, domain_id)): Path<(Uuid, Uuid)>,
) -> Result<(StatusCode, Json<Value>), DomainsError> {
    let (expected, key) = http_expected_version(&headers, &format!("webshop-domain-{domain_id}"))?;
    let result = make_canonical(&state, scope, domain_id, expected, key, trace()).await?;
    Ok((result.status, Json(result.body)))
}

async fn disconnect_handler(
    Extension(state): Extension<Arc<DomainsState>>,
    Extension(trace): Extension<TraceContextSupplier>,
    Extension(scope): Extension<DomainsScope>,
    headers: HeaderMap,
    Path((_workshop, domain_id)): Path<(Uuid, Uuid)>,
) -> Result<(StatusCode, Json<Value>), DomainsError> {
    let (expected, key) = http_expected_version(&headers, &format!("webshop-domain-{domain_id}"))?;
    let result = disconnect(&state, scope, domain_id, expected, key, trace()).await?;
    Ok((result.status, Json(result.body)))
}

fn http_idempotency_key(headers: &HeaderMap) -> Result<&str, DomainsError> {
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| {
            (1..=255).contains(&value.len())
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
                })
        });
    if idempotency_key.is_none() && headers.get("idempotency-key").is_some() {
        Err(DomainsError::Validation(
            "Idempotency-Key contains invalid characters",
        ))
    } else {
        idempotency_key.ok_or(DomainsError::Precondition("Idempotency-Key is required"))
    }
}

fn http_expected_version<'a>(
    headers: &'a HeaderMap,
    resource_prefix: &str,
) -> Result<(i64, &'a str), DomainsError> {
    let value = headers
        .get(header::IF_MATCH)
        .and_then(|value| value.to_str().ok())
        .ok_or(DomainsError::Precondition("If-Match is required"))?;
    let prefix = format!("\"{resource_prefix}-v");
    let value = value
        .strip_prefix(&prefix)
        .and_then(|value| value.strip_suffix('"'))
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| *value > 0)
        .ok_or(DomainsError::PreconditionFailed(
            "If-Match does not match this resource",
        ))?;
    let key = http_idempotency_key(headers)?;
    Ok((value, key))
}

/// Request body for claiming a custom storefront hostname.
#[derive(Deserialize, ToSchema)]
pub struct CustomDomainCreateBody {
    /// Candidate registrable hostname without a URL path or port.
    pub hostname: String,
}

/// One bounded provider edge-verification record.
#[derive(Serialize, ToSchema)]
pub struct EdgeVerificationRecordResponse {
    #[serde(rename = "type")]
    record_type: String,
    name: String,
    value: String,
}

/// Public custom-domain state.
#[derive(Serialize, ToSchema)]
pub struct WebshopDomainResponse {
    id: Option<Uuid>,
    hostname: String,
    kind: String,
    state: String,
    desired_state: String,
    dns_state: String,
    certificate_state: String,
    verification_name: Option<String>,
    verification_value: Option<String>,
    routing_name: Option<String>,
    routing_target: Option<String>,
    ownership_verified_at: Option<String>,
    last_health_checked_at: Option<String>,
    last_error_class: Option<String>,
    canonical: bool,
    redirect_target: Option<String>,
    edge_verification_records: Vec<EdgeVerificationRecordResponse>,
    operation_id: Option<Uuid>,
    version: i64,
    can_manage: bool,
}

fn reserved_suffix(hostname: &str) -> bool {
    const RESERVED: [&str; 9] = [
        "localhost",
        "local",
        "internal",
        "invalid",
        "example",
        "test",
        "onion",
        "home",
        "corp",
    ];
    RESERVED
        .iter()
        .any(|suffix| hostname == *suffix || hostname.ends_with(&format!(".{suffix}")))
}

/// Normalizes and validates one untrusted custom storefront hostname.
pub fn normalize_custom_hostname(value: &str, tenant_domain: &str) -> Result<String, &'static str> {
    let candidate = value
        .trim()
        .trim_end_matches('.')
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    if candidate.contains('/') || candidate.contains(':') || candidate.len() > 253 {
        return Err("enter a hostname without a path or port");
    }
    let normalized = match Host::parse(candidate).map_err(|_| "hostname is invalid")? {
        Host::Domain(domain) => domain.to_ascii_lowercase(),
        Host::Ipv4(_) | Host::Ipv6(_) => return Err("IP addresses cannot be connected"),
    };
    if psl::domain_str(&normalized).is_none() {
        return Err("a registrable domain or subdomain is required");
    }
    if reserved_suffix(&normalized) {
        return Err("reserved hostnames cannot be connected");
    }
    if normalized == tenant_domain
        || normalized.ends_with(&format!(".{tenant_domain}"))
        || [
            "makersbrain.com",
            "makersbrain.app",
            "makersbrain.net",
            "makersbrain.org",
        ]
        .iter()
        .any(|zone| normalized == *zone || normalized.ends_with(&format!(".{zone}")))
    {
        return Err("MakersBrain-owned hostnames cannot be connected as custom domains");
    }
    if normalized.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    }) {
        return Err("hostname labels are invalid");
    }
    Ok(normalized)
}

fn edge_verification_records(value: Value) -> Vec<EdgeVerificationRecordResponse> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .take(32)
        .filter_map(|candidate| {
            let candidate = candidate.as_object()?;
            let bounded = |key: &str, maximum: usize| {
                candidate
                    .get(key)?
                    .as_str()
                    .filter(|value| !value.is_empty() && value.len() <= maximum)
                    .map(ToOwned::to_owned)
            };
            Some(EdgeVerificationRecordResponse {
                record_type: bounded("type", 16)?,
                name: bounded("name", 253)?,
                value: bounded("value", 4096)?,
            })
        })
        .collect()
}

/// Matches a DNS-over-HTTPS JSON response against one exact TXT value.
#[must_use]
pub fn txt_answer_matches(payload: &Value, expected: &str) -> bool {
    payload
        .get("Answer")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|answer| answer.get("type").and_then(Value::as_u64) == Some(16))
        .filter_map(|answer| answer.get("data").and_then(Value::as_str))
        .any(|data| {
            data.chars()
                .filter(|character| *character != '"' && !character.is_ascii_whitespace())
                .collect::<String>()
                == expected
        })
}

/// Projects one persistence-owned record into its bounded wire representation.
pub fn render_domain(
    row: ApiDomainRecord,
    can_manage: bool,
) -> Result<WebshopDomainResponse, TimestampError> {
    Ok(WebshopDomainResponse {
        id: Some(row.id),
        hostname: row.hostname.clone(),
        kind: "custom_domain".into(),
        state: row.state,
        desired_state: row.desired_state,
        dns_state: row.dns_state,
        certificate_state: row.certificate_state,
        verification_name: Some(row.verification_name),
        verification_value: Some(row.verification_value),
        routing_name: Some(row.hostname),
        routing_target: Some(row.routing_target),
        ownership_verified_at: row
            .ownership_verified_at
            .map(format_api_timestamp)
            .transpose()?,
        last_health_checked_at: row
            .last_health_checked_at
            .map(format_api_timestamp)
            .transpose()?,
        last_error_class: row.last_error_class,
        canonical: row.canonical,
        redirect_target: row.redirect_target,
        edge_verification_records: edge_verification_records(row.edge_verification_records),
        operation_id: row.operation_id,
        version: row.version,
        can_manage,
    })
}

/// Projects a coherent custom-domain listing, including its platform hostname.
pub fn render_domain_list(
    listing: ApiDomainList,
    can_manage: bool,
) -> Result<Vec<WebshopDomainResponse>, TimestampError> {
    let platform_is_canonical = listing.domains.iter().all(|row| !row.canonical);
    let mut result = vec![WebshopDomainResponse {
        id: None,
        hostname: listing.platform_hostname,
        kind: "platform_subdomain".into(),
        state: "active".into(),
        desired_state: "active".into(),
        dns_state: "verified".into(),
        certificate_state: "active".into(),
        verification_name: None,
        verification_value: None,
        routing_name: None,
        routing_target: None,
        ownership_verified_at: None,
        last_health_checked_at: None,
        last_error_class: None,
        canonical: platform_is_canonical,
        redirect_target: None,
        edge_verification_records: Vec::new(),
        operation_id: None,
        version: 1,
        can_manage,
    }];
    result.extend(
        listing
            .domains
            .into_iter()
            .map(|row| render_domain(row, can_manage))
            .collect::<Result<Vec<_>, _>>()?,
    );
    Ok(result)
}

fn persistence_scope(scope: DomainsScope) -> control_persistence::api_domains::DomainScope {
    control_persistence::api_domains::DomainScope {
        workshop_id: scope.workshop_id,
        principal_id: scope.principal_id,
        role: scope.role,
        authority_epoch: scope.authority_epoch,
        permission: scope.permission,
    }
}

fn workflow_error(error: DomainWorkflowError) -> DomainsError {
    match error {
        DomainWorkflowError::NotFound => DomainsError::NotFound,
        DomainWorkflowError::Forbidden => DomainsError::Forbidden,
        DomainWorkflowError::WebshopDisabled => DomainsError::WebshopDisabled,
        DomainWorkflowError::HostnameConflict => DomainsError::HostnameConflict,
        DomainWorkflowError::PreconditionFailed(message) => {
            DomainsError::PreconditionFailed(message)
        }
        DomainWorkflowError::ContractDrift => DomainsError::ContractDrift,
        DomainWorkflowError::Command(error) => DomainsError::Command(error),
        DomainWorkflowError::Persistence(error) => DomainsError::Persistence(error),
    }
}

fn reply(
    outcome: control_persistence::api_domains::DomainWorkflowOutcome,
    invalid_status_fallback: StatusCode,
) -> DomainsReply {
    DomainsReply {
        status: StatusCode::from_u16(outcome.status).unwrap_or(invalid_status_fallback),
        body: outcome.body,
    }
}

fn render_value(row: ApiDomainRecord) -> Result<Value, ()> {
    render_domain(row, true)
        .map_err(|_| ())
        .and_then(|value| serde_json::to_value(value).map_err(|_| ()))
}

/// Lists a coherent domain projection for one authorized workshop.
pub async fn list(
    state: &DomainsState,
    scope: DomainsScope,
) -> Result<Vec<WebshopDomainResponse>, DomainsError> {
    let listing = state
        .persistence
        .list(persistence_scope(scope))
        .await
        .map_err(workflow_error)?;
    render_domain_list(listing, scope.role.can_manage_modules())
        .map_err(|_| DomainsError::ContractDrift)
}

/// Claims or replays a custom hostname after transaction-time authorization.
pub async fn create(
    state: &DomainsState,
    scope: DomainsScope,
    idempotency_key: &str,
    body: CustomDomainCreateBody,
) -> Result<DomainsReply, DomainsError> {
    let hostname = normalize_custom_hostname(&body.hostname, &state.tenant_domain)
        .map_err(DomainsError::Validation)?;
    let token = Alphanumeric.sample_string(&mut rand::rng(), 32);
    let verification_name = format!("_mb-challenge.{hostname}");
    let verification_value = format!("mb-verification={token}");
    let routing_target = format!("shops.{}", state.tenant_domain);
    state
        .persistence
        .create(CreateDomainInput {
            scope: persistence_scope(scope),
            hostname: &hostname,
            verification_name: &verification_name,
            verification_value: &verification_value,
            routing_target: &routing_target,
            idempotency_key,
        })
        .await
        .map(|outcome| reply(outcome, StatusCode::OK))
        .map_err(workflow_error)
}

/// Verifies or replays ownership without holding database locks across DNS I/O.
pub async fn verify<O: DnsOwnershipObserver>(
    state: &DomainsState,
    observer: &O,
    scope: DomainsScope,
    domain_id: Uuid,
    idempotency_key: &str,
    trace: W3cTraceContext,
) -> Result<DomainsReply, DomainsError> {
    let input = DomainMutationInput {
        scope: persistence_scope(scope),
        domain_id,
        idempotency_key,
        expected_version: None,
        trace: trace.clone(),
    };
    let evidence =
        match prepare_then_observe(state.persistence.prepare_verification(&input), observer).await?
        {
            ObservedPreparation::Existing(outcome) => {
                return Ok(reply(outcome, StatusCode::OK));
            }
            ObservedPreparation::Observed(evidence) => evidence,
        };
    finish_observed(&state.persistence, input, evidence)
        .await
        .map(|outcome| reply(outcome, StatusCode::OK))
        .map_err(workflow_error)
}

struct ObservedDomainEvidence(DomainObservationEvidence);

async fn finish_observed(
    persistence: &DomainPersistence,
    input: DomainMutationInput<'_>,
    evidence: ObservedDomainEvidence,
) -> Result<control_persistence::api_domains::DomainWorkflowOutcome, DomainWorkflowError> {
    persistence
        .finish_verification(input, evidence.0, render_value)
        .await
}

enum ObservedPreparation {
    Existing(control_persistence::api_domains::DomainWorkflowOutcome),
    Observed(ObservedDomainEvidence),
}

async fn prepare_then_observe<O: DnsOwnershipObserver>(
    preparation: impl std::future::Future<Output = Result<VerifyDomainPreparation, DomainWorkflowError>>,
    observer: &O,
) -> Result<ObservedPreparation, DomainsError> {
    after_preflight(
        async { preparation.await.map_err(workflow_error) },
        |prepared| async move {
            match prepared {
                VerifyDomainPreparation::Existing(outcome) => {
                    Ok(ObservedPreparation::Existing(outcome))
                }
                VerifyDomainPreparation::Observe(challenge) => challenge
                    .observe_with(observer)
                    .await
                    .map(ObservedDomainEvidence)
                    .map(ObservedPreparation::Observed)
                    .map_err(DomainsError::Dns),
            }
        },
    )
    .await
}

async fn after_preflight<P, T, E, F, O, OF>(preflight: F, observe: O) -> Result<T, E>
where
    F: std::future::Future<Output = Result<P, E>>,
    O: FnOnce(P) -> OF,
    OF: std::future::Future<Output = Result<T, E>>,
{
    observe(preflight.await?).await
}

/// Makes or replays an active current domain canonical.
pub async fn make_canonical(
    state: &DomainsState,
    scope: DomainsScope,
    domain_id: Uuid,
    expected_version: i64,
    idempotency_key: &str,
    trace: W3cTraceContext,
) -> Result<DomainsReply, DomainsError> {
    state
        .persistence
        .make_canonical(
            DomainMutationInput {
                scope: persistence_scope(scope),
                domain_id,
                idempotency_key,
                expected_version: Some(expected_version),
                trace,
            },
            render_value,
        )
        .await
        .map(|outcome| reply(outcome, StatusCode::ACCEPTED))
        .map_err(workflow_error)
}

/// Disconnects or replays a connected current domain.
pub async fn disconnect(
    state: &DomainsState,
    scope: DomainsScope,
    domain_id: Uuid,
    expected_version: i64,
    idempotency_key: &str,
    trace: W3cTraceContext,
) -> Result<DomainsReply, DomainsError> {
    state
        .persistence
        .disconnect(
            DomainMutationInput {
                scope: persistence_scope(scope),
                domain_id,
                idempotency_key,
                expected_version: Some(expected_version),
                trace,
            },
            render_value,
        )
        .await
        .map(|outcome| reply(outcome, StatusCode::ACCEPTED))
        .map_err(workflow_error)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::http::{HeaderValue, header};
    use serde_json::json;

    use super::*;

    fn hostname_for_tenant_check(value: &str) -> Result<String, &'static str> {
        normalize_custom_hostname(value, "tenant.example.test")
    }

    #[test]
    fn custom_hostname_normalization_is_idna_safe_and_rejects_unsafe_targets() {
        assert_eq!(
            normalize_custom_hostname(" HTTPS://Atelier-Café.FR./ ", "makersbrain.com"),
            Err("enter a hostname without a path or port")
        );
        assert_eq!(
            normalize_custom_hostname("Atelier-Café.FR.", "makersbrain.com").unwrap(),
            "xn--atelier-caf-lbb.fr"
        );
        for hostname in ["127.0.0.1", "co.uk", "shop.makersbrain.com", "shop.example"] {
            assert!(normalize_custom_hostname(hostname, "makersbrain.com").is_err());
        }
        for zone in [
            "makersbrain.com",
            "makersbrain.app",
            "makersbrain.net",
            "makersbrain.org",
        ] {
            assert!(normalize_custom_hostname(&format!("shop.{zone}"), "tenant.invalid").is_err());
        }
    }

    #[test]
    fn dns_json_txt_matching_handles_quoted_and_split_txt_answers() {
        let payload = json!({"Answer":[
            {"type":1,"data":"192.0.2.1"},
            {"type":16,"data":"\"mb-\" \"verification=abc\""}
        ]});
        assert!(txt_answer_matches(&payload, "mb-verification=abc"));
        assert!(!txt_answer_matches(&payload, "mb-verification=other"));
    }

    #[test]
    fn edge_verification_projection_exposes_only_complete_typed_records() {
        let records = edge_verification_records(json!([
            {"type":"txt","name":"_acme.example.test","value":"proof","provider_debug":"private"},
            {"type":"txt","name":"missing-value.example.test"},
            "invalid"
        ]));
        assert_eq!(records.len(), 1);
        assert_eq!(
            serde_json::to_value(&records).unwrap(),
            json!([{"type":"txt","name":"_acme.example.test","value":"proof"}])
        );
    }

    #[tokio::test]
    async fn verification_preflight_completes_before_external_dns_observation() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let preflight_events = events.clone();
        let observation_events = events.clone();
        let observed = after_preflight(
            async move {
                preflight_events
                    .lock()
                    .expect("record preflight")
                    .push("preflight_committed");
                Ok::<_, ()>("prepared")
            },
            move |_| async move {
                observation_events
                    .lock()
                    .expect("record observation")
                    .push("dns");
                Ok::<_, ()>(true)
            },
        )
        .await
        .expect("observe after preflight");
        assert!(observed);
        assert_eq!(
            *events.lock().expect("read events"),
            ["preflight_committed", "dns"]
        );
    }

    #[test]
    fn create_rejects_hostname_before_missing_idempotency_key() {
        let error = http_idempotency_key(&HeaderMap::new()).unwrap_err();
        assert!(matches!(
            error,
            DomainsError::Precondition("Idempotency-Key is required")
        ));
        let error = hostname_for_tenant_check("https://shop.example.test/path").unwrap_err();
        assert_eq!(error, "enter a hostname without a path or port");
    }

    #[test]
    fn versioned_mutations_reject_if_match_before_missing_idempotency_key() {
        let mut headers = HeaderMap::new();
        let domain_id = Uuid::new_v4();
        let error =
            http_expected_version(&headers, &format!("webshop-domain-{domain_id}")).unwrap_err();
        assert!(matches!(
            error,
            DomainsError::Precondition("If-Match is required")
        ));

        headers.insert(header::IF_MATCH, HeaderValue::from_static("\"wrong-v1\""));
        let error =
            http_expected_version(&headers, &format!("webshop-domain-{domain_id}")).unwrap_err();
        assert!(matches!(
            error,
            DomainsError::PreconditionFailed("If-Match does not match this resource")
        ));

        let mut headers = HeaderMap::new();
        headers.insert(header::IF_MATCH, HeaderValue::from_static("\"wrong-v0\""));
        headers.insert(
            "idempotency-key",
            HeaderValue::from_static("unit-test-mutation"),
        );
        let error =
            http_expected_version(&headers, &format!("webshop-domain-{domain_id}")).unwrap_err();
        assert!(matches!(
            error,
            DomainsError::PreconditionFailed("If-Match does not match this resource")
        ));

        let mut headers = HeaderMap::new();
        headers.insert(
            header::IF_MATCH,
            HeaderValue::from_static("\"webshop-domain-1-v1\""),
        );
        let error = http_expected_version(&headers, &format!("webshop-domain-1")).unwrap_err();
        assert!(matches!(
            error,
            DomainsError::Precondition("Idempotency-Key is required")
        ));
    }
}
