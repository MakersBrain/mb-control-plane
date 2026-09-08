use std::sync::Arc;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{FromRef, MatchedPath, Path, State};
use axum::http::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json, Router};
use opentelemetry::trace::TraceContextExt as _;
use serde::Deserialize;
use serde_json::{Value, json};
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::CorsLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::sensitive_headers::SetSensitiveRequestHeadersLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;
use uuid::Uuid;

use crate::api::routes::{PlatformScope, Principal, VerifiedToken, WorkshopScope};
use crate::api_error::ApiError;
use crate::config::ApiStateConfig;
use control_api::authentication::Authenticator;
use control_api::invitation::InvitationVerifier;
use control_domain::normalize_email;
use control_extraction_client::ExtractionBrokerClient;
use control_persistence::api_commands::CommandError;
use control_persistence::{Store, TenantStore};

use control_api::request_id::{REQUEST_ID_HEADER, RequestId as HttpRequestId, ensure_request_id};
use control_api::trace_context::remote_trace_context;

pub(crate) mod governance;
use control_api::contracts::*;
use governance::*;
pub(crate) mod carrier_secrets;
pub(crate) mod internal;
pub(crate) mod recovery;
pub(crate) mod smtp;
#[cfg(test)]
use internal::valid_gtin14;
pub(crate) mod platform;
pub(crate) mod routes;
pub mod state;
pub(crate) use platform::{AdoptReleaseBody, DeleteWorkshopBody};
pub(crate) mod workshops;
pub(crate) use workshops::{
    CreateWorkshop, InvitationTokenBody, InviteBody, RoleBody, TransferBody,
};

type ApiResult<T> = Result<T, ApiError>;

#[derive(Default, Clone, Copy)]
struct HttpMetric {
    requests: u64,
    latency_micros: u128,
}

static HTTP_METRICS: OnceLock<Mutex<std::collections::HashMap<(String, u16), HttpMetric>>> =
    OnceLock::new();

struct MetricsRuntimeAdapter {
    auth: Arc<Authenticator>,
}

#[async_trait::async_trait]
impl control_api::metrics::MetricsRuntimeCapability for MetricsRuntimeAdapter {
    async fn identity_available(&self) -> bool {
        self.auth.ready().await
    }

    fn http_metrics(&self) -> Vec<control_api::metrics::HttpMetricRow> {
        let mut rows = HTTP_METRICS
            .get_or_init(|| Mutex::new(std::collections::HashMap::new()))
            .lock()
            .map(|metrics| {
                metrics
                    .iter()
                    .map(
                        |((route, status_class), metric)| control_api::metrics::HttpMetricRow {
                            route: route.clone(),
                            status_class: *status_class,
                            requests: metric.requests,
                            latency_micros: metric.latency_micros,
                        },
                    )
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        rows.sort_by(|left, right| {
            (&left.route, left.status_class).cmp(&(&right.route, right.status_class))
        });
        rows
    }
}

async fn record_http_metric(request: Request<Body>, next: Next) -> Response {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str)
        .to_owned();
    let started = std::time::Instant::now();
    let response = next.run(request).await;
    let status_class = response.status().as_u16() / 100;
    if let Ok(mut metrics) = HTTP_METRICS
        .get_or_init(|| Mutex::new(std::collections::HashMap::new()))
        .lock()
    {
        let metric = metrics.entry((route, status_class)).or_default();
        metric.requests = metric.requests.saturating_add(1);
        metric.latency_micros = metric
            .latency_micros
            .saturating_add(started.elapsed().as_micros());
    }
    response
}

#[derive(Clone)]
pub struct AppState {
    /// Fleet/platform/internal pool. Tenant handlers must not use this after
    /// their `WorkshopScope` has been authorized.
    store: Store,
    /// Human workshop pool. SQL is available only through a transaction-local
    /// workshop scope, never as a bare pooled connection.
    tenant_store: TenantStore,
    auth: Arc<Authenticator>,
    invitation_verifier: Arc<InvitationVerifier>,
    public_origin: url::Url,
    cors_origin: url::Url,
    tenant_domain: String,
    tenant_public_port: Option<u16>,
    internal_credential: BearerCredential,
    metrics_credential: BearerCredential,
    mail_event_credential: BearerCredential,
    release_publish_credential: BearerCredential,
    operator_emails: std::collections::HashSet<String>,
    allow_self_signup: bool,
    request_timeout: Duration,
    synthetic_data_only: bool,
    invitation_signing_key_id: String,
    deployment_driver_url: url::Url,
    deployment_driver_authorization: HeaderValue,
    dns_client: reqwest::Client,
    deployment_driver_client: reqwest::Client,
    extraction_broker: ExtractionBrokerClient,
}

fn platform_overview_store(
    store: &Store,
) -> control_persistence::api_platform::PlatformOverviewStore {
    control_persistence::api_platform::PlatformOverviewStore::new(store.clone())
}

fn platform_mutation_store(
    store: &Store,
    tenant_store: &TenantStore,
) -> control_persistence::api_platform::PlatformMutationStore {
    control_persistence::api_platform::PlatformMutationStore::new(
        store.clone(),
        tenant_store.clone(),
    )
}

fn identity_link_state(state: &AppState) -> Arc<control_api::identity::IdentityLinkState> {
    Arc::new(control_api::identity::IdentityLinkState::new(
        control_persistence::api_authentication::IdentityLinkStore::new(state.store.clone()),
        state.allow_self_signup,
    ))
}

impl AppState {
    #[cfg(test)]
    async fn for_route_test(database_url: &str) -> anyhow::Result<Self> {
        let store = Store::connect(database_url).await?;
        crate::modules::migrate_embedded_registry(&store).await?;
        let tenant_store = TenantStore::connect(database_url).await?;
        let config = crate::Config::for_api_route_test(database_url.to_owned())
            .into_api_bootstrap_parts()
            .state;
        let auth = Arc::new(Authenticator::new(
            config.oidc_issuer.clone(),
            config.oidc_audience.clone(),
            config.oidc_discovery_url.clone(),
        )?);
        let invitation_verifier = Arc::new(
            InvitationVerifier::from_ed_pem(
                "test-1".into(),
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/test-fixtures/invitation-public.pem"
                )),
            )
            .expect("test invitation public key"),
        );
        Self::new(store, tenant_store, config, auth, invitation_verifier)
    }

    pub fn new(
        store: Store,
        tenant_store: TenantStore,
        config: ApiStateConfig,
        auth: Arc<Authenticator>,
        invitation_verifier: Arc<InvitationVerifier>,
    ) -> anyhow::Result<Self> {
        let dns_client = crate::outbound_http::external_api_builder("mb-control-api-dns")
            .timeout(Duration::from_secs(10))
            .build()?;
        let deployment_driver_client = crate::integrations::deployment_driver::client(
            config.request_timeout,
            config.deployment_driver_socket.as_deref(),
        )?;
        let extraction_broker_token = config.extraction_broker_token.expose_for_construction();
        let extraction_broker = ExtractionBrokerClient::try_from_parts(
            crate::outbound_http::extraction_broker_service_client()?,
            config.extraction_broker_url.as_str(),
            &extraction_broker_token,
            Duration::from_secs(12),
            Arc::new(crate::outbound_http::current_extraction_trace_context),
        )?;
        let deployment_driver_authorization =
            sensitive_bearer_header(config.deployment_driver_token.expose_for_construction())?;
        Ok(Self {
            store,
            tenant_store,
            auth,
            invitation_verifier,
            public_origin: config.public_origin,
            cors_origin: config.cors_origin,
            tenant_domain: config.tenant_domain,
            tenant_public_port: config.tenant_public_port,
            internal_credential: BearerCredential::new(config.internal_token),
            metrics_credential: BearerCredential::new(config.metrics_token),
            mail_event_credential: BearerCredential::new(config.mail_event_token),
            release_publish_credential: BearerCredential::new(config.release_publish_token),
            operator_emails: config.operator_emails,
            allow_self_signup: config.allow_self_signup,
            request_timeout: config.request_timeout,
            synthetic_data_only: config.synthetic_data_only,
            invitation_signing_key_id: config.invitation_signing_key_id,
            deployment_driver_url: config.deployment_driver_url,
            deployment_driver_authorization,
            dns_client,
            deployment_driver_client,
            extraction_broker,
        })
    }
}

#[derive(Clone)]
struct BearerCredential(Box<[u8]>);

impl BearerCredential {
    fn new(secret: control_runtime_secrets::SecretString) -> Self {
        Self(
            secret
                .expose_for_construction()
                .into_bytes()
                .into_boxed_slice(),
        )
    }

    fn authorizes(&self, headers: &HeaderMap) -> bool {
        control_api::authentication::exact_bearer(headers, &self.0)
    }
}

fn sensitive_bearer_header(secret: String) -> anyhow::Result<HeaderValue> {
    let mut value = HeaderValue::from_str(&format!("Bearer {secret}"))?;
    value.set_sensitive(true);
    Ok(value)
}

pub fn app(state: AppState) -> Router {
    let state = Arc::new(state);
    app_with_route_lookup(state.clone(), state)
}

fn app_with_route_lookup(
    state: Arc<AppState>,
    route_lookup: Arc<dyn routes::RouteAuthorizationLookup>,
) -> Router {
    let origin: HeaderValue = state
        .cors_origin
        .as_str()
        .trim_end_matches('/')
        .parse()
        .expect("validated CORS origin is a header value");
    routes::build(
        route_lookup,
        identity_link_state(&state),
        operation_state(&state),
        email_domains_state(&state),
        domains_state(&state),
        webshop_state(&state),
        platform_read_state(&state),
        platform_mutation_state(&state),
        platform_privacy_mutation_state(&state),
        platform_release_mutation_state(&state),
    )
        .merge(routes::build_internal(
            state.clone(),
            Arc::new(control_api::metrics::MetricsState::new(
                control_persistence::api_metrics::MetricsSnapshotStore::new(state.store.clone()),
                Arc::new(MetricsRuntimeAdapter { auth: state.auth.clone() }),
            )),
            Arc::new(internal::application_state(&state)),
            internal::effects(state.clone()),
        ))
        .merge(control_api::router::live_router::<Arc<AppState>>())
        .merge(control_api::router::readiness_router::<Arc<AppState>>(
            Arc::new(state::ReadinessAdapterState::from_ref(&state)),
        ))
        .merge(control_api::router::openapi_router::<Arc<AppState>, _>(
            crate::openapi::document,
        ))
        .layer(
            CorsLayer::new()
                .allow_origin(origin)
                .allow_methods([Method::GET, Method::POST, Method::PATCH, Method::DELETE])
                .allow_headers([
                    header::AUTHORIZATION,
                    header::CONTENT_TYPE,
                    header::IF_MATCH,
                    header::HeaderName::from_static("idempotency-key"),
                    REQUEST_ID_HEADER,
                ])
                .expose_headers([REQUEST_ID_HEADER]),
        )
        // Transactional mail accepts bounded HTML, text, and 8 MiB of raw
        // attachments. Base64 and JSON escaping make the valid wire envelope larger.
        .layer(RequestBodyLimitLayer::new(16 * 1024 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::GATEWAY_TIMEOUT,
            state.request_timeout,
        ))
        .layer(CatchPanicLayer::new())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            enforce_privacy_production_gate,
        ))
        .layer(axum::middleware::from_fn(record_http_metric))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(|request: &Request<Body>| {
                    let span = tracing::info_span!(
                        "http_request",
                        http_request_method = %request.method(),
                        http_route = request.extensions().get::<MatchedPath>().map_or("unmatched", MatchedPath::as_str),
                        request_id = %request.extensions().get::<HttpRequestId>().expect("request ID middleware runs before tracing").get(),
                        trace_id = tracing::field::Empty,
                        http_response_status = tracing::field::Empty,
                        latency_ms = tracing::field::Empty,
                    );
                    match remote_trace_context(request.headers()) {
                        Ok(Some(parent)) => {
                            let _ = span.set_parent(parent);
                        }
                        Ok(None) => {}
                        Err(_) => tracing::warn!(
                            parent: &span,
                            error_class = "trace_parent_rejected",
                            "inbound HTTP trace context was rejected"
                        ),
                    }
                    let context = span.context();
                    let context_span = context.span();
                    let span_context = context_span.span_context();
                    if span_context.is_valid() {
                        span.record("trace_id", span_context.trace_id().to_string());
                    }
                    span
                })
                .on_response(
                    |response: &Response, latency: Duration, span: &tracing::Span| {
                        span.record("http_response_status", response.status().as_u16());
                        span.record("latency_ms", latency.as_millis() as u64);
                    },
                ),
        )
        .layer(SetSensitiveRequestHeadersLayer::new([
            header::AUTHORIZATION,
            header::COOKIE,
        ]))
        .layer(axum::middleware::from_fn(ensure_request_id))
        .with_state(state)
}

fn operation_state(state: &AppState) -> Arc<control_api::operations::OperationState> {
    Arc::new(control_api::operations::OperationState::new(
        control_persistence::api_operations::OperationPersistence::new(state.store.clone()),
        control_persistence::api_authentication::CurrentIdentityStore::new(state.store.clone()),
        state.operator_emails.clone(),
    ))
}

fn email_domains_state(state: &AppState) -> Arc<control_api::email_domains::EmailDomainsState> {
    Arc::new(control_api::email_domains::EmailDomainsState::new(
        state.tenant_store.clone(),
        state.tenant_domain.clone(),
    ))
}

fn domains_state(state: &AppState) -> Arc<control_api::domains::DomainsState> {
    Arc::new(control_api::domains::DomainsState::new(
        control_persistence::api_domains::DomainPersistence::new(state.tenant_store.clone()),
        state.tenant_domain.clone(),
        state.dns_client.clone(),
    ))
}

fn webshop_state(state: &AppState) -> Arc<control_api::webshop::WebshopState> {
    Arc::new(control_api::webshop::WebshopState::new(
        control_persistence::api_webshop::WebshopPersistence::new(state.tenant_store.clone()),
        state.public_origin.scheme().to_owned(),
        state.tenant_domain == "localhost",
        state.tenant_public_port,
    ))
}

fn platform_read_state(state: &AppState) -> Arc<control_api::platform::PlatformReadState> {
    Arc::new(control_api::platform::PlatformReadState::new(
        platform_overview_store(&state.store),
        control_api::platform::PlatformServiceOrigins {
            scheme: state.public_origin.scheme().to_owned(),
            tenant_domain: state.tenant_domain.clone(),
            tenant_public_port: state.tenant_public_port,
        },
    ))
}

fn platform_mutation_state(state: &AppState) -> Arc<control_api::platform::PlatformMutationState> {
    Arc::new(control_api::platform::PlatformMutationState::new(
        platform_overview_store(&state.store),
        platform_mutation_store(&state.store, &state.tenant_store),
    ))
}

fn platform_privacy_mutation_state(
    state: &AppState,
) -> Arc<control_api::platform::PrivacyMutationState> {
    Arc::new(control_api::platform::PrivacyMutationState::new(
        platform_overview_store(&state.store),
        platform_mutation_store(&state.store, &state.tenant_store),
        Arc::new(crate::telemetry::current_trace_context),
    ))
}

fn platform_release_mutation_state(
    state: &AppState,
) -> Arc<control_api::platform::ReleaseMutationState> {
    Arc::new(control_api::platform::ReleaseMutationState::new(
        platform_overview_store(&state.store),
        platform_mutation_store(&state.store, &state.tenant_store),
        Arc::new(crate::telemetry::current_trace_context),
    ))
}

async fn enforce_privacy_production_gate(
    State(state): State<Arc<AppState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let gate =
        control_persistence::api_platform::PrivacyProductionGateStore::new(state.store.clone());
    match control_api::platform::authorize_production_personal_data(
        &gate,
        state.synthetic_data_only,
        request.uri().path(),
    )
    .await
    {
        Ok(()) => next.run(request).await,
        Err(error) => ApiError::from(error).into_response(),
    }
}

async fn principal(state: &AppState, headers: &HeaderMap) -> ApiResult<Principal> {
    state
        .auth
        .authenticate(
            headers,
            &control_persistence::api_authentication::AuthenticationStore::new(state.store.clone()),
        )
        .await
        .map_err(Into::into)
}

fn idempotency(headers: &HeaderMap) -> ApiResult<&str> {
    headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| {
            (1..=255).contains(&value.len())
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
                })
        })
        .ok_or(ApiError::Precondition("Idempotency-Key is required"))
}

fn command_error(error: CommandError) -> ApiError {
    match error {
        CommandError::InvalidIdempotencyKey => {
            ApiError::Validation("Idempotency-Key contains invalid characters")
        }
        CommandError::PayloadMismatch => {
            ApiError::Conflict("Idempotency-Key was already used for another request")
        }
        CommandError::Canonicalization => ApiError::Internal(error.into()),
        CommandError::Persistence(error) => ApiError::from(error),
    }
}

fn expected_version(headers: &HeaderMap, resource_prefix: &str) -> ApiResult<i64> {
    let value = headers
        .get(header::IF_MATCH)
        .and_then(|value| value.to_str().ok())
        .ok_or(ApiError::Precondition("If-Match is required"))?;
    let prefix = format!("\"{resource_prefix}-v");
    value
        .strip_prefix(&prefix)
        .and_then(|value| value.strip_suffix('"'))
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|version| *version > 0)
        .ok_or(ApiError::PreconditionFailed(
            "If-Match does not match this resource",
        ))
}

fn etag(resource_prefix: &str, version: i64) -> ApiResult<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ETAG,
        HeaderValue::from_str(&format!("\"{resource_prefix}-v{version}\""))
            .map_err(|error| ApiError::Internal(error.into()))?,
    );
    Ok(headers)
}

fn internal(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    if !state.internal_credential.authorizes(headers) {
        return Err(ApiError::Unauthenticated);
    }
    Ok(())
}

fn metrics_reader(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    if !state.metrics_credential.authorizes(headers) {
        return Err(ApiError::Unauthenticated);
    }
    Ok(())
}

fn mail_event_gateway(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    if !state.mail_event_credential.authorizes(headers) {
        return Err(ApiError::Unauthenticated);
    }
    Ok(())
}

fn release_publisher(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    if !state.release_publish_credential.authorizes(headers) {
        return Err(ApiError::Unauthenticated);
    }
    Ok(())
}

async fn platform_roles(state: &AppState, who: &Principal) -> ApiResult<Vec<String>> {
    // CONTROL_OPERATOR_EMAILS is only a one-time bootstrap input. Once the
    // initial technical administrator is recorded, authorization is entirely
    // database-backed and changing the environment cannot grant authority.
    control_persistence::api_authentication::CurrentIdentityStore::new(state.store.clone())
        .platform_roles(who.user_id, state.operator_emails.contains(&who.email))
        .await
        .map_err(ApiError::from)
}

#[cfg(test)]
mod tests {
    use super::{ApiError, etag, expected_version, valid_gtin14};
    use axum::http::{HeaderMap, HeaderValue, header};

    #[test]
    fn product_lookup_accepts_only_checksum_valid_gtin14() {
        assert!(valid_gtin14("00097539118054"));
        assert!(!valid_gtin14("00097539118055"));
        assert!(!valid_gtin14("097539118054"));
    }

    #[test]
    fn version_preconditions_require_an_exact_strong_etag() {
        let mut headers = HeaderMap::new();
        assert!(matches!(
            expected_version(&headers, "member-a-b"),
            Err(ApiError::Precondition(_))
        ));
        headers.insert(
            header::IF_MATCH,
            HeaderValue::from_static("W/\"member-a-b-v3\""),
        );
        assert!(matches!(
            expected_version(&headers, "member-a-b"),
            Err(ApiError::PreconditionFailed(_))
        ));
        headers.insert(
            header::IF_MATCH,
            HeaderValue::from_static("\"member-a-b-v3\""),
        );
        assert_eq!(expected_version(&headers, "member-a-b").unwrap(), 3);
        assert_eq!(
            etag("member-a-b", 4).unwrap().get(header::ETAG).unwrap(),
            "\"member-a-b-v4\""
        );
    }

    #[test]
    fn internal_bearers_are_exact_and_scheme_sensitive() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer metrics-only-secret"),
        );
        assert!(control_api::authentication::exact_bearer(
            &headers,
            b"metrics-only-secret"
        ));
        assert!(!control_api::authentication::exact_bearer(
            &headers,
            b"metrics-only-secret-extra"
        ));
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bearer metrics-only-secret"),
        );
        assert!(!control_api::authentication::exact_bearer(
            &headers,
            b"metrics-only-secret"
        ));
    }
}
