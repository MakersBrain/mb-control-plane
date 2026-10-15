use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
#[cfg(test)]
use axum::extract::Path;
use axum::extract::{MatchedPath, State};
use axum::http::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Router};
use opentelemetry::trace::TraceContextExt as _;
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::CorsLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::sensitive_headers::SetSensitiveRequestHeadersLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;
use uuid::Uuid;

use crate::api::routes::Principal;
use crate::api_error::ApiError;
use control_api::authentication::Authenticator;
use control_api::config::ApiStateConfig;
use control_api::invitation::InvitationVerifier;
use control_persistence::{Store, TenantStore};

use control_api::concurrency::ConcurrencyError;
#[cfg(test)]
use control_api::concurrency::etag;
use control_api::request_id::{REQUEST_ID_HEADER, RequestId as HttpRequestId, ensure_request_id};
use control_api::trace_context::remote_trace_context;

pub(crate) mod routes;

type ApiResult<T> = Result<T, ApiError>;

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
    credentials: control_api::authentication::ApiCredentials,
    operator_emails: std::collections::HashSet<String>,
    allow_self_signup: bool,
    request_timeout: Duration,
    synthetic_data_only: bool,
    invitation_signing_key_id: String,
    transport: control_api::transport::ApiTransportConfig,
}

// Test-only constructors support the route-matrix tests, while production
// application wiring remains centralized in `control_api::application`.
#[cfg(test)]
fn identity_link_state(state: &AppState) -> Arc<control_api::identity::IdentityLinkState> {
    Arc::new(control_api::identity::IdentityLinkState::new(
        control_persistence::api_authentication::IdentityLinkStore::new(state.store.clone()),
        state.allow_self_signup,
    ))
}

#[cfg(test)]
fn workshop_state(state: &AppState) -> Arc<control_api::workshops::WorkshopState> {
    Arc::new(control_api::workshops::WorkshopState::new(
        control_persistence::api_workshops::WorkshopPersistence::new(
            control_persistence::Store::from_existing_pool(state.store.pool().clone()),
            state.tenant_store.clone(),
        ),
        state.tenant_domain.clone(),
        state.invitation_signing_key_id.clone(),
        state.invitation_verifier.clone(),
    ))
}

#[cfg(test)]
pub(crate) fn workshop_origins(state: &AppState) -> control_api::workshops::IntegrationOrigins {
    control_api::workshops::IntegrationOrigins {
        scheme: state.public_origin.scheme().to_owned(),
        tenant_domain: state.tenant_domain.clone(),
        tenant_public_port: state.tenant_public_port,
    }
}

#[cfg(test)]
fn operation_state(state: &AppState) -> Arc<control_api::operations::OperationState> {
    Arc::new(control_api::operations::OperationState::new(
        control_persistence::api_operations::OperationPersistence::new(state.store.clone()),
        control_persistence::api_authentication::CurrentIdentityStore::new(state.store.clone()),
        state.operator_emails.clone(),
    ))
}

#[cfg(test)]
fn email_domains_state(state: &AppState) -> Arc<control_api::email_domains::EmailDomainsState> {
    Arc::new(control_api::email_domains::EmailDomainsState::new(
        state.tenant_store.clone(),
        state.tenant_domain.clone(),
    ))
}

#[cfg(test)]
fn smtp_state(state: &AppState) -> Arc<control_api::smtp::SmtpState> {
    Arc::new(control_api::smtp::SmtpState::new(
        state.tenant_store.clone(),
        state.request_timeout,
    ))
}

#[cfg(test)]
fn recovery_state(state: &AppState) -> Arc<control_api::recovery::RecoveryState> {
    let driver = control_api::recovery::BackupDownloadDriver::try_new(
        state.transport.deployment_driver_client.clone(),
        &state.transport.deployment_driver_url,
        &state.transport.deployment_driver_authorization,
    )
    .expect("startup validated deployment-driver capability");
    Arc::new(control_api::recovery::RecoveryState::new(
        control_persistence::api_recovery::RecoveryPersistence::new(
            state.store.clone(),
            state.tenant_store.clone(),
        ),
        driver,
    ))
}

#[cfg(test)]
fn carrier_secrets_state(
    state: &AppState,
) -> Arc<control_api::carrier_secrets::http::CarrierHttpState> {
    Arc::new(control_api::carrier_secrets::http::CarrierHttpState::new(
        state.store.clone(),
        state.tenant_store.clone(),
        state.transport.clone(),
        state.request_timeout,
    ))
}

#[cfg(test)]
fn domains_state(state: &AppState) -> Arc<control_api::domains::DomainsState> {
    Arc::new(control_api::domains::DomainsState::new(
        control_persistence::api_domains::DomainPersistence::new(state.tenant_store.clone()),
        state.tenant_domain.clone(),
        state.transport.dns_client.clone(),
    ))
}

#[cfg(test)]
fn webshop_state(state: &AppState) -> Arc<control_api::webshop::WebshopState> {
    Arc::new(control_api::webshop::WebshopState::new(
        control_persistence::api_webshop::WebshopPersistence::new(state.tenant_store.clone()),
        state.public_origin.scheme().to_owned(),
        state.tenant_domain == "localhost",
        state.tenant_public_port,
    ))
}

#[cfg(test)]
fn platform_read_state(state: &AppState) -> Arc<control_api::platform::PlatformReadState> {
    Arc::new(control_api::platform::PlatformReadState::new(
        control_persistence::api_platform::PlatformOverviewStore::new(state.store.clone()),
        control_api::platform::PlatformServiceOrigins {
            scheme: state.public_origin.scheme().to_owned(),
            tenant_domain: state.tenant_domain.clone(),
            tenant_public_port: state.tenant_public_port,
        },
    ))
}

#[cfg(test)]
fn platform_mutation_state(state: &AppState) -> Arc<control_api::platform::PlatformMutationState> {
    Arc::new(control_api::platform::PlatformMutationState::new(
        control_persistence::api_platform::PlatformOverviewStore::new(state.store.clone()),
        control_persistence::api_platform::PlatformMutationStore::new(
            state.store.clone(),
            state.tenant_store.clone(),
        ),
        state.tenant_domain.clone(),
        Arc::new(control_api::trace_context::current_trace_context),
    ))
}

#[cfg(test)]
fn platform_privacy_mutation_state(
    state: &AppState,
) -> Arc<control_api::platform::PrivacyMutationState> {
    Arc::new(control_api::platform::PrivacyMutationState::new(
        control_persistence::api_platform::PlatformOverviewStore::new(state.store.clone()),
        control_persistence::api_platform::PlatformMutationStore::new(
            state.store.clone(),
            state.tenant_store.clone(),
        ),
        Arc::new(control_api::trace_context::current_trace_context),
    ))
}

#[cfg(test)]
fn platform_release_mutation_state(
    state: &AppState,
) -> Arc<control_api::platform::ReleaseMutationState> {
    Arc::new(control_api::platform::ReleaseMutationState::new(
        control_persistence::api_platform::PlatformOverviewStore::new(state.store.clone()),
        control_persistence::api_platform::PlatformMutationStore::new(
            state.store.clone(),
            state.tenant_store.clone(),
        ),
        Arc::new(control_api::trace_context::current_trace_context),
    ))
}

impl AppState {
    #[cfg(test)]
    async fn for_route_test(database_url: &str) -> anyhow::Result<Self> {
        let store = Store::connect(database_url).await?;
        control_persistence::migrate_embedded_registry(&store).await?;
        let tenant_store = TenantStore::connect(database_url).await?;
        let config = control_api::config::ApiStateConfig {
            release_ci: None,
            local_release_builds: Default::default(),
            public_origin: "https://app.example.test"
                .parse()
                .expect("test public origin"),
            cors_origin: "https://app.example.test"
                .parse()
                .expect("test CORS origin"),
            oidc_issuer: "https://identity.example.test"
                .parse()
                .expect("test OIDC issuer"),
            oidc_audience: "control-test".into(),
            oidc_discovery_url: "https://identity.example.test/.well-known/openid-configuration"
                .parse()
                .expect("test OIDC discovery URL"),
            tenant_domain: "example.test".into(),
            tenant_public_port: None,
            internal_token: control_api::config::ApiSecret::from_secret(
                "internal-test-token".into(),
            ),
            metrics_token: control_api::config::ApiSecret::from_secret("metrics-test-token".into()),
            mail_event_token: control_api::config::ApiSecret::from_secret("mail-test-token".into()),
            release_publish_token: control_api::config::ApiSecret::from_secret(
                "release-test-token".into(),
            ),
            invitation_verification_keys_file: std::path::PathBuf::from("unused-in-route-test"),
            invitation_signing_key_id: "test-1".into(),
            deployment_driver_url: "http://127.0.0.1:9".parse().expect("test driver URL"),
            deployment_driver_socket: None,
            deployment_driver_token: control_api::config::ApiSecret::from_secret(
                "driver-test-token".into(),
            ),
            extraction_broker_url: "http://127.0.0.1:9".parse().expect("test extraction URL"),
            extraction_broker_token: control_api::config::ApiSecret::from_secret(
                "extraction-test-token".into(),
            ),
            allow_self_signup: false,
            operator_emails: std::collections::HashSet::new(),
            request_timeout: Duration::from_secs(2),
            synthetic_data_only: true,
        };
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
        let mut transport = control_api::transport::ApiTransportConfig::from_startup_inputs(
            config.deployment_driver_url.clone(),
            config.deployment_driver_socket.as_deref(),
            config.deployment_driver_token,
            config.extraction_broker_url.clone(),
            config.extraction_broker_token,
            config.request_timeout,
        )?;
        transport.local_release_builds = config.local_release_builds;
        transport.release_ci = config
            .release_ci
            .map(control_api::release_ci::ReleaseCi::new)
            .transpose()
            .map_err(anyhow::Error::msg)?;
        Ok(Self {
            store,
            tenant_store,
            auth,
            invitation_verifier,
            public_origin: config.public_origin,
            cors_origin: config.cors_origin,
            tenant_domain: config.tenant_domain,
            tenant_public_port: config.tenant_public_port,
            credentials: control_api::authentication::ApiCredentials::new(
                config.internal_token.into_bearer_credential(),
                config.metrics_token.into_bearer_credential(),
                config.mail_event_token.into_bearer_credential(),
                config.release_publish_token.into_bearer_credential(),
            ),
            operator_emails: config.operator_emails,
            allow_self_signup: config.allow_self_signup,
            request_timeout: config.request_timeout,
            synthetic_data_only: config.synthetic_data_only,
            invitation_signing_key_id: config.invitation_signing_key_id,
            transport,
        })
    }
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
    let http_metrics = Arc::new(control_api::metrics::HttpMetrics::new());
    let route_states = control_api::application::route_states(
        state.store.clone(),
        state.tenant_store.clone(),
        state.invitation_verifier.clone(),
        &state.public_origin,
        &state.tenant_domain,
        state.tenant_public_port,
        &state.invitation_signing_key_id,
        state.allow_self_signup,
        &state.operator_emails,
        state.request_timeout,
        state.transport.clone(),
    );
    routes::build(
        route_lookup,
        route_states.identity_link.clone(),
        route_states.operations.clone(),
        route_states.workshops.clone(),
        route_states.workshop_origins.clone(),
        route_states.email_domains.clone(),
        route_states.smtp.clone(),
        route_states.recovery.clone(),
        route_states.carrier_secrets.clone(),
        route_states.domains.clone(),
        route_states.webshop.clone(),
        route_states.platform_read.clone(),
        route_states.platform_mutation.clone(),
        route_states.platform_privacy_mutation.clone(),
        route_states.platform_release_mutation.clone(),
    )
        .merge(routes::build_internal(
            state.clone(),
            Arc::new(control_api::metrics::MetricsState::new(
                control_persistence::api_metrics::MetricsSnapshotStore::new(state.store.clone()),
                Arc::new(control_api::metrics::AuthenticatorMetricsRuntime::new(
                    state.auth.clone(),
                    http_metrics.clone(),
                )),
            )),
            Arc::new(routes::internal_state(&state)),
            routes::internal_effects(state.clone()),
            route_states.carrier_secrets,
            route_states.platform_release_mutation,
        ))
        .merge(control_api::router::live_router::<Arc<AppState>>())
        .merge(control_api::router::readiness_router::<Arc<AppState>>(
            control_api::router::readiness_capability(state.store.clone(), state.auth.clone()),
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
                    header::HeaderName::from_static("x-control-authentication-proof"),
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
        .layer(axum::middleware::from_fn_with_state(
            http_metrics,
            control_api::metrics::record_http_metric,
        ))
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

impl From<ConcurrencyError> for ApiError {
    fn from(error: ConcurrencyError) -> Self {
        match error {
            ConcurrencyError::Missing => Self::Precondition("If-Match is required"),
            ConcurrencyError::Mismatch => {
                Self::PreconditionFailed("If-Match does not match this resource")
            }
        }
    }
}

fn internal(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    if !state.credentials.internal_authorizes(headers) {
        return Err(ApiError::Unauthenticated);
    }
    Ok(())
}

fn metrics_reader(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    if !state.credentials.metrics_authorizes(headers) {
        return Err(ApiError::Unauthenticated);
    }
    Ok(())
}

fn mail_event_gateway(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    if !state.credentials.mail_events_authorizes(headers) {
        return Err(ApiError::Unauthenticated);
    }
    Ok(())
}

fn release_publisher(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    if !state.credentials.release_publish_authorizes(headers) {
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
    use super::{ApiError, etag};
    use axum::http::{HeaderMap, HeaderValue, header};
    use control_api::concurrency::expected_version;

    #[test]
    fn product_lookup_accepts_only_checksum_valid_gtin14() {
        assert!(control_api::internal::valid_gtin14("00097539118054"));
        assert!(!control_api::internal::valid_gtin14("00097539118055"));
        assert!(!control_api::internal::valid_gtin14("097539118054"));
    }

    #[test]
    fn version_preconditions_require_an_exact_strong_etag() {
        let mut headers = HeaderMap::new();
        assert!(matches!(
            expected_version(&headers, "member-a-b").map_err(ApiError::from),
            Err(ApiError::Precondition(_))
        ));
        headers.insert(
            header::IF_MATCH,
            HeaderValue::from_static("W/\"member-a-b-v3\""),
        );
        assert!(matches!(
            expected_version(&headers, "member-a-b").map_err(ApiError::from),
            Err(ApiError::PreconditionFailed(_))
        ));
        headers.insert(
            header::IF_MATCH,
            HeaderValue::from_static("\"member-a-b-v3\""),
        );
        assert_eq!(
            expected_version(&headers, "member-a-b")
                .map_err(ApiError::from)
                .unwrap(),
            3
        );
        assert_eq!(
            etag("member-a-b", 4).get(header::ETAG).unwrap(),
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
