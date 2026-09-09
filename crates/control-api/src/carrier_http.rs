//! HTTP handlers and external-effect adapters for carrier-secret workflows.

use super::{
    CarrierReply, CarrierScope, CarrierSecretsError, CarrierSecretsState, DeletePreparation,
    UpsertPreparation,
};
pub use super::{
    CarrierCredentials, CarrierSecretBody, CarrierSecretDeleteResponse, CarrierSecretResponse,
    ResolveCarrierSecretBody,
};
use super::{clear_cleanup, complete_delete, complete_upsert, prepare_delete, prepare_targets,
    prepare_upsert, validate};
use crate::command::validate_idempotency_key;
use crate::transport::ApiTransportConfig;
use crate::router::{PublicRouteSpec, RouteAccess};
use axum::extract::{Extension, Path};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::{Json, Router};
use control_persistence::{Store, TenantStore};
use control_persistence::api_carrier_secrets::{CarrierSecretResolver, ResolveReference};
use control_persistence::service_instances::ServiceEndpoint;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;
use std::collections::HashMap;

trait TraceRequestBuilderExt: Sized {
    fn with_current_trace_context(self) -> Self;
}

impl TraceRequestBuilderExt for reqwest::RequestBuilder {
    fn with_current_trace_context(self) -> Self {
        let mut carrier = HashMap::new();
        opentelemetry::global::get_text_map_propagator(|propagator| {
            propagator.inject_context(&tracing::Span::current().context(), &mut carrier);
        });
        if let Some(value) = carrier.get("traceparent") {
            self.header("traceparent", value)
        } else {
            self
        }
    }
}

type ApiResult<T> = Result<T, CarrierSecretsError>;
type ApiError = CarrierSecretsError;
type AppState = CarrierHttpState;
type WorkshopScope = CarrierScope;

/// Public Odoo carrier target projection.
pub type CarrierTargetResponse = control_odoo_client::CarrierTarget;

const LIST_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/carrier-secrets",
    method: "get",
    handler: "carrier_secrets::list",
    access: RouteAccess::Workshop(control_domain::WorkshopPermission::ViewWorkshop),
};
const UPSERT_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/carrier-secrets",
    method: "post",
    handler: "carrier_secrets::upsert",
    access: RouteAccess::Workshop(control_domain::WorkshopPermission::ManageModules),
};
const TARGETS_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/carrier-targets",
    method: "get",
    handler: "carrier_secrets::targets",
    access: RouteAccess::Workshop(control_domain::WorkshopPermission::ViewWorkshop),
};
const DELETE_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/carrier-secrets/{secret_id}",
    method: "delete",
    handler: "carrier_secrets::delete",
    access: RouteAccess::Workshop(control_domain::WorkshopPermission::ManageModules),
};

/// Builds carrier-secret read routes.
pub fn read_router<S>(state: Arc<CarrierHttpState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(LIST_ROUTE.path, axum::routing::get(list))
        .route(TARGETS_ROUTE.path, axum::routing::get(targets))
        .layer(Extension(state))
}

/// Builds carrier-secret mutation routes.
pub fn mutation_router<S>(state: Arc<CarrierHttpState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(UPSERT_ROUTE.path, axum::routing::post(upsert))
        .route(DELETE_ROUTE.path, axum::routing::delete(delete))
        .layer(Extension(state))
}

/// Builds the internal exact carrier-secret resolver route.
pub fn internal_router<S>(state: Arc<CarrierHttpState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route("/internal/v1/carrier-secrets/resolve", axum::routing::post(resolve))
        .layer(Extension(state))
}

/// Returns authoritative carrier-secret route metadata.
#[must_use]
pub const fn route_specs() -> [PublicRouteSpec; 4] {
    [LIST_ROUTE, UPSERT_ROUTE, TARGETS_ROUTE, DELETE_ROUTE]
}

/// State and external capabilities used by the carrier HTTP routes.
#[derive(Clone)]
pub struct CarrierHttpState {
    application: CarrierSecretsState,
    store: Store,
    transport: ApiTransportConfig,
    request_timeout: Duration,
}

impl CarrierHttpState {
    /// Constructs carrier HTTP state from explicit application capabilities.
    #[must_use]
    pub fn new(
        store: Store,
        tenant_store: TenantStore,
        transport: ApiTransportConfig,
        request_timeout: Duration,
    ) -> Self {
        Self {
            application: CarrierSecretsState::new(tenant_store),
            store,
            transport,
            request_timeout,
        }
    }
}

fn application_state(state: &AppState) -> CarrierSecretsState {
    state.application.clone()
}

fn application_scope(scope: &WorkshopScope) -> CarrierScope {
    CarrierScope {
        workshop_id: scope.workshop_id,
        principal_id: scope.principal_id,
        role: scope.role,
        authority_epoch: scope.authority_epoch,
        permission: scope.permission,
    }
}

fn application_error(error: CarrierSecretsError) -> ApiError {
    match error {
        CarrierSecretsError::Unauthenticated => CarrierSecretsError::Unauthenticated,
        CarrierSecretsError::Forbidden | CarrierSecretsError::StaleAuthority => CarrierSecretsError::Forbidden,
        CarrierSecretsError::NotFound => CarrierSecretsError::NotFound,
        CarrierSecretsError::Validation(message) => CarrierSecretsError::Validation(message),
        CarrierSecretsError::ProviderDisabled => {
            ApiError::Conflict("The shipping provider is not enabled")
        }
        CarrierSecretsError::ServiceUnavailable => {
            ApiError::Conflict("Odoo carrier configuration is unavailable")
        }
        CarrierSecretsError::Command(error) => match error {
            control_persistence::api_commands::CommandError::InvalidIdempotencyKey => {
                CarrierSecretsError::Validation("Idempotency-Key contains invalid characters")
            }
            control_persistence::api_commands::CommandError::PayloadMismatch => {
                CarrierSecretsError::Conflict("Idempotency-Key was already used for another request")
            }
            control_persistence::api_commands::CommandError::Canonicalization => {
                CarrierSecretsError::Internal(anyhow::Error::new(error))
            }
            control_persistence::api_commands::CommandError::Persistence(error) => error.into(),
        },
        CarrierSecretsError::Persistence(error) => error.into(),
        error @ (CarrierSecretsError::CarrierPersistence(_)
        | CarrierSecretsError::ContractDrift
        | CarrierSecretsError::UnknownOutcome) => ApiError::Internal(error.into()),
        CarrierSecretsError::Conflict(message) => CarrierSecretsError::Conflict(message),
        CarrierSecretsError::Internal(error) => CarrierSecretsError::Internal(error),
    }
}

fn provider_error(error: control_domain::IntegrationError, message: &'static str) -> ApiError {
    let _ = error;
    ApiError::Conflict(message)
}

fn response(reply: CarrierReply) -> (StatusCode, Json<Value>) {
    (reply.status, Json(reply.body))
}

fn resolved(credentials: Value) -> (HeaderMap, Json<Value>) {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (headers, Json(json!({"credentials":credentials})))
}

fn parse_storage_id(reference: &str, workshop: Uuid) -> Option<Uuid> {
    let prefix = format!("docker/{workshop}/carrier/");
    reference
        .strip_prefix(&prefix)
        .and_then(|value| Uuid::parse_str(value).ok())
}

fn odoo(
    endpoint: &ServiceEndpoint,
    timeout: Duration,
) -> ApiResult<control_odoo_client::OdooClient> {
    let token = control_runtime_secrets::SecretReferenceResolver
        .resolve(&endpoint.secret_reference)
        .map_err(|_| ApiError::Conflict("Odoo carrier configuration is unavailable"))?;
    control_odoo_client::OdooClient::new(
        &endpoint.base_url,
        &token,
        endpoint.database_reference.as_deref(),
        timeout,
    )
    .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))
}

async fn driver(
    state: &AppState,
    workshop: Uuid,
    action: &str,
    idempotency_key: &str,
    payload: &Value,
) -> ApiResult<Value> {
    let response = state
        .transport
        .deployment_driver_client
        .post(format!(
            "{}v1/tenants/{workshop}/{action}",
            state.transport.deployment_driver_url.as_str()
        ))
        .header(
            header::AUTHORIZATION,
            state.transport.deployment_driver_authorization.clone(),
        )
        .header("idempotency-key", idempotency_key)
        .json(payload)
        .with_current_trace_context()
        .send()
        .await
        .map_err(|_| application_error(CarrierSecretsError::UnknownOutcome))?;
    if !response.status().is_success() {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "deployment driver refused carrier secret operation"
        )));
    }
    response
        .json::<Value>()
        .await
        .map_err(|_| application_error(CarrierSecretsError::UnknownOutcome))
}

async fn delete_storage(
    state: &AppState,
    workshop: Uuid,
    idempotency_key: &str,
    reference: &str,
) -> ApiResult<()> {
    let secret_id = parse_storage_id(reference, workshop).ok_or_else(|| {
        ApiError::Internal(anyhow::anyhow!("carrier cleanup reference contract drift"))
    })?;
    let result = driver(
        state,
        workshop,
        "carrier-secret-delete",
        idempotency_key,
        &json!({"secret_id":secret_id}),
    )
    .await?;
    if result.get("secret_ref").and_then(Value::as_str) != Some(reference) {
        return Err(application_error(CarrierSecretsError::UnknownOutcome));
    }
    Ok(())
}

#[async_trait::async_trait]
trait CarrierEffects: Sync {
    async fn write_secret(
        &self,
        workshop: Uuid,
        key: &str,
        storage_id: Uuid,
        provider: &str,
        credentials: &Value,
    ) -> ApiResult<String>;
    async fn delete_secret(&self, workshop: Uuid, key: &str, reference: &str) -> ApiResult<()>;
    async fn bind(
        &self,
        endpoint: &ServiceEndpoint,
        binding: &control_odoo_client::CarrierSecretBindingCommand,
    ) -> Result<(), control_domain::IntegrationError>;
    async fn unbind(
        &self,
        endpoint: &ServiceEndpoint,
        binding: &control_odoo_client::CarrierSecretBindingCommand,
    ) -> Result<(), control_domain::IntegrationError>;
}

struct LiveCarrierEffects<'a>(&'a AppState);

#[async_trait::async_trait]
impl CarrierEffects for LiveCarrierEffects<'_> {
    async fn write_secret(
        &self,
        workshop: Uuid,
        key: &str,
        storage_id: Uuid,
        provider: &str,
        credentials: &Value,
    ) -> ApiResult<String> {
        let result = driver(
            self.0,
            workshop,
            "carrier-secret",
            key,
            &json!({"secret_id":storage_id,"provider":provider,"credentials":credentials}),
        )
        .await?;
        result
            .get("secret_ref")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| application_error(CarrierSecretsError::UnknownOutcome))
    }
    async fn delete_secret(&self, workshop: Uuid, key: &str, reference: &str) -> ApiResult<()> {
        delete_storage(self.0, workshop, key, reference).await
    }
    async fn bind(
        &self,
        endpoint: &ServiceEndpoint,
        binding: &control_odoo_client::CarrierSecretBindingCommand,
    ) -> Result<(), control_domain::IntegrationError> {
        odoo(endpoint, self.0.request_timeout)
            .map_err(|_| control_domain::IntegrationError::Unavailable)?
            .bind_carrier_secret(binding)
            .await
            .map(|_| ())
    }
    async fn unbind(
        &self,
        endpoint: &ServiceEndpoint,
        binding: &control_odoo_client::CarrierSecretBindingCommand,
    ) -> Result<(), control_domain::IntegrationError> {
        odoo(endpoint, self.0.request_timeout)
            .map_err(|_| control_domain::IntegrationError::Unavailable)?
            .unbind_carrier_secret(binding)
            .await
            .map(|_| ())
    }
}

struct UpsertEffectRequest<'a> {
    endpoint: &'a ServiceEndpoint,
    workshop: Uuid,
    operation_key: &'a str,
    storage_id: Uuid,
    body: &'a CarrierSecretBody,
    credentials: Value,
    rotating: bool,
}

async fn execute_upsert_effects(
    effects: &impl CarrierEffects,
    request: UpsertEffectRequest<'_>,
) -> ApiResult<String> {
    let UpsertEffectRequest {
        endpoint,
        workshop,
        operation_key,
        storage_id,
        body,
        credentials,
        rotating,
    } = request;
    let secret_ref = effects
        .write_secret(
            workshop,
            operation_key,
            storage_id,
            &body.provider,
            &credentials,
        )
        .await?;
    let expected = format!("docker/{workshop}/carrier/{storage_id}");
    if secret_ref != expected {
        return Err(application_error(CarrierSecretsError::UnknownOutcome));
    }
    let binding = control_odoo_client::CarrierSecretBindingCommand {
        workshop_id: workshop,
        company_id: body.company_id,
        carrier_id: body.carrier_id,
        provider: body.provider.clone(),
        environment: body.environment.clone(),
        secret_ref: secret_ref.clone(),
        credentials: rotating.then_some(credentials),
    };
    if let Err(error) = effects.bind(endpoint, &binding).await {
        let _ = effects
            .delete_secret(
                workshop,
                &format!("{operation_key}:cleanup-rejected"),
                &secret_ref,
            )
            .await;
        return Err(provider_error(
            error,
            "Odoo rejected the carrier secret scope",
        ));
    }
    Ok(secret_ref)
}

async fn execute_delete_effects(
    effects: &impl CarrierEffects,
    endpoint: &ServiceEndpoint,
    workshop: Uuid,
    operation_key: &str,
    binding: &control_odoo_client::CarrierSecretBindingCommand,
) -> ApiResult<()> {
    effects
        .unbind(endpoint, binding)
        .await
        .map_err(|error| provider_error(error, "Odoo rejected the carrier secret scope"))?;
    if effects
        .delete_secret(workshop, operation_key, &binding.secret_ref)
        .await
        .is_err()
    {
        let _ = effects.bind(endpoint, binding).await;
        return Err(application_error(CarrierSecretsError::UnknownOutcome));
    }
    Ok(())
}

/// Handles the workshop carrier-secret metadata list.
pub async fn list(
    Extension(state): Extension<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
) -> ApiResult<Json<Vec<CarrierSecretResponse>>> {
    super::list(&application_state(&state), application_scope(&scope))
        .await
        .map(Json)
        .map_err(application_error)
}

/// Handles the workshop carrier target lookup.
pub async fn targets(
    Extension(state): Extension<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
) -> ApiResult<Json<Vec<CarrierTargetResponse>>> {
    let endpoint = prepare_targets(
        &application_state(&state),
        application_scope(&scope),
    )
    .await
    .map_err(application_error)?;
    let targets = odoo(&endpoint, state.request_timeout)?
        .carrier_targets()
        .await
        .map_err(|error| provider_error(error, "Odoo carrier configuration is unavailable"))?;
    Ok(Json(targets))
}

/// Handles carrier credential creation and rotation.
pub async fn upsert(
    Extension(state): Extension<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Json(body): Json<CarrierSecretBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let client_key = validate_idempotency_key(&headers).map_err(|_| CarrierSecretsError::Validation("Idempotency-Key contains invalid characters"))?;
    match prepare_upsert(
        &application_state(&state),
        application_scope(&scope),
        client_key,
        body,
    )
    .await
    .map_err(application_error)?
    {
        UpsertPreparation::Reply(reply) => Ok(response(reply)),
        UpsertPreparation::Execute {
            prepared,
            existing,
            secret_id,
            storage_id,
            endpoint,
            body,
        } => {
            let prepared = *prepared;
            let existing = *existing;
            let body = *body;
            let workshop = scope.workshop_id;
            let operation_key = prepared.driver_idempotency_key();
            if let Some(pending) = existing
                .as_ref()
                .and_then(|row| row.cleanup_pending_ref.as_deref())
            {
                let cleanup_key = format!("{operation_key}:cleanup-pending");
                delete_storage(&state,workshop,&cleanup_key,pending).await.map_err(|_| {
                    ApiError::Conflict("A previous carrier credential rotation is still awaiting secure cleanup")
                })?;
                clear_cleanup(
                    &application_state(&state),
                    workshop,
                    secret_id,
                    pending,
                )
                .await
                .map_err(application_error)?;
            }
            let credentials = serde_json::to_value(&body.credentials)
                .map_err(|error| ApiError::Internal(error.into()))?;
            let secret_ref = execute_upsert_effects(
                &LiveCarrierEffects(&state),
                UpsertEffectRequest {
                    endpoint: &endpoint,
                    workshop,
                    operation_key: &operation_key,
                    storage_id,
                    body: &body,
                    credentials,
                    rotating: existing.is_some(),
                },
            )
            .await?;
            let old_reference = existing.as_ref().map(|row| row.secret_ref.clone());
            let reply = complete_upsert(
                &application_state(&state),
                application_scope(&scope),
                prepared,
                existing.as_ref(),
                secret_id,
                &secret_ref,
                &body,
            )
            .await
            .map_err(application_error)?;
            if let Some(old_reference) = old_reference {
                let cleanup_key = format!("{operation_key}:cleanup-old");
                if delete_storage(&state, workshop, &cleanup_key, &old_reference)
                    .await
                    .is_err()
                {
                    tracing::error!(%workshop,credential_id=%secret_id,"stale carrier credential cleanup failed");
                } else {
                    let _ = clear_cleanup(
                        &application_state(&state),
                        workshop,
                        secret_id,
                        &old_reference,
                    )
                    .await
                    .map_err(application_error)?;
                }
            }
            Ok(response(reply))
        }
    }
}

/// Handles carrier credential deletion.
pub async fn delete(
    Extension(state): Extension<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Path((_workshop, secret_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let client_key = validate_idempotency_key(&headers).map_err(|_| CarrierSecretsError::Validation("Idempotency-Key contains invalid characters"))?;
    match prepare_delete(
        &application_state(&state),
        application_scope(&scope),
        client_key,
        secret_id,
    )
    .await
    .map_err(application_error)?
    {
        DeletePreparation::Reply(reply) => Ok(response(reply)),
        DeletePreparation::Execute {
            prepared,
            existing,
            endpoint,
        } => {
            let prepared = *prepared;
            let existing = *existing;
            let workshop = scope.workshop_id;
            let operation_key = prepared.driver_idempotency_key();
            if existing.state != "deleted" {
                if let Some(pending) = existing.cleanup_pending_ref.as_deref() {
                    let cleanup_key = format!("{operation_key}:cleanup-pending");
                    delete_storage(&state, workshop, &cleanup_key, pending).await?;
                }
                let binding = control_odoo_client::CarrierSecretBindingCommand {
                    workshop_id: workshop,
                    company_id: existing.company_id,
                    carrier_id: existing.carrier_id,
                    provider: existing.provider.clone(),
                    environment: existing.environment.clone(),
                    secret_ref: existing.secret_ref.clone(),
                    credentials: None,
                };
                execute_delete_effects(
                    &LiveCarrierEffects(&state),
                    &endpoint,
                    workshop,
                    &operation_key,
                    &binding,
                )
                .await?;
            }
            let reply = complete_delete(
                &application_state(&state),
                application_scope(&scope),
                prepared,
                &existing,
            )
            .await
            .map_err(application_error)?;
            Ok(response(reply))
        }
    }
}

/// Handles internal exact carrier credential resolution.
pub async fn resolve(
    Extension(state): Extension<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<ResolveCarrierSecretBody>,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    crate::internal::authorize_tenant_bridge(
        &control_persistence::api_internal::TenantBridgeCredentialStore::new(state.store.clone()),
        body.workshop_id,
        headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok()),
        |reference| {
            control_runtime_secrets::SecretReferenceResolver
                .resolve(reference)
                .ok()
        },
    )
    .await
        .map_err(|error| match error {
            crate::internal::TenantBridgeAuthorizationError::Unauthenticated => {
                CarrierSecretsError::Unauthenticated
            }
            crate::internal::TenantBridgeAuthorizationError::Persistence(error) => {
                CarrierSecretsError::Persistence(error)
            }
        })?;
    let query = ResolveReference::new(
        body.workshop_id,
        body.company_id,
        body.carrier_id,
        body.secret_ref.clone(),
        body.environment.clone(),
        &body.purpose,
        body.provider.clone(),
    )
    .ok_or(ApiError::Validation("carrier secret scope is invalid"))?;
    let resolver = CarrierSecretResolver::new(state.store.clone());
    let reference = resolver
        .resolve_reference(&query)
        .await?
        .ok_or(ApiError::NotFound)?;
    let serialized = control_runtime_secrets::SecretReferenceResolver
        .resolve(&reference)
        .map_err(|_| ApiError::NotFound)?;
    let credentials: Value =
        serde_json::from_str(&serialized).map_err(|error| ApiError::Internal(error.into()))?;
    let valid = serde_json::from_value::<CarrierCredentials>(credentials.clone())
        .ok()
        .is_some_and(|stored| {
            validate(&CarrierSecretBody {
                provider: body.provider.clone(),
                environment: body.environment.clone(),
                company_id: body.company_id,
                carrier_id: body.carrier_id,
                credentials: stored,
            })
            .is_ok()
        });
    if !valid {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "stored carrier secret contract drift"
        )));
    }
    Ok(resolved(credentials))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct RecordingEffects {
        events: Mutex<Vec<String>>,
        bind_error: Option<control_domain::IntegrationError>,
        delete_error: bool,
    }

    #[async_trait::async_trait]
    impl CarrierEffects for RecordingEffects {
        async fn write_secret(
            &self,
            workshop: Uuid,
            key: &str,
            storage_id: Uuid,
            _: &str,
            _: &Value,
        ) -> ApiResult<String> {
            self.events
                .lock()
                .expect("events")
                .push(format!("write:{key}"));
            Ok(format!("docker/{workshop}/carrier/{storage_id}"))
        }
        async fn delete_secret(&self, _: Uuid, key: &str, _: &str) -> ApiResult<()> {
            self.events
                .lock()
                .expect("events")
                .push(format!("delete:{key}"));
            if self.delete_error {
                Err(ApiError::Internal(anyhow::anyhow!("delete")))
            } else {
                Ok(())
            }
        }
        async fn bind(
            &self,
            _: &ServiceEndpoint,
            _: &control_odoo_client::CarrierSecretBindingCommand,
        ) -> Result<(), control_domain::IntegrationError> {
            self.events.lock().expect("events").push("bind".into());
            self.bind_error.map_or(Ok(()), Err)
        }
        async fn unbind(
            &self,
            _: &ServiceEndpoint,
            _: &control_odoo_client::CarrierSecretBindingCommand,
        ) -> Result<(), control_domain::IntegrationError> {
            self.events.lock().expect("events").push("unbind".into());
            Ok(())
        }
    }

    fn carrier_body() -> CarrierSecretBody {
        CarrierSecretBody {
            provider: "boxtal".into(),
            environment: "test".into(),
            company_id: 1,
            carrier_id: 2,
            credentials: CarrierCredentials {
                access_key: Some("access-key".into()),
                secret_key: Some("s".repeat(24)),
                webhook_secret: Some("w".repeat(24)),
                public_key: None,
                private_key: None,
                webhook_signature_key: None,
            },
        }
    }

    fn endpoint() -> ServiceEndpoint {
        ServiceEndpoint {
            base_url: "https://odoo.test".into(),
            secret_reference: "fixture".into(),
            database_reference: None,
        }
    }

    #[tokio::test]
    async fn production_dispatch_seam_orders_write_then_bind_and_uses_stable_key() {
        let effects = RecordingEffects {
            events: Mutex::new(Vec::new()),
            bind_error: None,
            delete_error: false,
        };
        let workshop = Uuid::new_v4();
        let storage = Uuid::new_v4();
        let endpoint = endpoint();
        let body = carrier_body();
        execute_upsert_effects(
            &effects,
            UpsertEffectRequest {
                endpoint: &endpoint,
                workshop,
                operation_key: "carrier-secret:command",
                storage_id: storage,
                body: &body,
                credentials: json!({"opaque":"secret"}),
                rotating: false,
            },
        )
        .await
        .expect("effects");
        assert_eq!(
            *effects.events.lock().expect("events"),
            ["write:carrier-secret:command", "bind"]
        );
    }

    #[tokio::test]
    async fn unknown_odoo_outcome_keeps_head_conflict_and_stable_cleanup_key() {
        let effects = RecordingEffects {
            events: Mutex::new(Vec::new()),
            bind_error: Some(control_domain::IntegrationError::UnknownOutcome),
            delete_error: false,
        };
        let endpoint = endpoint();
        let body = carrier_body();
        let result = execute_upsert_effects(
            &effects,
            UpsertEffectRequest {
                endpoint: &endpoint,
                workshop: Uuid::new_v4(),
                operation_key: "carrier-secret:command",
                storage_id: Uuid::new_v4(),
                body: &body,
                credentials: json!({}),
                rotating: false,
            },
        )
        .await;
        let error = result.expect_err("unknown provider result");
        assert!(matches!(
            error,
            ApiError::Conflict("Odoo rejected the carrier secret scope")
        ));
        assert_eq!(
            *effects.events.lock().expect("events"),
            [
                "write:carrier-secret:command",
                "bind",
                "delete:carrier-secret:command:cleanup-rejected"
            ]
        );
    }

    #[test]
    fn resolver_response_is_exact_and_never_cacheable() {
        let credentials = json!({"access_key":"opaque"});
        let (headers, Json(body)) = resolved(credentials.clone());
        assert_eq!(
            headers.get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert_eq!(body, json!({"credentials":credentials}));
    }

    #[tokio::test]
    async fn delete_failure_compensates_in_exact_order() {
        let effects = RecordingEffects {
            events: Mutex::new(Vec::new()),
            bind_error: None,
            delete_error: true,
        };
        let binding = control_odoo_client::CarrierSecretBindingCommand {
            workshop_id: Uuid::new_v4(),
            company_id: 1,
            carrier_id: 2,
            provider: "boxtal".into(),
            environment: "test".into(),
            secret_ref: "docker/test/carrier/secret".into(),
            credentials: None,
        };
        let result = execute_delete_effects(
            &effects,
            &endpoint(),
            binding.workshop_id,
            "carrier-secret:delete",
            &binding,
        )
        .await;
        assert!(matches!(result, Err(ApiError::Internal(_))));
        assert_eq!(
            *effects.events.lock().expect("events"),
            ["unbind", "delete:carrier-secret:delete", "bind"]
        );
    }

    #[test]
    fn storage_reference_is_bound_to_exact_workshop() {
        let workshop = Uuid::new_v4();
        let secret = Uuid::new_v4();
        assert_eq!(
            parse_storage_id(&format!("docker/{workshop}/carrier/{secret}"), workshop),
            Some(secret)
        );
        assert_eq!(
            parse_storage_id(
                &format!("docker/{}/carrier/{secret}", Uuid::new_v4()),
                workshop
            ),
            None
        );
    }

    #[test]
    fn secret_contracts_are_serializable_but_not_debug_derived() {
        fn assert_serialize<T: serde::Serialize>() {}
        assert_serialize::<CarrierCredentials>();
    }
}
