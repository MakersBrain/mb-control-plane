//! Webshop SMTP contracts and replay-safe application orchestration.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use control_domain::{WorkshopPermission, WorkshopRole, normalize_email};
use control_persistence::api_commands::{
    CommandAdmission, CommandError, CommandTransaction as _, NewCommand,
};
use control_persistence::api_smtp::{
    PreparedSmtpCommand, ScopeValidation, SmtpCommandError, SmtpCommandKind, SmtpPreflight,
};
use control_persistence::service_instances::ServiceEndpoint;
use control_persistence::{PersistenceError, TenantStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use url::Host;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{ApiErrorKind, BoundedInternalError};
use crate::router::{PublicRouteSpec, RouteAccess};

const GET_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/email/smtp",
    method: "get",
    handler: "smtp::get",
    access: RouteAccess::Workshop(WorkshopPermission::ViewWorkshop),
};
const CONFIGURE_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/email/smtp",
    method: "post",
    handler: "smtp::configure",
    access: RouteAccess::Workshop(WorkshopPermission::ManageModules),
};
const RESET_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/workshops/{id}/email/smtp",
    method: "delete",
    handler: "smtp::reset",
    access: RouteAccess::Workshop(WorkshopPermission::ManageModules),
};

/// Least-capability application state for SMTP handlers.
#[derive(Clone)]
pub struct SmtpState {
    tenant_store: TenantStore,
    request_timeout: Duration,
}

impl SmtpState {
    /// Constructs SMTP application state from a tenant-scoped store factory.
    #[must_use]
    pub fn new(tenant_store: TenantStore, request_timeout: Duration) -> Self {
        Self {
            tenant_store,
            request_timeout,
        }
    }
}

/// Builds the package-owned SMTP status route.
pub fn read_router<S>(state: Arc<SmtpState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(GET_ROUTE.path, get(get_handler))
        .layer(Extension(state))
}

/// Builds the package-owned SMTP mutation routes.
pub fn mutation_router<S>(state: Arc<SmtpState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(CONFIGURE_ROUTE.path, post(configure_handler))
        .route(RESET_ROUTE.path, delete(reset_handler))
        .layer(Extension(state))
}

/// Returns authoritative SMTP route and authorization metadata.
#[must_use]
pub const fn route_specs() -> [PublicRouteSpec; 3] {
    [GET_ROUTE, CONFIGURE_ROUTE, RESET_ROUTE]
}

/// Authorization evidence inserted by workshop route middleware.
#[derive(Clone, Copy, Debug)]
pub struct SmtpScope {
    /// Authorized workshop.
    pub workshop_id: Uuid,
    /// Authenticated principal.
    pub principal_id: Uuid,
    /// Role observed by middleware.
    pub role: WorkshopRole,
    /// Role epoch observed by middleware.
    pub authority_epoch: i32,
    /// Permission required by the selected route.
    pub permission: WorkshopPermission,
}

/// Public SMTP configuration status.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[schema(as = WebshopSmtpStatus)]
pub struct WebshopSmtpResponse {
    /// Selected delivery transport.
    pub transport: String,
    /// Whether a complete SMTP configuration exists.
    pub configured: bool,
    /// SMTP hostname, when configured.
    pub host: Option<String>,
    /// SMTP port, when configured.
    pub port: Option<i64>,
    /// Certificate-validated transport mode, when configured.
    pub encryption: Option<String>,
    /// SMTP username, when configured.
    pub username: Option<String>,
    /// Envelope sender address, when configured.
    pub from_email: Option<String>,
    /// Whether the provider stores a password; the password is never returned.
    pub password_configured: bool,
}

/// Request body for replacing the webshop SMTP configuration.
#[derive(Deserialize, Serialize, ToSchema)]
pub struct WebshopSmtpBody {
    /// Public SMTP DNS hostname.
    pub host: String,
    /// SMTP service port.
    pub port: i64,
    /// `starttls` or implicit `ssl` transport security.
    pub encryption: String,
    /// SMTP authentication username.
    pub username: String,
    /// SMTP authentication password.
    pub password: String,
    /// Envelope sender email address.
    pub from_email: String,
}

/// Bounded SMTP application failures.
#[derive(Debug, Error)]
pub enum SmtpError {
    /// Route authorization evidence does not authorize this handler.
    #[error("SMTP route is forbidden")]
    Forbidden,
    /// Current membership no longer exists.
    #[error("SMTP membership was not found")]
    NotFound,
    /// Current membership no longer matches the admitted role or epoch.
    #[error("SMTP authority is stale")]
    StaleAuthority,
    /// The webshop capability is not currently enabled.
    #[error("webshop capability is not enabled")]
    WebshopDisabled,
    /// The workshop Odoo integration is unavailable.
    #[error("Odoo SMTP configuration is unavailable")]
    ServiceUnavailable,
    /// Untrusted input failed validation.
    #[error("SMTP request validation failed")]
    Validation(&'static str),
    /// Durable command admission or replay failed.
    #[error(transparent)]
    Command(#[from] CommandError),
    /// A tenant persistence capability failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// Exact prepared-command binding failed before an external effect.
    #[error(transparent)]
    Prepared(#[from] SmtpCommandError),
    /// A typed response could not be serialized or replayed.
    #[error("SMTP response serialization failed")]
    Serialization(#[from] serde_json::Error),
    /// A closed persistence or response contract returned impossible data.
    #[error("SMTP application contract drift")]
    ContractDrift,
    /// The provider succeeded but durable completion could not be established.
    #[error("SMTP provider outcome requires reconciliation")]
    UnknownOutcome,
}

/// Validated configuration passed to the concrete SMTP driver.
pub struct ConfigureSmtpCommand {
    /// Stable provider idempotency key.
    pub operation_key: String,
    /// Authorized workshop.
    pub workshop_id: Uuid,
    /// Normalized SMTP hostname.
    pub host: String,
    /// Validated SMTP port.
    pub port: i64,
    /// Validated TLS mode.
    pub encryption: String,
    /// SMTP username.
    pub username: String,
    /// SMTP password.
    pub password: String,
    /// Normalized envelope sender.
    pub from_email: String,
}

/// Reset command passed to the concrete SMTP driver.
pub struct ResetSmtpCommand {
    /// Stable provider idempotency key.
    pub operation_key: String,
    /// Authorized workshop.
    pub workshop_id: Uuid,
}

/// A completed or replayed SMTP mutation response.
pub struct SmtpReply {
    /// Exact persisted HTTP response status.
    pub status: StatusCode,
    /// Exact typed provider response.
    pub body: WebshopSmtpResponse,
}

/// Result of preparing a configure command without retaining a database lock.
pub enum ConfigurePreparation {
    /// A completed response was durably replayed without another external effect.
    Replay(SmtpReply),
    /// The adapter may perform the exact idempotent external effect.
    New {
        /// Exact prepared command consumed by successful finalization.
        prepared: PreparedSmtpCommand,
        /// Scoped service reference used to construct the concrete driver.
        endpoint: ServiceEndpoint,
        /// Validated provider command.
        command: ConfigureSmtpCommand,
    },
    /// An uncertain prior provider attempt must be reconciled idempotently.
    Reconcile {
        /// Exact uncertain command consumed by successful finalization.
        prepared: PreparedSmtpCommand,
        /// Scoped service reference used to reconstruct the concrete driver.
        endpoint: ServiceEndpoint,
        /// Exact provider command from the original attempt.
        command: ConfigureSmtpCommand,
    },
}

/// Result of preparing a reset command without retaining a database lock.
pub enum ResetPreparation {
    /// A completed response was durably replayed without another external effect.
    Replay(SmtpReply),
    /// The adapter may perform the exact idempotent external effect.
    New {
        /// Exact prepared command consumed by successful finalization.
        prepared: PreparedSmtpCommand,
        /// Scoped service reference used to construct the concrete driver.
        endpoint: ServiceEndpoint,
        /// Validated provider command.
        command: ResetSmtpCommand,
    },
    /// An uncertain prior reset must be reconciled idempotently.
    Reconcile {
        /// Exact uncertain command consumed by successful finalization.
        prepared: PreparedSmtpCommand,
        /// Scoped service reference used to reconstruct the concrete driver.
        endpoint: ServiceEndpoint,
        /// Exact provider command from the original attempt.
        command: ResetSmtpCommand,
    },
}

fn authorize(scope: SmtpScope, required: WorkshopPermission) -> Result<(), SmtpError> {
    if scope.permission == required && scope.role.allows(required) {
        Ok(())
    } else {
        Err(SmtpError::Forbidden)
    }
}

async fn revalidate(
    transaction: &mut control_persistence::WorkshopTransaction<'_>,
    scope: SmtpScope,
) -> Result<(), SmtpError> {
    match control_persistence::api_smtp::revalidate_scope(
        transaction,
        scope.workshop_id,
        scope.principal_id,
        scope.role,
        scope.authority_epoch,
        scope.permission,
    )
    .await?
    {
        ScopeValidation::Current => Ok(()),
        ScopeValidation::NotFound => Err(SmtpError::NotFound),
        ScopeValidation::Stale => Err(SmtpError::StaleAuthority),
        ScopeValidation::ContractDrift => Err(SmtpError::ContractDrift),
    }
}

async fn endpoint(
    transaction: &mut control_persistence::WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<ServiceEndpoint, SmtpError> {
    match control_persistence::api_smtp::preflight(transaction, workshop_id).await? {
        SmtpPreflight::Ready(endpoint) => Ok(endpoint),
        SmtpPreflight::WebshopDisabled => Err(SmtpError::WebshopDisabled),
        SmtpPreflight::ServiceUnavailable => Err(SmtpError::ServiceUnavailable),
    }
}

fn replayed_reply(
    response_status: u16,
    response_body: Option<Value>,
) -> Result<SmtpReply, SmtpError> {
    let status = StatusCode::from_u16(response_status).map_err(|_| SmtpError::ContractDrift)?;
    let body = serde_json::from_value(response_body.ok_or(SmtpError::ContractDrift)?)?;
    Ok(SmtpReply { status, body })
}

fn validate(body: WebshopSmtpBody) -> Result<ConfigureSmtpCommand, SmtpError> {
    let host = body.host.trim().trim_end_matches('.').to_ascii_lowercase();
    if !matches!(Host::parse(&host), Ok(Host::Domain(_)))
        || psl::domain_str(&host).is_none()
        || host.ends_with(".local")
        || host.ends_with(".localhost")
        || host.ends_with(".test")
        || host.ends_with(".invalid")
        || !(1..=65535).contains(&body.port)
        || !matches!(body.encryption.as_str(), "starttls" | "ssl")
        || body.username.is_empty()
        || body.username.len() > 320
        || body.password.is_empty()
        || body.password.len() > 512
        || body
            .username
            .chars()
            .chain(body.password.chars())
            .any(|value| matches!(value, '\r' | '\n' | '\0'))
    {
        return Err(SmtpError::Validation("SMTP credential payload is invalid"));
    }
    let from_email = normalize_email(&body.from_email).map_err(SmtpError::Validation)?;
    Ok(ConfigureSmtpCommand {
        operation_key: String::new(),
        workshop_id: Uuid::nil(),
        host,
        port: body.port,
        encryption: body.encryption,
        username: body.username,
        password: body.password,
        from_email,
    })
}

/// Authorizes a status read and returns the scoped service reference.
pub async fn prepare_status(
    state: &SmtpState,
    scope: SmtpScope,
) -> Result<ServiceEndpoint, SmtpError> {
    authorize(scope, WorkshopPermission::ViewWorkshop)?;
    let mut transaction = state
        .tenant_store
        .begin_repeatable_read(scope.workshop_id)
        .await?;
    revalidate(&mut transaction, scope).await?;
    let endpoint = endpoint(&mut transaction, scope.workshop_id).await?;
    transaction.commit().await?;
    Ok(endpoint)
}

/// Admits or replays a configure command, committing before external I/O.
pub async fn prepare_configure(
    state: &SmtpState,
    scope: SmtpScope,
    idempotency_key: &str,
    body: WebshopSmtpBody,
) -> Result<ConfigurePreparation, SmtpError> {
    authorize(scope, WorkshopPermission::ManageModules)?;
    let mut command = validate(body)?;
    command.workshop_id = scope.workshop_id;
    command.operation_key = format!("webshop-smtp:{idempotency_key}");
    let semantic = json!({
        "host":command.host,
        "port":command.port,
        "encryption":command.encryption,
        "username":command.username,
        "password":command.password,
        "from_email":command.from_email,
    });
    let command_scope = format!("workshop:{}:webshop-smtp", scope.workshop_id);
    let mut transaction = state.tenant_store.begin(scope.workshop_id).await?;
    revalidate(&mut transaction, scope).await?;
    let admission = transaction
        .admit_command(NewCommand {
            actor_user_id: scope.principal_id,
            scope: &command_scope,
            command_kind: "webshop-smtp.configure",
            idempotency_key,
            semantic_request: &semantic,
            expected_version: None,
        })
        .await?;
    let (command_id, reconciliation) = match admission {
        CommandAdmission::New { command_id } => (command_id, false),
        CommandAdmission::InProgress { command_id, .. } => (command_id, true),
        CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        } => {
            let reply = replayed_reply(response_status, response_body)?;
            transaction.commit().await?;
            return Ok(ConfigurePreparation::Replay(reply));
        }
    };
    let endpoint = if reconciliation {
        control_persistence::api_smtp::reconciliation_endpoint(&mut transaction, scope.workshop_id)
            .await
            .map_err(|_| SmtpError::UnknownOutcome)?
    } else {
        endpoint(&mut transaction, scope.workshop_id).await?
    };
    let prepared = control_persistence::api_smtp::bind_prepared_command(
        &mut transaction,
        command_id,
        scope.principal_id,
        scope.workshop_id,
        SmtpCommandKind::Configure,
        reconciliation,
    )
    .await?;
    transaction.commit().await?;
    if reconciliation {
        Ok(ConfigurePreparation::Reconcile {
            prepared,
            endpoint,
            command,
        })
    } else {
        Ok(ConfigurePreparation::New {
            prepared,
            endpoint,
            command,
        })
    }
}

/// Admits or replays a reset command, committing before external I/O.
pub async fn prepare_reset(
    state: &SmtpState,
    scope: SmtpScope,
    idempotency_key: &str,
) -> Result<ResetPreparation, SmtpError> {
    authorize(scope, WorkshopPermission::ManageModules)?;
    let semantic = json!({"reset":true});
    let command_scope = format!("workshop:{}:webshop-smtp", scope.workshop_id);
    let mut transaction = state.tenant_store.begin(scope.workshop_id).await?;
    revalidate(&mut transaction, scope).await?;
    let admission = transaction
        .admit_command(NewCommand {
            actor_user_id: scope.principal_id,
            scope: &command_scope,
            command_kind: "webshop-smtp.reset",
            idempotency_key,
            semantic_request: &semantic,
            expected_version: None,
        })
        .await?;
    let (command_id, reconciliation) = match admission {
        CommandAdmission::New { command_id } => (command_id, false),
        CommandAdmission::InProgress { command_id, .. } => (command_id, true),
        CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        } => {
            let reply = replayed_reply(response_status, response_body)?;
            transaction.commit().await?;
            return Ok(ResetPreparation::Replay(reply));
        }
    };
    let endpoint = if reconciliation {
        control_persistence::api_smtp::reconciliation_endpoint(&mut transaction, scope.workshop_id)
            .await
            .map_err(|_| SmtpError::UnknownOutcome)?
    } else {
        endpoint(&mut transaction, scope.workshop_id).await?
    };
    let prepared = control_persistence::api_smtp::bind_prepared_command(
        &mut transaction,
        command_id,
        scope.principal_id,
        scope.workshop_id,
        SmtpCommandKind::Reset,
        reconciliation,
    )
    .await?;
    transaction.commit().await?;
    let command = ResetSmtpCommand {
        operation_key: format!("webshop-smtp-reset:{idempotency_key}"),
        workshop_id: scope.workshop_id,
    };
    if reconciliation {
        Ok(ResetPreparation::Reconcile {
            prepared,
            endpoint,
            command,
        })
    } else {
        Ok(ResetPreparation::New {
            prepared,
            endpoint,
            command,
        })
    }
}

/// Finalizes a successful provider effect with fresh durable authorization.
pub async fn complete_mutation(
    state: &SmtpState,
    scope: SmtpScope,
    prepared: PreparedSmtpCommand,
    response: WebshopSmtpResponse,
) -> Result<SmtpReply, SmtpError> {
    finalize_mutation(state, scope, prepared, response)
        .await
        .map_err(|_| SmtpError::UnknownOutcome)
}

async fn finalize_mutation(
    state: &SmtpState,
    scope: SmtpScope,
    prepared: PreparedSmtpCommand,
    response: WebshopSmtpResponse,
) -> Result<SmtpReply, SmtpError> {
    authorize(scope, WorkshopPermission::ManageModules)?;
    let body = serde_json::to_value(&response)?;
    let mut transaction = state.tenant_store.begin(scope.workshop_id).await?;
    revalidate(&mut transaction, scope).await?;
    if prepared.requires_reconciliation() {
        control_persistence::api_smtp::reconciliation_endpoint(&mut transaction, scope.workshop_id)
            .await?;
    } else {
        endpoint(&mut transaction, scope.workshop_id).await?;
    }
    control_persistence::api_smtp::complete_prepared_command(
        &mut transaction,
        prepared,
        StatusCode::OK.as_u16(),
        &body,
    )
    .await?;
    transaction.commit().await?;
    Ok(SmtpReply {
        status: StatusCode::OK,
        body: response,
    })
}

fn application_error(error: SmtpError) -> ApiErrorKind {
    match error {
        SmtpError::Forbidden | SmtpError::StaleAuthority => ApiErrorKind::Forbidden,
        SmtpError::NotFound => ApiErrorKind::NotFound,
        SmtpError::WebshopDisabled => ApiErrorKind::Conflict("The webshop module is not enabled"),
        SmtpError::ServiceUnavailable => {
            ApiErrorKind::Conflict("Odoo SMTP configuration is unavailable")
        }
        SmtpError::Validation(message) => ApiErrorKind::Validation(message),
        SmtpError::Command(error) => match error {
            CommandError::InvalidIdempotencyKey => {
                ApiErrorKind::Validation("Idempotency-Key contains invalid characters")
            }
            CommandError::PayloadMismatch => {
                ApiErrorKind::Conflict("Idempotency-Key was already used for another request")
            }
            CommandError::Canonicalization => internal("json_contract"),
            CommandError::Persistence(_) => internal("database"),
        },
        SmtpError::Persistence(_) => internal("database"),
        SmtpError::Prepared(_) => internal("contract_drift"),
        SmtpError::Serialization(_) => internal("json_contract"),
        SmtpError::ContractDrift => internal("contract_drift"),
        SmtpError::UnknownOutcome => internal("unknown_outcome"),
    }
}

fn internal(class: &'static str) -> ApiErrorKind {
    ApiErrorKind::Internal(BoundedInternalError::new([class], false))
}

impl IntoResponse for SmtpError {
    fn into_response(self) -> Response {
        crate::error::into_response(application_error(self))
    }
}

fn provider_error(error: control_domain::IntegrationError, message: &'static str) -> SmtpError {
    if error == control_domain::IntegrationError::UnknownOutcome {
        SmtpError::UnknownOutcome
    } else {
        let _ = message;
        SmtpError::ServiceUnavailable
    }
}

fn odoo(
    endpoint: ServiceEndpoint,
    timeout: Duration,
) -> Result<control_domain::odoo_client::OdooClient, SmtpError> {
    let token = control_domain::runtime_secrets::SecretReferenceResolver
        .resolve(&endpoint.secret_reference)
        .map_err(|_| SmtpError::ServiceUnavailable)?;
    control_domain::odoo_client::OdooClient::new(
        &endpoint.base_url,
        &token,
        endpoint.database_reference.as_deref(),
        timeout,
    )
    .map_err(|_| SmtpError::ContractDrift)
}

fn response(status: control_domain::odoo_client::WebshopSmtpStatus) -> WebshopSmtpResponse {
    WebshopSmtpResponse {
        transport: status.transport,
        configured: status.configured,
        host: status.host,
        port: status.port,
        encryption: status.encryption,
        username: status.username,
        from_email: status.from_email,
        password_configured: status.password_configured,
    }
}

#[async_trait::async_trait]
trait SmtpProvider: Sync {
    async fn configure(
        &self,
        endpoint: ServiceEndpoint,
        command: ConfigureSmtpCommand,
    ) -> Result<WebshopSmtpResponse, SmtpError>;

    async fn reset(
        &self,
        endpoint: ServiceEndpoint,
        command: ResetSmtpCommand,
    ) -> Result<WebshopSmtpResponse, SmtpError>;
}

struct OdooSmtpProvider(Duration);

#[async_trait::async_trait]
impl SmtpProvider for OdooSmtpProvider {
    async fn configure(
        &self,
        endpoint: ServiceEndpoint,
        command: ConfigureSmtpCommand,
    ) -> Result<WebshopSmtpResponse, SmtpError> {
        odoo(endpoint, self.0)?
            .configure_webshop_smtp(&control_domain::odoo_client::WebshopSmtpConfigureCommand {
                operation_key: command.operation_key,
                workshop_id: command.workshop_id,
                host: command.host,
                port: command.port,
                encryption: command.encryption,
                username: command.username,
                password: command.password,
                from_email: command.from_email,
            })
            .await
            .map(response)
            .map_err(|error| provider_error(error, "The SMTP connection test failed"))
    }

    async fn reset(
        &self,
        endpoint: ServiceEndpoint,
        command: ResetSmtpCommand,
    ) -> Result<WebshopSmtpResponse, SmtpError> {
        odoo(endpoint, self.0)?
            .reset_webshop_smtp(&control_domain::odoo_client::WebshopSmtpResetCommand {
                operation_key: command.operation_key,
                workshop_id: command.workshop_id,
            })
            .await
            .map(response)
            .map_err(|error| provider_error(error, "Odoo SMTP configuration is unavailable"))
    }
}

enum AdapterPreparation<P, C> {
    Replay(SmtpReply),
    New(P, ServiceEndpoint, C),
    Reconcile(P, ServiceEndpoint, C),
}

impl From<ConfigurePreparation> for AdapterPreparation<PreparedSmtpCommand, ConfigureSmtpCommand> {
    fn from(value: ConfigurePreparation) -> Self {
        match value {
            ConfigurePreparation::Replay(reply) => Self::Replay(reply),
            ConfigurePreparation::New {
                prepared,
                endpoint,
                command,
            } => Self::New(prepared, endpoint, command),
            ConfigurePreparation::Reconcile {
                prepared,
                endpoint,
                command,
            } => Self::Reconcile(prepared, endpoint, command),
        }
    }
}

impl From<ResetPreparation> for AdapterPreparation<PreparedSmtpCommand, ResetSmtpCommand> {
    fn from(value: ResetPreparation) -> Self {
        match value {
            ResetPreparation::Replay(reply) => Self::Replay(reply),
            ResetPreparation::New {
                prepared,
                endpoint,
                command,
            } => Self::New(prepared, endpoint, command),
            ResetPreparation::Reconcile {
                prepared,
                endpoint,
                command,
            } => Self::Reconcile(prepared, endpoint, command),
        }
    }
}

#[async_trait::async_trait]
trait SmtpCompletion<P>: Sync {
    async fn complete(
        &self,
        prepared: P,
        body: WebshopSmtpResponse,
    ) -> Result<SmtpReply, SmtpError>;
}

struct ApplicationCompletion<'a> {
    state: &'a SmtpState,
    scope: SmtpScope,
}

#[async_trait::async_trait]
impl SmtpCompletion<PreparedSmtpCommand> for ApplicationCompletion<'_> {
    async fn complete(
        &self,
        prepared: PreparedSmtpCommand,
        body: WebshopSmtpResponse,
    ) -> Result<SmtpReply, SmtpError> {
        complete_mutation(self.state, self.scope, prepared, body).await
    }
}

async fn execute_configure<P: Send>(
    preparation: AdapterPreparation<P, ConfigureSmtpCommand>,
    provider: &impl SmtpProvider,
    completion: &impl SmtpCompletion<P>,
) -> Result<(StatusCode, HeaderMap, Json<WebshopSmtpResponse>), SmtpError> {
    let (prepared, endpoint, command) = match preparation {
        AdapterPreparation::Replay(reply) => return Ok(no_store(reply)),
        AdapterPreparation::New(prepared, endpoint, command)
        | AdapterPreparation::Reconcile(prepared, endpoint, command) => {
            (prepared, endpoint, command)
        }
    };
    let body = provider.configure(endpoint, command).await?;
    completion.complete(prepared, body).await.map(no_store)
}

async fn execute_reset<P: Send>(
    preparation: AdapterPreparation<P, ResetSmtpCommand>,
    provider: &impl SmtpProvider,
    completion: &impl SmtpCompletion<P>,
) -> Result<(StatusCode, HeaderMap, Json<WebshopSmtpResponse>), SmtpError> {
    let (prepared, endpoint, command) = match preparation {
        AdapterPreparation::Replay(reply) => return Ok(no_store(reply)),
        AdapterPreparation::New(prepared, endpoint, command)
        | AdapterPreparation::Reconcile(prepared, endpoint, command) => {
            (prepared, endpoint, command)
        }
    };
    let body = provider.reset(endpoint, command).await?;
    completion.complete(prepared, body).await.map(no_store)
}

fn no_store(reply: SmtpReply) -> (StatusCode, HeaderMap, Json<WebshopSmtpResponse>) {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (reply.status, headers, Json(reply.body))
}

async fn get_handler(
    Extension(state): Extension<Arc<SmtpState>>,
    Extension(scope): Extension<SmtpScope>,
) -> Result<(HeaderMap, Json<WebshopSmtpResponse>), SmtpError> {
    let endpoint = prepare_status(&state, scope).await?;
    let status = odoo(endpoint, state.request_timeout)?
        .webshop_smtp_status(&control_domain::odoo_client::WebshopSmtpStatusCommand {
            workshop_id: scope.workshop_id,
        })
        .await
        .map(response)
        .map_err(|error| provider_error(error, "Odoo SMTP configuration is unavailable"))?;
    let (_, headers, body) = no_store(SmtpReply {
        status: StatusCode::OK,
        body: status,
    });
    Ok((headers, body))
}

async fn configure_handler(
    Extension(state): Extension<Arc<SmtpState>>,
    Extension(scope): Extension<SmtpScope>,
    headers: HeaderMap,
    Json(body): Json<WebshopSmtpBody>,
) -> Result<(StatusCode, HeaderMap, Json<WebshopSmtpResponse>), SmtpError> {
    let key = http_idempotency_key(&headers)?;
    let preparation = prepare_configure(&state, scope, key, body).await?;
    execute_configure(
        preparation.into(),
        &OdooSmtpProvider(state.request_timeout),
        &ApplicationCompletion {
            state: &state,
            scope,
        },
    )
    .await
}

async fn reset_handler(
    Extension(state): Extension<Arc<SmtpState>>,
    Extension(scope): Extension<SmtpScope>,
    headers: HeaderMap,
) -> Result<(StatusCode, HeaderMap, Json<WebshopSmtpResponse>), SmtpError> {
    let key = http_idempotency_key(&headers)?;
    let preparation = prepare_reset(&state, scope, key).await?;
    execute_reset(
        preparation.into(),
        &OdooSmtpProvider(state.request_timeout),
        &ApplicationCompletion {
            state: &state,
            scope,
        },
    )
    .await
}

fn http_idempotency_key(headers: &HeaderMap) -> Result<&str, SmtpError> {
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
        .ok_or(SmtpError::Validation(
            "Idempotency-Key contains invalid characters",
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_body() -> WebshopSmtpBody {
        WebshopSmtpBody {
            host: "SMTP.Example.FR.".into(),
            port: 587,
            encryption: "starttls".into(),
            username: "orders@example.fr".into(),
            password: "application-password".into(),
            from_email: " Orders@Example.FR ".into(),
        }
    }

    #[test]
    fn validation_normalizes_public_fields_and_accepts_only_tls_modes() {
        let command = validate(valid_body()).unwrap();
        assert_eq!(command.host, "smtp.example.fr");
        assert_eq!(command.from_email, "orders@example.fr");

        let mut body = valid_body();
        body.encryption = "none".into();
        assert!(matches!(validate(body), Err(SmtpError::Validation(_))));
    }

    #[test]
    fn validation_rejects_private_targets_and_header_injection() {
        for host in ["127.0.0.1", "smtp.localhost", "smtp.example.test"] {
            let mut body = valid_body();
            body.host = host.into();
            assert!(validate(body).is_err());
        }
        let mut body = valid_body();
        body.password = "secret\r\nBcc: attacker@example.net".into();
        assert!(validate(body).is_err());
    }

    #[test]
    fn public_status_never_has_a_password_field() {
        let response = serde_json::to_value(WebshopSmtpResponse {
            transport: "smtp".into(),
            configured: true,
            host: Some("smtp.example.fr".into()),
            port: Some(465),
            encryption: Some("ssl".into()),
            username: Some("orders@example.fr".into()),
            from_email: Some("orders@example.fr".into()),
            password_configured: true,
        })
        .unwrap();
        assert_eq!(response["password_configured"], true);
        assert!(response.get("password").is_none());
    }

    #[test]
    fn mutation_authority_requires_the_exact_route_permission() {
        let scope = SmtpScope {
            workshop_id: Uuid::new_v4(),
            principal_id: Uuid::new_v4(),
            role: WorkshopRole::Owner,
            authority_epoch: 1,
            permission: WorkshopPermission::ViewWorkshop,
        };
        assert!(matches!(
            authorize(scope, WorkshopPermission::ManageModules),
            Err(SmtpError::Forbidden)
        ));
    }
}
