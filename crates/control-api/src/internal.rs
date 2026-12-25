//! Internal service contracts and durable application workflows.

use std::future::Future;
use std::pin::Pin;

use std::sync::Arc;

use axum::extract::Path;
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use base64::Engine as _;
use control_domain::normalize_email;
use control_persistence::api_internal::{
    InternalPersistence, MailEvent, ProductLookupFinalizeError, ProductLookupPreparation,
    ReconciliationError, TenantBridgeCredentialStore, TransactionalMailAdmission,
};
use control_persistence::{PersistenceError, W3cTraceContext};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

const ID_TOKEN_REQUEST_MAX_BYTES: usize = 128 * 1024;
const PRODUCT_LOOKUP_SCHEMA_VERSION: i32 = 1;
const PRODUCT_LOOKUP_PROVIDER: &str = "upcitemdb";

/// Least-capability durable state for internal routes.
#[derive(Clone)]
pub struct InternalState {
    persistence: InternalPersistence,
    tenant_domain: String,
    trace: Arc<dyn Fn() -> W3cTraceContext + Send + Sync>,
}

impl InternalState {
    /// Constructs internal application state.
    #[must_use]
    pub fn new(
        persistence: InternalPersistence,
        tenant_domain: String,
        trace: Arc<dyn Fn() -> W3cTraceContext + Send + Sync>,
    ) -> Self {
        Self {
            persistence,
            tenant_domain,
            trace,
        }
    }
}

/// Builds the mail-event route using only the internal persistence capability.
///
/// Authentication and route authorization remain executable-root concerns;
/// this router owns the HTTP decoding and durable workflow dispatch.
pub fn mail_event_router<S>(state: Arc<InternalState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route("/internal/v1/mail-events", post(mail_event_handler))
        .layer(Extension(state))
}

/// Builds the tenant-scoped transactional-mail route.
pub fn webshop_transactional_mail_router<S>(state: Arc<InternalState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            "/internal/v1/workshops/{workshop_id}/webshop-mails",
            post(webshop_transactional_mail_handler),
        )
        .layer(Extension(state))
}

/// Builds the Paperless and inventory tenant-bridge routes.
pub fn paperless_inventory_router<S>(state: Arc<InternalState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            "/internal/v1/paperless/{workshop_id}/events",
            post(paperless_event_handler),
        )
        .route(
            "/internal/v1/workshops/{workshop_id}/inventory-captures",
            post(inventory_capture_handler),
        )
        .layer(Extension(state))
}

/// Builds the tenant-scoped product-lookup route with its explicit provider
/// capability.
pub fn product_lookup_router<S>(
    state: Arc<InternalState>,
    effects: Arc<dyn InternalEffects>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            "/internal/v1/workshops/{workshop_id}/inventory-product-lookups",
            post(product_lookup_handler),
        )
        .layer(Extension(state))
        .layer(Extension(effects))
}

/// Handles Odoo bridge identity-token verification after route middleware has
/// authenticated the internal request.
pub async fn verify_odoo_id_token_handler(
    Extension(effects): Extension<Arc<dyn InternalEffects>>,
    Path(workshop_id): Path<Uuid>,
    body: axum::body::Bytes,
) -> Result<Json<VerifiedIdTokenResponse>, InternalError> {
    let command = prepare_id_token(workshop_id, &body)?;
    dispatch_id_token(effects.as_ref(), &command)
        .await
        .map(Json)
}

/// Handles an internal tenant reconciliation request.
pub async fn reconcile_tenant_handler(
    Extension(state): Extension<Arc<InternalState>>,
    Path(workshop_id): Path<Uuid>,
) -> Result<(StatusCode, Json<Value>), InternalError> {
    let correlation = Uuid::new_v4();
    let (status, body) = reconcile_tenant(
        &state,
        workshop_id,
        &format!("manual:{correlation}"),
        (state.trace)(),
    )
    .await?;
    Ok((status, Json(body)))
}

/// Handles an internal entitlement acknowledgement request.
pub async fn acknowledge_entitlement_handler(
    Extension(state): Extension<Arc<InternalState>>,
    Path(workshop_id): Path<Uuid>,
    Json(body): Json<EntitlementAck>,
) -> Result<StatusCode, InternalError> {
    acknowledge_entitlement(&state, workshop_id, body).await
}

async fn paperless_event_handler(
    Extension(state): Extension<Arc<InternalState>>,
    Path(workshop_id): Path<Uuid>,
    Json(payload): Json<Value>,
) -> Result<(StatusCode, Json<Value>), InternalError> {
    enqueue_paperless(&state, workshop_id, &payload, (state.trace)())
        .await
        .map(|(status, body)| (status, Json(body)))
}

async fn inventory_capture_handler(
    Extension(state): Extension<Arc<InternalState>>,
    headers: HeaderMap,
    Path(workshop_id): Path<Uuid>,
    Json(payload): Json<Value>,
) -> Result<(StatusCode, Json<Value>), InternalError> {
    let raw_key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    enqueue_inventory_capture(&state, workshop_id, payload, raw_key, (state.trace)())
        .await
        .map(|(status, body)| (status, Json(body)))
}

async fn product_lookup_handler(
    Extension(state): Extension<Arc<InternalState>>,
    Extension(effects): Extension<Arc<dyn InternalEffects>>,
    Path(workshop_id): Path<Uuid>,
    Json(payload): Json<Value>,
) -> Result<(StatusCode, Json<Value>), InternalError> {
    dispatch_product_lookup(&state, effects.as_ref(), workshop_id, &payload)
        .await
        .map(|(status, body)| (status, Json(body)))
}

async fn webshop_transactional_mail_handler(
    Extension(state): Extension<Arc<InternalState>>,
    headers: HeaderMap,
    Path(workshop_id): Path<Uuid>,
    Json(body): Json<TransactionalMailBody>,
) -> Result<(StatusCode, Json<Value>), InternalError> {
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| {
            (1..=255).contains(&value.len())
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
                })
        })
        .ok_or(InternalError::Precondition("Idempotency-Key is required"))?;
    enqueue_transactional_mail(&state, workshop_id, idempotency_key, body, (state.trace)())
        .await
        .map(|(status, body)| (status, Json(body)))
}

async fn mail_event_handler(
    Extension(state): Extension<Arc<InternalState>>,
    Json(body): Json<MailDeliveryEventBody>,
) -> Result<StatusCode, InternalError> {
    record_mail_event(&state, body, OffsetDateTime::now_utc()).await
}

/// External operations intentionally kept behind the binary adapter.
pub trait InternalEffects: Send + Sync {
    /// Verifies a closed OIDC token request.
    fn verify_id_token<'a>(&'a self, command: &'a VerifyIdTokenCommand)
    -> EffectFuture<'a, String>;
    /// Executes one product lookup against the named provider.
    fn product_lookup<'a>(&'a self, provider: &'a str, gtin14: &'a str) -> EffectFuture<'a, Value>;
}

/// Boxed future returned by [`InternalEffects`].
pub type EffectFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, InternalEffectError>> + Send + 'a>>;

/// Bounded external-effect failure.
#[derive(Debug, Error)]
pub enum InternalEffectError {
    /// The OIDC assertion is invalid.
    #[error("identity assertion is unauthorized")]
    Unauthorized,
    /// The internal provider is unavailable or rejected its contract.
    #[error("internal provider is unavailable")]
    Unavailable,
}

/// Bounded tenant-bridge authorization failure.
#[derive(Debug, Error)]
pub enum TenantBridgeAuthorizationError {
    /// The bearer, workshop service, or resolved credential did not authenticate.
    #[error("tenant bridge is unauthenticated")]
    Unauthenticated,
    /// PostgreSQL failed while reading the credential reference.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Authenticates a tenant bridge using its exact durable Odoo credential.
///
/// The resolver is invoked at most once and only after the bearer grammar and
/// durable workshop service have both been validated.
pub async fn authorize_tenant_bridge(
    credentials: &TenantBridgeCredentialStore,
    workshop_id: Uuid,
    authorization: Option<&str>,
    resolve: impl FnOnce(&str) -> Option<String>,
) -> Result<(), TenantBridgeAuthorizationError> {
    let supplied = authorization
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(TenantBridgeAuthorizationError::Unauthenticated)?;
    let reference = credentials
        .reference(workshop_id)
        .await?
        .ok_or(TenantBridgeAuthorizationError::Unauthenticated)?;
    let Some(expected) = resolve(&reference) else {
        // The caller only sees "unauthenticated"; without this line a file the
        // API cannot open looks exactly like a wrong credential.
        tracing::error!(
            %workshop_id,
            error_class = "workshop_credential_unavailable",
            "the workshop credential could not be read"
        );
        return Err(TenantBridgeAuthorizationError::Unauthenticated);
    };
    if exact_tenant_bridge_bearer(supplied.as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err(TenantBridgeAuthorizationError::Unauthenticated)
    }
}

fn exact_tenant_bridge_bearer(supplied: &[u8], expected: &[u8]) -> bool {
    let mut difference = supplied.len() ^ expected.len();
    for index in 0..supplied.len().max(expected.len()) {
        difference |= usize::from(
            supplied.get(index).copied().unwrap_or_default()
                ^ expected.get(index).copied().unwrap_or_default(),
        );
    }
    difference == 0
}

/// Bounded internal-application failure.
#[derive(Debug, Error)]
pub enum InternalError {
    /// Request validation failed.
    #[error("internal request validation failed")]
    Validation(&'static str),
    /// A required request precondition is absent.
    #[error("internal request precondition failed")]
    Precondition(&'static str),
    /// The requested module is disabled.
    #[error("internal capability is disabled")]
    Forbidden,
    /// The durable resource does not exist.
    #[error("internal resource was not found")]
    NotFound,
    /// Existing idempotency identity has different content.
    #[error("internal idempotency identity conflicts")]
    Conflict(&'static str),
    /// A closed persistence/provider contract returned impossible data.
    #[error("internal contract drift")]
    ContractDrift,
    /// A durable commit or post-effect finalization may already have succeeded.
    #[error("internal operation outcome is unknown")]
    UnknownOutcome,
    /// PostgreSQL rejected the bounded workflow.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// External effect failed.
    #[error(transparent)]
    Effect(#[from] InternalEffectError),
}

impl IntoResponse for InternalError {
    fn into_response(self) -> Response {
        let error = match self {
            Self::Validation(message) => crate::error::ApiErrorKind::Validation(message),
            Self::Precondition(message) => crate::error::ApiErrorKind::Precondition(message),
            Self::Forbidden => crate::error::ApiErrorKind::Forbidden,
            Self::NotFound => crate::error::ApiErrorKind::NotFound,
            Self::Conflict(message) => crate::error::ApiErrorKind::Conflict(message),
            Self::Effect(InternalEffectError::Unauthorized) => {
                crate::error::ApiErrorKind::Unauthenticated
            }
            Self::Effect(InternalEffectError::Unavailable) => crate::error::ApiErrorKind::Internal(
                crate::error::BoundedInternalError::new(["upstream_unavailable"], false),
            ),
            Self::ContractDrift => crate::error::ApiErrorKind::Internal(
                crate::error::BoundedInternalError::new(["contract_drift"], false),
            ),
            Self::UnknownOutcome => crate::error::ApiErrorKind::Internal(
                crate::error::BoundedInternalError::new(["unknown_outcome"], false),
            ),
            Self::Persistence(_) => crate::error::ApiErrorKind::Internal(
                crate::error::BoundedInternalError::new(["database"], false),
            ),
        };
        crate::error::into_response(error)
    }
}

fn persistence_error(error: PersistenceError) -> InternalError {
    if error == PersistenceError::AmbiguousCommit {
        InternalError::UnknownOutcome
    } else {
        InternalError::Persistence(error)
    }
}

fn product_finalize_error(error: ProductLookupFinalizeError) -> InternalError {
    match error {
        ProductLookupFinalizeError::LeaseLost | ProductLookupFinalizeError::UnknownOutcome => {
            InternalError::UnknownOutcome
        }
        ProductLookupFinalizeError::Persistence(error) => persistence_error(error),
    }
}

/// OIDC token verification request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyIdTokenBody {
    id_token: String,
    access_token: String,
    nonce: String,
}

/// Verified OIDC subject.
#[derive(Serialize)]
pub struct VerifiedIdTokenResponse {
    /// Exact verified subject.
    pub subject: String,
}

/// Validated OIDC effect input.
pub struct VerifyIdTokenCommand {
    /// Raw ID token.
    id_token: String,
    /// Bound access token.
    access_token: String,
    /// Expected nonce.
    nonce: String,
    /// Trusted path-derived audience.
    audience: String,
}

impl VerifyIdTokenCommand {
    /// Returns the bounded ID token.
    #[must_use]
    pub fn id_token(&self) -> &str {
        &self.id_token
    }
    /// Returns the bound access token.
    #[must_use]
    pub fn access_token(&self) -> &str {
        &self.access_token
    }
    /// Returns the validated nonce.
    #[must_use]
    pub fn nonce(&self) -> &str {
        &self.nonce
    }
    /// Returns the trusted path-derived audience.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }
}

/// Validates a raw body after route authorization and prepares the OIDC effect.
pub fn prepare_id_token(
    workshop_id: Uuid,
    bytes: &[u8],
) -> Result<VerifyIdTokenCommand, InternalError> {
    if bytes.is_empty() || bytes.len() > ID_TOKEN_REQUEST_MAX_BYTES {
        return Err(InternalError::Validation(
            "ID-token verification body is invalid",
        ));
    }
    let body: VerifyIdTokenBody = serde_json::from_slice(bytes)
        .map_err(|_| InternalError::Validation("ID-token verification body is invalid"))?;
    if body.id_token.is_empty()
        || body.id_token.len() > 64 * 1024
        || body.access_token.is_empty()
        || body.access_token.len() > 64 * 1024
        || body.nonce.is_empty()
        || body.nonce.len() > 1024
        || body.nonce.chars().any(char::is_control)
    {
        return Err(InternalError::Validation(
            "ID-token verification body is invalid",
        ));
    }
    Ok(VerifyIdTokenCommand {
        id_token: body.id_token,
        access_token: body.access_token,
        nonce: body.nonce,
        audience: format!("mb-odoo-{}", workshop_id.simple()),
    })
}

/// Dispatches OIDC verification through the production-used effect seam.
pub async fn dispatch_id_token(
    effects: &dyn InternalEffects,
    command: &VerifyIdTokenCommand,
) -> Result<VerifiedIdTokenResponse, InternalError> {
    Ok(VerifiedIdTokenResponse {
        subject: effects.verify_id_token(command).await?,
    })
}

/// Mail-delivery event request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailDeliveryEventBody {
    schema_version: u8,
    event_id: Uuid,
    sns_message_id: Uuid,
    email_id: Uuid,
    delivery_id: Uuid,
    domain_id: Uuid,
    event_type: String,
    created_at: String,
}

/// Validates and records an authenticated delivery event.
pub async fn record_mail_event(
    state: &InternalState,
    body: MailDeliveryEventBody,
    now: OffsetDateTime,
) -> Result<StatusCode, InternalError> {
    if body.schema_version != 1
        || !matches!(
            body.event_type.as_str(),
            "email_queued"
                | "email_deferred"
                | "email_delivered"
                | "email_dropped"
                | "email_spam"
                | "email_mailbox_not_found"
                | "email_blocklisted"
        )
    {
        return Err(InternalError::Validation("mail delivery event is invalid"));
    }
    let occurred_at = OffsetDateTime::parse(&body.created_at, &Rfc3339)
        .map_err(|_| InternalError::Validation("mail delivery event timestamp is invalid"))?;
    if occurred_at > now + time::Duration::minutes(5) {
        return Err(InternalError::Validation(
            "mail delivery event timestamp is invalid",
        ));
    }
    match state
        .persistence
        .record_mail_event(&MailEvent {
            event_id: body.event_id,
            delivery_id: body.delivery_id,
            email_id: body.email_id,
            sns_message_id: body.sns_message_id,
            domain_id: body.domain_id,
            event_type: &body.event_type,
            occurred_at,
        })
        .await?
        .as_str()
    {
        "created" => Ok(StatusCode::CREATED),
        "replayed" | "ignored" => Ok(StatusCode::NO_CONTENT),
        "conflict" => Err(InternalError::Conflict(
            "delivery event identity was already used for different content",
        )),
        _ => Err(InternalError::ContractDrift),
    }
}

/// Transactional mail attachment.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionalMailAttachment {
    name: String,
    content_type: String,
    content_base64: String,
}

/// Transactional mail request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionalMailBody {
    source_key: String,
    recipient: String,
    subject: String,
    text: String,
    html: String,
    sender_name: String,
    reply_to: String,
    model: String,
    #[serde(default)]
    attachments: Vec<TransactionalMailAttachment>,
}

/// Validates and durably admits a transactional mail.
pub async fn enqueue_transactional_mail(
    state: &InternalState,
    workshop_id: Uuid,
    idempotency_key: &str,
    body: TransactionalMailBody,
    trace: W3cTraceContext,
) -> Result<(StatusCode, Value), InternalError> {
    if idempotency_key != body.source_key
        || !(1..=255).contains(&body.source_key.len())
        || !body
            .source_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
    {
        return Err(InternalError::Validation("source_key is invalid"));
    }
    if !matches!(
        body.model.as_str(),
        "sale.order" | "account.move" | "stock.picking" | "mb.webshop.return"
    ) {
        return Err(InternalError::Validation(
            "model is not an approved webshop transactional source",
        ));
    }
    let recipient = normalize_email(&body.recipient).map_err(InternalError::Validation)?;
    let reply_to = normalize_email(&body.reply_to).map_err(InternalError::Validation)?;
    if body.sender_name.trim().is_empty()
        || body.sender_name.len() > 100
        || body.sender_name.chars().any(char::is_control)
        || body.subject.trim().is_empty()
        || body.subject.len() > 255
        || body.subject.chars().any(char::is_control)
        || body.text.len() > 256 * 1024
        || body.html.len() > 512 * 1024
        || (body.text.trim().is_empty() && body.html.trim().is_empty())
        || body.text.contains('\0')
        || body.html.contains('\0')
    {
        return Err(InternalError::Validation(
            "transactional mail content is invalid or exceeds its bound",
        ));
    }
    if body.attachments.len() > 5 {
        return Err(InternalError::Validation(
            "too many transactional mail attachments",
        ));
    }
    let mut total = 0usize;
    for item in &body.attachments {
        if item.name.is_empty()
            || item.name.len() > 255
            || item.name.contains('/')
            || item.name.contains('\\')
            || item.name.chars().any(char::is_control)
            || item.content_type.is_empty()
            || item.content_type.len() > 127
            || item
                .content_type
                .chars()
                .any(|c| c.is_control() || c.is_ascii_whitespace())
            || base64::engine::general_purpose::STANDARD
                .decode(&item.content_base64)
                .map(|v| {
                    total = total.saturating_add(v.len());
                })
                .is_err()
        {
            return Err(InternalError::Validation(
                "transactional mail attachment is invalid",
            ));
        }
    }
    if total > 8 * 1024 * 1024 {
        return Err(InternalError::Validation(
            "transactional mail attachments exceed 8 MiB",
        ));
    }
    let payload = json!({"content":{"subject":body.subject,"text":body.text,"html":body.html},"sender_name":body.sender_name,"reply_to":reply_to,"model":body.model,"attachments":body.attachments});
    match state
        .persistence
        .enqueue_transactional_mail(workshop_id, &body.source_key, &recipient, &payload, trace)
        .await
        .map_err(persistence_error)?
    {
        TransactionalMailAdmission::ModuleDisabled => Err(InternalError::Forbidden),
        TransactionalMailAdmission::Suppressed => Err(InternalError::Conflict(
            "recipient is suppressed by a delivery failure",
        )),
        TransactionalMailAdmission::Conflict => Err(InternalError::Conflict(
            "source_key was already used for different mail content",
        )),
        TransactionalMailAdmission::Accepted {
            outbox_id,
            operation_id,
        } => Ok((
            StatusCode::ACCEPTED,
            json!({"outbox_id":outbox_id,"operation_id":operation_id}),
        )),
    }
}

/// Validates and admits a Paperless event.
pub async fn enqueue_paperless(
    state: &InternalState,
    workshop_id: Uuid,
    payload: &Value,
    trace: W3cTraceContext,
) -> Result<(StatusCode, Value), InternalError> {
    let document_id = payload
        .get("document_id")
        .and_then(Value::as_i64)
        .filter(|v| *v > 0)
        .ok_or(InternalError::Validation("document_id is required"))?;
    let key = format!(
        "paperless:{workshop_id}:{document_id}:{}",
        payload
            .get("revision")
            .and_then(Value::as_str)
            .unwrap_or("current")
    );
    match state
        .persistence
        .enqueue_paperless(workshop_id, document_id, &key, trace)
        .await
        .map_err(persistence_error)?
    {
        Some(operation) => Ok((StatusCode::ACCEPTED, json!({"operation_id":operation}))),
        None => Ok((StatusCode::OK, json!({"ignored":true}))),
    }
}

/// Validates and admits an inventory capture.
pub async fn enqueue_inventory_capture(
    state: &InternalState,
    workshop_id: Uuid,
    payload: Value,
    raw_idempotency_key: Option<String>,
    trace: W3cTraceContext,
) -> Result<(StatusCode, Value), InternalError> {
    validate_inventory_capture(&payload)?;
    let capture_id = payload
        .get("capture_id")
        .and_then(Value::as_str)
        .and_then(|v| Uuid::parse_str(v).ok())
        .ok_or(InternalError::Validation("capture_id must be a UUID"))?;
    if !state
        .persistence
        .inventory_capture_enabled(workshop_id)
        .await?
    {
        return Err(InternalError::Forbidden);
    }
    let key = raw_idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|value| {
            (1..=255).contains(&value.len())
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
                })
        })
        .ok_or(InternalError::Precondition("Idempotency-Key is required"))?;
    let operation = state
        .persistence
        .enqueue_inventory_capture(workshop_id, &payload, key, trace)
        .await
        .map_err(persistence_error)?;
    Ok((
        StatusCode::ACCEPTED,
        json!({"operation_id":operation,"capture_id":capture_id}),
    ))
}

fn validate_inventory_capture(payload: &Value) -> Result<(), InternalError> {
    let object = payload
        .as_object()
        .filter(|v| {
            v.len() == 4
                && v.keys()
                    .all(|k| matches!(k.as_str(), "capture_id" | "assets" | "task" | "hints"))
        })
        .ok_or(InternalError::Validation(
            "inventory capture payload is invalid",
        ))?;
    object
        .get("hints")
        .and_then(Value::as_object)
        .filter(|v| {
            v.len() <= 4
                && v.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "brand" | "languages" | "allow_ai" | "provider_order"
                    )
                })
                && v.get("brand")
                    .is_none_or(|x| x.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 100))
                && v.get("languages").is_none_or(|x| {
                    x.as_array().is_some_and(|a| {
                        a.len() <= 5
                            && a.iter()
                                .all(|x| x.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 16))
                    })
                })
                && v.get("allow_ai").is_none_or(Value::is_boolean)
                && v.get("provider_order").is_none_or(|x| {
                    x.as_array().is_some_and(|a| {
                        a.len() <= 2
                            && a.iter().all(|x| {
                                x.as_str().is_some_and(|s| {
                                    matches!(s, "azure" | "gemini" | "openai" | "claude")
                                })
                            })
                            && (a.len() < 2 || a[0] != a[1])
                    })
                })
        })
        .ok_or(InternalError::Validation(
            "inventory capture hints are invalid",
        ))?;
    if payload.get("task").and_then(Value::as_str) != Some("inventory_label") {
        return Err(InternalError::Validation("task must be inventory_label"));
    }
    let assets = payload
        .get("assets")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty() && a.len() <= 2)
        .ok_or(InternalError::Validation("one or two assets are required"))?;
    for asset in assets {
        let valid = asset
            .get("asset_id")
            .and_then(Value::as_str)
            .is_some_and(|v| Uuid::parse_str(v).is_ok())
            && matches!(
                asset.get("role").and_then(Value::as_str),
                Some("front" | "lot_detail" | "crop" | "ocr_variant")
            )
            && asset
                .get("content_sha256")
                .and_then(Value::as_str)
                .is_some_and(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
            && asset.as_object().is_some_and(|v| v.len() == 3);
        if !valid {
            return Err(InternalError::Validation("asset descriptor is invalid"));
        }
    }
    Ok(())
}

/// Performs a cache-coalesced product lookup through the effect seam.
pub async fn dispatch_product_lookup(
    state: &InternalState,
    effects: &dyn InternalEffects,
    workshop_id: Uuid,
    payload: &Value,
) -> Result<(StatusCode, Value), InternalError> {
    let object = payload
        .as_object()
        .filter(|v| v.len() == 1 && v.contains_key("gtin14"))
        .ok_or(InternalError::Validation(
            "product lookup payload is invalid",
        ))?;
    let gtin14 = object
        .get("gtin14")
        .and_then(Value::as_str)
        .filter(|v| valid_gtin14(v))
        .ok_or(InternalError::Validation("gtin14 must be checksum-valid"))?;
    let reply = |cache: &str, candidates: Value| json!({"provider":PRODUCT_LOOKUP_PROVIDER,"schema_version":PRODUCT_LOOKUP_SCHEMA_VERSION,"gtin14":gtin14,"cache":cache,"candidates":candidates});
    let lease = match state
        .persistence
        .prepare_product_lookup(
            workshop_id,
            PRODUCT_LOOKUP_PROVIDER,
            PRODUCT_LOOKUP_SCHEMA_VERSION,
            gtin14,
        )
        .await
        .map_err(persistence_error)?
    {
        ProductLookupPreparation::ModuleDisabled => return Err(InternalError::Forbidden),
        ProductLookupPreparation::Hit(v) => return Ok((StatusCode::OK, reply("hit", v))),
        ProductLookupPreparation::CoalescedHit(v) => {
            return Ok((StatusCode::OK, reply("coalesced_hit", v)));
        }
        ProductLookupPreparation::Filling => {
            return Ok((
                StatusCode::ACCEPTED,
                json!({"provider":PRODUCT_LOOKUP_PROVIDER,"schema_version":PRODUCT_LOOKUP_SCHEMA_VERSION,"gtin14":gtin14,"cache":"filling","retry_after_seconds":2}),
            ));
        }
        ProductLookupPreparation::Execute(v) => v,
    };
    let response = match effects
        .product_lookup(PRODUCT_LOOKUP_PROVIDER, gtin14)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            state
                .persistence
                .fail_product_lookup(lease, "provider_unavailable")
                .await
                .map_err(product_finalize_error)?;
            return Err(e.into());
        }
    };
    let candidates = response
        .get("candidates")
        .and_then(Value::as_array)
        .filter(|v| v.len() <= 5 && v.iter().all(Value::is_object))
        .cloned();
    let valid = response.get("provider").and_then(Value::as_str) == Some(PRODUCT_LOOKUP_PROVIDER)
        && response.get("schema_version").and_then(Value::as_i64)
            == Some(i64::from(PRODUCT_LOOKUP_SCHEMA_VERSION))
        && response.get("gtin14").and_then(Value::as_str) == Some(gtin14);
    let Some(candidates) = candidates.filter(|_| valid) else {
        state
            .persistence
            .fail_product_lookup(lease, "contract_drift")
            .await
            .map_err(product_finalize_error)?;
        return Err(InternalError::ContractDrift);
    };
    let candidates = Value::Array(candidates);
    state
        .persistence
        .complete_product_lookup(
            lease,
            &candidates,
            !candidates.as_array().is_none_or(Vec::is_empty),
        )
        .await
        .map_err(product_finalize_error)?;
    Ok((StatusCode::OK, reply("miss", candidates)))
}

/// Enqueues an internal tenant reconciliation.
pub async fn reconcile_tenant(
    state: &InternalState,
    workshop_id: Uuid,
    key: &str,
    trace: W3cTraceContext,
) -> Result<(StatusCode, Value), InternalError> {
    match state
        .persistence
        .enqueue_reconciliation(workshop_id, &state.tenant_domain, None, key, trace)
        .await
    {
        Ok(id) => Ok((StatusCode::ACCEPTED, json!({"operation_id":id}))),
        Err(ReconciliationError::NotFound) => Err(InternalError::NotFound),
        Err(ReconciliationError::Persistence(e)) => Err(persistence_error(e)),
    }
}

/// Entitlement acknowledgement body.
#[derive(Deserialize)]
pub struct EntitlementAck {
    /// Monotonic observed epoch.
    pub version: i64,
    /// Closed service name.
    pub service: String,
}

/// Applies an internal entitlement acknowledgement.
pub async fn acknowledge_entitlement(
    state: &InternalState,
    workshop_id: Uuid,
    body: EntitlementAck,
) -> Result<StatusCode, InternalError> {
    if !matches!(body.service.as_str(), "odoo" | "paperless") {
        return Err(InternalError::Validation("unknown service"));
    }
    let version = i32::try_from(body.version)
        .map_err(|_| InternalError::Validation("version out of range"))?;
    state
        .persistence
        .acknowledge_entitlement(workshop_id, &body.service, version)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Returns whether a GTIN-14 has valid digits and check digit.
#[must_use]
pub fn valid_gtin14(value: &str) -> bool {
    if value.len() != 14 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let digits = value.bytes().map(|b| b - b'0').collect::<Vec<_>>();
    let sum = digits[..13]
        .iter()
        .rev()
        .enumerate()
        .map(|(i, d)| u32::from(*d) * if i % 2 == 0 { 3 } else { 1 })
        .sum::<u32>();
    ((10 - sum % 10) % 10) as u8 == digits[13]
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Recording;
    impl InternalEffects for Recording {
        fn verify_id_token<'a>(&'a self, c: &'a VerifyIdTokenCommand) -> EffectFuture<'a, String> {
            Box::pin(async move { Ok(format!("{}:{}", c.audience(), c.nonce())) })
        }
        fn product_lookup<'a>(&'a self, _: &'a str, _: &'a str) -> EffectFuture<'a, Value> {
            Box::pin(async { Ok(json!({})) })
        }
    }
    #[tokio::test]
    async fn production_dispatch_passes_trusted_audience_and_nonce() {
        let id = Uuid::new_v4();
        let body = json!({"id_token":"i","access_token":"a","nonce":"n"}).to_string();
        let command = prepare_id_token(id, body.as_bytes()).unwrap();
        let response = dispatch_id_token(&Recording, &command).await.unwrap();
        assert_eq!(response.subject, format!("mb-odoo-{}:n", id.simple()));
    }
    #[test]
    fn gtin_and_capture_validation_are_semantic() {
        assert!(valid_gtin14("00012345600012"));
        assert!(!valid_gtin14("00012345600013"));
        assert!(validate_inventory_capture(&json!({"capture_id":Uuid::new_v4(),"assets":[{"asset_id":Uuid::new_v4(),"role":"front","content_sha256":"a".repeat(64)}],"task":"inventory_label","hints":{}})).is_ok());
    }

    #[test]
    fn ambiguous_commits_and_lost_post_effect_leases_are_not_retryable_failures() {
        assert!(matches!(
            persistence_error(PersistenceError::AmbiguousCommit),
            InternalError::UnknownOutcome
        ));
        assert!(matches!(
            product_finalize_error(ProductLookupFinalizeError::LeaseLost),
            InternalError::UnknownOutcome
        ));
        assert!(matches!(
            product_finalize_error(ProductLookupFinalizeError::UnknownOutcome),
            InternalError::UnknownOutcome
        ));
        assert!(matches!(
            persistence_error(PersistenceError::Serialization),
            InternalError::Persistence(PersistenceError::Serialization)
        ));
    }

    #[test]
    fn tenant_bridge_comparison_is_exact_and_length_safe() {
        assert!(exact_tenant_bridge_bearer(
            b"bridge-secret",
            b"bridge-secret"
        ));
        assert!(!exact_tenant_bridge_bearer(
            b"bridge-secret",
            b"bridge-secret-extra"
        ));
        assert!(!exact_tenant_bridge_bearer(
            b"Bridge-secret",
            b"bridge-secret"
        ));
    }
}
