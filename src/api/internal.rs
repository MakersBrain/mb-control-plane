//! Compatibility facade for package-owned internal API workflows.

use super::*;
use control_api::internal::{
    EffectFuture, EntitlementAck, InternalEffectError, InternalEffects, InternalError,
    InternalState, MailDeliveryEventBody, TransactionalMailBody, VerifyIdTokenCommand,
};
use control_persistence::api_internal::InternalPersistence;

use super::routes::{InternalRouteAccess, InternalRouteAuthority};

fn application_state(state: &AppState) -> InternalState {
    InternalState::new(
        InternalPersistence::new(
            control_persistence::Store::from_existing_pool(state.store.pool().clone()),
            state.tenant_store.clone(),
        ),
        state.tenant_domain.clone(),
    )
}

fn application_error(error: InternalError) -> ApiError {
    match error {
        InternalError::Validation(message) => ApiError::Validation(message),
        InternalError::Precondition(message) => ApiError::Precondition(message),
        InternalError::Forbidden => ApiError::Forbidden,
        InternalError::NotFound => ApiError::NotFound,
        InternalError::Conflict(message) => ApiError::Conflict(message),
        InternalError::Effect(InternalEffectError::Unauthorized) => ApiError::Unauthenticated,
        InternalError::Persistence(control_persistence::PersistenceError::NotFound) => {
            ApiError::NotFound
        }
        error @ (InternalError::Effect(InternalEffectError::Unavailable)
        | InternalError::ContractDrift
        | InternalError::UnknownOutcome
        | InternalError::Persistence(_)) => ApiError::Internal(error.into()),
    }
}

struct RootInternalEffects<'a>(&'a AppState);

impl InternalEffects for RootInternalEffects<'_> {
    fn verify_id_token<'a>(
        &'a self,
        command: &'a VerifyIdTokenCommand,
    ) -> EffectFuture<'a, String> {
        Box::pin(async move {
            self.0
                .auth
                .verify_id_token(
                    command.id_token(),
                    command.access_token(),
                    command.nonce(),
                    command.audience(),
                )
                .await
                .map(|identity| identity.subject)
                .map_err(|error| match error {
                    control_api::authentication::AuthenticationError::Unauthenticated => {
                        InternalEffectError::Unauthorized
                    }
                    control_api::authentication::AuthenticationError::MetadataUnavailable
                    | control_api::authentication::AuthenticationError::InvalidClient
                    | control_api::authentication::AuthenticationError::Persistence => {
                        InternalEffectError::Unavailable
                    }
                })
        })
    }

    fn product_lookup<'a>(&'a self, provider: &'a str, gtin14: &'a str) -> EffectFuture<'a, Value> {
        Box::pin(async move {
            self.0
                .extraction_broker
                .product_lookup(provider, gtin14)
                .await
                .map_err(|_| InternalEffectError::Unavailable)
        })
    }
}

pub(super) async fn verify_odoo_id_token(
    State(state): State<Arc<AppState>>,
    Extension(authority): Extension<InternalRouteAuthority>,
    Path(workshop_id): Path<Uuid>,
    body: bytes::Bytes,
) -> ApiResult<Json<control_api::internal::VerifiedIdTokenResponse>> {
    authority.require(InternalRouteAccess::TenantBridgePath, Some(workshop_id))?;
    let command =
        control_api::internal::prepare_id_token(workshop_id, &body).map_err(application_error)?;
    control_api::internal::dispatch_id_token(&RootInternalEffects(&state), &command)
        .await
        .map(Json)
        .map_err(application_error)
}

pub(super) async fn mail_delivery_event(
    State(state): State<Arc<AppState>>,
    Extension(authority): Extension<InternalRouteAuthority>,
    Json(body): Json<MailDeliveryEventBody>,
) -> ApiResult<StatusCode> {
    authority.require(InternalRouteAccess::MailEventGateway, None)?;
    control_api::internal::record_mail_event(
        &application_state(&state),
        body,
        OffsetDateTime::now_utc(),
    )
    .await
    .map_err(application_error)
}

pub(super) async fn webshop_transactional_mail(
    State(state): State<Arc<AppState>>,
    Extension(authority): Extension<InternalRouteAuthority>,
    headers: HeaderMap,
    Path(workshop_id): Path<Uuid>,
    Json(body): Json<TransactionalMailBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    authority.require(InternalRouteAccess::TenantBridgePath, Some(workshop_id))?;
    let key = idempotency(&headers)?;
    let (status, body) = control_api::internal::enqueue_transactional_mail(
        &application_state(&state),
        workshop_id,
        key,
        body,
        crate::telemetry::current_trace_context(),
    )
    .await
    .map_err(application_error)?;
    Ok((status, Json(body)))
}

pub(super) async fn paperless_event(
    State(state): State<Arc<AppState>>,
    Extension(authority): Extension<InternalRouteAuthority>,
    Path(workshop_id): Path<Uuid>,
    Json(payload): Json<Value>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    authority.require(InternalRouteAccess::TenantBridgePath, Some(workshop_id))?;
    let (status, body) = control_api::internal::enqueue_paperless(
        &application_state(&state),
        workshop_id,
        &payload,
        crate::telemetry::current_trace_context(),
    )
    .await
    .map_err(application_error)?;
    Ok((status, Json(body)))
}

pub(super) async fn inventory_capture(
    State(state): State<Arc<AppState>>,
    Extension(authority): Extension<InternalRouteAuthority>,
    headers: HeaderMap,
    Path(workshop_id): Path<Uuid>,
    Json(payload): Json<Value>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    authority.require(InternalRouteAccess::TenantBridgePath, Some(workshop_id))?;
    let raw_key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let (status, body) = control_api::internal::enqueue_inventory_capture(
        &application_state(&state),
        workshop_id,
        payload,
        raw_key,
        crate::telemetry::current_trace_context(),
    )
    .await
    .map_err(application_error)?;
    Ok((status, Json(body)))
}

pub(super) async fn inventory_product_lookup(
    State(state): State<Arc<AppState>>,
    Extension(authority): Extension<InternalRouteAuthority>,
    Path(workshop_id): Path<Uuid>,
    Json(payload): Json<Value>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    authority.require(InternalRouteAccess::TenantBridgePath, Some(workshop_id))?;
    let (status, body) = control_api::internal::dispatch_product_lookup(
        &application_state(&state),
        &RootInternalEffects(&state),
        workshop_id,
        &payload,
    )
    .await
    .map_err(application_error)?;
    Ok((status, Json(body)))
}

#[cfg(test)]
pub(crate) fn valid_gtin14(value: &str) -> bool {
    control_api::internal::valid_gtin14(value)
}

pub(super) async fn reconcile_tenant(
    State(state): State<Arc<AppState>>,
    Extension(authority): Extension<InternalRouteAuthority>,
    Path(workshop_id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    authority.require(InternalRouteAccess::InternalService, None)?;
    let correlation = Uuid::new_v4();
    let (status, body) = control_api::internal::reconcile_tenant(
        &application_state(&state),
        workshop_id,
        &format!("manual:{correlation}"),
        crate::telemetry::current_trace_context(),
    )
    .await
    .map_err(application_error)?;
    Ok((status, Json(body)))
}

pub(super) async fn ack_entitlement(
    State(state): State<Arc<AppState>>,
    Extension(authority): Extension<InternalRouteAuthority>,
    Path(workshop_id): Path<Uuid>,
    Json(body): Json<EntitlementAck>,
) -> ApiResult<StatusCode> {
    authority.require(InternalRouteAccess::InternalService, None)?;
    control_api::internal::acknowledge_entitlement(&application_state(&state), workshop_id, body)
        .await
        .map_err(application_error)
}
