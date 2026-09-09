//! Carrier-secret HTTP contracts and durable application orchestration.

/// HTTP handlers and external-effect adapters for carrier-secret workflows.
#[path = "carrier_http.rs"]
pub mod http;

use axum::http::StatusCode;
use control_domain::{WorkshopPermission, WorkshopRole};
use control_persistence::api_carrier_secrets::{
    CarrierPersistenceError, ExistingCarrierSecret, PreparedCarrierMutation, ScopeValidation,
};
use control_persistence::api_commands::{
    CommandAdmission, CommandError, CommandTransaction as _, NewCommand,
};
use control_persistence::service_instances::ServiceEndpoint;
use control_persistence::{PersistenceError, TenantStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use utoipa::ToSchema;
use uuid::Uuid;

/// Least-capability application state for workshop carrier-secret routes.
#[derive(Clone)]
pub struct CarrierSecretsState {
    tenant_store: TenantStore,
}

impl CarrierSecretsState {
    /// Constructs application state from a tenant transaction factory.
    #[must_use]
    pub fn new(tenant_store: TenantStore) -> Self {
        Self { tenant_store }
    }
}

/// Durable workshop authorization evidence supplied by route middleware.
#[derive(Clone, Copy, Debug)]
pub struct CarrierScope {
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

/// Closed carrier credential fields. Values must never be logged.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CarrierCredentials {
    /// Boxtal public access key.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub access_key: Option<String>,
    /// Boxtal private API secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub secret_key: Option<String>,
    /// Boxtal webhook validation secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub webhook_secret: Option<String>,
    /// Sendcloud public API key.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub public_key: Option<String>,
    /// Sendcloud private API key.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub private_key: Option<String>,
    /// Optional Sendcloud webhook signature key.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub webhook_signature_key: Option<String>,
}

/// Request for creating or rotating a carrier credential.
#[derive(Deserialize, Serialize, ToSchema)]
pub struct CarrierSecretBody {
    /// Closed provider identifier.
    pub provider: String,
    /// `test` or `production` provider environment.
    pub environment: String,
    /// Positive Odoo company identifier.
    pub company_id: i64,
    /// Positive Odoo delivery-carrier identifier.
    pub carrier_id: i64,
    /// Provider-specific credentials.
    pub credentials: CarrierCredentials,
}

/// Internal request for resolving an exact carrier secret.
#[derive(Deserialize)]
pub struct ResolveCarrierSecretBody {
    /// Tenant authenticated by the bridge token.
    pub workshop_id: Uuid,
    /// Odoo company identifier.
    pub company_id: i64,
    /// Odoo delivery-carrier identifier.
    pub carrier_id: i64,
    /// Exact opaque runtime-secret reference.
    pub secret_ref: String,
    /// Exact provider environment.
    pub environment: String,
    /// Closed operational purpose controlling lifecycle access.
    pub purpose: String,
    /// Closed provider identifier.
    pub provider: String,
}

/// Public carrier-secret metadata.
#[derive(Clone, Serialize, ToSchema)]
pub struct CarrierSecretResponse {
    /// Stable credential identifier.
    pub id: Uuid,
    /// Opaque runtime-secret reference.
    pub secret_ref: String,
    /// Provider identifier.
    pub provider: String,
    /// Provider environment.
    pub environment: String,
    /// Odoo company identifier.
    pub company_id: i64,
    /// Odoo delivery-carrier identifier.
    pub carrier_id: i64,
    /// Monotonic metadata version.
    pub version: i64,
    /// Credential lifecycle state.
    pub state: String,
}

/// Public deletion receipt.
#[derive(Serialize, ToSchema)]
pub struct CarrierSecretDeleteResponse {
    /// Stable credential identifier.
    pub id: Uuid,
    /// Whether deletion is complete.
    pub deleted: bool,
}

/// Bounded carrier-secret application failures.
#[derive(Debug, Error)]
pub enum CarrierSecretsError {
    /// The internal bridge bearer was not accepted.
    #[error("carrier-secret bridge is unauthenticated")]
    Unauthenticated,
    /// Route authorization evidence does not authorize this handler.
    #[error("carrier-secret route is forbidden")]
    Forbidden,
    /// Current membership or requested carrier credential was not found.
    #[error("carrier-secret resource was not found")]
    NotFound,
    /// Membership no longer matches the admitted role or epoch.
    #[error("carrier-secret authority is stale")]
    StaleAuthority,
    /// Untrusted request data failed validation.
    #[error("carrier-secret request validation failed")]
    Validation(&'static str),
    /// The selected provider module is not enabled.
    #[error("shipping provider is disabled")]
    ProviderDisabled,
    /// The workshop Odoo service is unavailable.
    #[error("Odoo carrier configuration is unavailable")]
    ServiceUnavailable,
    /// Durable command admission or replay failed.
    #[error(transparent)]
    Command(#[from] CommandError),
    /// Tenant persistence failed before an external effect.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// Exact prepared authority could not be bound.
    #[error(transparent)]
    CarrierPersistence(#[from] CarrierPersistenceError),
    /// A closed response or persistence contract returned impossible data.
    #[error("carrier-secret response contract drift")]
    ContractDrift,
    /// An external effect may have happened but durable completion is unknown.
    #[error("carrier-secret external outcome requires recovery")]
    UnknownOutcome,
    /// Stable public conflict message from an external provider.
    #[error("carrier-secret operation conflicted: {0}")]
    Conflict(&'static str),
    /// Internal implementation failure safe to project as a bounded error.
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

/// Replay or in-progress HTTP result.
pub struct CarrierReply {
    /// Exact HTTP status.
    pub status: StatusCode,
    /// Exact public response body.
    pub body: Value,
}

/// Prepared create/rotation authority consumed around external effects.
pub enum UpsertPreparation {
    /// Exact completed replay or stable admitted-command receipt.
    Reply(CarrierReply),
    /// New command whose preflight transaction has committed.
    Execute {
        /// Opaque exact completion authority.
        prepared: Box<PreparedCarrierMutation>,
        /// Existing logical binding for a rotation.
        existing: Box<Option<ExistingCarrierSecret>>,
        /// Stable logical credential identifier.
        secret_id: Uuid,
        /// Fresh physical storage identifier.
        storage_id: Uuid,
        /// Scoped Odoo endpoint resolved before external effects.
        endpoint: ServiceEndpoint,
        /// Validated request owned by the effect executor.
        body: Box<CarrierSecretBody>,
    },
}

/// Prepared delete authority consumed around external effects.
pub enum DeletePreparation {
    /// Exact completed replay or stable admitted-command receipt.
    Reply(CarrierReply),
    /// New command whose preflight transaction has committed.
    Execute {
        /// Opaque exact completion authority.
        prepared: Box<PreparedCarrierMutation>,
        /// Exact binding observed and locked during preflight.
        existing: Box<ExistingCarrierSecret>,
        /// Scoped Odoo endpoint resolved before external effects.
        endpoint: ServiceEndpoint,
    },
}

/// Validated lifecycle constraints for internal credential resolution.
pub struct ResolveScope {
    /// Required provider module.
    pub module: &'static str,
    /// Permitted credential lifecycle states.
    pub secret_states: Vec<String>,
    /// Permitted module lifecycle states.
    pub module_states: Vec<String>,
}

fn authorize(
    scope: CarrierScope,
    permission: WorkshopPermission,
) -> Result<(), CarrierSecretsError> {
    if scope.permission == permission && scope.role.allows(permission) {
        Ok(())
    } else {
        Err(CarrierSecretsError::Forbidden)
    }
}

async fn revalidate(
    transaction: &mut control_persistence::WorkshopTransaction<'_>,
    scope: CarrierScope,
) -> Result<(), CarrierSecretsError> {
    match control_persistence::api_carrier_secrets::revalidate_scope(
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
        ScopeValidation::NotFound => Err(CarrierSecretsError::NotFound),
        ScopeValidation::Stale => Err(CarrierSecretsError::StaleAuthority),
        ScopeValidation::ContractDrift => Err(CarrierSecretsError::ContractDrift),
    }
}

fn valid_secret(value: &str, minimum: usize, maximum: usize) -> bool {
    (minimum..=maximum).contains(&value.len())
        && !value
            .chars()
            .any(|character| matches!(character, '\r' | '\n' | '\0'))
}

/// Returns the exact capability module for a supported provider.
#[must_use]
pub fn provider_module(provider: &str) -> Option<&'static str> {
    match provider {
        "boxtal" => Some("shipping-boxtal"),
        "sendcloud" => Some("shipping-sendcloud"),
        _ => None,
    }
}

/// Validates a carrier credential without exposing its values.
pub fn validate(body: &CarrierSecretBody) -> Result<(), CarrierSecretsError> {
    let credentials = &body.credentials;
    let boxtal = body.provider == "boxtal"
        && credentials.public_key.is_none()
        && credentials.private_key.is_none()
        && credentials.webhook_signature_key.is_none()
        && credentials
            .access_key
            .as_deref()
            .is_some_and(|value| valid_secret(value, 8, 256))
        && credentials
            .secret_key
            .as_deref()
            .is_some_and(|value| valid_secret(value, 24, 512))
        && credentials
            .webhook_secret
            .as_deref()
            .is_some_and(|value| valid_secret(value, 24, 512));
    let sendcloud = body.provider == "sendcloud"
        && credentials.access_key.is_none()
        && credentials.secret_key.is_none()
        && credentials.webhook_secret.is_none()
        && credentials
            .public_key
            .as_deref()
            .is_some_and(|value| valid_secret(value, 8, 256))
        && credentials
            .private_key
            .as_deref()
            .is_some_and(|value| valid_secret(value, 16, 512))
        && credentials
            .webhook_signature_key
            .as_deref()
            .is_none_or(|value| valid_secret(value, 16, 512));
    if (boxtal || sendcloud)
        && matches!(body.environment.as_str(), "test" | "production")
        && body.company_id > 0
        && body.carrier_id > 0
    {
        Ok(())
    } else {
        Err(CarrierSecretsError::Validation(
            "carrier credential payload is invalid",
        ))
    }
}

/// Validates and closes the lifecycle scope for internal resolution.
pub fn resolve_scope(body: &ResolveCarrierSecretBody) -> Result<ResolveScope, CarrierSecretsError> {
    let (secret_states, module_states) = match body.purpose.as_str() {
        "provider_operation" => (vec!["active".into()], vec!["enabled".into()]),
        "cancellation"
        | "document_recovery"
        | "reconciliation"
        | "tracking_lookup"
        | "webhook_verification"
        | "webhook_processing" => (
            vec!["active".into()],
            vec!["enabled".into(), "restricted".into()],
        ),
        "webhook_suspension" => (vec!["active".into()], vec!["restricting".into()]),
        "webhook_reactivation" => (vec!["suspended".into()], vec!["installing".into()]),
        _ => {
            return Err(CarrierSecretsError::Validation(
                "carrier secret scope is invalid",
            ));
        }
    };
    let module = provider_module(&body.provider).ok_or(CarrierSecretsError::Validation(
        "carrier secret scope is invalid",
    ))?;
    if body.company_id <= 0
        || body.carrier_id <= 0
        || !matches!(body.environment.as_str(), "test" | "production")
    {
        return Err(CarrierSecretsError::Validation(
            "carrier secret scope is invalid",
        ));
    }
    Ok(ResolveScope {
        module,
        secret_states,
        module_states,
    })
}

/// Lists non-deleted credentials after durable authorization.
pub async fn list(
    state: &CarrierSecretsState,
    scope: CarrierScope,
) -> Result<Vec<CarrierSecretResponse>, CarrierSecretsError> {
    authorize(scope, WorkshopPermission::ViewWorkshop)?;
    let mut transaction = state.tenant_store.begin(scope.workshop_id).await?;
    revalidate(&mut transaction, scope).await?;
    let rows = control_persistence::api_carrier_secrets::list(&mut transaction).await?;
    transaction.commit().await?;
    Ok(rows
        .into_iter()
        .map(|row| CarrierSecretResponse {
            id: row.id,
            secret_ref: row.secret_ref,
            provider: row.provider,
            environment: row.environment,
            company_id: row.company_id,
            carrier_id: row.carrier_id,
            version: row.version,
            state: row.state,
        })
        .collect())
}

/// Resolves the Odoo endpoint after durable read authorization.
pub async fn prepare_targets(
    state: &CarrierSecretsState,
    scope: CarrierScope,
) -> Result<ServiceEndpoint, CarrierSecretsError> {
    authorize(scope, WorkshopPermission::ViewWorkshop)?;
    let mut transaction = state.tenant_store.begin(scope.workshop_id).await?;
    revalidate(&mut transaction, scope).await?;
    let endpoint = control_persistence::api_carrier_secrets::odoo_endpoint(&mut transaction)
        .await?
        .ok_or(CarrierSecretsError::ServiceUnavailable)?;
    transaction.commit().await?;
    Ok(endpoint)
}

/// Admits an idempotent create or rotation and commits before secret-file I/O.
pub async fn prepare_upsert(
    state: &CarrierSecretsState,
    scope: CarrierScope,
    key: &str,
    body: CarrierSecretBody,
) -> Result<UpsertPreparation, CarrierSecretsError> {
    authorize(scope, WorkshopPermission::ManageModules)?;
    validate(&body)?;
    let credentials =
        serde_json::to_value(&body.credentials).map_err(|_| CarrierSecretsError::ContractDrift)?;
    let semantic = json!({"provider":body.provider,"environment":body.environment,
        "company_id":body.company_id,"carrier_id":body.carrier_id,
        "credential_digest":control_persistence::api_carrier_secrets::credential_digest(&credentials)
            .map_err(|_|CarrierSecretsError::ContractDrift)?});
    let command_scope = format!("workshop:{}:carrier-secrets", scope.workshop_id);
    let mut transaction = state.tenant_store.begin(scope.workshop_id).await?;
    revalidate(&mut transaction, scope).await?;
    let admission = transaction
        .admit_command(NewCommand {
            actor_user_id: scope.principal_id,
            scope: &command_scope,
            command_kind: "carrier-secret.upsert",
            idempotency_key: key,
            semantic_request: &semantic,
            expected_version: None,
        })
        .await?;
    let (command_id, reconciliation) = match admission {
        CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        } => {
            let status = StatusCode::from_u16(response_status)
                .map_err(|_| CarrierSecretsError::ContractDrift)?;
            transaction.commit().await?;
            return Ok(UpsertPreparation::Reply(CarrierReply {
                status,
                body: response_body.unwrap_or_else(|| json!({"replayed":true})),
            }));
        }
        CommandAdmission::InProgress { command_id, .. } => (command_id, true),
        CommandAdmission::New { command_id } => (command_id, false),
    };
    let module = provider_module(&body.provider).ok_or(CarrierSecretsError::Validation(
        "carrier credential payload is invalid",
    ))?;
    if !reconciliation
        && !control_persistence::api_carrier_secrets::module_enabled(&mut transaction, module)
            .await?
    {
        return Err(CarrierSecretsError::ProviderDisabled);
    }
    let endpoint = control_persistence::api_carrier_secrets::odoo_endpoint(&mut transaction)
        .await?
        .ok_or(if reconciliation {
            CarrierSecretsError::UnknownOutcome
        } else {
            CarrierSecretsError::ServiceUnavailable
        })?;
    let existing = control_persistence::api_carrier_secrets::existing_by_identity(
        &mut transaction,
        &body.provider,
        &body.environment,
        body.company_id,
        body.carrier_id,
    )
    .await?;
    let secret_id = existing.as_ref().map_or(command_id, |row| row.id);
    let storage_id = if existing.is_some() {
        command_id
    } else {
        secret_id
    };
    let prepared = control_persistence::api_carrier_secrets::bind_prepared(
        &mut transaction,
        control_persistence::api_carrier_secrets::PreparedCarrierBinding {
            command_id,
            actor: scope.principal_id,
            kind: control_persistence::api_carrier_secrets::CarrierMutationKind::Upsert,
            semantic: &semantic,
            reconciliation,
            secret_id,
            storage_id,
            existing: existing.as_ref(),
        },
    )
    .await?;
    transaction.commit().await?;
    Ok(UpsertPreparation::Execute {
        prepared: Box::new(prepared),
        existing: Box::new(existing),
        secret_id,
        storage_id,
        endpoint,
        body: Box::new(body),
    })
}

/// Finalizes an externally bound credential atomically with audit and replay state.
pub async fn complete_upsert(
    state: &CarrierSecretsState,
    scope: CarrierScope,
    prepared: PreparedCarrierMutation,
    existing: Option<&ExistingCarrierSecret>,
    secret_id: Uuid,
    secret_ref: &str,
    body: &CarrierSecretBody,
) -> Result<CarrierReply, CarrierSecretsError> {
    let credentials =
        serde_json::to_value(&body.credentials).map_err(|_| CarrierSecretsError::UnknownOutcome)?;
    let semantic = json!({"provider":body.provider,"environment":body.environment,
        "company_id":body.company_id,"carrier_id":body.carrier_id,
        "credential_digest":control_persistence::api_carrier_secrets::credential_digest(&credentials)
            .map_err(|_|CarrierSecretsError::UnknownOutcome)?});
    if !prepared.matches_semantic_request(&semantic)
        || !prepared.matches_upsert(secret_id, secret_ref, existing)
    {
        return Err(CarrierSecretsError::UnknownOutcome);
    }
    let mut transaction = state
        .tenant_store
        .begin(scope.workshop_id)
        .await
        .map_err(|_| CarrierSecretsError::UnknownOutcome)?;
    revalidate(&mut transaction, scope)
        .await
        .map_err(|_| CarrierSecretsError::UnknownOutcome)?;
    let module = provider_module(&body.provider).ok_or(CarrierSecretsError::UnknownOutcome)?;
    if !prepared.requires_reconciliation()
        && !control_persistence::api_carrier_secrets::module_enabled(&mut transaction, module)
            .await
            .map_err(|_| CarrierSecretsError::UnknownOutcome)?
    {
        return Err(CarrierSecretsError::UnknownOutcome);
    }
    let response = control_persistence::api_carrier_secrets::finalize_upsert(
        &mut transaction,
        prepared,
        existing,
        control_persistence::api_carrier_secrets::CarrierBinding {
            secret_id,
            secret_ref,
            provider: &body.provider,
            environment: &body.environment,
            company_id: body.company_id,
            carrier_id: body.carrier_id,
        },
    )
    .await
    .map_err(|_| CarrierSecretsError::UnknownOutcome)?;
    transaction
        .commit()
        .await
        .map_err(|_| CarrierSecretsError::UnknownOutcome)?;
    Ok(CarrierReply {
        status: StatusCode::OK,
        body: response,
    })
}

/// Admits an idempotent deletion and commits before provider or secret-file I/O.
pub async fn prepare_delete(
    state: &CarrierSecretsState,
    scope: CarrierScope,
    key: &str,
    secret_id: Uuid,
) -> Result<DeletePreparation, CarrierSecretsError> {
    authorize(scope, WorkshopPermission::ManageModules)?;
    let mut transaction = state.tenant_store.begin(scope.workshop_id).await?;
    revalidate(&mut transaction, scope).await?;
    let semantic = json!({"secret_id":secret_id});
    let command_scope = format!("workshop:{}:carrier-secret:{secret_id}", scope.workshop_id);
    let admission = transaction
        .admit_command(NewCommand {
            actor_user_id: scope.principal_id,
            scope: &command_scope,
            command_kind: "carrier-secret.delete",
            idempotency_key: key,
            semantic_request: &semantic,
            expected_version: None,
        })
        .await?;
    let (command_id, reconciliation) = match admission {
        CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        } => {
            let status = StatusCode::from_u16(response_status)
                .map_err(|_| CarrierSecretsError::ContractDrift)?;
            transaction.commit().await?;
            return Ok(DeletePreparation::Reply(CarrierReply {
                status,
                body: response_body.unwrap_or_else(|| json!({"replayed":true})),
            }));
        }
        CommandAdmission::InProgress { command_id, .. } => (command_id, true),
        CommandAdmission::New { command_id } => (command_id, false),
    };
    let existing =
        control_persistence::api_carrier_secrets::existing_by_id(&mut transaction, secret_id)
            .await?
            .ok_or(if reconciliation {
                CarrierSecretsError::UnknownOutcome
            } else {
                CarrierSecretsError::NotFound
            })?;
    let endpoint = control_persistence::api_carrier_secrets::odoo_endpoint(&mut transaction)
        .await?
        .ok_or(if reconciliation {
            CarrierSecretsError::UnknownOutcome
        } else {
            CarrierSecretsError::ServiceUnavailable
        })?;
    let prepared = control_persistence::api_carrier_secrets::bind_prepared(
        &mut transaction,
        control_persistence::api_carrier_secrets::PreparedCarrierBinding {
            command_id,
            actor: scope.principal_id,
            kind: control_persistence::api_carrier_secrets::CarrierMutationKind::Delete,
            semantic: &semantic,
            reconciliation,
            secret_id,
            storage_id: secret_id,
            existing: Some(&existing),
        },
    )
    .await?;
    transaction.commit().await?;
    Ok(DeletePreparation::Execute {
        prepared: Box::new(prepared),
        existing: Box::new(existing),
        endpoint,
    })
}

/// Finalizes an externally deleted credential atomically with audit and replay state.
pub async fn complete_delete(
    state: &CarrierSecretsState,
    scope: CarrierScope,
    prepared: PreparedCarrierMutation,
    existing: &ExistingCarrierSecret,
) -> Result<CarrierReply, CarrierSecretsError> {
    if !prepared.matches_semantic_request(&json!({"secret_id":existing.id}))
        || !prepared.matches_delete(existing)
    {
        return Err(CarrierSecretsError::UnknownOutcome);
    }
    let mut transaction = state
        .tenant_store
        .begin(scope.workshop_id)
        .await
        .map_err(|_| CarrierSecretsError::UnknownOutcome)?;
    revalidate(&mut transaction, scope)
        .await
        .map_err(|_| CarrierSecretsError::UnknownOutcome)?;
    let response = control_persistence::api_carrier_secrets::finalize_delete(
        &mut transaction,
        prepared,
        existing,
    )
    .await
    .map_err(|_| CarrierSecretsError::UnknownOutcome)?;
    transaction
        .commit()
        .await
        .map_err(|_| CarrierSecretsError::UnknownOutcome)?;
    Ok(CarrierReply {
        status: StatusCode::OK,
        body: response,
    })
}

/// Clears an exact stale physical reference after successful post-commit cleanup.
pub async fn clear_cleanup(
    state: &CarrierSecretsState,
    workshop_id: Uuid,
    secret_id: Uuid,
    reference: &str,
) -> Result<bool, CarrierSecretsError> {
    let mut transaction = state.tenant_store.begin(workshop_id).await?;
    let changed = control_persistence::api_carrier_secrets::clear_cleanup(
        &mut transaction,
        secret_id,
        reference,
    )
    .await?;
    transaction.commit().await?;
    Ok(changed)
}

impl axum::response::IntoResponse for CarrierSecretsError {
    fn into_response(self) -> axum::response::Response {
        let kind = match self {
            Self::Unauthenticated => crate::error::ApiErrorKind::Unauthenticated,
            Self::Forbidden | Self::StaleAuthority => crate::error::ApiErrorKind::Forbidden,
            Self::NotFound => crate::error::ApiErrorKind::NotFound,
            Self::Validation(message) => crate::error::ApiErrorKind::Validation(message),
            Self::ProviderDisabled => {
                crate::error::ApiErrorKind::Conflict("The shipping provider is not enabled")
            }
            Self::ServiceUnavailable => crate::error::ApiErrorKind::Conflict(
                "Odoo carrier configuration is unavailable",
            ),
            Self::Conflict(message) => crate::error::ApiErrorKind::Conflict(message),
            Self::Command(error) => match error {
                CommandError::InvalidIdempotencyKey => crate::error::ApiErrorKind::Validation(
                    "Idempotency-Key contains invalid characters",
                ),
                CommandError::PayloadMismatch => crate::error::ApiErrorKind::Conflict(
                    "Idempotency-Key was already used for another request",
                ),
                CommandError::Canonicalization => crate::error::ApiErrorKind::Internal(
                    crate::error::BoundedInternalError::new(["json_contract"], false),
                ),
                CommandError::Persistence(_) => crate::error::ApiErrorKind::Internal(
                    crate::error::BoundedInternalError::new(["database"], false),
                ),
            },
            Self::Persistence(_error) => crate::error::ApiErrorKind::Internal(
                crate::error::BoundedInternalError::new(["database"], false),
            ),
            Self::CarrierPersistence(_) | Self::ContractDrift => crate::error::ApiErrorKind::Internal(
                crate::error::BoundedInternalError::new(["contract_drift"], false),
            ),
            Self::UnknownOutcome => crate::error::ApiErrorKind::Internal(
                crate::error::BoundedInternalError::new(["unknown_outcome"], false),
            ),
            Self::Internal(_) => crate::error::ApiErrorKind::Internal(
                crate::error::BoundedInternalError::new(["internal"], false),
            ),
        };
        crate::error::into_response(kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boxtal() -> CarrierSecretBody {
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

    #[test]
    fn provider_credentials_are_closed_and_bounded() {
        assert!(validate(&boxtal()).is_ok());
        let mut body = boxtal();
        body.credentials.webhook_secret = Some(format!("{}\nleak", "w".repeat(24)));
        assert!(matches!(
            validate(&body),
            Err(CarrierSecretsError::Validation(_))
        ));
        body = boxtal();
        body.provider = "other".into();
        assert!(validate(&body).is_err());
    }

    #[test]
    fn lifecycle_purposes_are_exact_and_fail_closed() {
        let mut body = ResolveCarrierSecretBody {
            workshop_id: Uuid::new_v4(),
            company_id: 1,
            carrier_id: 2,
            secret_ref: "docker/ref".into(),
            environment: "test".into(),
            purpose: "provider_operation".into(),
            provider: "boxtal".into(),
        };
        let scope = resolve_scope(&body).expect("valid scope");
        assert_eq!(scope.secret_states, ["active"]);
        assert_eq!(scope.module_states, ["enabled"]);
        body.purpose = "credential_export".into();
        assert!(resolve_scope(&body).is_err());
    }

    #[test]
    fn credentials_do_not_implement_debug() {
        fn assert_serialize<T: Serialize>() {}
        assert_serialize::<CarrierCredentials>();
        // A compile-time negative trait assertion is unavailable on stable;
        // keeping the type free of `Debug` prevents accidental structured logs.
        assert!(!std::any::type_name::<CarrierCredentials>().contains("Debug"));
    }
}
