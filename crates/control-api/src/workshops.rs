//! Workshop, invitation, membership, and ownership-transfer request contracts.

use crate::contracts::{
    CommandInProgressResponse, IntegrationResponse, InvitationResponse, MemberDetailResponse,
    MemberResponse, ModuleEnableCommandResponse, ModuleResponse, OwnershipTransferResponse,
    WorkshopSummaryResponse,
};
use axum::http::StatusCode;
use control_domain::{WorkshopPermission, WorkshopRole, normalize_email};
use control_persistence::api_commands::CommandError;
use control_persistence::api_workshops::{self as workshop_db, WorkshopPersistence};
use control_persistence::{PersistenceError, W3cTraceContext};
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::invitation::{InvitationVerifier, VerifiedInvitation, VerifiedInvitationAcceptance};
use std::sync::Arc;

/// Bounded workshop request failure decided before persistence or effects.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WorkshopRequestError {
    /// A required field is empty or malformed.
    #[error("workshop request validation failed")]
    Validation(&'static str),
    /// The requested role is outside the caller's membership-management authority.
    #[error("workshop request is forbidden")]
    Forbidden,
}

/// Bounded workshop application failure.
#[derive(Debug, Error)]
pub enum WorkshopError {
    /// Request validation failed.
    #[error(transparent)]
    Request(#[from] WorkshopRequestError),
    /// Durable resource does not exist.
    #[error("workshop resource was not found")]
    NotFound,
    /// Authenticated principal lacks current authority.
    #[error("workshop action is forbidden")]
    Forbidden,
    /// Durable state conflicts with the request.
    #[error("workshop action conflicts")]
    Conflict(&'static str),
    /// Optimistic concurrency precondition is stale.
    #[error("workshop precondition failed")]
    PreconditionFailed(&'static str),
    /// Stored role data violates the closed role contract.
    #[error("stored workshop role is invalid")]
    ContractDrift,
    /// Command identity admission failed.
    #[error(transparent)]
    Command(#[from] CommandError),
    /// PostgreSQL workflow failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Authenticated workshop authority captured by route middleware.
#[derive(Clone, Copy)]
pub struct WorkshopAuthority {
    claim: workshop_db::AuthorityClaim,
}

/// Opaque recipient-authorized ownership acceptance preparation.
pub struct PreparedOwnershipAcceptance {
    workshop_id: Uuid,
    actor: Uuid,
    transfer_id: Uuid,
}

impl PreparedOwnershipAcceptance {
    /// Resource identifier needed for the route's If-Match parsing.
    #[must_use]
    pub fn resource(&self) -> String {
        format!("workshop-{}", self.workshop_id)
    }
}

/// Exact status/body result retained for idempotent replay.
pub struct WorkshopMutation {
    /// HTTP status.
    pub status: StatusCode,
    /// JSON response.
    pub body: Value,
}

/// Exact middleware authority observed for a module-enable request.
#[derive(Clone, Copy)]
pub struct ModuleEnableScope {
    /// Workshop selected by the route.
    pub workshop_id: Uuid,
    /// Authenticated principal.
    pub principal_id: Uuid,
    /// Role observed by route authorization.
    pub role: WorkshopRole,
    /// Authority epoch observed by route authorization.
    pub authority_epoch: i32,
}

/// Catalog-bound module-enable request prepared before persistence.
pub struct PreparedModuleEnable {
    bundle: &'static control_domain::modules::ModuleBundle,
}

/// Exact HTTP projection of a module-enable outcome.
pub struct ModuleEnableMutation {
    /// HTTP status.
    pub status: StatusCode,
    /// Version used by the response ETag.
    pub version: i64,
    /// Strictly typed response serialized to its exact wire shape.
    pub body: Value,
}

/// Public-origin inputs used to project tenant service URLs.
pub struct IntegrationOrigins {
    /// Scheme of the configured public origin.
    pub scheme: String,
    /// Tenant routing domain.
    pub tenant_domain: String,
    /// Optional public port used only for localhost tenant routing.
    pub tenant_public_port: Option<u16>,
}

/// Least-capability application state for workshop routes.
#[derive(Clone)]
pub struct WorkshopState {
    persistence: WorkshopPersistence,
    tenant_domain: String,
    invitation_signing_key_id: String,
    invitation_verifier: Arc<InvitationVerifier>,
}

impl WorkshopState {
    /// Constructs workshop application state.
    #[must_use]
    pub fn new(
        persistence: WorkshopPersistence,
        tenant_domain: String,
        invitation_signing_key_id: String,
        invitation_verifier: Arc<InvitationVerifier>,
    ) -> Self {
        Self {
            persistence,
            tenant_domain,
            invitation_signing_key_id,
            invitation_verifier,
        }
    }

    /// Revalidates middleware authority and returns an opaque capability.
    pub async fn authorize(
        &self,
        workshop_id: Uuid,
        principal_id: Uuid,
        expected_role: WorkshopRole,
        expected_epoch: i32,
        permission: WorkshopPermission,
    ) -> Result<WorkshopAuthority, WorkshopError> {
        let claim = self
            .persistence
            .authorize(
                workshop_id,
                principal_id,
                expected_role,
                expected_epoch,
                permission,
            )
            .await
            .map_err(workflow_error)?;
        Ok(WorkshopAuthority { claim })
    }
}

/// Projects workshops visible to one authenticated principal.
pub async fn workshops(
    state: &WorkshopState,
    user: Uuid,
) -> Result<Vec<WorkshopSummaryResponse>, WorkshopError> {
    state
        .persistence
        .workshops(user)
        .await?
        .into_iter()
        .map(|row| {
            Ok(WorkshopSummaryResponse {
                id: row.id,
                slug: row.slug,
                display_name: row.display_name,
                status: row.status,
                plan: row.plan,
                version: row.version,
                role: role(&row.role)?,
                authority_epoch: row.authority_epoch,
            })
        })
        .collect()
}

/// Projects one already-authorized workshop.
pub async fn workshop(
    state: &WorkshopState,
    authority: WorkshopAuthority,
) -> Result<WorkshopSummaryResponse, WorkshopError> {
    let workshop_id = authority.claim.workshop_id();
    let role = authority.claim.role();
    let authority_epoch = authority.claim.authority_epoch();
    let row = state
        .persistence
        .workshop(authority.claim)
        .await
        .map_err(workflow_error)?;
    Ok(WorkshopSummaryResponse {
        id: workshop_id,
        slug: row.slug,
        display_name: row.display_name,
        status: row.status,
        plan: row.plan,
        version: row.version,
        role,
        authority_epoch,
    })
}

/// Projects the service integrations visible to one already-authorized workshop member.
pub async fn integrations(
    state: &WorkshopState,
    authority: WorkshopAuthority,
    origins: &IntegrationOrigins,
) -> Result<Vec<IntegrationResponse>, WorkshopError> {
    let snapshot = state
        .persistence
        .integrations(authority.claim)
        .await
        .map_err(workflow_error)?;
    Ok(snapshot
        .integrations
        .into_iter()
        .map(|row| IntegrationResponse {
            external_url: integration_external_url(
                origins,
                &row.service,
                &snapshot.workshop_slug,
                snapshot.primary_hostname.as_deref(),
            ),
            service: row.service,
            url: row.base_url,
            health: row.health,
            desired_epoch: row.desired_epoch,
            applied_epoch: row.applied_epoch,
            error: row.safe_error_class,
        })
        .collect())
}

/// Projects the immutable capability catalogue against one coherent durable
/// workshop snapshot.
pub async fn modules(
    state: &WorkshopState,
    authority: WorkshopAuthority,
) -> Result<Vec<ModuleResponse>, WorkshopError> {
    let workshop_id = authority.claim.workshop_id();
    let role = authority.claim.role();
    let snapshot = state
        .persistence
        .modules(authority.claim)
        .await
        .map_err(workflow_error)?;
    Ok(project_modules(workshop_id, role, snapshot))
}

/// Binds a stable module key to the immutable catalog before database access.
pub fn prepare_module_enable(module_key: &str) -> Result<PreparedModuleEnable, WorkshopError> {
    control_domain::modules::bundle(module_key)
        .map(|bundle| PreparedModuleEnable { bundle })
        .ok_or(WorkshopError::NotFound)
}

/// Enables or replays one catalog-bound workshop capability atomically.
pub async fn enable_module(
    state: &WorkshopState,
    scope: ModuleEnableScope,
    prepared: PreparedModuleEnable,
    expected_version: i64,
    idempotency_key: &str,
    trace: W3cTraceContext,
) -> Result<ModuleEnableMutation, WorkshopError> {
    let bundle = prepared.bundle;
    let outcome = state
        .persistence
        .enable_module(workshop_db::EnableModuleInput {
            workshop_id: scope.workshop_id,
            principal_id: scope.principal_id,
            role: scope.role,
            authority_epoch: scope.authority_epoch,
            module_key: bundle.key,
            dependencies: bundle.dependencies,
            odoo_modules: bundle.odoo_modules,
            service: bundle.service,
            expected_version,
            idempotency_key,
            correlation_id: Uuid::new_v4(),
            trace,
        })
        .await
        .map_err(workflow_error)?;
    project_module_enable(outcome)
}

fn project_module_enable(
    outcome: workshop_db::EnableModuleOutcome,
) -> Result<ModuleEnableMutation, WorkshopError> {
    match outcome {
        workshop_db::EnableModuleOutcome::Replay { status, body } => {
            let status = StatusCode::from_u16(status).map_err(|_| WorkshopError::ContractDrift)?;
            let body = body.ok_or(WorkshopError::ContractDrift)?;
            let response: ModuleEnableCommandResponse =
                serde_json::from_value(body).map_err(|_| WorkshopError::ContractDrift)?;
            if response.version <= 0
                || !matches!(
                    (status, response.state.as_str(), response.operation_id),
                    (StatusCode::OK, "enabled", None)
                        | (StatusCode::ACCEPTED, "requested", Some(_))
                )
            {
                return Err(WorkshopError::ContractDrift);
            }
            module_enable_response(status, response)
        }
        workshop_db::EnableModuleOutcome::InProgress {
            command_id,
            operation_id,
            version,
        } => Ok(ModuleEnableMutation {
            status: StatusCode::ACCEPTED,
            version,
            body: serde_json::to_value(CommandInProgressResponse {
                command_id: Some(command_id),
                operation_id,
                in_progress: true,
            })
            .map_err(|_| WorkshopError::ContractDrift)?,
        }),
        workshop_db::EnableModuleOutcome::Enabled { version } => module_enable_response(
            StatusCode::OK,
            ModuleEnableCommandResponse {
                operation_id: None,
                version,
                state: "enabled".into(),
            },
        ),
        workshop_db::EnableModuleOutcome::Requested {
            operation_id,
            version,
        } => module_enable_response(
            StatusCode::ACCEPTED,
            ModuleEnableCommandResponse {
                operation_id: Some(operation_id),
                version,
                state: "requested".into(),
            },
        ),
    }
}

fn module_enable_response(
    status: StatusCode,
    response: ModuleEnableCommandResponse,
) -> Result<ModuleEnableMutation, WorkshopError> {
    let version = response.version;
    Ok(ModuleEnableMutation {
        status,
        version,
        body: serde_json::to_value(response).map_err(|_| WorkshopError::ContractDrift)?,
    })
}

fn project_modules(
    workshop_id: Uuid,
    role: WorkshopRole,
    snapshot: workshop_db::WorkshopModulesSnapshot,
) -> Vec<ModuleResponse> {
    let entitled = snapshot
        .entitlement_limits
        .as_ref()
        .and_then(|limits| limits.get("capabilities"))
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(Value::as_str)
                .collect::<std::collections::HashSet<_>>()
        })
        .unwrap_or_default();
    let release_capabilities = snapshot
        .release_capabilities
        .iter()
        .map(String::as_str)
        .collect::<std::collections::HashSet<_>>();
    let states = snapshot
        .modules
        .iter()
        .map(|row| (row.module_key.as_str(), row))
        .collect::<std::collections::HashMap<_, _>>();
    control_domain::modules::CATALOG
        .iter()
        .map(|bundle| {
            let state = states.get(bundle.key).copied();
            let operation_state = state.and_then(|row| row.operation_state.as_deref());
            let version = state.map_or(1, |row| row.version);
            let is_entitled = entitled.contains("*") || entitled.contains(bundle.key);
            let release_available = release_capabilities.contains(bundle.key);
            let visible_state = match operation_state {
                Some("dead_letter") => "failed",
                _ if !release_available && state.is_none() => "unavailable",
                _ if state.is_some_and(|row| row.state == "enabled") && !is_entitled => {
                    "restricted"
                }
                _ => state.map_or("available", |row| row.state.as_str()),
            };
            ModuleResponse {
                key: bundle.key.to_owned(),
                name: bundle.name.to_owned(),
                description: bundle.description.to_owned(),
                state: visible_state.to_owned(),
                operation_id: state.and_then(|row| row.operation_id),
                error: state.and_then(|row| row.failure_class.clone()),
                version,
                etag: format!("\"capability-{workshop_id}-{}-v{version}\"", bundle.key),
                can_manage: role.can_manage_modules() && is_entitled && release_available,
                entitled: is_entitled,
                release_available,
                application_release_id: snapshot.application_release_id.clone(),
                registry_version: snapshot
                    .registry_version
                    .and_then(|value| u32::try_from(value).ok())
                    .unwrap_or(control_domain::modules::REGISTRY_VERSION),
                minimum_release: bundle.minimum_release.to_owned(),
                dependencies: bundle
                    .dependencies
                    .iter()
                    .map(|value| (*value).to_owned())
                    .collect(),
            }
        })
        .collect()
}

fn integration_external_url(
    origins: &IntegrationOrigins,
    service: &str,
    workshop_slug: &str,
    primary_hostname: Option<&str>,
) -> Option<String> {
    let hostname = match service {
        "odoo" => primary_hostname?.to_owned(),
        "paperless" => format!("docs-{workshop_slug}.{}", origins.tenant_domain),
        _ => return None,
    };
    let port = (origins.tenant_domain == "localhost")
        .then_some(origins.tenant_public_port)
        .flatten();
    let mut origin = format!("{}://{hostname}", origins.scheme);
    if let Some(port) = port {
        origin.push_str(&format!(":{port}"));
    }
    Some(origin)
}

/// Projects members and reconciliation state in one already-authorized workshop.
pub async fn members(
    state: &WorkshopState,
    authority: WorkshopAuthority,
) -> Result<Vec<MemberResponse>, WorkshopError> {
    let workshop_id = authority.claim.workshop_id();
    state
        .persistence
        .members(authority.claim)
        .await
        .map_err(workflow_error)?
        .into_iter()
        .map(|row| {
            let targets =
                serde_json::from_value(row.targets).map_err(|_| WorkshopError::ContractDrift)?;
            Ok(MemberResponse {
                id: row.id,
                email: row.email,
                display_name: row.display_name,
                role: role(&row.role)?,
                status: row.status,
                authority_epoch: row.authority_epoch,
                version: row.version,
                etag: format!("\"member-{workshop_id}-{}-v{}\"", row.id, row.version),
                targets,
                operation_id: row.operation_id,
                operation_state: row.operation_state,
            })
        })
        .collect()
}

/// Projects pending invitations in one already-authorized workshop.
pub async fn invitations(
    state: &WorkshopState,
    authority: WorkshopAuthority,
) -> Result<Vec<InvitationResponse>, WorkshopError> {
    state
        .persistence
        .invitations(authority.claim)
        .await
        .map_err(workflow_error)?
        .into_iter()
        .map(|row| {
            Ok(InvitationResponse {
                id: row.id,
                email: row.email,
                role: role(&row.role)?,
                locale: row.locale,
                expires_at: crate::timestamp::format_api_timestamp(row.expires_at)
                    .map_err(|_| WorkshopError::ContractDrift)?,
                sent_count: row.sent_count,
                last_sent_at: crate::timestamp::format_api_timestamp(row.last_sent_at)
                    .map_err(|_| WorkshopError::ContractDrift)?,
            })
        })
        .collect()
}

/// Projects one member in an already-authorized workshop.
pub async fn member(
    state: &WorkshopState,
    authority: WorkshopAuthority,
    user_id: Uuid,
) -> Result<MemberDetailResponse, WorkshopError> {
    let row = state
        .persistence
        .member(authority.claim, user_id)
        .await
        .map_err(workflow_error)?
        .ok_or(WorkshopError::NotFound)?;
    Ok(MemberDetailResponse {
        id: user_id,
        email: row.email,
        display_name: row.display_name,
        role: role(&row.role)?,
        status: row.status,
        authority_epoch: row.authority_epoch,
        version: row.version,
    })
}

/// Projects ownership transfers visible to one actor.
pub async fn ownership_transfers(
    state: &WorkshopState,
    authority: WorkshopAuthority,
) -> Result<Vec<OwnershipTransferResponse>, WorkshopError> {
    let workshop_id = authority.claim.workshop_id();
    let actor = authority.claim.principal_id();
    state
        .persistence
        .ownership_transfers(authority.claim)
        .await
        .map_err(workflow_error)?
        .into_iter()
        .map(|row| {
            Ok(OwnershipTransferResponse {
                id: row.id,
                from_user_id: row.from_user_id,
                to_user_id: row.to_user_id,
                expires_at: crate::timestamp::format_api_timestamp(row.expires_at)
                    .map_err(|_| WorkshopError::ContractDrift)?,
                can_accept: row.to_user_id == actor,
                etag: format!("\"workshop-{workshop_id}-v{}\"", row.version),
            })
        })
        .collect()
}

/// Projects a verified live invitation capability.
pub async fn validate_invitation(
    state: &WorkshopState,
    invitation: VerifiedInvitation,
) -> Result<Value, WorkshopError> {
    if !state.invitation_verifier.authorizes(invitation) {
        return Err(WorkshopError::NotFound);
    }
    let row = state
        .persistence
        .live_invitation_projection(invitation.invitation_id(), invitation.generation())
        .await?
        .ok_or(WorkshopError::NotFound)?;
    Ok(
        json!({"email":row.email,"role":row.role,"locale":row.locale,"workshop_name":row.workshop_display_name}),
    )
}

fn role(value: &str) -> Result<WorkshopRole, WorkshopError> {
    value.parse().map_err(|_| WorkshopError::ContractDrift)
}

fn workflow_error(error: workshop_db::WorkshopWorkflowError) -> WorkshopError {
    match error {
        workshop_db::WorkshopWorkflowError::NotFound => WorkshopError::NotFound,
        workshop_db::WorkshopWorkflowError::Forbidden => WorkshopError::Forbidden,
        workshop_db::WorkshopWorkflowError::ContractDrift => WorkshopError::ContractDrift,
        workshop_db::WorkshopWorkflowError::Conflict(message) => WorkshopError::Conflict(message),
        workshop_db::WorkshopWorkflowError::PreconditionFailed => {
            WorkshopError::PreconditionFailed("If-Match is stale")
        }
        workshop_db::WorkshopWorkflowError::Command(error) => WorkshopError::Command(error),
        workshop_db::WorkshopWorkflowError::Persistence(error) => WorkshopError::Persistence(error),
    }
}

fn authority_claim(authority: WorkshopAuthority) -> workshop_db::AuthorityClaim {
    authority.claim
}

/// Workshop creation body.
#[derive(Deserialize, ToSchema)]
pub struct CreateWorkshop {
    /// Stable tenant slug.
    pub slug: String,
    /// Human-readable name.
    pub display_name: String,
    /// Optional ISO country code retained by the persistence schema.
    pub country_code: Option<String>,
    /// IANA time-zone name retained by the persistence schema.
    pub time_zone: String,
}

impl CreateWorkshop {
    /// Returns the trimmed display name or rejects an empty one.
    pub fn validated_display_name(&self) -> Result<&str, WorkshopRequestError> {
        let display_name = self.display_name.trim();
        if display_name.is_empty() {
            Err(WorkshopRequestError::Validation("display_name is required"))
        } else {
            Ok(display_name)
        }
    }
}

/// Invitation creation body.
#[derive(Deserialize, ToSchema)]
pub struct InviteBody {
    /// Recipient email address.
    pub email: String,
    /// Membership role to grant after acceptance.
    #[schema(value_type = crate::contracts::WorkshopRoleSchema)]
    pub role: WorkshopRole,
    /// Supported notification locale.
    #[serde(default = "default_locale")]
    pub locale: String,
}

fn default_locale() -> String {
    "en".into()
}

impl InviteBody {
    /// Enforces the role and locale checks that precede idempotency validation.
    pub fn validate_before_idempotency(&self) -> Result<(), WorkshopRequestError> {
        if !self.role.can_invite() {
            return Err(WorkshopRequestError::Forbidden);
        }
        if !matches!(self.locale.as_str(), "en" | "fr") {
            return Err(WorkshopRequestError::Validation("locale must be en or fr"));
        }
        Ok(())
    }

    /// Enforces the exact invitation role, locale, and email policy before persistence.
    pub fn validate(&self) -> Result<(), WorkshopRequestError> {
        self.validate_before_idempotency()?;
        normalize_email(&self.email)
            .map(|_| ())
            .map_err(WorkshopRequestError::Validation)
    }
}

/// Invitation capability token body.
#[derive(Deserialize, ToSchema)]
pub struct InvitationTokenBody {
    /// Signed invitation token.
    pub token: String,
}

/// Membership role-update body.
#[derive(Deserialize, ToSchema)]
pub struct RoleBody {
    /// Replacement non-owner role.
    #[schema(value_type = crate::contracts::WorkshopRoleSchema)]
    pub role: WorkshopRole,
}

impl RoleBody {
    /// Rejects direct owner assignment; ownership uses the transfer workflow.
    pub fn validate(&self) -> Result<(), WorkshopRequestError> {
        if self.role == WorkshopRole::Owner {
            Err(WorkshopRequestError::Forbidden)
        } else {
            Ok(())
        }
    }
}

/// Ownership-transfer creation body.
#[derive(Deserialize, ToSchema)]
pub struct TransferBody {
    /// Intended replacement owner.
    pub to_user_id: Uuid,
}

/// Creates or replays one workshop and its durable provisioning operation.
pub async fn create_workshop(
    state: &WorkshopState,
    actor: Uuid,
    idempotency_key: &str,
    body: CreateWorkshop,
    trace: W3cTraceContext,
) -> Result<WorkshopMutation, WorkshopError> {
    state
        .persistence
        .ensure_creation_available()
        .await
        .map_err(workflow_error)?;
    let display_name = body.validated_display_name()?.to_owned();
    let public_hostname = format!("{}.{}", body.slug, state.tenant_domain);
    let paperless_hostname = format!("docs-{}.{}", body.slug, state.tenant_domain);
    let outcome = state
        .persistence
        .create_workshop(workshop_db::CreateWorkshopInput {
            actor,
            slug: &body.slug,
            display_name: &display_name,
            country_code: &body.country_code,
            time_zone: &body.time_zone,
            public_hostname: &public_hostname,
            paperless_hostname: &paperless_hostname,
            idempotency_key,
            trace,
        })
        .await
        .map_err(workflow_error)?;
    Ok(WorkshopMutation {
        status: StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        body: outcome.body.unwrap_or_else(|| json!({"replayed":true})),
    })
}

/// Creates or replays one invitation after transaction-time authority revalidation.
pub async fn invite(
    state: &WorkshopState,
    authority: WorkshopAuthority,
    idempotency_key: &str,
    body: InviteBody,
    trace: W3cTraceContext,
) -> Result<WorkshopMutation, WorkshopError> {
    body.validate()?;
    let email = normalize_email(&body.email).map_err(WorkshopRequestError::Validation)?;
    let outcome = state
        .persistence
        .invite(
            authority_claim(authority),
            &email,
            body.role,
            &body.locale,
            &state.invitation_signing_key_id,
            idempotency_key,
            trace,
        )
        .await
        .map_err(workflow_error)?;
    Ok(WorkshopMutation {
        status: StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        body: outcome.body.unwrap_or_else(|| json!({"replayed":true})),
    })
}

/// Updates or replays one non-owner membership role mutation.
pub async fn update_member(
    state: &WorkshopState,
    authority: WorkshopAuthority,
    user_id: Uuid,
    expected_version: i64,
    idempotency_key: &str,
    body: RoleBody,
    trace: W3cTraceContext,
) -> Result<WorkshopMutation, WorkshopError> {
    body.validate()?;
    let outcome = state
        .persistence
        .update_member(
            authority_claim(authority),
            user_id,
            body.role,
            expected_version,
            idempotency_key,
            trace,
        )
        .await
        .map_err(workflow_error)?;
    Ok(WorkshopMutation {
        status: StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::OK),
        body: outcome.body.unwrap_or_else(|| json!({"replayed":true})),
    })
}
/// Removes or replays one non-owner membership mutation.
pub async fn remove_member(
    state: &WorkshopState,
    authority: WorkshopAuthority,
    user_id: Uuid,
    expected_version: i64,
    idempotency_key: &str,
    trace: W3cTraceContext,
) -> Result<WorkshopMutation, WorkshopError> {
    let outcome = state
        .persistence
        .remove_member(
            authority_claim(authority),
            user_id,
            expected_version,
            idempotency_key,
            trace,
        )
        .await
        .map_err(workflow_error)?;
    Ok(WorkshopMutation {
        status: StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        body: outcome.body.unwrap_or_else(|| json!({"replayed":true})),
    })
}
/// Resends or replays one invitation through opaque-ID durable authorization.
pub async fn resend_invitation(
    state: &WorkshopState,
    actor: Uuid,
    invitation_id: Uuid,
    idempotency_key: &str,
    trace: W3cTraceContext,
) -> Result<WorkshopMutation, WorkshopError> {
    let outcome = state
        .persistence
        .resend_invitation(
            actor,
            invitation_id,
            &state.invitation_signing_key_id,
            idempotency_key,
            trace,
        )
        .await
        .map_err(workflow_error)?;
    Ok(WorkshopMutation {
        status: StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        body: outcome.body.unwrap_or_else(|| json!({"replayed":true})),
    })
}

/// Revokes or replays one invitation after opaque-ID authorization.
pub async fn revoke_invitation(
    state: &WorkshopState,
    actor: Uuid,
    invitation_id: Uuid,
    idempotency_key: &str,
) -> Result<WorkshopMutation, WorkshopError> {
    let outcome = state
        .persistence
        .revoke_invitation(actor, invitation_id, idempotency_key)
        .await
        .map_err(workflow_error)?;
    Ok(WorkshopMutation {
        status: StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::NO_CONTENT),
        body: outcome.body.unwrap_or(Value::Null),
    })
}

/// Accepts or replays a verified invitation capability atomically.
pub async fn accept_invitation(
    state: &WorkshopState,
    acceptance: VerifiedInvitationAcceptance,
    idempotency_key: &str,
    trace: W3cTraceContext,
) -> Result<WorkshopMutation, WorkshopError> {
    let (invitation, issuer, subject, email) = acceptance.into_parts();
    if !state.invitation_verifier.authorizes(invitation) {
        return Err(WorkshopError::NotFound);
    }
    let outcome = state
        .persistence
        .accept_invitation(workshop_db::AcceptInvitationInput {
            invitation_id: invitation.invitation_id(),
            generation: invitation.generation(),
            issuer: &issuer,
            subject: &subject,
            email: &email,
            idempotency_key,
            trace,
        })
        .await
        .map_err(workflow_error)?;
    Ok(WorkshopMutation {
        status: StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        body: outcome.body.unwrap_or_else(|| json!({"replayed":true})),
    })
}

/// Creates or replays one ownership transfer with exact workshop-version fencing.
pub async fn create_ownership_transfer(
    state: &WorkshopState,
    authority: WorkshopAuthority,
    to_user_id: Uuid,
    expected_version: i64,
    idempotency_key: &str,
) -> Result<WorkshopMutation, WorkshopError> {
    let outcome = state
        .persistence
        .create_ownership_transfer(
            authority_claim(authority),
            to_user_id,
            expected_version,
            idempotency_key,
        )
        .await
        .map_err(workflow_error)?;
    Ok(WorkshopMutation {
        status: StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        body: outcome.body.unwrap_or_else(|| json!({"replayed":true})),
    })
}

/// Performs recipient authorization and binds an opaque transfer preparation.
pub async fn prepare_ownership_acceptance(
    state: &WorkshopState,
    actor: Uuid,
    transfer_id: Uuid,
) -> Result<PreparedOwnershipAcceptance, WorkshopError> {
    let workshop_id = state
        .persistence
        .prepare_ownership_acceptance(actor, transfer_id)
        .await
        .map_err(workflow_error)?;
    Ok(PreparedOwnershipAcceptance {
        workshop_id,
        actor,
        transfer_id,
    })
}

/// Accepts or replays one exactly prepared ownership transfer.
pub async fn accept_ownership_transfer(
    state: &WorkshopState,
    prepared: PreparedOwnershipAcceptance,
    expected_version: i64,
    idempotency_key: &str,
    trace: W3cTraceContext,
) -> Result<WorkshopMutation, WorkshopError> {
    let outcome = state
        .persistence
        .accept_ownership_transfer(
            prepared.actor,
            prepared.transfer_id,
            prepared.workshop_id,
            expected_version,
            idempotency_key,
            trace,
        )
        .await
        .map_err(workflow_error)?;
    Ok(WorkshopMutation {
        status: StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::OK),
        body: outcome.body.unwrap_or_else(|| json!({"replayed":true})),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workshop_validation_rejects_before_persistence_inputs_are_prepared() {
        let body = CreateWorkshop {
            slug: "valid".into(),
            display_name: "   ".into(),
            country_code: None,
            time_zone: "Europe/Paris".into(),
        };
        assert_eq!(
            body.validated_display_name(),
            Err(WorkshopRequestError::Validation("display_name is required"))
        );
    }

    #[test]
    fn invitation_validation_preserves_role_locale_and_normalization_policy() {
        let forbidden = InviteBody {
            email: "person@example.test".into(),
            role: WorkshopRole::Owner,
            locale: "en".into(),
        };
        assert_eq!(forbidden.validate(), Err(WorkshopRequestError::Forbidden));

        let malformed_locale = InviteBody {
            email: "person@example.test".into(),
            role: WorkshopRole::StudioManager,
            locale: "de".into(),
        };
        assert_eq!(
            malformed_locale.validate(),
            Err(WorkshopRequestError::Validation("locale must be en or fr"))
        );
    }

    #[test]
    fn integration_urls_preserve_service_selection_and_localhost_port_policy() {
        let public = IntegrationOrigins {
            scheme: "https".into(),
            tenant_domain: "example.test".into(),
            tenant_public_port: Some(8443),
        };
        assert_eq!(
            integration_external_url(&public, "odoo", "studio", Some("studio.example.test")),
            Some("https://studio.example.test".into())
        );
        assert_eq!(
            integration_external_url(&public, "paperless", "studio", None),
            Some("https://docs-studio.example.test".into())
        );
        assert_eq!(
            integration_external_url(&public, "odoo", "studio", None),
            None
        );
        assert_eq!(
            integration_external_url(&public, "unknown", "studio", Some("ignored.example.test")),
            None
        );

        let local = IntegrationOrigins {
            scheme: "http".into(),
            tenant_domain: "localhost".into(),
            tenant_public_port: Some(8080),
        };
        assert_eq!(
            integration_external_url(&local, "paperless", "studio", None),
            Some("http://docs-studio.localhost:8080".into())
        );
    }

    #[test]
    fn module_projection_preserves_catalogue_order_and_every_visible_state_rule() {
        let workshop = Uuid::nil();
        let operation = Uuid::new_v4();
        let projected = project_modules(
            workshop,
            WorkshopRole::StudioManager,
            workshop_db::WorkshopModulesSnapshot {
                entitlement_limits: Some(json!({
                    "capabilities": ["documents", "invoice-capture", "catalogue"]
                })),
                application_release_id: Some("release-1".into()),
                registry_version: Some(7),
                release_capabilities: vec![
                    "documents".into(),
                    "invoice-capture".into(),
                    "webshop".into(),
                    "catalogue".into(),
                ],
                modules: vec![
                    workshop_db::WorkshopModuleRow {
                        module_key: "documents".into(),
                        state: "enabled".into(),
                        operation_id: None,
                        operation_state: None,
                        failure_class: None,
                        version: 4,
                    },
                    workshop_db::WorkshopModuleRow {
                        module_key: "invoice-capture".into(),
                        state: "installing".into(),
                        operation_id: Some(operation),
                        operation_state: Some("dead_letter".into()),
                        failure_class: Some("provider_rejected".into()),
                        version: 5,
                    },
                    workshop_db::WorkshopModuleRow {
                        module_key: "webshop".into(),
                        state: "enabled".into(),
                        operation_id: None,
                        operation_state: None,
                        failure_class: None,
                        version: 6,
                    },
                    workshop_db::WorkshopModuleRow {
                        module_key: "azure-label-extraction".into(),
                        state: "requested".into(),
                        operation_id: None,
                        operation_state: None,
                        failure_class: None,
                        version: 2,
                    },
                ],
            },
        );
        assert_eq!(
            projected
                .iter()
                .map(|module| module.key.as_str())
                .collect::<Vec<_>>(),
            control_domain::modules::CATALOG
                .iter()
                .map(|module| module.key)
                .collect::<Vec<_>>()
        );
        let by_key = projected
            .iter()
            .map(|module| (module.key.as_str(), module))
            .collect::<std::collections::HashMap<_, _>>();
        let documents = by_key["documents"];
        assert_eq!(documents.state, "enabled");
        assert!(documents.can_manage);
        assert_eq!(documents.version, 4);
        assert_eq!(
            documents.etag,
            format!("\"capability-{workshop}-documents-v4\"")
        );
        assert_eq!(
            documents.application_release_id.as_deref(),
            Some("release-1")
        );
        assert_eq!(documents.registry_version, 7);
        let failed = by_key["invoice-capture"];
        assert_eq!(failed.state, "failed");
        assert_eq!(failed.operation_id, Some(operation));
        assert_eq!(failed.error.as_deref(), Some("provider_rejected"));
        assert_eq!(by_key["webshop"].state, "restricted");
        assert!(!by_key["webshop"].can_manage);
        assert_eq!(by_key["azure-label-extraction"].state, "requested");
        assert_eq!(by_key["ceramics-production"].state, "unavailable");
        assert_eq!(by_key["ceramics-production"].version, 1);
        assert_eq!(by_key["catalogue"].state, "available");
    }

    #[test]
    fn module_enable_projection_is_strict_and_preserves_distinct_wire_shapes() {
        assert!(prepare_module_enable("documents").is_ok());
        assert!(matches!(
            prepare_module_enable("unknown"),
            Err(WorkshopError::NotFound)
        ));

        let enabled =
            project_module_enable(workshop_db::EnableModuleOutcome::Enabled { version: 3 })
                .expect("enabled response");
        assert_eq!(enabled.status, StatusCode::OK);
        assert_eq!(enabled.body, json!({"state":"enabled","version":3}));

        let operation_id = Uuid::new_v4();
        let requested = project_module_enable(workshop_db::EnableModuleOutcome::Requested {
            operation_id,
            version: 2,
        })
        .expect("requested response");
        assert_eq!(requested.status, StatusCode::ACCEPTED);
        assert_eq!(
            requested.body,
            json!({"operation_id":operation_id,"state":"requested","version":2})
        );

        let command_id = Uuid::new_v4();
        let in_progress = project_module_enable(workshop_db::EnableModuleOutcome::InProgress {
            command_id,
            operation_id: None,
            version: 1,
        })
        .expect("in-progress response");
        assert_eq!(
            in_progress.body,
            json!({"command_id":command_id,"operation_id":null,"in_progress":true})
        );

        for body in [
            json!({"state":"enabled","version":3,"operation_id":operation_id}),
            json!({"state":"requested","version":2}),
            json!({"state":"enabled","version":3,"unexpected":true}),
        ] {
            assert!(matches!(
                project_module_enable(workshop_db::EnableModuleOutcome::Replay {
                    status: 200,
                    body: Some(body),
                }),
                Err(WorkshopError::ContractDrift)
            ));
        }
        assert!(matches!(
            project_module_enable(workshop_db::EnableModuleOutcome::Replay {
                status: 200,
                body: None,
            }),
            Err(WorkshopError::ContractDrift)
        ));
    }
}
