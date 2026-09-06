//! Platform administration application workflows.

use control_persistence::PersistenceError;
use control_persistence::api_platform::PlatformOverviewStore;
use serde::Deserialize;
use thiserror::Error;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::authentication::{PlatformAuthority, PlatformPermission, Principal};
use crate::contracts::{
    ApplicationReleaseDetailResponse, ApplicationReleaseResponse, AttentionOperationResponse,
    AuditEventResponse, BackupStatusResponse, CountDisabledResponse, CountHealthResponse,
    CountOperationsResponse, EmailDeliveryResponse, EntitlementResponse, PlatformMemberResponse,
    PlatformOperationResponse, PlatformOverviewResponse, PlatformReleaseIdentityResponse,
    PlatformServiceInstanceResponse, PlatformStatusResponse, PlatformUserResponse,
    PlatformWorkshopDetailResponse, PlatformWorkshopResponse, QueueStatusResponse,
    RehearsalStatusResponse, RuntimeReleaseSlotResponse, ServiceStatusResponse,
    TenantReleaseAdoptionResponse, UsageCounterResponse, WorkerStatusResponse,
    WorkshopDeletionResponse,
};

/// Failure while projecting a platform-administration response.
#[derive(Debug, Error)]
pub enum PlatformError {
    /// Route authority is not valid for the requested platform method.
    #[error("platform authority is forbidden")]
    Forbidden,
    /// A bounded request filter is invalid.
    #[error("platform request validation failed")]
    Validation(&'static str),
    /// The requested durable platform object does not exist.
    #[error("platform object was not found")]
    NotFound,
    /// Required durable state could not be read.
    #[error("platform persistence failed")]
    Persistence(#[source] PersistenceError),
    /// A stored timestamp is outside the stable HTTP representation.
    #[error("platform timestamp is outside the supported range")]
    Timestamp,
    /// Durable data violated a schema-backed application contract.
    #[error("stored platform data violates its application contract")]
    StoredContract,
    /// Idempotency key was reused for different semantics.
    #[error("platform command conflicts with a prior request")]
    Conflict(&'static str),
    /// A required request precondition is absent or unsatisfied.
    #[error("platform request precondition failed")]
    Precondition(&'static str),
    /// Optimistic concurrency evidence no longer matches durable state.
    #[error("platform resource precondition failed")]
    PreconditionFailed(&'static str),
}

/// Confirmation body for scheduling workshop deletion.
#[derive(Debug, Deserialize, ToSchema)]
pub struct DeleteWorkshopBody {
    /// Exact current workshop slug.
    pub confirmation: String,
}

/// Opaque proof that the destructive confirmation matched before header
/// validation. Persistence revalidates it under the mutation lock.
///
/// ```compile_fail
/// use control_api::platform::ConfirmedWorkshopDeletion;
/// use uuid::Uuid;
/// let forged = ConfirmedWorkshopDeletion {
///     workshop_id: Uuid::new_v4(),
///     confirmation: "forged".into(),
/// };
/// # let _ = forged;
/// ```
pub struct ConfirmedWorkshopDeletion {
    workshop_id: Uuid,
    confirmation: String,
}

/// Trusted command metadata supplied by the HTTP composition boundary.
pub struct WorkshopDeletionCommand {
    /// Validated idempotency key.
    pub idempotency_key: String,
    /// Parsed positive `If-Match` workshop version.
    pub expected_version: i64,
    /// Recovery-point identity allocated for a new command.
    pub recovery_id: Uuid,
    /// Request correlation identity.
    pub correlation_id: Uuid,
    /// Validated current trace context.
    pub trace_context: control_persistence::W3cTraceContext,
}

/// Trusted command metadata supplied by the release-preflight HTTP boundary.
pub struct ReleasePreflightCommand {
    /// Validated idempotency key.
    pub idempotency_key: String,
    /// Parsed positive `If-Match` release version.
    pub expected_version: i64,
    /// Request correlation identity.
    pub correlation_id: Uuid,
    /// Validated current trace context.
    pub trace_context: control_persistence::W3cTraceContext,
}

/// Optional filters for the platform operation listing.
#[derive(Debug, Deserialize)]
pub struct PlatformOperationQuery {
    /// Exact durable operation state.
    pub state: Option<String>,
    /// Optional workshop restriction.
    pub workshop_id: Option<Uuid>,
    /// Requested result limit, clamped to 1..=200.
    pub limit: Option<i64>,
}

/// Optional bound for the platform audit-event listing.
#[derive(Debug, Deserialize)]
pub struct PlatformAuditQuery {
    /// Requested result limit, clamped to 1..=200.
    pub limit: Option<i64>,
}

/// Trusted public-origin settings used to project workshop service URLs.
#[derive(Debug, Clone)]
pub struct PlatformServiceOrigins {
    /// Public HTTP scheme.
    pub scheme: String,
    /// Tenant DNS suffix.
    pub tenant_domain: String,
    /// Optional development port used only for the localhost suffix.
    pub tenant_public_port: Option<u16>,
}

impl PlatformServiceOrigins {
    fn service_url(
        &self,
        service: &str,
        workshop_slug: &str,
        primary_hostname: Option<&str>,
    ) -> Option<String> {
        let hostname = match service {
            "odoo" => primary_hostname?.to_owned(),
            "paperless" => format!("docs-{workshop_slug}.{}", self.tenant_domain),
            _ => return None,
        };
        let port = (self.tenant_domain == "localhost")
            .then_some(self.tenant_public_port)
            .flatten();
        let mut origin = format!("{}://{hostname}", self.scheme);
        if let Some(port) = port {
            origin.push_str(&format!(":{port}"));
        }
        Some(origin)
    }
}

fn require_permission(
    scope: &PlatformAuthority,
    required: PlatformPermission,
) -> Result<(), PlatformError> {
    (scope.permission() == required)
        .then_some(())
        .ok_or(PlatformError::Forbidden)
}

/// Revalidates the principal's current durable platform roles and mints an
/// opaque exact-method authority.
pub async fn authorize(
    store: &PlatformOverviewStore,
    principal: &Principal,
    permission: PlatformPermission,
) -> Result<PlatformAuthority, PlatformError> {
    let roles = store
        .current_roles(principal.user_id)
        .await
        .map_err(PlatformError::Persistence)?;
    let allowed = match permission {
        PlatformPermission::ViewPlatform => roles.is_authorized_reader(),
        PlatformPermission::AdministerPlatform => roles.has_any(&["technical_admin"]),
        PlatformPermission::OperateFleet => roles.has_any(&["technical_admin", "release_operator"]),
        PlatformPermission::RunRetention => roles.has_any(&["technical_admin", "privacy_reviewer"]),
        PlatformPermission::ReviewPrivacy => roles.has_any(&["privacy_reviewer"]),
        PlatformPermission::RespondSecurity => roles.has_any(&["security_responder"]),
        PlatformPermission::AssessIncident => {
            roles.has_any(&["security_responder", "privacy_reviewer"])
        }
    };
    allowed
        .then(|| PlatformAuthority::from_current_roles(principal.clone(), permission))
        .ok_or(PlatformError::Forbidden)
}

/// Projects the coherent operator overview after exact route authorization.
///
/// # Errors
///
/// Returns [`PlatformError::Forbidden`] for substituted method authority and
/// bounded persistence or timestamp errors for projection failures.
pub async fn overview(
    store: &PlatformOverviewStore,
    scope: &PlatformAuthority,
) -> Result<PlatformOverviewResponse, PlatformError> {
    require_permission(scope, PlatformPermission::ViewPlatform)?;
    let snapshot = store.overview().await.map_err(PlatformError::Persistence)?;
    Ok(PlatformOverviewResponse {
        workshops: CountHealthResponse {
            total: snapshot.workshops.total,
            healthy: snapshot.workshops.healthy,
            attention: snapshot.workshops.attention,
        },
        users: CountDisabledResponse {
            total: snapshot.users.total,
            disabled: snapshot.users.disabled,
        },
        operations: CountOperationsResponse {
            queued: snapshot.operations.queued,
            running: snapshot.operations.running,
            failed: snapshot.operations.failed,
        },
        degraded_services: snapshot.degraded_services,
        attention: snapshot
            .attention
            .into_iter()
            .map(|row| {
                Ok(AttentionOperationResponse {
                    id: row.id,
                    kind: row.kind,
                    state: row.state,
                    failure_class: row.failure_class,
                    workshop_id: row.workshop_id,
                    workshop_name: row.workshop_name,
                    created_at: crate::timestamp::format_api_timestamp(row.created_at)
                        .map_err(|_| PlatformError::Timestamp)?,
                    progress_percent: row.progress_percent,
                })
            })
            .collect::<Result<Vec<_>, PlatformError>>()?,
    })
}

/// Lists non-deleted workshops after exact platform-view authorization.
pub async fn workshops(
    store: &PlatformOverviewStore,
    scope: &PlatformAuthority,
) -> Result<Vec<PlatformWorkshopResponse>, PlatformError> {
    require_permission(scope, PlatformPermission::ViewPlatform)?;
    store
        .workshops()
        .await
        .map_err(PlatformError::Persistence)?
        .into_iter()
        .map(|row| {
            Ok(PlatformWorkshopResponse {
                id: row.id,
                slug: row.slug,
                display_name: row.display_name,
                status: row.status,
                plan: row.plan,
                created_at: crate::timestamp::format_api_timestamp(row.created_at)
                    .map_err(|_| PlatformError::Timestamp)?,
                member_count: row.member_count,
                degraded_service_count: row.degraded_service_count,
            })
        })
        .collect()
}

/// Reads the complete operator detail for one workshop.
pub async fn workshop_detail(
    store: &PlatformOverviewStore,
    scope: &PlatformAuthority,
    id: Uuid,
    origins: &PlatformServiceOrigins,
) -> Result<PlatformWorkshopDetailResponse, PlatformError> {
    require_permission(scope, PlatformPermission::ViewPlatform)?;
    let snapshot = store
        .workshop_detail(id)
        .await
        .map_err(PlatformError::Persistence)?
        .ok_or(PlatformError::NotFound)?;
    let workshop = snapshot.workshop;
    let primary_hostname = snapshot.primary_hostname;
    let members = snapshot
        .members
        .into_iter()
        .map(|row| {
            Ok(PlatformMemberResponse {
                id: row.id,
                email: row.email,
                display_name: row.display_name,
                role: row
                    .role
                    .parse()
                    .map_err(|_| PlatformError::StoredContract)?,
                status: row.status,
            })
        })
        .collect::<Result<Vec<_>, PlatformError>>()?;
    let services = snapshot
        .services
        .into_iter()
        .map(|row| PlatformServiceInstanceResponse {
            external_url: origins.service_url(
                &row.service,
                &workshop.slug,
                primary_hostname.as_deref(),
            ),
            service: row.service,
            url: row.base_url,
            health: row.health,
            release_id: row.release_id,
            error: row.safe_error_class,
            desired_epoch: row.desired_epoch,
            applied_epoch: row.applied_epoch,
        })
        .collect();
    let entitlement = snapshot
        .entitlement
        .map(|row| {
            Ok(EntitlementResponse {
                version: row.version,
                plan: row.plan,
                status: row.status,
                limits: row.limits,
                expires_at: row
                    .expires_at
                    .map(crate::timestamp::format_api_timestamp)
                    .transpose()
                    .map_err(|_| PlatformError::Timestamp)?,
                updated_at: crate::timestamp::format_api_timestamp(row.updated_at)
                    .map_err(|_| PlatformError::Timestamp)?,
            })
        })
        .transpose()?;
    let usage = snapshot
        .usage
        .into_iter()
        .map(|row| {
            Ok(UsageCounterResponse {
                metric: row.metric,
                quantity: row.quantity,
                updated_at: crate::timestamp::format_api_timestamp(row.updated_at)
                    .map_err(|_| PlatformError::Timestamp)?,
            })
        })
        .collect::<Result<Vec<_>, PlatformError>>()?;
    let operations = snapshot
        .operations
        .into_iter()
        .map(project_operation)
        .collect::<Result<Vec<_>, PlatformError>>()?;
    let deletion = snapshot
        .deletion
        .map(|row| {
            Ok(WorkshopDeletionResponse {
                state: row.state,
                operation_id: row.operation_id,
                final_recovery_point_id: row.final_recovery_point_id,
                requested_at: crate::timestamp::format_api_timestamp(row.requested_at)
                    .map_err(|_| PlatformError::Timestamp)?,
                quarantined_at: row
                    .quarantined_at
                    .map(crate::timestamp::format_api_timestamp)
                    .transpose()
                    .map_err(|_| PlatformError::Timestamp)?,
                purge_after: crate::timestamp::format_api_timestamp(row.purge_after)
                    .map_err(|_| PlatformError::Timestamp)?,
                failure_class: row.failure_class,
            })
        })
        .transpose()?;
    Ok(PlatformWorkshopDetailResponse {
        id,
        etag: format!("\"workshop-{id}-v{}\"", workshop.version),
        slug: workshop.slug,
        display_name: workshop.display_name,
        status: workshop.status,
        plan: workshop.plan,
        legal_name: workshop.legal_name,
        country_code: workshop.country_code,
        created_at: crate::timestamp::format_api_timestamp(workshop.created_at)
            .map_err(|_| PlatformError::Timestamp)?,
        version: workshop.version,
        members,
        services,
        entitlement,
        usage,
        primary_hostname,
        operations,
        deletion,
    })
}

/// Reconciles one workshop through the atomic persistence-owned command workflow.
pub async fn reconcile_workshop(
    store: &control_persistence::api_platform::PlatformMutationStore,
    scope: &PlatformAuthority,
    workshop_id: Uuid,
    idempotency_key: &str,
    tenant_domain: &str,
    correlation_id: Uuid,
    trace_context: control_persistence::W3cTraceContext,
) -> Result<control_persistence::api_platform::PlatformMutationOutcome, PlatformError> {
    require_permission(scope, PlatformPermission::OperateFleet)?;
    store
        .reconcile_workshop(
            scope.principal().user_id,
            workshop_id,
            idempotency_key,
            tenant_domain,
            correlation_id,
            trace_context,
        )
        .await
        .map_err(|error| match error {
            control_persistence::api_platform::PlatformMutationError::Forbidden => {
                PlatformError::Forbidden
            }
            control_persistence::api_platform::PlatformMutationError::NotFound => {
                PlatformError::NotFound
            }
            control_persistence::api_platform::PlatformMutationError::Command(
                control_persistence::api_commands::CommandError::PayloadMismatch,
            ) => PlatformError::Conflict("Idempotency-Key was already used for another request"),
            control_persistence::api_platform::PlatformMutationError::Command(
                control_persistence::api_commands::CommandError::InvalidIdempotencyKey,
            ) => PlatformError::Validation("Idempotency-Key contains invalid characters"),
            control_persistence::api_platform::PlatformMutationError::Command(
                control_persistence::api_commands::CommandError::Persistence(error),
            ) => PlatformError::Persistence(error),
            control_persistence::api_platform::PlatformMutationError::Command(_) => {
                PlatformError::StoredContract
            }
            control_persistence::api_platform::PlatformMutationError::Persistence(error) => {
                PlatformError::Persistence(error)
            }
            control_persistence::api_platform::PlatformMutationError::PreconditionFailed(
                message,
            ) => PlatformError::PreconditionFailed(message),
            control_persistence::api_platform::PlatformMutationError::Validation(message) => {
                PlatformError::Validation(message)
            }
            control_persistence::api_platform::PlatformMutationError::Conflict(message) => {
                PlatformError::Conflict(message)
            }
            control_persistence::api_platform::PlatformMutationError::StoredContract => {
                PlatformError::StoredContract
            }
        })
}

/// Starts release preflight through the atomic persistence-owned command workflow.
pub async fn preflight_release(
    store: &control_persistence::api_platform::PlatformMutationStore,
    scope: &PlatformAuthority,
    release_id: &str,
    command: ReleasePreflightCommand,
) -> Result<control_persistence::api_platform::VersionedPlatformMutationOutcome, PlatformError> {
    require_permission(scope, PlatformPermission::OperateFleet)?;
    store
        .preflight_release(
            scope.principal().user_id,
            release_id,
            &command.idempotency_key,
            command.expected_version,
            command.correlation_id,
            command.trace_context,
        )
        .await
        .map_err(|error| match error {
            control_persistence::api_platform::PlatformMutationError::Forbidden => {
                PlatformError::Forbidden
            }
            control_persistence::api_platform::PlatformMutationError::NotFound => {
                PlatformError::NotFound
            }
            control_persistence::api_platform::PlatformMutationError::PreconditionFailed(
                message,
            ) => PlatformError::PreconditionFailed(message),
            control_persistence::api_platform::PlatformMutationError::Validation(message) => {
                PlatformError::Validation(message)
            }
            control_persistence::api_platform::PlatformMutationError::Conflict(message) => {
                PlatformError::Conflict(message)
            }
            control_persistence::api_platform::PlatformMutationError::StoredContract => {
                PlatformError::StoredContract
            }
            control_persistence::api_platform::PlatformMutationError::Command(
                control_persistence::api_commands::CommandError::PayloadMismatch,
            ) => PlatformError::Conflict("Idempotency-Key was already used for another request"),
            control_persistence::api_platform::PlatformMutationError::Command(
                control_persistence::api_commands::CommandError::InvalidIdempotencyKey,
            ) => PlatformError::Validation("Idempotency-Key contains invalid characters"),
            control_persistence::api_platform::PlatformMutationError::Command(
                control_persistence::api_commands::CommandError::Persistence(error),
            )
            | control_persistence::api_platform::PlatformMutationError::Persistence(error) => {
                PlatformError::Persistence(error)
            }
            control_persistence::api_platform::PlatformMutationError::Command(_) => {
                PlatformError::StoredContract
            }
        })
}

/// Rejects release retry with the exact repair-policy disposition observed
/// under current fleet authority.
pub async fn retry_failed_release(
    store: &control_persistence::api_platform::PlatformMutationStore,
    scope: &PlatformAuthority,
    release_id: &str,
) -> Result<(), PlatformError> {
    require_permission(scope, PlatformPermission::OperateFleet)?;
    store
        .retry_failed_release(scope.principal().user_id, release_id)
        .await
        .map_err(|error| match error {
            control_persistence::api_platform::PlatformMutationError::Forbidden => {
                PlatformError::Forbidden
            }
            control_persistence::api_platform::PlatformMutationError::Conflict(message) => {
                PlatformError::Conflict(message)
            }
            control_persistence::api_platform::PlatformMutationError::Persistence(error) => {
                PlatformError::Persistence(error)
            }
            control_persistence::api_platform::PlatformMutationError::NotFound => {
                PlatformError::NotFound
            }
            control_persistence::api_platform::PlatformMutationError::PreconditionFailed(
                message,
            ) => PlatformError::PreconditionFailed(message),
            control_persistence::api_platform::PlatformMutationError::Validation(message) => {
                PlatformError::Validation(message)
            }
            control_persistence::api_platform::PlatformMutationError::StoredContract
            | control_persistence::api_platform::PlatformMutationError::Command(_) => {
                PlatformError::StoredContract
            }
        })
}

/// Checks step-up evidence and the exact deletion confirmation before request
/// header validation, preserving the established rejection precedence.
pub async fn confirm_workshop_deletion(
    store: &control_persistence::api_platform::PlatformMutationStore,
    principal: &Principal,
    workshop_id: Uuid,
    body: DeleteWorkshopBody,
) -> Result<ConfirmedWorkshopDeletion, PlatformError> {
    if !principal.recent_strong_authentication {
        return Err(PlatformError::Precondition(
            "recent multi-factor or phishing-resistant authentication is required",
        ));
    }
    let matches = store
        .deletion_confirmation_matches(workshop_id, &body.confirmation)
        .await
        .map_err(PlatformError::Persistence)?
        .ok_or(PlatformError::NotFound)?;
    if !matches {
        return Err(PlatformError::Validation(
            "confirmation must exactly match the workshop slug",
        ));
    }
    Ok(ConfirmedWorkshopDeletion {
        workshop_id,
        confirmation: body.confirmation,
    })
}

/// Schedules deletion using the preflight confirmation and exact platform
/// administration authority.
pub async fn schedule_workshop_deletion(
    store: &control_persistence::api_platform::PlatformMutationStore,
    scope: &PlatformAuthority,
    confirmed: ConfirmedWorkshopDeletion,
    command: WorkshopDeletionCommand,
) -> Result<control_persistence::api_platform::PlatformMutationOutcome, PlatformError> {
    require_permission(scope, PlatformPermission::AdministerPlatform)?;
    store
        .schedule_workshop_deletion(
            scope.principal().user_id,
            confirmed.workshop_id,
            &confirmed.confirmation,
            &command.idempotency_key,
            command.expected_version,
            command.recovery_id,
            command.correlation_id,
            command.trace_context,
        )
        .await
        .map_err(|error| match error {
            control_persistence::api_platform::PlatformMutationError::Forbidden => {
                PlatformError::Forbidden
            }
            control_persistence::api_platform::PlatformMutationError::NotFound => {
                PlatformError::NotFound
            }
            control_persistence::api_platform::PlatformMutationError::PreconditionFailed(
                message,
            ) => PlatformError::PreconditionFailed(message),
            control_persistence::api_platform::PlatformMutationError::Validation(message) => {
                PlatformError::Validation(message)
            }
            control_persistence::api_platform::PlatformMutationError::Conflict(message) => {
                PlatformError::Conflict(message)
            }
            control_persistence::api_platform::PlatformMutationError::StoredContract => {
                PlatformError::StoredContract
            }
            control_persistence::api_platform::PlatformMutationError::Command(
                control_persistence::api_commands::CommandError::PayloadMismatch,
            ) => PlatformError::Conflict("Idempotency-Key was already used for another request"),
            control_persistence::api_platform::PlatformMutationError::Command(
                control_persistence::api_commands::CommandError::InvalidIdempotencyKey,
            ) => PlatformError::Validation("Idempotency-Key contains invalid characters"),
            control_persistence::api_platform::PlatformMutationError::Command(
                control_persistence::api_commands::CommandError::Persistence(error),
            )
            | control_persistence::api_platform::PlatformMutationError::Persistence(error) => {
                PlatformError::Persistence(error)
            }
            control_persistence::api_platform::PlatformMutationError::Command(_) => {
                PlatformError::StoredContract
            }
        })
}

/// Lists users after exact platform-view authorization.
pub async fn users(
    store: &PlatformOverviewStore,
    scope: &PlatformAuthority,
) -> Result<Vec<PlatformUserResponse>, PlatformError> {
    require_permission(scope, PlatformPermission::ViewPlatform)?;
    store
        .users()
        .await
        .map_err(PlatformError::Persistence)?
        .into_iter()
        .map(|row| {
            Ok(PlatformUserResponse {
                id: row.id,
                email: row.email,
                display_name: row.display_name,
                locale: row.locale,
                created_at: crate::timestamp::format_api_timestamp(row.created_at)
                    .map_err(|_| PlatformError::Timestamp)?,
                disabled_at: row
                    .disabled_at
                    .map(crate::timestamp::format_api_timestamp)
                    .transpose()
                    .map_err(|_| PlatformError::Timestamp)?,
                identity_linked: row.identity_linked,
                workshop_count: row.workshop_count,
            })
        })
        .collect()
}

/// Lists application releases after exact platform-view authorization.
pub async fn releases(
    store: &PlatformOverviewStore,
    scope: &PlatformAuthority,
) -> Result<Vec<ApplicationReleaseResponse>, PlatformError> {
    require_permission(scope, PlatformPermission::ViewPlatform)?;
    store
        .releases()
        .await
        .map_err(PlatformError::Persistence)?
        .into_iter()
        .map(|row| {
            Ok(ApplicationReleaseResponse {
                id: row.id,
                status: row.status,
                source_commit: row.source_commit,
                odoo_subject_digest: row.odoo_subject_digest,
                extension_subject_digest: row.extension_subject_digest,
                change_class: row.change_class,
                odoo_version: row.odoo_version,
                version: row.version,
                published_at: crate::timestamp::format_api_timestamp(row.published_at)
                    .map_err(|_| PlatformError::Timestamp)?,
                updated_at: crate::timestamp::format_api_timestamp(row.updated_at)
                    .map_err(|_| PlatformError::Timestamp)?,
            })
        })
        .collect()
}

/// Lists bounded mail-delivery projections after platform-view authorization.
pub async fn email_deliveries(
    store: &PlatformOverviewStore,
    scope: &PlatformAuthority,
) -> Result<Vec<EmailDeliveryResponse>, PlatformError> {
    require_permission(scope, PlatformPermission::ViewPlatform)?;
    store
        .email_deliveries()
        .await
        .map_err(PlatformError::Persistence)?
        .into_iter()
        .map(|row| {
            Ok(EmailDeliveryResponse {
                id: row.id,
                recipient: row.recipient,
                template: row.template,
                state: row.state,
                attempts: row.attempts,
                next_attempt_at: crate::timestamp::format_api_timestamp(row.next_attempt_at)
                    .map_err(|_| PlatformError::Timestamp)?,
                created_at: crate::timestamp::format_api_timestamp(row.created_at)
                    .map_err(|_| PlatformError::Timestamp)?,
                sent_at: row
                    .sent_at
                    .map(crate::timestamp::format_api_timestamp)
                    .transpose()
                    .map_err(|_| PlatformError::Timestamp)?,
            })
        })
        .collect()
}

/// Lists durable operations after validating filters and exact platform-view
/// authority.
fn project_operation(
    row: control_persistence::api_platform::PlatformOperationRow,
) -> Result<PlatformOperationResponse, PlatformError> {
    Ok(PlatformOperationResponse {
        id: row.id,
        kind: row.kind,
        state: row.state,
        failure_class: row.failure_class,
        workshop_id: row.workshop_id,
        workshop_name: row.workshop_name,
        attempt: row.attempt,
        max_attempts: row.max_attempts,
        created_at: crate::timestamp::format_api_timestamp(row.created_at)
            .map_err(|_| PlatformError::Timestamp)?,
        finished_at: row
            .finished_at
            .map(crate::timestamp::format_api_timestamp)
            .transpose()
            .map_err(|_| PlatformError::Timestamp)?,
        progress_percent: row.progress_percent,
        progress_phase: row.progress_phase,
        progress_message: row.progress_message,
    })
}

/// Lists durable operations after validating filters and exact platform-view
/// authority.
pub async fn operations(
    store: &PlatformOverviewStore,
    scope: &PlatformAuthority,
    query: PlatformOperationQuery,
) -> Result<Vec<PlatformOperationResponse>, PlatformError> {
    require_permission(scope, PlatformPermission::ViewPlatform)?;
    if query.state.as_deref().is_some_and(|value| {
        !matches!(
            value,
            "pending" | "in_flight" | "awaiting_reconciliation" | "succeeded" | "dead_letter"
        )
    }) {
        return Err(PlatformError::Validation("invalid operation state"));
    }
    store
        .operations(
            query.workshop_id,
            query.state.as_deref(),
            query.limit.unwrap_or(100).clamp(1, 200),
        )
        .await
        .map_err(PlatformError::Persistence)?
        .into_iter()
        .map(project_operation)
        .collect()
}

/// Projects platform runtime status after exact platform-view authorization.
pub async fn status(
    store: &PlatformOverviewStore,
    scope: &PlatformAuthority,
    api_release: &str,
    schema_release: &str,
) -> Result<PlatformStatusResponse, PlatformError> {
    require_permission(scope, PlatformPermission::ViewPlatform)?;
    let snapshot = store.status().await.map_err(PlatformError::Persistence)?;
    Ok(PlatformStatusResponse {
        release: PlatformReleaseIdentityResponse {
            api: api_release.to_owned(),
            schema: schema_release.to_owned(),
        },
        queues: snapshot
            .queues
            .into_iter()
            .map(|row| {
                Ok(QueueStatusResponse {
                    queue: row.queue,
                    queued: row.queued,
                    running: row.running,
                    failed: row.failed,
                    oldest_active_at: row
                        .oldest_active_at
                        .map(crate::timestamp::format_api_timestamp)
                        .transpose()
                        .map_err(|_| PlatformError::Timestamp)?,
                    last_finished_at: row
                        .last_finished_at
                        .map(crate::timestamp::format_api_timestamp)
                        .transpose()
                        .map_err(|_| PlatformError::Timestamp)?,
                })
            })
            .collect::<Result<Vec<_>, PlatformError>>()?,
        services: snapshot
            .services
            .into_iter()
            .map(|row| ServiceStatusResponse {
                service: row.service,
                health: row.health,
                count: row.count,
            })
            .collect(),
        newest_verified_backup: snapshot
            .newest_verified_backup
            .map(|row| {
                Ok(BackupStatusResponse {
                    id: row.id,
                    workshop_id: row.workshop_id,
                    workshop_name: row.workshop_name,
                    ready_at: crate::timestamp::format_api_timestamp(row.ready_at)
                        .map_err(|_| PlatformError::Timestamp)?,
                    source_release: row.source_release,
                })
            })
            .transpose()?,
        latest_rehearsal: snapshot
            .latest_rehearsal
            .map(|row| {
                Ok(RehearsalStatusResponse {
                    id: row.id,
                    workshop_id: row.workshop_id,
                    state: row.state,
                    safe_error: row.safe_error,
                    started_at: crate::timestamp::format_api_timestamp(row.started_at)
                        .map_err(|_| PlatformError::Timestamp)?,
                    finished_at: row
                        .finished_at
                        .map(crate::timestamp::format_api_timestamp)
                        .transpose()
                        .map_err(|_| PlatformError::Timestamp)?,
                })
            })
            .transpose()?,
        workers: snapshot
            .workers
            .into_iter()
            .map(|row| {
                Ok(WorkerStatusResponse {
                    worker_id: row.worker_id,
                    queue: row.queue,
                    release_id: row.release_id,
                    started_at: crate::timestamp::format_api_timestamp(row.started_at)
                        .map_err(|_| PlatformError::Timestamp)?,
                    last_heartbeat_at: crate::timestamp::format_api_timestamp(
                        row.last_heartbeat_at,
                    )
                    .map_err(|_| PlatformError::Timestamp)?,
                    active_operation_id: row.active_operation_id,
                    shutdown_at: row
                        .shutdown_at
                        .map(crate::timestamp::format_api_timestamp)
                        .transpose()
                        .map_err(|_| PlatformError::Timestamp)?,
                    fresh: row.fresh,
                })
            })
            .collect::<Result<Vec<_>, PlatformError>>()?,
    })
}

/// Reads and projects one release detail after exact authorization.
pub async fn release(
    store: &PlatformOverviewStore,
    scope: &PlatformAuthority,
    id: &str,
) -> Result<ApplicationReleaseDetailResponse, PlatformError> {
    require_permission(scope, PlatformPermission::ViewPlatform)?;
    let row = store
        .release(id)
        .await
        .map_err(PlatformError::Persistence)?
        .ok_or(PlatformError::NotFound)?;
    Ok(ApplicationReleaseDetailResponse {
        id: row.id,
        status: row.status,
        source_commit: row.source_commit,
        odoo_subject_digest: row.odoo_subject_digest,
        extension_subject_digest: row.extension_subject_digest,
        manifest_digest: row.manifest_digest,
        change_class: row.change_class,
        addon_versions: row.addon_versions,
        compatibility: row.compatibility,
        bridge_contract: row.bridge_contract,
        schema_epoch: row.schema_epoch,
        required_postconditions: row.required_postconditions,
        manifest: row.manifest,
        version: row.version,
        published_at: crate::timestamp::format_api_timestamp(row.published_at)
            .map_err(|_| PlatformError::Timestamp)?,
        updated_at: crate::timestamp::format_api_timestamp(row.updated_at)
            .map_err(|_| PlatformError::Timestamp)?,
        runtime_slots: row
            .runtime_slots
            .into_iter()
            .map(|slot| RuntimeReleaseSlotResponse {
                runtime_key: slot.runtime_key,
                slot: slot.slot,
                release_id: slot.release_id,
                state: slot.state,
                odoo_subject_digest: slot.odoo_subject_digest,
                extension_subject_digest: slot.extension_subject_digest,
                extension_volume: slot.extension_volume,
                pair_qualification_digest: slot.pair_qualification_digest,
                version: slot.version,
                evidence: slot.evidence,
            })
            .collect(),
    })
}

/// Lists tenant adoption state for one existing release.
pub async fn release_tenants(
    store: &PlatformOverviewStore,
    scope: &PlatformAuthority,
    id: &str,
) -> Result<Vec<TenantReleaseAdoptionResponse>, PlatformError> {
    require_permission(scope, PlatformPermission::ViewPlatform)?;
    let snapshot = store
        .release_tenants(id)
        .await
        .map_err(PlatformError::Persistence)?;
    if !snapshot.exists {
        return Err(PlatformError::NotFound);
    }
    snapshot
        .tenants
        .into_iter()
        .map(|row| {
            Ok(TenantReleaseAdoptionResponse {
                workshop_id: row.workshop_id,
                workshop_name: row.workshop_name,
                database_id: row.database_id,
                release_id: row.release_id,
                source_release_id: row.source_release_id,
                state: row.state,
                operation_id: row.operation_id,
                backup_recovery_id: row.backup_recovery_id,
                failure_class: row.failure_class,
                evidence: row.evidence,
                version: row.version,
                updated_at: crate::timestamp::format_api_timestamp(row.updated_at)
                    .map_err(|_| PlatformError::Timestamp)?,
            })
        })
        .collect()
}

/// Lists bounded newest-first audit events after exact authorization.
pub async fn audit_events(
    store: &PlatformOverviewStore,
    scope: &PlatformAuthority,
    query: PlatformAuditQuery,
) -> Result<Vec<AuditEventResponse>, PlatformError> {
    require_permission(scope, PlatformPermission::ViewPlatform)?;
    store
        .audit_events(query.limit.unwrap_or(100).clamp(1, 200))
        .await
        .map_err(PlatformError::Persistence)?
        .into_iter()
        .map(|row| {
            Ok(AuditEventResponse {
                id: row.id,
                actor_email: row.actor_email,
                workshop_id: row.workshop_id,
                workshop_name: row.workshop_name,
                action: row.action,
                target_type: row.target_type,
                target_id: row.target_id,
                correlation_id: row.correlation_id,
                outcome: row.outcome,
                detail: row.detail,
                created_at: crate::timestamp::format_api_timestamp(row.created_at)
                    .map_err(|_| PlatformError::Timestamp)?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::authentication::{PlatformPermission, Principal};
    use uuid::Uuid;

    #[test]
    fn platform_permission_matrix_rejects_substitution() {
        let principal = Principal {
            user_id: Uuid::new_v4(),
            issuer: "https://identity.example.test".into(),
            subject: "operator".into(),
            email: "operator@example.test".into(),
            recent_strong_authentication: true,
        };
        let _ = principal;
        assert!(PlatformPermission::OperateFleet.allows(&["release_operator".into()]));
        assert!(!PlatformPermission::AdministerPlatform.allows(&["release_operator".into()]));
    }
}
