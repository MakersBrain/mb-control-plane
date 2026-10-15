//! Platform administration application workflows.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, Query};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};

use control_persistence::PersistenceError;
use control_persistence::api_platform::{
    PlatformMutationStore, PlatformOverviewStore, PrivacyProductionGateStore,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use utoipa::ToSchema;
use uuid::Uuid;

/// Supplies the current trace carrier at a command boundary.
pub type TraceContextSupplier = Arc<dyn Fn() -> control_persistence::W3cTraceContext + Send + Sync>;

use crate::authentication::{PlatformAuthority, PlatformPermission, Principal};
use crate::contracts::{
    ApplicationReleaseDetailResponse, ApplicationReleaseResponse, AttentionOperationResponse,
    AuditEventResponse, BackupStatusResponse, CountDisabledResponse, CountHealthResponse,
    CountOperationsResponse, DataSubjectExportStatusResponse, EmailDeliveryResponse,
    EntitlementResponse, ErasureRestoreReplayResponse, LegalHoldResponse, PlatformMemberResponse,
    PlatformOperationResponse, PlatformOverviewResponse, PlatformReleaseIdentityResponse,
    PlatformRoleResponse, PlatformServiceInstanceResponse, PlatformStatusResponse,
    PlatformUserResponse, PlatformWorkshopDetailResponse, PlatformWorkshopResponse,
    PrivacyIncidentResponse, PrivacyOverviewResponse, PrivacyPlatformStateResponse,
    PrivacyPolicyVersionResponse, PrivacyRequestCommandResponse, PrivacyRequestResponse,
    ProcessorApprovalResponse, ProcessorTaskResponse, QueueStatusResponse, RehearsalStatusResponse,
    RetentionRunCommandResponse, RetentionRunResponse, RuntimeReleaseSlotResponse,
    ServiceStatusResponse, TenantReleaseAdoptionResponse, UsageCounterResponse,
    WorkerStatusResponse, WorkshopDeletionResponse,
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
    /// The addressed export existed but is no longer consumable.
    #[error("platform object is gone")]
    Gone(&'static str),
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

/// Failure while enforcing the production personal-data processing gate.
#[derive(Debug, Error)]
pub enum PrivacyProductionGateError {
    /// Formal production-processing approvals are not currently recorded.
    #[error("production personal-data processing is not approved")]
    Blocked(&'static str),
    /// The durable approval decision could not be read.
    #[error("production personal-data gate persistence failed")]
    Persistence(#[source] PersistenceError),
}

/// Authorizes one request against the production personal-data processing gate.
///
/// Synthetic-only deployments and the established policy-administration and
/// health paths bypass the durable decision. Every other path reads the
/// singleton approval before the request reaches authentication or its handler.
pub async fn authorize_production_personal_data(
    store: &PrivacyProductionGateStore,
    synthetic_data_only: bool,
    path: &str,
) -> Result<(), PrivacyProductionGateError> {
    if synthetic_data_only || production_personal_data_bypass(path) {
        return Ok(());
    }
    if store
        .production_personal_data_allowed()
        .await
        .map_err(PrivacyProductionGateError::Persistence)?
    {
        return Ok(());
    }
    Err(PrivacyProductionGateError::Blocked(
        "personal-data processing is blocked until controller, retention, processing-register and DPIA approvals are recorded",
    ))
}

fn production_personal_data_bypass(path: &str) -> bool {
    path.starts_with("/health/")
        || matches!(
            path,
            "/openapi.json"
                | "/v1/version"
                | "/v1/me"
                | "/v1/identity/link"
                | "/internal/metrics"
                | "/internal/metrics/live"
                | "/internal/v1/application-releases"
        )
        || path.starts_with("/v1/privacy/requests")
        || path.starts_with("/v1/platform/privacy")
        || path.starts_with("/v1/platform/roles")
        || path.starts_with("/v1/platform/releases")
        || matches!(path, "/v1/platform/status" | "/v1/platform/overview")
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

/// Trusted metadata supplied by the authenticated release-publisher boundary.
pub struct ReleasePublicationCommand {
    /// Validated publication idempotency key.
    pub idempotency_key: String,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Explicit confirmation body for fleet release adoption.
#[derive(Debug, Deserialize, ToSchema)]
pub struct AdoptReleaseBody {
    /// Exact release identity being adopted.
    pub confirmation: String,
}

/// Opaque proof that step-up and exact release confirmation preceded headers.
pub struct ConfirmedReleaseAdoption {
    release_id: String,
    confirmation: String,
}

/// Trusted metadata supplied by the fleet-adoption HTTP boundary.
pub struct ReleaseAdoptionCommand {
    /// Validated command idempotency key.
    pub idempotency_key: String,
    /// Parsed positive release `If-Match` version.
    pub expected_version: i64,
    /// Fleet-operation identity allocated for a new command.
    pub operation_id: Uuid,
    /// Fleet-run identity allocated for a new command.
    pub fleet_run_id: Uuid,
    /// Request correlation identity.
    pub correlation_id: Uuid,
    /// Validated current trace context.
    pub trace_context: control_persistence::W3cTraceContext,
}

/// Request body for granting one durable platform role.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PlatformRoleGrant {
    /// User receiving the role.
    pub user_id: Uuid,
    /// Exact supported platform role name.
    pub role: String,
    /// Bounded governance reason code.
    pub reason_code: String,
}

/// Opaque proof that step-up and role-grant validation preceded headers.
pub struct ValidatedPlatformRoleGrant {
    user_id: Uuid,
    role: String,
    reason_code: String,
}

/// Trusted metadata supplied by the platform-role HTTP boundary.
pub struct PlatformRoleGrantCommand {
    /// Validated command idempotency key.
    pub idempotency_key: String,
    /// Assignment identity allocated for a new command.
    pub assignment_id: Uuid,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Request body for revoking one durable platform role.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PlatformRoleRevoke {
    /// Bounded governance reason code.
    pub reason_code: String,
}

/// Opaque proof that step-up and role-revocation validation preceded headers.
pub struct ValidatedPlatformRoleRevoke {
    assignment_id: Uuid,
    reason_code: String,
}

/// Trusted metadata supplied by the platform-role revocation HTTP boundary.
pub struct PlatformRoleRevokeCommand {
    /// Validated command idempotency key.
    pub idempotency_key: String,
    /// Parsed positive assignment `If-Match` version.
    pub expected_version: i64,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Request body for a privacy-request review decision.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PrivacyDecision {
    /// Requested state transition (`review`, `approve`, or `refuse`).
    pub decision: String,
    /// Bounded governance reason required for terminal decisions.
    pub decision_code: Option<String>,
}

/// Opaque proof that privacy-decision validation, step-up, and controller
/// policy checks preceded HTTP precondition parsing.
pub struct ValidatedPrivacyDecision {
    request_id: Uuid,
    decision: String,
    decision_code: Option<String>,
}

/// Trusted metadata supplied by the privacy-decision HTTP boundary.
pub struct PrivacyDecisionCommand {
    /// Validated command idempotency key.
    pub idempotency_key: String,
    /// Parsed positive request `If-Match` version.
    pub expected_version: i64,
    /// Request correlation identity.
    pub correlation_id: Uuid,
    /// Validated current trace context for approval work.
    pub trace_context: control_persistence::W3cTraceContext,
}

/// Request body for finalizing one data-processor privacy task.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ProcessorTaskAcknowledgement {
    /// Final task state (`acknowledged` or `not_applicable`).
    pub state: String,
    /// Bounded processor evidence or safe disposition reference.
    pub evidence_ref: String,
}

/// Opaque proof that acknowledgement semantics and step-up were validated.
pub struct ValidatedProcessorTaskAcknowledgement {
    task_id: Uuid,
    state: String,
    evidence_ref: String,
}

/// Trusted metadata supplied by the processor-task HTTP boundary.
pub struct ProcessorTaskAcknowledgementCommand {
    /// Validated idempotency key.
    pub idempotency_key: String,
    /// Parsed positive task `If-Match` version.
    pub expected_version: i64,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Request body for releasing one active legal hold.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ReleaseLegalHold {
    /// Bounded governance reason for releasing the hold.
    pub reason_code: String,
}

/// Opaque proof that step-up and release-reason validation preceded headers.
pub struct ValidatedLegalHoldRelease {
    hold_id: Uuid,
    reason_code: String,
}

/// Trusted metadata supplied by the legal-hold release HTTP boundary.
pub struct LegalHoldReleaseCommand {
    /// Validated command idempotency key.
    pub idempotency_key: String,
    /// Parsed positive legal-hold `If-Match` version.
    pub expected_version: i64,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Request body for creating one bounded legal hold.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateLegalHold {
    /// Data-inventory keys protected by the hold.
    pub datasets: Vec<String>,
    /// Optional bounded workshop scope.
    pub workshop_ids: Option<Vec<Uuid>>,
    /// Optional bounded data-subject scope.
    pub subject_user_ids: Option<Vec<Uuid>>,
    /// Bounded governance reason for imposing the hold.
    pub reason_code: String,
    /// Bounded approval evidence reference.
    pub approval_ref: String,
    /// Future expiry of the hold.
    pub expires_at: OffsetDateTime,
}

/// Opaque proof that legal-hold creation semantics were validated before headers.
pub struct ValidatedLegalHoldCreation {
    datasets: Vec<String>,
    workshop_ids: Vec<Uuid>,
    subject_user_ids: Vec<Uuid>,
    reason_code: String,
    approval_ref: String,
    expires_at: OffsetDateTime,
}

/// Trusted metadata supplied by the legal-hold creation HTTP boundary.
pub struct LegalHoldCreationCommand {
    /// Validated command idempotency key.
    pub idempotency_key: String,
    /// Identity allocated for the new legal hold.
    pub hold_id: Uuid,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Request body for recording a privacy-incident assessment.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PrivacyIncidentAssessment {
    /// Optional first controller-awareness timestamp.
    pub controller_awareness_at: Option<OffsetDateTime>,
    /// Current bounded containment state.
    pub containment_state: String,
    /// Current bounded risk classification.
    pub risk_level: String,
    /// Whether authority or subject notification is required.
    pub notification_required: bool,
    /// Bounded assessment decision evidence.
    pub decision_ref: String,
    /// Optional bounded authority-notification evidence.
    pub authority_notification_ref: Option<String>,
    /// Optional bounded subject-notification evidence.
    pub subject_notification_ref: Option<String>,
}

/// Opaque proof that assessment semantics and step-up preceded headers.
pub struct ValidatedPrivacyIncidentAssessment {
    incident_id: Uuid,
    controller_awareness_at: Option<OffsetDateTime>,
    containment_state: String,
    risk_level: String,
    notification_required: bool,
    decision_ref: String,
    authority_notification_ref: Option<String>,
    subject_notification_ref: Option<String>,
}

/// Trusted metadata supplied by the incident-assessment HTTP boundary.
pub struct PrivacyIncidentAssessmentCommand {
    /// Validated command idempotency key.
    pub idempotency_key: String,
    /// Parsed positive incident `If-Match` version.
    pub expected_version: i64,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Request body for creating one privacy incident.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreatePrivacyIncident {
    /// When the incident was discovered.
    pub discovered_at: OffsetDateTime,
    /// Bounded affected data-category keys.
    pub affected_categories: Vec<String>,
    /// Optional bounded workshop scope.
    pub affected_workshop_ids: Option<Vec<Uuid>>,
    /// Optional non-negative estimated subject count.
    pub estimated_subject_count: Option<i64>,
    /// Initial containment state.
    pub containment_state: String,
    /// Optional initial risk classification.
    pub risk_level: Option<String>,
}

/// Opaque validated privacy-incident creation facts.
pub struct ValidatedPrivacyIncidentCreation {
    discovered_at: OffsetDateTime,
    affected_categories: Vec<String>,
    affected_workshop_ids: Vec<Uuid>,
    estimated_subject_count: Option<i64>,
    containment_state: String,
    risk_level: Option<String>,
}

/// Trusted metadata supplied by the incident-creation HTTP boundary.
pub struct PrivacyIncidentCreationCommand {
    /// Validated command idempotency key.
    pub idempotency_key: String,
    /// Identity allocated for the new incident.
    pub incident_id: Uuid,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Request body for starting one retention-policy run.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateRetentionRun {
    /// Existing retention-policy version to execute.
    pub policy_version: i32,
    /// Whether the worker must only report prospective effects.
    pub dry_run: bool,
}

/// Opaque retention-run facts validated before HTTP headers are inspected.
pub struct ValidatedRetentionRun {
    policy_version: i32,
    dry_run: bool,
}

/// Trusted metadata supplied by the retention-run HTTP boundary.
pub struct RetentionRunCommand {
    /// Validated command idempotency key.
    pub idempotency_key: String,
    /// Identity allocated for the new run.
    pub run_id: Uuid,
    /// Request correlation identity.
    pub correlation_id: Uuid,
    /// Validated current W3C trace context.
    pub trace_context: control_persistence::W3cTraceContext,
}

/// Typed HTTP-independent result of a retention-run command.
pub struct RetentionRunReply {
    /// Persisted response status.
    pub status: u16,
    /// Persisted typed response body.
    pub body: RetentionRunCommandResponse,
}

/// Request body for creating one data-subject privacy request.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreatePrivacyRequest {
    /// Exact supported request category.
    pub request_type: String,
    /// Optional bounded workshop scope.
    pub workshop_ids: Option<Vec<Uuid>>,
}

/// Opaque validated privacy-request semantics.
pub struct ValidatedPrivacyRequestCreation {
    request_type: String,
    workshop_ids: Vec<Uuid>,
}

/// Trusted metadata supplied by the privacy-request HTTP boundary.
pub struct PrivacyRequestCreationCommand {
    /// Validated command idempotency key.
    pub idempotency_key: String,
    /// Identity allocated for the new request.
    pub request_id: Uuid,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Bounded failures from the export artifact and cryptography boundary.
#[derive(Debug, Error)]
pub enum PrivacyExportArtifactError {
    /// The external artifact is unavailable.
    #[error("privacy export artifact is unavailable")]
    Unavailable,
    /// Storage metadata violates the supported artifact contract.
    #[error("privacy export storage contract is invalid")]
    Contract,
    /// AEAD authentication or retained-key selection failed.
    #[error("privacy export authentication failed")]
    Authentication,
}

impl PrivacyExportArtifactError {
    /// Stable privacy-safe class for boundary logging.
    #[must_use]
    pub const fn failure_class(&self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Contract => "contract_drift",
            Self::Authentication => "authentication_failed",
        }
    }
}

/// Narrow artifact and decryption capability used after durable claim commit.
pub trait PrivacyExportArtifacts {
    /// Reads one bounded file-backed ciphertext artifact.
    fn read(
        &self,
        export_id: Uuid,
        storage_ref: &str,
    ) -> Result<Vec<u8>, PrivacyExportArtifactError>;
    /// Authenticates and decrypts one bounded ciphertext.
    fn decrypt(
        &self,
        export_id: Uuid,
        key_id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, PrivacyExportArtifactError>;
    /// Best-effort removal of a successfully consumed file artifact.
    fn delete(&self, export_id: Uuid, storage_ref: &str) -> Result<(), PrivacyExportArtifactError>;
}

/// Fully verified privacy export ready for exact HTTP projection.
pub struct ConsumedPrivacyExport {
    /// Claimed export identity.
    pub export_id: Uuid,
    /// Authenticated plaintext.
    pub plaintext: Vec<u8>,
    /// Stored media type.
    pub content_type: String,
    /// Stored download filename.
    pub filename: String,
    /// Whether best-effort file cleanup failed after successful verification.
    pub cleanup_error: Option<PrivacyExportArtifactError>,
}

/// Exact application result for a new/replayed or still-admitted request.
pub enum PrivacyRequestCreationReply {
    /// A completed command with a canonical resource response.
    Completed {
        /// Canonical typed response.
        body: PrivacyRequestCommandResponse,
    },
    /// A command whose first execution has not completed.
    InProgress {
        /// Admitted command identity.
        command_id: Uuid,
    },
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

const OVERVIEW_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/overview",
    method: "get",
    handler: "platform::overview",
    access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
};
const WORKSHOPS_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/workshops",
    method: "get",
    handler: "platform::workshops",
    access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
};
const WORKSHOP_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/workshops/{id}",
    method: "get",
    handler: "platform::workshop",
    access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
};
const OPERATIONS_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/operations",
    method: "get",
    handler: "platform::operations",
    access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
};
const USERS_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/users",
    method: "get",
    handler: "platform::users",
    access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
};
const STATUS_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/status",
    method: "get",
    handler: "platform::status",
    access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
};
const RELEASES_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/releases",
    method: "get",
    handler: "platform::releases",
    access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
};
const RELEASE_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/releases/{id}",
    method: "get",
    handler: "platform::release",
    access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
};
const RELEASE_TENANTS_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/releases/{id}/tenants",
    method: "get",
    handler: "platform::release_tenants",
    access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
};
const EMAIL_DELIVERIES_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/email-deliveries",
    method: "get",
    handler: "platform::email_deliveries",
    access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
};
const AUDIT_EVENTS_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/audit-events",
    method: "get",
    handler: "platform::audit_events",
    access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
};
const PRIVACY_OVERVIEW_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/privacy",
    method: "get",
    handler: "platform::privacy_overview",
    access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
};
const PLATFORM_PRIVACY_REQUESTS_ROUTE: crate::router::PublicRouteSpec =
    crate::router::PublicRouteSpec {
        path: "/v1/platform/privacy/requests",
        method: "get",
        handler: "platform::privacy_requests",
        access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
    };
const PRIVACY_REQUESTS_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/privacy/requests",
    method: "get",
    handler: "privacy::requests",
    access: crate::router::RouteAccess::Authenticated,
};
const PRIVACY_REQUEST_CREATE_ROUTE: crate::router::PublicRouteSpec =
    crate::router::PublicRouteSpec {
        path: "/v1/privacy/requests",
        method: "post",
        handler: "control_api::platform::create_privacy_request_handler",
        access: crate::router::RouteAccess::Authenticated,
    };
const PRIVACY_EXPORT_CONSUME_ROUTE: crate::router::PublicRouteSpec =
    crate::router::PublicRouteSpec {
        path: "/v1/privacy/requests/{id}/export",
        method: "post",
        handler: "control_api::platform::consume_privacy_export_handler",
        access: crate::router::RouteAccess::Authenticated,
    };
const PRIVACY_REQUEST_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/privacy/requests/{id}",
    method: "get",
    handler: "privacy::request",
    access: crate::router::RouteAccess::Authenticated,
};

/// Least-capability state for the platform read routes.
#[derive(Clone)]
pub struct PlatformReadState {
    store: PlatformOverviewStore,
    origins: PlatformServiceOrigins,
}

/// Least-capability state for platform-role mutation routes.
#[derive(Clone)]
pub struct PlatformMutationState {
    overview: PlatformOverviewStore,
    mutations: PlatformMutationStore,
    tenant_domain: String,
    trace: TraceContextSupplier,
}

/// Least-capability state for platform privacy command routes.
#[derive(Clone)]
pub struct PrivacyMutationState {
    overview: PlatformOverviewStore,
    mutations: PlatformMutationStore,
    trace: TraceContextSupplier,
}

/// Least-capability state for platform release command routes.
#[derive(Clone)]
pub struct ReleaseMutationState {
    overview: PlatformOverviewStore,
    pub(crate) mutations: PlatformMutationStore,
    trace: TraceContextSupplier,
    pub(crate) ci: Option<crate::release_ci::ReleaseCi>,
    pub(crate) local_builds: crate::local_release_builds::LocalBuildConfig,
}

impl ReleaseMutationState {
    /// Constructs the platform release command application state.
    #[must_use]
    pub fn new(
        overview: PlatformOverviewStore,
        mutations: PlatformMutationStore,
        trace: TraceContextSupplier,
    ) -> Self {
        Self {
            overview,
            mutations,
            trace,
            ci: None,
            local_builds: Default::default(),
        }
    }

    /// Attaches the startup-validated development build capability.
    #[must_use]
    pub fn with_local_builds(
        mut self,
        config: crate::local_release_builds::LocalBuildConfig,
    ) -> Self {
        self.local_builds = config;
        self
    }

    /// Attaches the optional CI capability admitted during startup.
    pub fn with_ci(mut self, ci: Option<crate::release_ci::ReleaseCi>) -> Self {
        self.ci = ci;
        self
    }

    /// Revalidates current durable platform roles for a release command.
    pub async fn authorize(
        &self,
        principal: &Principal,
        permission: PlatformPermission,
    ) -> Result<PlatformAuthority, PlatformError> {
        authorize(&self.overview, principal, permission).await
    }
}

/// Builds the internal release-publication route.
pub fn release_publication_router<S>(state: Arc<ReleaseMutationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            "/internal/v1/application-releases",
            post(publish_release_handler),
        )
        .layer(Extension(state))
}

/// Publishes one release manifest after internal route middleware has admitted
/// the release-publisher credential.
pub async fn publish_release_handler(
    Extension(state): Extension<Arc<ReleaseMutationState>>,
    headers: HeaderMap,
    Json(manifest_value): Json<Value>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), PlatformHttpError> {
    let outcome = publish_release(
        &state.mutations,
        manifest_value,
        ReleasePublicationCommand {
            idempotency_key: required_idempotency(&headers)?,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await?;
    let release_id = outcome
        .body
        .get("id")
        .and_then(Value::as_str)
        .ok_or(PlatformError::StoredContract)?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::CREATED),
        crate::concurrency::etag(&format!("release-{release_id}"), outcome.version),
        Json(outcome.body),
    ))
}

impl PrivacyMutationState {
    /// Constructs the platform privacy mutation application state.
    #[must_use]
    pub fn new(
        overview: PlatformOverviewStore,
        mutations: PlatformMutationStore,
        trace: TraceContextSupplier,
    ) -> Self {
        Self {
            overview,
            mutations,
            trace,
        }
    }

    /// Revalidates current durable platform roles for a privacy command.
    pub async fn authorize(
        &self,
        principal: &Principal,
        permission: PlatformPermission,
    ) -> Result<PlatformAuthority, PlatformError> {
        authorize(&self.overview, principal, permission).await
    }
}

impl PlatformMutationState {
    /// Constructs the platform-role mutation application state.
    #[must_use]
    pub fn new(
        overview: PlatformOverviewStore,
        mutations: PlatformMutationStore,
        tenant_domain: String,
        trace: TraceContextSupplier,
    ) -> Self {
        Self {
            overview,
            mutations,
            tenant_domain,
            trace,
        }
    }

    /// Revalidates current durable roles for the exact mutation permission.
    pub async fn authorize(
        &self,
        principal: &Principal,
        permission: PlatformPermission,
    ) -> Result<PlatformAuthority, PlatformError> {
        authorize(&self.overview, principal, permission).await
    }
}

const PLATFORM_ROLES_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/roles",
    method: "get",
    handler: "platform::roles",
    access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
};
const PLATFORM_ROLE_GRANT_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/roles",
    method: "post",
    handler: "platform::role_grant",
    access: crate::router::RouteAccess::Platform(PlatformPermission::AdministerPlatform),
};
const PLATFORM_ROLE_REVOKE_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/roles/{id}",
    method: "delete",
    handler: "platform::role_revoke",
    access: crate::router::RouteAccess::Platform(PlatformPermission::AdministerPlatform),
};

/// Builds the read-only platform-role listing route.
pub fn roles_router<S>(state: std::sync::Arc<PlatformMutationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(PLATFORM_ROLES_ROUTE.path, get(platform_roles_handler))
        .layer(Extension(state))
}

/// Builds the platform-role grant and revoke mutation routes.
pub fn role_mutation_router<S>(state: std::sync::Arc<PlatformMutationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            PLATFORM_ROLE_GRANT_ROUTE.path,
            post(platform_role_grant_handler),
        )
        .route(
            PLATFORM_ROLE_REVOKE_ROUTE.path,
            delete(platform_role_revoke_handler),
        )
        .layer(Extension(state))
}

/// Returns authoritative metadata for platform-role mutation routes.
#[must_use]
pub const fn mutation_route_specs() -> [crate::router::PublicRouteSpec; 3] {
    [
        PLATFORM_ROLES_ROUTE,
        PLATFORM_ROLE_GRANT_ROUTE,
        PLATFORM_ROLE_REVOKE_ROUTE,
    ]
}

const PLATFORM_WORKSHOP_DELETION_ROUTE: crate::router::PublicRouteSpec =
    crate::router::PublicRouteSpec {
        path: "/v1/platform/workshops/{id}/deletion",
        method: "post",
        handler: "platform::platform_delete_workshop",
        access: crate::router::RouteAccess::Platform(PlatformPermission::AdministerPlatform),
    };
const PLATFORM_WORKSHOP_RECONCILE_ROUTE: crate::router::PublicRouteSpec =
    crate::router::PublicRouteSpec {
        path: "/v1/platform/workshops/{id}/reconcile",
        method: "post",
        handler: "platform::platform_reconcile_workshop",
        access: crate::router::RouteAccess::Platform(PlatformPermission::OperateFleet),
    };

/// Returns authoritative metadata for platform workshop mutation routes.
#[must_use]
pub const fn workshop_mutation_route_specs() -> [crate::router::PublicRouteSpec; 2] {
    [
        PLATFORM_WORKSHOP_DELETION_ROUTE,
        PLATFORM_WORKSHOP_RECONCILE_ROUTE,
    ]
}

/// Builds the package-owned workshop deletion route.
pub fn workshop_deletion_router<S>(state: Arc<PlatformMutationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            PLATFORM_WORKSHOP_DELETION_ROUTE.path,
            post(platform_delete_workshop_handler),
        )
        .layer(Extension(state))
}

/// Builds the package-owned workshop reconciliation route.
pub fn workshop_reconcile_router<S>(state: Arc<PlatformMutationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            PLATFORM_WORKSHOP_RECONCILE_ROUTE.path,
            post(platform_reconcile_workshop_handler),
        )
        .layer(Extension(state))
}

const PRIVACY_RETENTION_RUN_ROUTE: crate::router::PublicRouteSpec =
    crate::router::PublicRouteSpec {
        path: "/v1/platform/privacy/retention-runs",
        method: "post",
        handler: "platform::privacy_retention_run",
        access: crate::router::RouteAccess::Platform(PlatformPermission::RunRetention),
    };
const PRIVACY_DECISION_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/privacy/requests/{id}/decision",
    method: "post",
    handler: "platform::privacy_request_decision",
    access: crate::router::RouteAccess::Platform(PlatformPermission::ReviewPrivacy),
};
const PRIVACY_PROCESSOR_ACK_ROUTE: crate::router::PublicRouteSpec =
    crate::router::PublicRouteSpec {
        path: "/v1/platform/privacy/processor-tasks/{id}/acknowledge",
        method: "post",
        handler: "platform::privacy_processor_task_acknowledge",
        access: crate::router::RouteAccess::Platform(PlatformPermission::ReviewPrivacy),
    };
const PRIVACY_INCIDENT_CREATE_ROUTE: crate::router::PublicRouteSpec =
    crate::router::PublicRouteSpec {
        path: "/v1/platform/privacy/incidents",
        method: "post",
        handler: "platform::privacy_incident_create",
        access: crate::router::RouteAccess::Platform(PlatformPermission::RespondSecurity),
    };
const PRIVACY_INCIDENT_ASSESS_ROUTE: crate::router::PublicRouteSpec =
    crate::router::PublicRouteSpec {
        path: "/v1/platform/privacy/incidents/{id}/assessment",
        method: "post",
        handler: "platform::privacy_incident_assess",
        access: crate::router::RouteAccess::Platform(PlatformPermission::AssessIncident),
    };
const PRIVACY_LEGAL_HOLD_CREATE_ROUTE: crate::router::PublicRouteSpec =
    crate::router::PublicRouteSpec {
        path: "/v1/platform/privacy/legal-holds",
        method: "post",
        handler: "platform::privacy_legal_hold_create",
        access: crate::router::RouteAccess::Platform(PlatformPermission::ReviewPrivacy),
    };
const PRIVACY_LEGAL_HOLD_RELEASE_ROUTE: crate::router::PublicRouteSpec =
    crate::router::PublicRouteSpec {
        path: "/v1/platform/privacy/legal-holds/{id}/release",
        method: "post",
        handler: "platform::privacy_legal_hold_release",
        access: crate::router::RouteAccess::Platform(PlatformPermission::ReviewPrivacy),
    };

/// Returns authoritative metadata for platform privacy command routes.
#[must_use]
pub const fn privacy_mutation_route_specs() -> [crate::router::PublicRouteSpec; 7] {
    [
        PRIVACY_RETENTION_RUN_ROUTE,
        PRIVACY_DECISION_ROUTE,
        PRIVACY_PROCESSOR_ACK_ROUTE,
        PRIVACY_INCIDENT_CREATE_ROUTE,
        PRIVACY_INCIDENT_ASSESS_ROUTE,
        PRIVACY_LEGAL_HOLD_CREATE_ROUTE,
        PRIVACY_LEGAL_HOLD_RELEASE_ROUTE,
    ]
}

const RELEASE_PREFLIGHT_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/releases/{id}/preflight",
    method: "post",
    handler: "platform::release_preflight",
    access: crate::router::RouteAccess::Platform(PlatformPermission::OperateFleet),
};
const RELEASE_ADOPT_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/releases/{id}/adopt",
    method: "post",
    handler: "platform::release_adopt",
    access: crate::router::RouteAccess::Platform(PlatformPermission::OperateFleet),
};
const RELEASE_RETRY_ROUTE: crate::router::PublicRouteSpec = crate::router::PublicRouteSpec {
    path: "/v1/platform/releases/{id}/retry-failed-tenants",
    method: "post",
    handler: "platform::release_retry_failed",
    access: crate::router::RouteAccess::Platform(PlatformPermission::OperateFleet),
};

/// Returns authoritative metadata for platform release command routes.
#[must_use]
pub const fn release_mutation_route_specs() -> [crate::router::PublicRouteSpec; 8] {
    [
        crate::router::PublicRouteSpec {
            path: "/v1/platform/local-release-builds",
            method: "get",
            handler: "local_release_builds::list",
            access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
        },
        crate::router::PublicRouteSpec {
            path: "/v1/platform/local-release-builds",
            method: "post",
            handler: "local_release_builds::enqueue",
            access: crate::router::RouteAccess::Platform(PlatformPermission::OperateFleet),
        },
        RELEASE_PREFLIGHT_ROUTE,
        RELEASE_ADOPT_ROUTE,
        RELEASE_RETRY_ROUTE,
        crate::router::PublicRouteSpec {
            path: "/v1/platform/release-builds",
            method: "get",
            handler: "release_ci::list",
            access: crate::router::RouteAccess::Platform(PlatformPermission::ViewPlatform),
        },
        crate::router::PublicRouteSpec {
            path: "/v1/platform/release-builds",
            method: "post",
            handler: "release_ci::dispatch",
            access: crate::router::RouteAccess::Platform(PlatformPermission::OperateFleet),
        },
        crate::router::PublicRouteSpec {
            path: "/v1/platform/release-builds/{id}/import",
            method: "post",
            handler: "release_ci::import",
            access: crate::router::RouteAccess::Platform(PlatformPermission::OperateFleet),
        },
    ]
}

/// Builds viewer-accessible build status routes.
pub fn release_build_read_router<S>(state: Arc<ReleaseMutationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route("/v1/platform/release-builds", get(crate::release_ci::list))
        .route(
            "/v1/platform/local-release-builds",
            get(crate::local_release_builds::list),
        )
        .layer(Extension(state))
}

/// Builds package-owned platform release command routes.
pub fn release_mutation_router<S>(state: Arc<ReleaseMutationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            RELEASE_PREFLIGHT_ROUTE.path,
            post(release_preflight_handler),
        )
        .route(RELEASE_ADOPT_ROUTE.path, post(release_adopt_handler))
        .route(RELEASE_RETRY_ROUTE.path, post(release_retry_handler))
        .route(
            "/v1/platform/release-builds",
            post(crate::release_ci::dispatch),
        )
        .route(
            "/v1/platform/local-release-builds",
            post(crate::local_release_builds::enqueue),
        )
        .route(
            "/v1/platform/release-builds/{id}/import",
            post(crate::release_ci::import),
        )
        .layer(Extension(state))
}

pub(crate) fn required_idempotency(headers: &HeaderMap) -> Result<String, PlatformError> {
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
        .map(ToOwned::to_owned)
        .ok_or(PlatformError::Precondition("Idempotency-Key is required"))
}

fn required_version(headers: &HeaderMap, resource: &str) -> Result<i64, PlatformError> {
    let value = headers
        .get(header::IF_MATCH)
        .and_then(|value| value.to_str().ok())
        .ok_or(PlatformError::Precondition("If-Match is required"))?;
    let prefix = format!("\"{resource}-v");
    value
        .strip_prefix(&prefix)
        .and_then(|value| value.strip_suffix('"'))
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|version| *version > 0)
        .ok_or(PlatformError::PreconditionFailed(
            "If-Match does not match this resource",
        ))
}

fn version_header(resource: &str, version: i64) -> Result<HeaderMap, PlatformError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ETAG,
        HeaderValue::from_str(&format!("\"{resource}-v{version}\""))
            .map_err(|_| PlatformError::StoredContract)?,
    );
    Ok(headers)
}

async fn platform_roles_handler(
    Extension(state): Extension<std::sync::Arc<PlatformMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
) -> Result<Json<Vec<PlatformRoleResponse>>, PlatformHttpError> {
    platform_roles(&state.overview, &scope)
        .await
        .map(Json)
        .map_err(|error| PlatformHttpError(Box::new(http_error(error))))
}

async fn platform_role_grant_handler(
    Extension(state): Extension<std::sync::Arc<PlatformMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    Json(body): Json<PlatformRoleGrant>,
) -> Result<(StatusCode, Json<Value>), PlatformHttpError> {
    let grant = validate_platform_role_grant(scope.principal(), body)?;
    let outcome = grant_platform_role(
        &state.mutations,
        &scope,
        grant,
        PlatformRoleGrantCommand {
            idempotency_key: required_idempotency(&headers)?,
            assignment_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
        },
    )
    .await?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::CREATED),
        Json(outcome.body),
    ))
}

async fn platform_role_revoke_handler(
    Extension(state): Extension<std::sync::Arc<PlatformMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    Json(body): Json<PlatformRoleRevoke>,
) -> Result<(HeaderMap, Json<Value>), PlatformHttpError> {
    let revoke = validate_platform_role_revoke(scope.principal(), id, body)?;
    let resource = format!("platform-role-{id}");
    let outcome = revoke_platform_role(
        &state.mutations,
        &scope,
        revoke,
        PlatformRoleRevokeCommand {
            idempotency_key: required_idempotency(&headers)?,
            expected_version: required_version(&headers, &resource)?,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await?;
    Ok((
        version_header(&resource, outcome.version)?,
        Json(outcome.body),
    ))
}

async fn platform_delete_workshop_handler(
    Extension(state): Extension<Arc<PlatformMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<DeleteWorkshopBody>,
) -> Result<(StatusCode, Json<Value>), PlatformHttpError> {
    let confirmed =
        confirm_workshop_deletion(&state.mutations, scope.principal(), id, body).await?;
    let outcome = schedule_workshop_deletion(
        &state.mutations,
        &scope,
        confirmed,
        WorkshopDeletionCommand {
            idempotency_key: required_idempotency(&headers)?,
            expected_version: required_version(&headers, &format!("workshop-{id}"))?,
            recovery_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
            trace_context: (state.trace)(),
        },
    )
    .await?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        Json(outcome.body),
    ))
}

async fn platform_reconcile_workshop_handler(
    Extension(state): Extension<Arc<PlatformMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<(StatusCode, Json<Value>), PlatformHttpError> {
    let outcome = reconcile_workshop(
        &state.mutations,
        &scope,
        id,
        &required_idempotency(&headers)?,
        &state.tenant_domain,
        Uuid::new_v4(),
        (state.trace)(),
    )
    .await?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        Json(outcome.body),
    ))
}

/// Builds the package-owned platform privacy command routes.
pub fn privacy_mutation_router<S>(state: Arc<PrivacyMutationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            PRIVACY_RETENTION_RUN_ROUTE.path,
            post(privacy_retention_run_handler),
        )
        .route(
            PRIVACY_DECISION_ROUTE.path,
            post(privacy_request_decision_handler),
        )
        .route(
            PRIVACY_PROCESSOR_ACK_ROUTE.path,
            post(privacy_processor_task_acknowledge_handler),
        )
        .route(
            PRIVACY_INCIDENT_CREATE_ROUTE.path,
            post(privacy_incident_create_handler),
        )
        .route(
            PRIVACY_INCIDENT_ASSESS_ROUTE.path,
            post(privacy_incident_assess_handler),
        )
        .route(
            PRIVACY_LEGAL_HOLD_CREATE_ROUTE.path,
            post(privacy_legal_hold_create_handler),
        )
        .route(
            PRIVACY_LEGAL_HOLD_RELEASE_ROUTE.path,
            post(privacy_legal_hold_release_handler),
        )
        .layer(Extension(state))
}

/// Builds the authenticated privacy-request creation route.
pub fn privacy_request_creation_router<S>(state: Arc<PrivacyMutationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            PRIVACY_REQUEST_CREATE_ROUTE.path,
            post(create_privacy_request_handler),
        )
        .layer(Extension(state))
}

/// Builds the authenticated privacy-export consumption route.
pub fn privacy_export_consume_router<S>(state: Arc<PrivacyMutationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            PRIVACY_EXPORT_CONSUME_ROUTE.path,
            post(consume_privacy_export_handler),
        )
        .layer(Extension(state))
}

/// Returns the privacy-request creation route metadata.
#[must_use]
pub const fn privacy_request_creation_route_spec() -> crate::router::PublicRouteSpec {
    PRIVACY_REQUEST_CREATE_ROUTE
}

/// Returns the privacy-export consumption route metadata.
#[must_use]
pub const fn privacy_export_consume_route_spec() -> crate::router::PublicRouteSpec {
    PRIVACY_EXPORT_CONSUME_ROUTE
}

/// Builds the retention command route.
pub fn privacy_retention_router<S>(state: Arc<PrivacyMutationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            PRIVACY_RETENTION_RUN_ROUTE.path,
            post(privacy_retention_run_handler),
        )
        .layer(Extension(state))
}

/// Builds privacy-review command routes.
pub fn privacy_review_router<S>(state: Arc<PrivacyMutationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            PRIVACY_DECISION_ROUTE.path,
            post(privacy_request_decision_handler),
        )
        .route(
            PRIVACY_PROCESSOR_ACK_ROUTE.path,
            post(privacy_processor_task_acknowledge_handler),
        )
        .route(
            PRIVACY_LEGAL_HOLD_CREATE_ROUTE.path,
            post(privacy_legal_hold_create_handler),
        )
        .route(
            PRIVACY_LEGAL_HOLD_RELEASE_ROUTE.path,
            post(privacy_legal_hold_release_handler),
        )
        .layer(Extension(state))
}

/// Builds security-response command routes.
pub fn privacy_security_response_router<S>(state: Arc<PrivacyMutationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            PRIVACY_INCIDENT_CREATE_ROUTE.path,
            post(privacy_incident_create_handler),
        )
        .layer(Extension(state))
}

/// Builds incident-assessment command routes.
pub fn privacy_incident_assessment_router<S>(state: Arc<PrivacyMutationState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            PRIVACY_INCIDENT_ASSESS_ROUTE.path,
            post(privacy_incident_assess_handler),
        )
        .layer(Extension(state))
}

async fn privacy_retention_run_handler(
    Extension(state): Extension<Arc<PrivacyMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    Json(body): Json<CreateRetentionRun>,
) -> Result<(StatusCode, Json<RetentionRunCommandResponse>), PlatformHttpError> {
    let run = validate_retention_run(scope.principal(), body)?;
    let outcome = create_retention_run(
        &state.mutations,
        &scope,
        run,
        RetentionRunCommand {
            idempotency_key: required_idempotency(&headers)?,
            run_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
            trace_context: (state.trace)(),
        },
    )
    .await?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        Json(outcome.body),
    ))
}

async fn privacy_request_decision_handler(
    Extension(state): Extension<Arc<PrivacyMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    Json(body): Json<PrivacyDecision>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), PlatformHttpError> {
    let decision = validate_privacy_decision(&state.overview, scope.principal(), id, body).await?;
    let resource = format!("privacy-request-{id}");
    let outcome = decide_privacy_request(
        &state.mutations,
        &scope,
        decision,
        PrivacyDecisionCommand {
            idempotency_key: required_idempotency(&headers)?,
            expected_version: required_version(&headers, &resource)?,
            correlation_id: Uuid::new_v4(),
            trace_context: (state.trace)(),
        },
    )
    .await?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::OK),
        version_header(&resource, outcome.version)?,
        Json(outcome.body),
    ))
}

async fn privacy_processor_task_acknowledge_handler(
    Extension(state): Extension<Arc<PrivacyMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    Json(body): Json<ProcessorTaskAcknowledgement>,
) -> Result<(HeaderMap, Json<Value>), PlatformHttpError> {
    let acknowledgement = validate_processor_task_acknowledgement(scope.principal(), id, body)?;
    let resource = format!("privacy-processor-task-{id}");
    let outcome = acknowledge_processor_task(
        &state.mutations,
        &scope,
        acknowledgement,
        ProcessorTaskAcknowledgementCommand {
            idempotency_key: required_idempotency(&headers)?,
            expected_version: required_version(&headers, &resource)?,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await?;
    Ok((
        version_header(&resource, outcome.version)?,
        Json(outcome.body),
    ))
}

async fn privacy_incident_create_handler(
    Extension(state): Extension<Arc<PrivacyMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    Json(body): Json<CreatePrivacyIncident>,
) -> Result<(StatusCode, Json<Value>), PlatformHttpError> {
    let creation = validate_privacy_incident_creation(body)?;
    let outcome = create_privacy_incident(
        &state.mutations,
        &scope,
        creation,
        PrivacyIncidentCreationCommand {
            idempotency_key: required_idempotency(&headers)?,
            incident_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
        },
    )
    .await?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::CREATED),
        Json(outcome.body),
    ))
}

async fn privacy_incident_assess_handler(
    Extension(state): Extension<Arc<PrivacyMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    Json(body): Json<PrivacyIncidentAssessment>,
) -> Result<(HeaderMap, Json<Value>), PlatformHttpError> {
    let assessment = validate_privacy_incident_assessment(scope.principal(), id, body)?;
    let resource = format!("privacy-incident-{id}");
    let outcome = assess_privacy_incident(
        &state.mutations,
        &scope,
        assessment,
        PrivacyIncidentAssessmentCommand {
            idempotency_key: required_idempotency(&headers)?,
            expected_version: required_version(&headers, &resource)?,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await?;
    Ok((
        version_header(&resource, outcome.version)?,
        Json(outcome.body),
    ))
}

async fn privacy_legal_hold_create_handler(
    Extension(state): Extension<Arc<PrivacyMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    Json(body): Json<CreateLegalHold>,
) -> Result<(StatusCode, Json<Value>), PlatformHttpError> {
    let creation = validate_legal_hold_creation(scope.principal(), body)?;
    let outcome = create_legal_hold(
        &state.mutations,
        &scope,
        creation,
        LegalHoldCreationCommand {
            idempotency_key: required_idempotency(&headers)?,
            hold_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
        },
    )
    .await?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::CREATED),
        Json(outcome.body),
    ))
}

async fn privacy_legal_hold_release_handler(
    Extension(state): Extension<Arc<PrivacyMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    Json(body): Json<ReleaseLegalHold>,
) -> Result<(HeaderMap, Json<Value>), PlatformHttpError> {
    let release = validate_legal_hold_release(scope.principal(), id, body)?;
    let resource = format!("privacy-legal-hold-{id}");
    let outcome = release_legal_hold(
        &state.mutations,
        &scope,
        release,
        LegalHoldReleaseCommand {
            idempotency_key: required_idempotency(&headers)?,
            expected_version: required_version(&headers, &resource)?,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await?;
    Ok((
        version_header(&resource, outcome.version)?,
        Json(outcome.body),
    ))
}

async fn release_preflight_handler(
    Extension(state): Extension<Arc<ReleaseMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), PlatformHttpError> {
    let resource = format!("release-{id}");
    let outcome = preflight_release(
        &state.mutations,
        &scope,
        &id,
        ReleasePreflightCommand {
            idempotency_key: required_idempotency(&headers)?,
            expected_version: required_version(&headers, &resource)?,
            correlation_id: Uuid::new_v4(),
            trace_context: (state.trace)(),
        },
    )
    .await?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        version_header(&resource, outcome.version)?,
        Json(outcome.body),
    ))
}

async fn release_adopt_handler(
    Extension(state): Extension<Arc<ReleaseMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<AdoptReleaseBody>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), PlatformHttpError> {
    let confirmed = confirm_release_adoption(scope.principal(), id.clone(), body)?;
    let resource = format!("release-{id}");
    let outcome = adopt_release(
        &state.mutations,
        &scope,
        confirmed,
        ReleaseAdoptionCommand {
            idempotency_key: required_idempotency(&headers)?,
            expected_version: required_version(&headers, &resource)?,
            operation_id: Uuid::new_v4(),
            fleet_run_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
            trace_context: (state.trace)(),
        },
    )
    .await?;
    Ok((
        StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED),
        version_header(&resource, outcome.version)?,
        Json(outcome.body),
    ))
}

async fn release_retry_handler(
    Extension(state): Extension<Arc<ReleaseMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, PlatformHttpError> {
    let _ = required_idempotency(&headers)?;
    let resource = format!("release-{id}");
    let _ = required_version(&headers, &resource)?;
    retry_failed_release(&state.mutations, &scope, &id).await?;
    Err(PlatformError::StoredContract.into())
}

impl PlatformReadState {
    /// Constructs the platform read application state.
    #[must_use]
    pub fn new(store: PlatformOverviewStore, origins: PlatformServiceOrigins) -> Self {
        Self { store, origins }
    }

    /// Revalidates current durable platform roles for a route authority.
    pub async fn authorize(
        &self,
        principal: &Principal,
        permission: PlatformPermission,
    ) -> Result<PlatformAuthority, PlatformError> {
        authorize(&self.store, principal, permission).await
    }
}

/// Builds the package-owned platform overview and workshop read routes.
pub fn read_router<S>(state: Arc<PlatformReadState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(OVERVIEW_ROUTE.path, get(overview_handler))
        .route(WORKSHOPS_ROUTE.path, get(workshops_handler))
        .route(WORKSHOP_ROUTE.path, get(workshop_handler))
        .route(OPERATIONS_ROUTE.path, get(operations_handler))
        .route(USERS_ROUTE.path, get(users_handler))
        .route(STATUS_ROUTE.path, get(status_handler))
        .route(RELEASES_ROUTE.path, get(releases_handler))
        .route(RELEASE_ROUTE.path, get(release_handler))
        .route(RELEASE_TENANTS_ROUTE.path, get(release_tenants_handler))
        .route(EMAIL_DELIVERIES_ROUTE.path, get(email_deliveries_handler))
        .route(AUDIT_EVENTS_ROUTE.path, get(audit_events_handler))
        .layer(Extension(state))
}

/// Returns authoritative metadata for the platform read routes.
#[must_use]
pub const fn read_route_specs() -> [crate::router::PublicRouteSpec; 3] {
    [OVERVIEW_ROUTE, WORKSHOPS_ROUTE, WORKSHOP_ROUTE]
}

/// Returns authoritative metadata for the remaining platform dashboard reads.
#[must_use]
pub const fn dashboard_route_specs() -> [crate::router::PublicRouteSpec; 8] {
    [
        OPERATIONS_ROUTE,
        USERS_ROUTE,
        STATUS_ROUTE,
        RELEASES_ROUTE,
        RELEASE_ROUTE,
        RELEASE_TENANTS_ROUTE,
        EMAIL_DELIVERIES_ROUTE,
        AUDIT_EVENTS_ROUTE,
    ]
}

/// Returns authoritative metadata for privacy read routes.
#[must_use]
pub const fn privacy_read_route_specs() -> [crate::router::PublicRouteSpec; 4] {
    [
        PRIVACY_OVERVIEW_ROUTE,
        PLATFORM_PRIVACY_REQUESTS_ROUTE,
        PRIVACY_REQUESTS_ROUTE,
        PRIVACY_REQUEST_ROUTE,
    ]
}

/// Builds platform-scoped privacy overview and request listing routes.
pub fn platform_privacy_read_router<S>(state: Arc<PlatformReadState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(PRIVACY_OVERVIEW_ROUTE.path, get(privacy_overview_handler))
        .route(
            PLATFORM_PRIVACY_REQUESTS_ROUTE.path,
            get(platform_privacy_requests_handler),
        )
        .layer(Extension(state))
}

/// Builds authenticated subject privacy-request read routes.
pub fn privacy_request_read_router<S>(state: Arc<PlatformReadState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(PRIVACY_REQUESTS_ROUTE.path, get(privacy_requests_handler))
        .route(PRIVACY_REQUEST_ROUTE.path, get(privacy_request_handler))
        .layer(Extension(state))
}

fn http_error(error: PlatformError) -> Response {
    let kind = match error {
        PlatformError::Forbidden => crate::error::ApiErrorKind::Forbidden,
        PlatformError::Validation(message) => crate::error::ApiErrorKind::Validation(message),
        PlatformError::NotFound => crate::error::ApiErrorKind::NotFound,
        PlatformError::Gone(message) => crate::error::ApiErrorKind::Gone(message),
        PlatformError::Conflict(message) => crate::error::ApiErrorKind::Conflict(message),
        PlatformError::Precondition(message) => crate::error::ApiErrorKind::Precondition(message),
        PlatformError::PreconditionFailed(message) => {
            crate::error::ApiErrorKind::PreconditionFailed(message)
        }
        PlatformError::Persistence(_) => crate::error::ApiErrorKind::Internal(
            crate::error::BoundedInternalError::new(["database"], false),
        ),
        PlatformError::Timestamp | PlatformError::StoredContract => {
            crate::error::ApiErrorKind::Internal(crate::error::BoundedInternalError::new(
                ["contract_drift"],
                false,
            ))
        }
    };
    crate::error::into_response(kind)
}

/// Bounded HTTP projection for platform workflow failures.
pub struct PlatformHttpError(Box<Response>);

impl From<PlatformError> for PlatformHttpError {
    fn from(error: PlatformError) -> Self {
        Self(Box::new(http_error(error)))
    }
}

impl axum::response::IntoResponse for PlatformHttpError {
    fn into_response(self) -> Response {
        *self.0
    }
}

async fn overview_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(scope): Extension<PlatformAuthority>,
) -> Result<Json<PlatformOverviewResponse>, PlatformHttpError> {
    overview(&state.store, &scope)
        .await
        .map(Json)
        .map_err(|error| PlatformHttpError(Box::new(http_error(error))))
}

async fn workshops_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(scope): Extension<PlatformAuthority>,
) -> Result<Json<Vec<PlatformWorkshopResponse>>, PlatformHttpError> {
    workshops(&state.store, &scope)
        .await
        .map(Json)
        .map_err(|error| PlatformHttpError(Box::new(http_error(error))))
}

async fn workshop_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(scope): Extension<PlatformAuthority>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> Result<Json<PlatformWorkshopDetailResponse>, PlatformHttpError> {
    workshop_detail(&state.store, &scope, id, &state.origins)
        .await
        .map(Json)
        .map_err(|error| PlatformHttpError(Box::new(http_error(error))))
}

async fn operations_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(scope): Extension<PlatformAuthority>,
    Query(query): Query<PlatformOperationQuery>,
) -> Result<Json<Vec<PlatformOperationResponse>>, PlatformHttpError> {
    operations(&state.store, &scope, query)
        .await
        .map(Json)
        .map_err(PlatformHttpError::from)
}

async fn users_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(scope): Extension<PlatformAuthority>,
) -> Result<Json<Vec<PlatformUserResponse>>, PlatformHttpError> {
    users(&state.store, &scope)
        .await
        .map(Json)
        .map_err(PlatformHttpError::from)
}

async fn status_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(scope): Extension<PlatformAuthority>,
) -> Result<Json<PlatformStatusResponse>, PlatformHttpError> {
    status(
        &state.store,
        &scope,
        env!("CARGO_PKG_VERSION"),
        control_persistence::EMBEDDED_SCHEMA_RELEASE,
    )
    .await
    .map(Json)
    .map_err(PlatformHttpError::from)
}

async fn releases_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(scope): Extension<PlatformAuthority>,
) -> Result<Json<Vec<ApplicationReleaseResponse>>, PlatformHttpError> {
    releases(&state.store, &scope)
        .await
        .map(Json)
        .map_err(PlatformHttpError::from)
}

async fn release_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(scope): Extension<PlatformAuthority>,
    Path(id): Path<String>,
) -> Result<(HeaderMap, Json<ApplicationReleaseDetailResponse>), PlatformHttpError> {
    let response = release(&state.store, &scope, &id).await?;
    Ok((
        version_header(&format!("release-{id}"), response.version)?,
        Json(response),
    ))
}

async fn release_tenants_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(scope): Extension<PlatformAuthority>,
    Path(id): Path<String>,
) -> Result<Json<Vec<TenantReleaseAdoptionResponse>>, PlatformHttpError> {
    release_tenants(&state.store, &scope, &id)
        .await
        .map(Json)
        .map_err(PlatformHttpError::from)
}

async fn email_deliveries_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(scope): Extension<PlatformAuthority>,
) -> Result<Json<Vec<EmailDeliveryResponse>>, PlatformHttpError> {
    email_deliveries(&state.store, &scope)
        .await
        .map(Json)
        .map_err(PlatformHttpError::from)
}

async fn audit_events_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(scope): Extension<PlatformAuthority>,
    Query(query): Query<PlatformAuditQuery>,
) -> Result<Json<Vec<AuditEventResponse>>, PlatformHttpError> {
    audit_events(&state.store, &scope, query)
        .await
        .map(Json)
        .map_err(PlatformHttpError::from)
}

async fn privacy_overview_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(scope): Extension<PlatformAuthority>,
) -> Result<Json<PrivacyOverviewResponse>, PlatformHttpError> {
    privacy_overview(&state.store, &scope)
        .await
        .map(Json)
        .map_err(PlatformHttpError::from)
}

async fn platform_privacy_requests_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(scope): Extension<PlatformAuthority>,
) -> Result<Json<Vec<PrivacyRequestResponse>>, PlatformHttpError> {
    platform_privacy_requests(&state.store, &scope)
        .await
        .map(Json)
        .map_err(PlatformHttpError::from)
}

async fn privacy_requests_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Vec<PrivacyRequestResponse>>, PlatformHttpError> {
    subject_privacy_requests(&state.store, &principal)
        .await
        .map(Json)
        .map_err(PlatformHttpError::from)
}

async fn privacy_request_handler(
    Extension(state): Extension<Arc<PlatformReadState>>,
    Extension(principal): Extension<Principal>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> Result<(HeaderMap, Json<PrivacyRequestResponse>), PlatformHttpError> {
    let body = subject_privacy_request(&state.store, &principal, id).await?;
    let headers = version_header(&format!("privacy-request-{id}"), body.version)?;
    Ok((headers, Json(body)))
}

fn require_permission(
    scope: &PlatformAuthority,
    required: PlatformPermission,
) -> Result<(), PlatformError> {
    (scope.permission() == required)
        .then_some(())
        .ok_or(PlatformError::Forbidden)
}

fn map_mutation_error(
    error: control_persistence::api_platform::PlatformMutationError,
) -> PlatformError {
    match error {
        control_persistence::api_platform::PlatformMutationError::Forbidden => {
            PlatformError::Forbidden
        }
        control_persistence::api_platform::PlatformMutationError::NotFound => {
            PlatformError::NotFound
        }
        control_persistence::api_platform::PlatformMutationError::Gone(message) => {
            PlatformError::Gone(message)
        }
        control_persistence::api_platform::PlatformMutationError::PreconditionFailed(message) => {
            PlatformError::PreconditionFailed(message)
        }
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
    }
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
            control_persistence::api_platform::PlatformMutationError::Gone(message) => {
                PlatformError::Gone(message)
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

/// Validates and atomically publishes an application-release manifest.
pub async fn publish_release(
    store: &control_persistence::api_platform::PlatformMutationStore,
    manifest_value: Value,
    command: ReleasePublicationCommand,
) -> Result<control_persistence::api_platform::VersionedPlatformMutationOutcome, PlatformError> {
    let manifest: control_domain::release::ApplicationReleaseManifest =
        serde_json::from_value(manifest_value)
            .map_err(|_| PlatformError::Validation("application release manifest is invalid"))?;
    manifest
        .validate()
        .map_err(|_| PlatformError::Validation("application release manifest is invalid"))?;
    let registry_version = i32::try_from(manifest.capability_registry_version)
        .map_err(|_| PlatformError::Validation("capability registry version is too large"))?;
    let registry_modules = store
        .release_registry_modules(registry_version)
        .await
        .map_err(PlatformError::Persistence)?;
    if registry_modules.is_empty() {
        return Err(PlatformError::Validation(
            "application release names an unknown capability registry version",
        ));
    }
    if registry_modules
        .iter()
        .flatten()
        .any(|module| !manifest.addons.contains_key(module))
    {
        return Err(PlatformError::Validation(
            "application release does not contain every registry Odoo module",
        ));
    }
    let canonical = serde_jcs::to_vec(&manifest).map_err(|_| PlatformError::StoredContract)?;
    let manifest_digest = format!("sha256:{:x}", Sha256::digest(&canonical));
    let semantic = serde_json::to_value(&manifest).map_err(|_| PlatformError::StoredContract)?;
    let request_digest = control_persistence::api_commands::request_digest(&semantic)
        .map_err(|_| PlatformError::StoredContract)?;
    let published_at = OffsetDateTime::parse(&manifest.built_at, &Rfc3339)
        .map_err(|_| PlatformError::Validation("built_at must be an RFC 3339 timestamp"))?;
    let change_class = match manifest.change_class {
        control_domain::release::ChangeClass::A => "A",
        control_domain::release::ChangeClass::B => "B",
        control_domain::release::ChangeClass::C => "C",
    };
    let compatibility = json!({"upgradeable_from":&manifest.upgradeable_from,"database_runtime_compatibility":&manifest.database_runtime_compatibility});
    let postconditions = serde_json::to_value(&manifest.required_postconditions)
        .map_err(|_| PlatformError::StoredContract)?;
    let addons =
        serde_json::to_value(&manifest.addons).map_err(|_| PlatformError::StoredContract)?;
    let schema_epoch = i64::try_from(manifest.schema_epoch)
        .map_err(|_| PlatformError::Validation("schema_epoch is too large"))?;
    let extension_signature_ref = manifest.extension_bundle.platforms[0]
        .signature
        .reference
        .clone();
    let sbom_ref = manifest.odoo_runtime.platforms[0]
        .evidence
        .sbom
        .reference
        .clone();
    let release = control_persistence::api_platform::NewApplicationRelease {
        id: manifest.release_id,
        source_commit: manifest.source_commit,
        odoo_version: manifest.odoo_runtime.version.clone(),
        odoo_subject_digest: manifest.odoo_runtime.subject_digest.clone(),
        extension_subject_digest: manifest.extension_bundle.subject_digest.clone(),
        odoo_runtime: serde_json::to_value(&manifest.odoo_runtime)
            .map_err(|_| PlatformError::StoredContract)?,
        extension_bundle: serde_json::to_value(&manifest.extension_bundle)
            .map_err(|_| PlatformError::StoredContract)?,
        pair_qualifications: serde_json::to_value(&manifest.pair_qualifications)
            .map_err(|_| PlatformError::StoredContract)?,
        manifest_digest,
        addon_versions: addons,
        compatibility,
        bridge_contract: manifest.bridge_contract,
        schema_epoch,
        change_class: change_class.into(),
        required_postconditions: postconditions,
        manifest: semantic,
        signature_bundle_ref: manifest.admission_signature.reference,
        extension_signature_ref,
        sbom_ref,
        published_at,
        idempotency_key: command.idempotency_key,
        request_digest,
        correlation_id: command.correlation_id,
    };
    store
        .publish_release(release)
        .await
        .map_err(map_mutation_error)
}

/// Checks step-up evidence and role-grant semantics before header validation.
pub fn validate_platform_role_grant(
    principal: &Principal,
    body: PlatformRoleGrant,
) -> Result<ValidatedPlatformRoleGrant, PlatformError> {
    if !principal.recent_strong_authentication {
        return Err(PlatformError::Precondition(
            "recent multi-factor or phishing-resistant authentication is required",
        ));
    }
    if !matches!(
        body.role.as_str(),
        "technical_admin"
            | "release_operator"
            | "privacy_reviewer"
            | "security_responder"
            | "auditor"
    ) {
        return Err(PlatformError::Validation("unknown platform role"));
    }
    if body.reason_code.trim().is_empty() || body.reason_code.len() > 100 {
        return Err(PlatformError::Validation(
            "a bounded reason_code is required",
        ));
    }
    Ok(ValidatedPlatformRoleGrant {
        user_id: body.user_id,
        role: body.role,
        reason_code: body.reason_code,
    })
}

/// Grants a validated role through the persistence-owned atomic workflow.
pub async fn grant_platform_role(
    store: &control_persistence::api_platform::PlatformMutationStore,
    scope: &PlatformAuthority,
    grant: ValidatedPlatformRoleGrant,
    command: PlatformRoleGrantCommand,
) -> Result<control_persistence::api_platform::PlatformMutationOutcome, PlatformError> {
    require_permission(scope, PlatformPermission::AdministerPlatform)?;
    store
        .grant_platform_role(
            control_persistence::api_platform::PlatformRoleGrantCommand {
                actor: scope.principal().user_id,
                user_id: grant.user_id,
                role: &grant.role,
                reason_code: &grant.reason_code,
                idempotency_key: &command.idempotency_key,
                assignment_id: command.assignment_id,
                correlation_id: command.correlation_id,
            },
        )
        .await
        .map_err(map_mutation_error)
}

/// Lists every durable platform-role assignment after exact view authorization.
pub async fn platform_roles(
    store: &PlatformOverviewStore,
    scope: &PlatformAuthority,
) -> Result<Vec<PlatformRoleResponse>, PlatformError> {
    require_permission(scope, PlatformPermission::ViewPlatform)?;
    store
        .platform_roles()
        .await
        .map_err(PlatformError::Persistence)?
        .into_iter()
        .map(|row| {
            Ok(PlatformRoleResponse {
                id: row.id,
                user_id: row.user_id,
                email: row.email,
                role: row.role,
                granted_by_email: row.granted_by_email,
                grant_reason_code: row.grant_reason_code,
                granted_at: crate::timestamp::format_api_timestamp(row.granted_at)
                    .map_err(|_| PlatformError::Timestamp)?,
                revoked_at: row
                    .revoked_at
                    .map(crate::timestamp::format_api_timestamp)
                    .transpose()
                    .map_err(|_| PlatformError::Timestamp)?,
                revoke_reason_code: row.revoke_reason_code,
                version: row.version,
                etag: format!("\"platform-role-{}-v{}\"", row.id, row.version),
            })
        })
        .collect()
}

/// Projects the complete bounded privacy overview after exact platform-view authorization.
pub async fn privacy_overview(
    store: &PlatformOverviewStore,
    scope: &PlatformAuthority,
) -> Result<PrivacyOverviewResponse, PlatformError> {
    require_permission(scope, PlatformPermission::ViewPlatform)?;
    let snapshot = store
        .privacy_overview()
        .await
        .map_err(PlatformError::Persistence)?;
    let legal_holds = snapshot
        .legal_holds
        .into_iter()
        .map(|row| {
            Ok(LegalHoldResponse {
                id: row.id,
                scope: serde_json::from_value(row.scope)
                    .map_err(|_| PlatformError::StoredContract)?,
                reason_code: row.reason_code,
                approval_ref: row.approval_ref,
                imposed_at: crate::timestamp::format_api_timestamp(row.imposed_at)
                    .map_err(|_| PlatformError::Timestamp)?,
                expires_at: crate::timestamp::format_api_timestamp(row.expires_at)
                    .map_err(|_| PlatformError::Timestamp)?,
                released_at: row
                    .released_at
                    .map(crate::timestamp::format_api_timestamp)
                    .transpose()
                    .map_err(|_| PlatformError::Timestamp)?,
                release_reason_code: row.release_reason_code,
                version: row.version,
                etag: format!("\"privacy-legal-hold-{}-v{}\"", row.id, row.version),
            })
        })
        .collect::<Result<Vec<_>, PlatformError>>()?;
    Ok(PrivacyOverviewResponse {
        state: PrivacyPlatformStateResponse {
            controller_ref: snapshot.state.controller_ref,
            dpo_ref: snapshot.state.dpo_ref,
            production_personal_data_allowed: snapshot.state.production_personal_data_allowed,
            approved_retention_policy_version: snapshot.state.approved_retention_policy_version,
            approved_processing_register_version: snapshot
                .state
                .approved_processing_register_version,
            dpia_approval_ref: snapshot.state.dpia_approval_ref,
            version: snapshot.state.version,
            updated_at: crate::timestamp::format_api_timestamp(snapshot.state.updated_at)
                .map_err(|_| PlatformError::Timestamp)?,
        },
        retention_policies: snapshot
            .retention_policies
            .into_iter()
            .map(|row| {
                Ok(PrivacyPolicyVersionResponse {
                    version: row.version,
                    status: row.status,
                    digest: row.digest,
                    approval_ref: row.approval_ref,
                    approved_at: row
                        .approved_at
                        .map(crate::timestamp::format_api_timestamp)
                        .transpose()
                        .map_err(|_| PlatformError::Timestamp)?,
                    created_at: crate::timestamp::format_api_timestamp(row.created_at)
                        .map_err(|_| PlatformError::Timestamp)?,
                })
            })
            .collect::<Result<Vec<_>, PlatformError>>()?,
        processing_registers: snapshot
            .processing_registers
            .into_iter()
            .map(|row| {
                Ok(PrivacyPolicyVersionResponse {
                    version: row.version,
                    status: row.status,
                    digest: row.digest,
                    approval_ref: row.approval_ref,
                    approved_at: row
                        .approved_at
                        .map(crate::timestamp::format_api_timestamp)
                        .transpose()
                        .map_err(|_| PlatformError::Timestamp)?,
                    created_at: crate::timestamp::format_api_timestamp(row.created_at)
                        .map_err(|_| PlatformError::Timestamp)?,
                })
            })
            .collect::<Result<Vec<_>, PlatformError>>()?,
        processors: snapshot
            .processors
            .into_iter()
            .map(|row| {
                Ok(ProcessorApprovalResponse {
                    provider_key: row.provider_key,
                    purpose_key: row.purpose_key,
                    region: row.region,
                    eea: row.eea,
                    status: row.status,
                    valid_until: row
                        .valid_until
                        .map(crate::timestamp::format_api_timestamp)
                        .transpose()
                        .map_err(|_| PlatformError::Timestamp)?,
                })
            })
            .collect::<Result<Vec<_>, PlatformError>>()?,
        retention_runs: snapshot
            .retention_runs
            .into_iter()
            .map(|row| {
                Ok(RetentionRunResponse {
                    id: row.id,
                    policy_version: row.policy_version,
                    dry_run: row.dry_run,
                    state: row.state,
                    evidence: row.evidence,
                    created_at: crate::timestamp::format_api_timestamp(row.created_at)
                        .map_err(|_| PlatformError::Timestamp)?,
                    completed_at: row
                        .completed_at
                        .map(crate::timestamp::format_api_timestamp)
                        .transpose()
                        .map_err(|_| PlatformError::Timestamp)?,
                })
            })
            .collect::<Result<Vec<_>, PlatformError>>()?,
        incidents: snapshot
            .incidents
            .into_iter()
            .map(|row| {
                Ok(PrivacyIncidentResponse {
                    id: row.id,
                    discovered_at: crate::timestamp::format_api_timestamp(row.discovered_at)
                        .map_err(|_| PlatformError::Timestamp)?,
                    controller_awareness_at: row
                        .controller_awareness_at
                        .map(crate::timestamp::format_api_timestamp)
                        .transpose()
                        .map_err(|_| PlatformError::Timestamp)?,
                    authority_deadline_at: row
                        .authority_deadline_at
                        .map(crate::timestamp::format_api_timestamp)
                        .transpose()
                        .map_err(|_| PlatformError::Timestamp)?,
                    containment_state: row.containment_state,
                    risk_level: row.risk_level,
                    notification_required: row.notification_required,
                    version: row.version,
                    etag: format!("\"privacy-incident-{}-v{}\"", row.id, row.version),
                })
            })
            .collect::<Result<Vec<_>, PlatformError>>()?,
        processor_tasks: snapshot
            .processor_tasks
            .into_iter()
            .map(|row| {
                Ok(ProcessorTaskResponse {
                    id: row.id,
                    data_subject_request_id: row.data_subject_request_id,
                    processor_key: row.processor_key,
                    action: row.action,
                    state: row.state,
                    acknowledgement_ref: row.acknowledgement_ref,
                    safe_error_class: row.safe_error_class,
                    version: row.version,
                    updated_at: crate::timestamp::format_api_timestamp(row.updated_at)
                        .map_err(|_| PlatformError::Timestamp)?,
                    etag: format!("\"privacy-processor-task-{}-v{}\"", row.id, row.version),
                })
            })
            .collect::<Result<Vec<_>, PlatformError>>()?,
        legal_holds,
        erasure_restore_replays: snapshot
            .erasure_restore_replays
            .into_iter()
            .map(|row| {
                Ok(ErasureRestoreReplayResponse {
                    id: row.id,
                    tombstone_id: row.tombstone_id,
                    recovery_point_id: row.recovery_point_id,
                    operation_id: row.operation_id,
                    required_locations: row.required_locations,
                    completed_locations: row.completed_locations,
                    state: row.state,
                    safe_error_class: row.safe_error_class,
                    started_at: row
                        .started_at
                        .map(crate::timestamp::format_api_timestamp)
                        .transpose()
                        .map_err(|_| PlatformError::Timestamp)?,
                    completed_at: row
                        .completed_at
                        .map(crate::timestamp::format_api_timestamp)
                        .transpose()
                        .map_err(|_| PlatformError::Timestamp)?,
                    created_at: crate::timestamp::format_api_timestamp(row.created_at)
                        .map_err(|_| PlatformError::Timestamp)?,
                })
            })
            .collect::<Result<Vec<_>, PlatformError>>()?,
    })
}

fn project_privacy_requests(
    snapshot: control_persistence::api_platform::PrivacyRequestsSnapshot,
) -> Result<Vec<PrivacyRequestResponse>, PlatformError> {
    let exports = snapshot
        .exports
        .into_iter()
        .map(|row| (row.data_subject_request_id, row))
        .collect::<HashMap<_, _>>();
    snapshot
        .requests
        .into_iter()
        .map(|row| {
            let export = exports
                .get(&row.id)
                .map(|value| {
                    Ok(DataSubjectExportStatusResponse {
                        id: value.id,
                        state: value.state.clone(),
                        ready_at: value
                            .ready_at
                            .map(crate::timestamp::format_api_timestamp)
                            .transpose()
                            .map_err(|_| PlatformError::Timestamp)?,
                        expires_at: crate::timestamp::format_api_timestamp(value.expires_at)
                            .map_err(|_| PlatformError::Timestamp)?,
                        consumed_at: value
                            .consumed_at
                            .map(crate::timestamp::format_api_timestamp)
                            .transpose()
                            .map_err(|_| PlatformError::Timestamp)?,
                        filename: value.filename.clone(),
                        plaintext_size: value.plaintext_size,
                    })
                })
                .transpose()?;
            Ok(PrivacyRequestResponse {
                id: row.id,
                subject_user_id: row.subject_user_id,
                subject_email: row.subject_email,
                request_type: row.request_type,
                status: row.status,
                requested_at: crate::timestamp::format_api_timestamp(row.requested_at)
                    .map_err(|_| PlatformError::Timestamp)?,
                due_at: crate::timestamp::format_api_timestamp(row.due_at)
                    .map_err(|_| PlatformError::Timestamp)?,
                extended_due_at: row
                    .extended_due_at
                    .map(crate::timestamp::format_api_timestamp)
                    .transpose()
                    .map_err(|_| PlatformError::Timestamp)?,
                decision_code: row.decision_code,
                version: row.version,
                updated_at: crate::timestamp::format_api_timestamp(row.updated_at)
                    .map_err(|_| PlatformError::Timestamp)?,
                export,
            })
        })
        .collect()
}

/// Lists all privacy requests after exact platform-view authorization.
pub async fn platform_privacy_requests(
    store: &PlatformOverviewStore,
    scope: &PlatformAuthority,
) -> Result<Vec<PrivacyRequestResponse>, PlatformError> {
    require_permission(scope, PlatformPermission::ViewPlatform)?;
    let snapshot = store
        .privacy_requests(None)
        .await
        .map_err(PlatformError::Persistence)?;
    project_privacy_requests(snapshot)
}

/// Lists privacy requests belonging to the authenticated subject.
pub async fn subject_privacy_requests(
    store: &PlatformOverviewStore,
    principal: &Principal,
) -> Result<Vec<PrivacyRequestResponse>, PlatformError> {
    let snapshot = store
        .privacy_requests(Some(principal.user_id))
        .await
        .map_err(PlatformError::Persistence)?;
    project_privacy_requests(snapshot)
}

/// Reads one privacy request only when it belongs to the authenticated subject.
pub async fn subject_privacy_request(
    store: &PlatformOverviewStore,
    principal: &Principal,
    request_id: Uuid,
) -> Result<PrivacyRequestResponse, PlatformError> {
    subject_privacy_requests(store, principal)
        .await?
        .into_iter()
        .find(|row| row.id == request_id)
        .ok_or(PlatformError::NotFound)
}

/// Checks step-up evidence and role-revocation semantics before header validation.
pub fn validate_platform_role_revoke(
    principal: &Principal,
    assignment_id: Uuid,
    body: PlatformRoleRevoke,
) -> Result<ValidatedPlatformRoleRevoke, PlatformError> {
    if !principal.recent_strong_authentication {
        return Err(PlatformError::Precondition(
            "recent multi-factor or phishing-resistant authentication is required",
        ));
    }
    if body.reason_code.trim().is_empty() || body.reason_code.len() > 100 {
        return Err(PlatformError::Validation(
            "a bounded reason_code is required",
        ));
    }
    Ok(ValidatedPlatformRoleRevoke {
        assignment_id,
        reason_code: body.reason_code,
    })
}

/// Revokes a validated role through the persistence-owned atomic workflow.
pub async fn revoke_platform_role(
    store: &control_persistence::api_platform::PlatformMutationStore,
    scope: &PlatformAuthority,
    revoke: ValidatedPlatformRoleRevoke,
    command: PlatformRoleRevokeCommand,
) -> Result<control_persistence::api_platform::VersionedPlatformMutationOutcome, PlatformError> {
    require_permission(scope, PlatformPermission::AdministerPlatform)?;
    store
        .revoke_platform_role(
            control_persistence::api_platform::PlatformRoleRevokeCommand {
                actor: scope.principal().user_id,
                assignment_id: revoke.assignment_id,
                reason_code: &revoke.reason_code,
                idempotency_key: &command.idempotency_key,
                expected_version: command.expected_version,
                correlation_id: command.correlation_id,
            },
        )
        .await
        .map_err(map_mutation_error)
}

/// Validates privacy-decision semantics and policy prerequisites before HTTP
/// precondition headers are inspected.
pub async fn validate_privacy_decision(
    store: &PlatformOverviewStore,
    principal: &Principal,
    request_id: Uuid,
    body: PrivacyDecision,
) -> Result<ValidatedPrivacyDecision, PlatformError> {
    if !matches!(body.decision.as_str(), "review" | "approve" | "refuse") {
        return Err(PlatformError::Validation(
            "decision must be review, approve or refuse",
        ));
    }
    if body.decision != "review"
        && body
            .decision_code
            .as_deref()
            .is_none_or(|value| value.trim().is_empty() || value.len() > 100)
    {
        return Err(PlatformError::Validation(
            "a bounded decision_code is required",
        ));
    }
    if body.decision != "review" {
        if !principal.recent_strong_authentication {
            return Err(PlatformError::Precondition(
                "recent multi-factor or phishing-resistant authentication is required",
            ));
        }
        if !store
            .privacy_controller_is_recorded()
            .await
            .map_err(PlatformError::Persistence)?
        {
            return Err(PlatformError::Conflict(
                "a data controller must be formally recorded before a request can be approved or refused",
            ));
        }
    }
    Ok(ValidatedPrivacyDecision {
        request_id,
        decision: body.decision,
        decision_code: body.decision_code,
    })
}

/// Applies a validated privacy decision through the atomic persistence-owned
/// workflow.
pub async fn decide_privacy_request(
    store: &control_persistence::api_platform::PlatformMutationStore,
    scope: &PlatformAuthority,
    decision: ValidatedPrivacyDecision,
    command: PrivacyDecisionCommand,
) -> Result<control_persistence::api_platform::VersionedPlatformMutationOutcome, PlatformError> {
    require_permission(scope, PlatformPermission::ReviewPrivacy)?;
    store
        .decide_privacy_request(
            control_persistence::api_platform::PrivacyRequestDecisionCommand {
                actor: scope.principal().user_id,
                request_id: decision.request_id,
                decision: &decision.decision,
                decision_code: decision.decision_code.as_deref(),
                idempotency_key: &command.idempotency_key,
                expected_version: command.expected_version,
                correlation_id: command.correlation_id,
                trace_context: command.trace_context,
            },
        )
        .await
        .map_err(map_mutation_error)
}

/// Validates final processor-task acknowledgement semantics before HTTP
/// precondition headers are inspected.
pub fn validate_processor_task_acknowledgement(
    principal: &Principal,
    task_id: Uuid,
    body: ProcessorTaskAcknowledgement,
) -> Result<ValidatedProcessorTaskAcknowledgement, PlatformError> {
    if !principal.recent_strong_authentication {
        return Err(PlatformError::Precondition(
            "recent multi-factor or phishing-resistant authentication is required",
        ));
    }
    if !matches!(body.state.as_str(), "acknowledged" | "not_applicable") {
        return Err(PlatformError::Validation(
            "state must be acknowledged or not_applicable",
        ));
    }
    if body.evidence_ref.trim().is_empty() || body.evidence_ref.len() > 500 {
        return Err(PlatformError::Validation(
            "a bounded evidence_ref is required",
        ));
    }
    Ok(ValidatedProcessorTaskAcknowledgement {
        task_id,
        state: body.state,
        evidence_ref: body.evidence_ref,
    })
}

/// Finalizes a validated processor task through the persistence-owned atomic
/// command workflow.
pub async fn acknowledge_processor_task(
    store: &control_persistence::api_platform::PlatformMutationStore,
    scope: &PlatformAuthority,
    acknowledgement: ValidatedProcessorTaskAcknowledgement,
    command: ProcessorTaskAcknowledgementCommand,
) -> Result<control_persistence::api_platform::VersionedPlatformMutationOutcome, PlatformError> {
    require_permission(scope, PlatformPermission::ReviewPrivacy)?;
    store
        .acknowledge_processor_task(
            control_persistence::api_platform::ProcessorTaskAcknowledgementCommand {
                actor: scope.principal().user_id,
                task_id: acknowledgement.task_id,
                state: &acknowledgement.state,
                evidence_ref: &acknowledgement.evidence_ref,
                idempotency_key: &command.idempotency_key,
                expected_version: command.expected_version,
                correlation_id: command.correlation_id,
            },
        )
        .await
        .map_err(map_mutation_error)
}

/// Validates step-up and the bounded release reason before HTTP headers are inspected.
pub fn validate_legal_hold_release(
    principal: &Principal,
    hold_id: Uuid,
    body: ReleaseLegalHold,
) -> Result<ValidatedLegalHoldRelease, PlatformError> {
    if !principal.recent_strong_authentication {
        return Err(PlatformError::Precondition(
            "recent multi-factor or phishing-resistant authentication is required",
        ));
    }
    if body.reason_code.trim().is_empty() || body.reason_code.len() > 100 {
        return Err(PlatformError::Validation(
            "a bounded reason_code is required",
        ));
    }
    Ok(ValidatedLegalHoldRelease {
        hold_id,
        reason_code: body.reason_code,
    })
}

/// Releases a validated legal hold through the atomic persistence-owned workflow.
pub async fn release_legal_hold(
    store: &control_persistence::api_platform::PlatformMutationStore,
    scope: &PlatformAuthority,
    release: ValidatedLegalHoldRelease,
    command: LegalHoldReleaseCommand,
) -> Result<control_persistence::api_platform::VersionedPlatformMutationOutcome, PlatformError> {
    require_permission(scope, PlatformPermission::ReviewPrivacy)?;
    store
        .release_legal_hold(control_persistence::api_platform::LegalHoldReleaseCommand {
            actor: scope.principal().user_id,
            hold_id: release.hold_id,
            reason_code: &release.reason_code,
            idempotency_key: &command.idempotency_key,
            expected_version: command.expected_version,
            correlation_id: command.correlation_id,
        })
        .await
        .map_err(map_mutation_error)
}

fn bounded_privacy_key(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

/// Validates legal-hold creation and step-up before HTTP headers are inspected.
pub fn validate_legal_hold_creation(
    principal: &Principal,
    body: CreateLegalHold,
) -> Result<ValidatedLegalHoldCreation, PlatformError> {
    if !principal.recent_strong_authentication {
        return Err(PlatformError::Precondition(
            "recent multi-factor or phishing-resistant authentication is required",
        ));
    }
    if body.datasets.is_empty()
        || body.datasets.len() > 50
        || body
            .datasets
            .iter()
            .any(|value| value != "*" && !bounded_privacy_key(value))
    {
        return Err(PlatformError::Validation(
            "datasets must contain 1 to 50 bounded inventory keys",
        ));
    }
    if body.reason_code.trim().is_empty()
        || body.reason_code.len() > 100
        || body.approval_ref.trim().is_empty()
        || body.approval_ref.len() > 500
    {
        return Err(PlatformError::Validation(
            "bounded reason_code and approval_ref are required",
        ));
    }
    if body.expires_at <= OffsetDateTime::now_utc() {
        return Err(PlatformError::Validation(
            "legal hold expiry must be in the future",
        ));
    }
    let workshop_ids = body.workshop_ids.unwrap_or_default();
    let subject_user_ids = body.subject_user_ids.unwrap_or_default();
    if workshop_ids.len() > 100
        || subject_user_ids.len() > 100
        || workshop_ids
            .iter()
            .copied()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != workshop_ids.len()
        || subject_user_ids
            .iter()
            .copied()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != subject_user_ids.len()
    {
        return Err(PlatformError::Validation(
            "legal hold UUID scopes must be unique and bounded",
        ));
    }
    Ok(ValidatedLegalHoldCreation {
        datasets: body.datasets,
        workshop_ids,
        subject_user_ids,
        reason_code: body.reason_code,
        approval_ref: body.approval_ref,
        expires_at: body.expires_at,
    })
}

/// Creates a validated legal hold through the atomic persistence-owned workflow.
pub async fn create_legal_hold(
    store: &control_persistence::api_platform::PlatformMutationStore,
    scope: &PlatformAuthority,
    creation: ValidatedLegalHoldCreation,
    command: LegalHoldCreationCommand,
) -> Result<control_persistence::api_platform::VersionedPlatformMutationOutcome, PlatformError> {
    require_permission(scope, PlatformPermission::ReviewPrivacy)?;
    store
        .create_legal_hold(
            control_persistence::api_platform::LegalHoldCreationCommand {
                actor: scope.principal().user_id,
                datasets: &creation.datasets,
                workshop_ids: &creation.workshop_ids,
                subject_user_ids: &creation.subject_user_ids,
                reason_code: &creation.reason_code,
                approval_ref: &creation.approval_ref,
                expires_at: creation.expires_at,
                idempotency_key: &command.idempotency_key,
                hold_id: command.hold_id,
                correlation_id: command.correlation_id,
            },
        )
        .await
        .map_err(map_mutation_error)
}

/// Validates incident assessment and step-up before HTTP headers are inspected.
pub fn validate_privacy_incident_assessment(
    principal: &Principal,
    incident_id: Uuid,
    body: PrivacyIncidentAssessment,
) -> Result<ValidatedPrivacyIncidentAssessment, PlatformError> {
    if !principal.recent_strong_authentication {
        return Err(PlatformError::Precondition(
            "recent multi-factor or phishing-resistant authentication is required",
        ));
    }
    if !matches!(
        body.containment_state.as_str(),
        "investigating" | "contained" | "eradicated" | "monitoring" | "closed"
    ) {
        return Err(PlatformError::Validation("unknown containment state"));
    }
    if !matches!(
        body.risk_level.as_str(),
        "undetermined" | "low" | "medium" | "high"
    ) {
        return Err(PlatformError::Validation("unknown incident risk level"));
    }
    if body.decision_ref.trim().is_empty() || body.decision_ref.len() > 500 {
        return Err(PlatformError::Validation(
            "a bounded decision_ref is required",
        ));
    }
    if body.notification_required && body.controller_awareness_at.is_none() {
        return Err(PlatformError::Validation(
            "controller awareness time is required when notification is required",
        ));
    }
    for evidence in [
        &body.authority_notification_ref,
        &body.subject_notification_ref,
    ]
    .into_iter()
    .flatten()
    {
        if evidence.trim().is_empty() || evidence.len() > 500 {
            return Err(PlatformError::Validation(
                "notification evidence references must be bounded",
            ));
        }
    }
    Ok(ValidatedPrivacyIncidentAssessment {
        incident_id,
        controller_awareness_at: body.controller_awareness_at,
        containment_state: body.containment_state,
        risk_level: body.risk_level,
        notification_required: body.notification_required,
        decision_ref: body.decision_ref,
        authority_notification_ref: body.authority_notification_ref,
        subject_notification_ref: body.subject_notification_ref,
    })
}

/// Applies a validated incident assessment through the atomic persistence workflow.
pub async fn assess_privacy_incident(
    store: &control_persistence::api_platform::PlatformMutationStore,
    scope: &PlatformAuthority,
    assessment: ValidatedPrivacyIncidentAssessment,
    command: PrivacyIncidentAssessmentCommand,
) -> Result<control_persistence::api_platform::VersionedPlatformMutationOutcome, PlatformError> {
    require_permission(scope, PlatformPermission::AssessIncident)?;
    store
        .assess_privacy_incident(
            control_persistence::api_platform::PrivacyIncidentAssessmentCommand {
                actor: scope.principal().user_id,
                incident_id: assessment.incident_id,
                controller_awareness_at: assessment.controller_awareness_at,
                containment_state: &assessment.containment_state,
                risk_level: &assessment.risk_level,
                notification_required: assessment.notification_required,
                decision_ref: &assessment.decision_ref,
                authority_notification_ref: assessment.authority_notification_ref.as_deref(),
                subject_notification_ref: assessment.subject_notification_ref.as_deref(),
                idempotency_key: &command.idempotency_key,
                expected_version: command.expected_version,
                correlation_id: command.correlation_id,
            },
        )
        .await
        .map_err(map_mutation_error)
}

/// Validates privacy-incident creation before HTTP headers are inspected.
pub fn validate_privacy_incident_creation(
    body: CreatePrivacyIncident,
) -> Result<ValidatedPrivacyIncidentCreation, PlatformError> {
    if body.affected_categories.is_empty()
        || body.affected_categories.len() > 50
        || body
            .affected_categories
            .iter()
            .any(|value| !bounded_privacy_key(value))
    {
        return Err(PlatformError::Validation(
            "affected_categories must contain 1 to 50 bounded category keys",
        ));
    }
    if !matches!(
        body.containment_state.as_str(),
        "investigating" | "contained"
    ) {
        return Err(PlatformError::Validation(
            "a new incident must be investigating or contained",
        ));
    }
    if body
        .risk_level
        .as_deref()
        .is_some_and(|value| !matches!(value, "undetermined" | "low" | "medium" | "high"))
    {
        return Err(PlatformError::Validation("unknown incident risk level"));
    }
    if body.estimated_subject_count.is_some_and(|value| value < 0) {
        return Err(PlatformError::Validation(
            "estimated_subject_count cannot be negative",
        ));
    }
    let workshops = body.affected_workshop_ids.unwrap_or_default();
    if workshops.len() > 100
        || workshops
            .iter()
            .copied()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != workshops.len()
    {
        return Err(PlatformError::Validation(
            "affected workshop scope must be unique and bounded",
        ));
    }
    Ok(ValidatedPrivacyIncidentCreation {
        discovered_at: body.discovered_at,
        affected_categories: body.affected_categories,
        affected_workshop_ids: workshops,
        estimated_subject_count: body.estimated_subject_count,
        containment_state: body.containment_state,
        risk_level: body.risk_level,
    })
}

/// Creates a validated privacy incident through atomic persistence.
pub async fn create_privacy_incident(
    store: &control_persistence::api_platform::PlatformMutationStore,
    scope: &PlatformAuthority,
    creation: ValidatedPrivacyIncidentCreation,
    command: PrivacyIncidentCreationCommand,
) -> Result<control_persistence::api_platform::VersionedPlatformMutationOutcome, PlatformError> {
    require_permission(scope, PlatformPermission::RespondSecurity)?;
    store
        .create_privacy_incident(
            control_persistence::api_platform::PrivacyIncidentCreationCommand {
                actor: scope.principal().user_id,
                discovered_at: creation.discovered_at,
                affected_categories: &creation.affected_categories,
                affected_workshop_ids: &creation.affected_workshop_ids,
                estimated_subject_count: creation.estimated_subject_count,
                containment_state: &creation.containment_state,
                risk_level: creation.risk_level.as_deref(),
                idempotency_key: &command.idempotency_key,
                incident_id: command.incident_id,
                correlation_id: command.correlation_id,
            },
        )
        .await
        .map_err(map_mutation_error)
}

/// Validates retention-run body semantics before HTTP headers are inspected.
pub fn validate_retention_run(
    principal: &Principal,
    body: CreateRetentionRun,
) -> Result<ValidatedRetentionRun, PlatformError> {
    if !body.dry_run && !principal.recent_strong_authentication {
        return Err(PlatformError::Precondition(
            "recent multi-factor or phishing-resistant authentication is required",
        ));
    }
    Ok(ValidatedRetentionRun {
        policy_version: body.policy_version,
        dry_run: body.dry_run,
    })
}

/// Starts a validated retention run through atomic persistence.
pub async fn create_retention_run(
    store: &control_persistence::api_platform::PlatformMutationStore,
    scope: &PlatformAuthority,
    run: ValidatedRetentionRun,
    command: RetentionRunCommand,
) -> Result<RetentionRunReply, PlatformError> {
    require_permission(scope, PlatformPermission::RunRetention)?;
    let outcome = store
        .create_retention_run(
            control_persistence::api_platform::RetentionRunCreationCommand {
                actor: scope.principal().user_id,
                policy_version: run.policy_version,
                dry_run: run.dry_run,
                idempotency_key: &command.idempotency_key,
                run_id: command.run_id,
                correlation_id: command.correlation_id,
                trace_context: command.trace_context,
            },
        )
        .await
        .map_err(map_mutation_error)?;
    let body = serde_json::from_value(outcome.body).map_err(|_| PlatformError::StoredContract)?;
    Ok(RetentionRunReply {
        status: outcome.status,
        body,
    })
}

/// Validates privacy-request semantics before authority or header inspection.
pub fn validate_privacy_request_creation(
    body: CreatePrivacyRequest,
) -> Result<ValidatedPrivacyRequestCreation, PlatformError> {
    if !matches!(
        body.request_type.as_str(),
        "access" | "rectification" | "erasure" | "restriction" | "portability" | "objection"
    ) {
        return Err(PlatformError::Validation(
            "unknown data-subject request type",
        ));
    }
    let workshop_ids = body.workshop_ids.unwrap_or_default();
    if workshop_ids.len() > 50 {
        return Err(PlatformError::Validation("too many workshop scopes"));
    }
    if workshop_ids
        .iter()
        .copied()
        .collect::<std::collections::HashSet<_>>()
        .len()
        != workshop_ids.len()
    {
        return Err(PlatformError::Validation("workshop scopes must be unique"));
    }
    Ok(ValidatedPrivacyRequestCreation {
        request_type: body.request_type,
        workshop_ids,
    })
}

/// Revalidates current membership in every requested tenant scope.
pub async fn authorize_privacy_request_creation(
    store: &control_persistence::api_platform::PlatformMutationStore,
    principal: &Principal,
    creation: &ValidatedPrivacyRequestCreation,
) -> Result<(), PlatformError> {
    store
        .preflight_subject_workshops(principal.user_id, &creation.workshop_ids)
        .await
        .map_err(map_mutation_error)?;
    Ok(())
}

/// Creates one authorized privacy request through atomic persistence.
pub async fn create_privacy_request(
    store: &control_persistence::api_platform::PlatformMutationStore,
    principal: &Principal,
    creation: ValidatedPrivacyRequestCreation,
    command: PrivacyRequestCreationCommand,
) -> Result<PrivacyRequestCreationReply, PlatformError> {
    let outcome = store
        .create_privacy_request(
            control_persistence::api_platform::PrivacyRequestCreationCommand {
                actor: principal.user_id,
                request_type: &creation.request_type,
                workshop_ids: &creation.workshop_ids,
                idempotency_key: &command.idempotency_key,
                request_id: command.request_id,
                correlation_id: command.correlation_id,
            },
        )
        .await
        .map_err(map_mutation_error)?;
    if outcome.body["in_progress"].as_bool() == Some(true) {
        if outcome.status != 202 {
            return Err(PlatformError::StoredContract);
        }
        let command_id = outcome.body["command_id"]
            .as_str()
            .and_then(|value| Uuid::parse_str(value).ok())
            .ok_or(PlatformError::StoredContract)?;
        return Ok(PrivacyRequestCreationReply::InProgress { command_id });
    }
    if outcome.status != 201 {
        return Err(PlatformError::StoredContract);
    }
    let body = serde_json::from_value(outcome.body).map_err(|_| PlatformError::StoredContract)?;
    Ok(PrivacyRequestCreationReply::Completed { body })
}

const MAX_PRIVACY_EXPORT_BYTES: usize = 128 * 1024 * 1024;
const AEAD_TAG_BYTES: usize = 16;

/// Durably claims, authenticates, verifies, and best-effort cleans one export.
pub async fn consume_privacy_export(
    store: &control_persistence::api_platform::PlatformMutationStore,
    principal: &Principal,
    request_id: Uuid,
    artifacts: &impl PrivacyExportArtifacts,
) -> Result<ConsumedPrivacyExport, PlatformError> {
    let claim = store
        .claim_privacy_export(request_id, principal.user_id)
        .await
        .map_err(map_mutation_error)?;
    open_claimed_privacy_export(claim, artifacts)
}

fn open_claimed_privacy_export(
    claim: control_persistence::api_platform::ClaimedPrivacyExport,
    artifacts: &impl PrivacyExportArtifacts,
) -> Result<ConsumedPrivacyExport, PlatformError> {
    let postgres_ref = claim
        .storage_ref
        .strip_prefix("postgres:aead:")
        .is_some_and(|suffix| {
            (1..=100).contains(&suffix.len())
                && suffix.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
                })
        });
    let file_ref = claim.storage_ref == format!("file:{}.aead", claim.export_id);
    let ciphertext = match (postgres_ref, file_ref, claim.ciphertext) {
        (true, false, Some(value)) => value,
        (false, true, None) => artifacts
            .read(claim.export_id, &claim.storage_ref)
            .map_err(|_| PlatformError::StoredContract)?,
        _ => return Err(PlatformError::StoredContract),
    };
    if !(AEAD_TAG_BYTES + 1..=MAX_PRIVACY_EXPORT_BYTES + AEAD_TAG_BYTES).contains(&ciphertext.len())
    {
        return Err(PlatformError::StoredContract);
    }
    let plaintext = artifacts
        .decrypt(
            claim.export_id,
            &claim.encryption_key_ref,
            &claim.nonce,
            &ciphertext,
        )
        .map_err(|_| PlatformError::StoredContract)?;
    if plaintext.is_empty()
        || plaintext.len() > MAX_PRIVACY_EXPORT_BYTES
        || i64::try_from(plaintext.len()).ok() != Some(claim.plaintext_size)
        || format!("sha256:{:x}", Sha256::digest(&plaintext)) != claim.manifest_digest
    {
        return Err(PlatformError::StoredContract);
    }
    let cleanup_error = claim
        .storage_ref
        .starts_with("file:")
        .then(|| artifacts.delete(claim.export_id, &claim.storage_ref).err())
        .flatten();
    Ok(ConsumedPrivacyExport {
        export_id: claim.export_id,
        plaintext,
        content_type: claim.content_type,
        filename: claim.filename,
        cleanup_error,
    })
}

async fn create_privacy_request_handler(
    Extension(state): Extension<Arc<PrivacyMutationState>>,
    headers: HeaderMap,
    Extension(principal): Extension<Principal>,
    Json(body): Json<CreatePrivacyRequest>,
) -> Result<(StatusCode, HeaderMap, Json<Value>), PlatformHttpError> {
    let creation = validate_privacy_request_creation(body)?;
    authorize_privacy_request_creation(&state.mutations, &principal, &creation).await?;
    let outcome = create_privacy_request(
        &state.mutations,
        &principal,
        creation,
        PrivacyRequestCreationCommand {
            idempotency_key: required_idempotency(&headers)?,
            request_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
        },
    )
    .await?;
    match outcome {
        PrivacyRequestCreationReply::Completed { body } => Ok((
            StatusCode::CREATED,
            crate::concurrency::etag(&format!("privacy-request-{}", body.id), body.version),
            Json(serde_json::to_value(body).map_err(|_| PlatformError::StoredContract)?),
        )),
        PrivacyRequestCreationReply::InProgress { command_id } => Ok((
            StatusCode::ACCEPTED,
            HeaderMap::new(),
            Json(json!({"command_id": command_id, "in_progress": true})),
        )),
    }
}

async fn consume_privacy_export_handler(
    Extension(state): Extension<Arc<PrivacyMutationState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<Uuid>,
) -> Result<Response, PlatformHttpError> {
    let export = consume_privacy_export(
        &state.mutations,
        &principal,
        id,
        &crate::privacy_artifacts::FilePrivacyExportArtifacts,
    )
    .await?;
    if let Some(error) = export.cleanup_error {
        tracing::error!(
            export_id = %export.export_id,
            error_class = error.failure_class(),
            "consumed privacy export artifact cleanup failed"
        );
    }
    let mut response = Response::new(axum::body::Body::from(export.plaintext));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&export.content_type).map_err(|_| PlatformError::StoredContract)?,
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{}\"", export.filename))
            .map_err(|_| PlatformError::StoredContract)?,
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    Ok(response)
}

/// Checks step-up evidence and exact release confirmation before header
/// validation, preserving the established rejection precedence.
pub fn confirm_release_adoption(
    principal: &Principal,
    release_id: String,
    body: AdoptReleaseBody,
) -> Result<ConfirmedReleaseAdoption, PlatformError> {
    if !principal.recent_strong_authentication {
        return Err(PlatformError::Precondition(
            "recent multi-factor or phishing-resistant authentication is required",
        ));
    }
    if body.confirmation != release_id {
        return Err(PlatformError::Validation(
            "confirmation must exactly match the release id",
        ));
    }
    Ok(ConfirmedReleaseAdoption {
        release_id,
        confirmation: body.confirmation,
    })
}

/// Adopts a prepared release through the atomic persistence-owned workflow.
pub async fn adopt_release(
    store: &control_persistence::api_platform::PlatformMutationStore,
    scope: &PlatformAuthority,
    confirmed: ConfirmedReleaseAdoption,
    command: ReleaseAdoptionCommand,
) -> Result<control_persistence::api_platform::VersionedPlatformMutationOutcome, PlatformError> {
    require_permission(scope, PlatformPermission::OperateFleet)?;
    store
        .adopt_release(control_persistence::api_platform::ReleaseAdoptionCommand {
            actor: scope.principal().user_id,
            release_id: &confirmed.release_id,
            confirmation: &confirmed.confirmation,
            idempotency_key: &command.idempotency_key,
            expected_version: command.expected_version,
            max_fleet_tenants: control_domain::release::MAX_FLEET_TENANTS,
            operation_id: command.operation_id,
            fleet_run_id: command.fleet_run_id,
            correlation_id: command.correlation_id,
            trace_context: command.trace_context,
        })
        .await
        .map_err(map_mutation_error)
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
            control_persistence::api_platform::PlatformMutationError::Gone(message) => {
                PlatformError::Gone(message)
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
            control_persistence::api_platform::PlatformMutationError::Gone(message) => {
                PlatformError::Gone(message)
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
            control_persistence::api_platform::PlatformMutationError::Gone(message) => {
                PlatformError::Gone(message)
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

/// Returns bounded operator guidance without exposing raw worker errors.
fn readiness_failure(state: Option<&str>) -> Option<&'static str> {
    match state {
        Some("dead_letter") => Some(
            "Readiness checks failed. Review the release operation in platform operations and resolve the reported issue before deploying.",
        ),
        Some("awaiting_reconciliation") => Some(
            "Readiness checks need reconciliation. Review the release operation in platform operations before deploying.",
        ),
        _ => None,
    }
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
                runtime_availability: row.runtime_availability,
                id: row.id,
                status: row.status,
                affected_workshops: row.affected_workshops,
                fleet_state: row.fleet_state,
                fleet_operation_state: row.fleet_operation_state,
                readiness_failure: readiness_failure(row.readiness_state.as_deref())
                    .map(str::to_owned),
                readiness_state: row.readiness_state,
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
        runtime_availability: row.runtime_availability,
        id: row.id,
        status: row.status,
        affected_workshops: row.affected_workshops,
        fleet_state: row.fleet_state,
        fleet_operation_state: row.fleet_operation_state,
        readiness_failure: readiness_failure(row.readiness_state.as_deref()).map(str::to_owned),
        readiness_state: row.readiness_state,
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
    #[test]
    fn readiness_failures_are_bounded_and_only_report_blocking_states() {
        for state in [None, Some("pending"), Some("in_flight"), Some("succeeded")] {
            assert_eq!(super::readiness_failure(state), None);
        }
        for state in ["dead_letter", "awaiting_reconciliation"] {
            assert!(
                super::readiness_failure(Some(state))
                    .unwrap()
                    .contains("platform operations")
            );
        }
    }

    use crate::authentication::{PlatformPermission, Principal};
    use crate::router::{PublicRouteSpec, RouteAccess};
    use uuid::Uuid;

    #[test]
    fn platform_role_routes_preserve_method_specific_authority() {
        assert_eq!(
            super::mutation_route_specs(),
            [
                PublicRouteSpec {
                    path: "/v1/platform/roles",
                    method: "get",
                    handler: "platform::roles",
                    access: RouteAccess::Platform(PlatformPermission::ViewPlatform),
                },
                PublicRouteSpec {
                    path: "/v1/platform/roles",
                    method: "post",
                    handler: "platform::role_grant",
                    access: RouteAccess::Platform(PlatformPermission::AdministerPlatform),
                },
                PublicRouteSpec {
                    path: "/v1/platform/roles/{id}",
                    method: "delete",
                    handler: "platform::role_revoke",
                    access: RouteAccess::Platform(PlatformPermission::AdministerPlatform),
                },
            ]
        );
    }

    #[test]
    fn production_privacy_gate_path_policy_preserves_exact_bypass_contract() {
        for path in [
            "/health/ready",
            "/openapi.json",
            "/v1/version",
            "/v1/me",
            "/v1/identity/link",
            "/internal/metrics",
            "/internal/metrics/live",
            "/internal/v1/application-releases",
            "/v1/privacy/requests",
            "/v1/privacy/requests/one",
            "/v1/privacy/requestssuffix",
            "/v1/platform/privacy",
            "/v1/platform/privacy/incidents",
            "/v1/platform/roles",
            "/v1/platform/roles/one",
            "/v1/platform/releases",
            "/v1/platform/releases/one",
            "/v1/platform/releasessuffix",
            "/v1/platform/status",
            "/v1/platform/overview",
        ] {
            assert!(
                super::production_personal_data_bypass(path),
                "expected bypass for {path}"
            );
        }
        for path in [
            "/health",
            "/v1/workshops",
            "/internal/v1/reconcile",
            "/v1/platform/status/extra",
            "/v1/platform/overview/extra",
            "/V1/platform/privacy",
        ] {
            assert!(
                !super::production_personal_data_bypass(path),
                "unexpected bypass for {path}"
            );
        }
    }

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

    #[test]
    fn processor_task_acknowledgement_requires_step_up_final_state_and_bounded_evidence() {
        let principal = Principal {
            user_id: Uuid::new_v4(),
            issuer: "https://identity.example.test".into(),
            subject: "privacy-reviewer".into(),
            email: "privacy-reviewer@example.test".into(),
            recent_strong_authentication: false,
        };
        let body = || super::ProcessorTaskAcknowledgement {
            state: "acknowledged".into(),
            evidence_ref: "processor:receipt".into(),
        };
        assert!(matches!(
            super::validate_processor_task_acknowledgement(&principal, Uuid::new_v4(), body()),
            Err(super::PlatformError::Precondition(_))
        ));
        let strong = Principal {
            recent_strong_authentication: true,
            ..principal
        };
        assert!(matches!(
            super::validate_processor_task_acknowledgement(
                &strong,
                Uuid::new_v4(),
                super::ProcessorTaskAcknowledgement {
                    state: "sent".into(),
                    evidence_ref: "processor:receipt".into(),
                },
            ),
            Err(super::PlatformError::Validation(
                "state must be acknowledged or not_applicable"
            ))
        ));
        assert!(matches!(
            super::validate_processor_task_acknowledgement(
                &strong,
                Uuid::new_v4(),
                super::ProcessorTaskAcknowledgement {
                    state: "acknowledged".into(),
                    evidence_ref: " ".into(),
                },
            ),
            Err(super::PlatformError::Validation(
                "a bounded evidence_ref is required"
            ))
        ));
        assert!(
            super::validate_processor_task_acknowledgement(&strong, Uuid::new_v4(), body()).is_ok()
        );
    }

    #[test]
    fn legal_hold_release_requires_step_up_before_a_bounded_reason() {
        let principal = Principal {
            user_id: Uuid::new_v4(),
            issuer: "https://identity.example.test".into(),
            subject: "privacy-reviewer".into(),
            email: "privacy-reviewer@example.test".into(),
            recent_strong_authentication: false,
        };
        assert!(matches!(
            super::validate_legal_hold_release(
                &principal,
                Uuid::new_v4(),
                super::ReleaseLegalHold {
                    reason_code: " ".into(),
                },
            ),
            Err(super::PlatformError::Precondition(_))
        ));
        let strong = Principal {
            recent_strong_authentication: true,
            ..principal
        };
        assert!(matches!(
            super::validate_legal_hold_release(
                &strong,
                Uuid::new_v4(),
                super::ReleaseLegalHold {
                    reason_code: " ".into(),
                },
            ),
            Err(super::PlatformError::Validation(
                "a bounded reason_code is required"
            ))
        ));
        assert!(
            super::validate_legal_hold_release(
                &strong,
                Uuid::new_v4(),
                super::ReleaseLegalHold {
                    reason_code: "matter_closed".into(),
                },
            )
            .is_ok()
        );
    }

    #[test]
    fn legal_hold_creation_requires_step_up_and_bounded_unique_scope() {
        let principal = Principal {
            user_id: Uuid::new_v4(),
            issuer: "https://identity.example.test".into(),
            subject: "privacy-reviewer".into(),
            email: "privacy-reviewer@example.test".into(),
            recent_strong_authentication: false,
        };
        let valid = || super::CreateLegalHold {
            datasets: vec!["audit".into()],
            workshop_ids: None,
            subject_user_ids: None,
            reason_code: "legal_claim".into(),
            approval_ref: "approval:test".into(),
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(1),
        };
        assert!(matches!(
            super::validate_legal_hold_creation(&principal, valid()),
            Err(super::PlatformError::Precondition(_))
        ));
        let strong = Principal {
            recent_strong_authentication: true,
            ..principal
        };
        let repeated = Uuid::new_v4();
        assert!(matches!(
            super::validate_legal_hold_creation(
                &strong,
                super::CreateLegalHold {
                    workshop_ids: Some(vec![repeated, repeated]),
                    ..valid()
                },
            ),
            Err(super::PlatformError::Validation(
                "legal hold UUID scopes must be unique and bounded"
            ))
        ));
        assert!(super::validate_legal_hold_creation(&strong, valid()).is_ok());
    }

    #[test]
    fn incident_assessment_requires_step_up_before_exact_semantics() {
        let principal = Principal {
            user_id: Uuid::new_v4(),
            issuer: "https://identity.example.test".into(),
            subject: "incident-assessor".into(),
            email: "incident-assessor@example.test".into(),
            recent_strong_authentication: false,
        };
        let body = || super::PrivacyIncidentAssessment {
            controller_awareness_at: Some(time::OffsetDateTime::now_utc()),
            containment_state: "contained".into(),
            risk_level: "high".into(),
            notification_required: true,
            decision_ref: "assessment:test".into(),
            authority_notification_ref: None,
            subject_notification_ref: None,
        };
        assert!(matches!(
            super::validate_privacy_incident_assessment(&principal, Uuid::new_v4(), body()),
            Err(super::PlatformError::Precondition(_))
        ));
        let strong = Principal {
            recent_strong_authentication: true,
            ..principal
        };
        assert!(
            super::validate_privacy_incident_assessment(&strong, Uuid::new_v4(), body()).is_ok()
        );
        assert!(matches!(
            super::validate_privacy_incident_assessment(
                &strong,
                Uuid::new_v4(),
                super::PrivacyIncidentAssessment {
                    controller_awareness_at: None,
                    ..body()
                },
            ),
            Err(super::PlatformError::Validation(
                "controller awareness time is required when notification is required"
            ))
        ));
    }

    #[test]
    fn incident_creation_preserves_validation_precedence() {
        let body = |categories| super::CreatePrivacyIncident {
            discovered_at: time::OffsetDateTime::now_utc(),
            affected_categories: categories,
            affected_workshop_ids: None,
            estimated_subject_count: None,
            containment_state: "invalid".into(),
            risk_level: None,
        };
        assert!(matches!(
            super::validate_privacy_incident_creation(body(Vec::new())),
            Err(super::PlatformError::Validation(
                "affected_categories must contain 1 to 50 bounded category keys"
            ))
        ));
        assert!(matches!(
            super::validate_privacy_incident_creation(body(vec!["contact".into()])),
            Err(super::PlatformError::Validation(
                "a new incident must be investigating or contained"
            ))
        ));
    }

    #[test]
    fn live_retention_requires_step_up_before_header_validation() {
        let principal = Principal {
            user_id: Uuid::new_v4(),
            issuer: "https://identity.example.test".into(),
            subject: "privacy-reviewer".into(),
            email: "privacy-reviewer@example.test".into(),
            recent_strong_authentication: false,
        };
        assert!(matches!(
            super::validate_retention_run(
                &principal,
                super::CreateRetentionRun {
                    policy_version: 7,
                    dry_run: false,
                },
            ),
            Err(super::PlatformError::Precondition(
                "recent multi-factor or phishing-resistant authentication is required"
            ))
        ));
    }

    #[test]
    fn dry_run_retention_does_not_require_step_up() {
        let principal = Principal {
            user_id: Uuid::new_v4(),
            issuer: "https://identity.example.test".into(),
            subject: "privacy-reviewer".into(),
            email: "privacy-reviewer@example.test".into(),
            recent_strong_authentication: false,
        };
        assert!(
            super::validate_retention_run(
                &principal,
                super::CreateRetentionRun {
                    policy_version: 7,
                    dry_run: true,
                },
            )
            .is_ok()
        );
    }

    #[test]
    fn privacy_request_rejects_unknown_type_before_scope_validation() {
        assert!(matches!(
            super::validate_privacy_request_creation(super::CreatePrivacyRequest {
                request_type: "unknown".into(),
                workshop_ids: Some(vec![Uuid::nil(); 51]),
            }),
            Err(super::PlatformError::Validation(
                "unknown data-subject request type"
            ))
        ));
    }

    #[test]
    fn privacy_request_scope_is_unique_and_bounded() {
        let repeated = Uuid::new_v4();
        assert!(matches!(
            super::validate_privacy_request_creation(super::CreatePrivacyRequest {
                request_type: "restriction".into(),
                workshop_ids: Some(vec![repeated, repeated]),
            }),
            Err(super::PlatformError::Validation(
                "workshop scopes must be unique"
            ))
        ));
        assert!(matches!(
            super::validate_privacy_request_creation(super::CreatePrivacyRequest {
                request_type: "access".into(),
                workshop_ids: Some((0..51).map(|_| Uuid::new_v4()).collect()),
            }),
            Err(super::PlatformError::Validation("too many workshop scopes"))
        ));
    }

    struct RecordingExportArtifacts {
        events: std::cell::RefCell<Vec<&'static str>>,
        plaintext: Vec<u8>,
        failure: Option<&'static str>,
    }

    impl super::PrivacyExportArtifacts for RecordingExportArtifacts {
        fn read(
            &self,
            _export_id: Uuid,
            _storage_ref: &str,
        ) -> Result<Vec<u8>, super::PrivacyExportArtifactError> {
            self.events.borrow_mut().push("read");
            if self.failure == Some("read") {
                return Err(super::PrivacyExportArtifactError::Unavailable);
            }
            Ok(vec![7; 17])
        }

        fn decrypt(
            &self,
            _export_id: Uuid,
            _key_id: &str,
            _nonce: &[u8],
            _ciphertext: &[u8],
        ) -> Result<Vec<u8>, super::PrivacyExportArtifactError> {
            self.events.borrow_mut().push("decrypt");
            if self.failure == Some("decrypt") {
                return Err(super::PrivacyExportArtifactError::Authentication);
            }
            Ok(self.plaintext.clone())
        }

        fn delete(
            &self,
            _export_id: Uuid,
            _storage_ref: &str,
        ) -> Result<(), super::PrivacyExportArtifactError> {
            self.events.borrow_mut().push("delete");
            if self.failure == Some("delete") {
                return Err(super::PrivacyExportArtifactError::Unavailable);
            }
            Ok(())
        }
    }

    fn export_claim(plaintext: &[u8]) -> control_persistence::api_platform::ClaimedPrivacyExport {
        let export_id = Uuid::new_v4();
        control_persistence::api_platform::ClaimedPrivacyExport {
            export_id,
            encryption_key_ref: "key:test".into(),
            storage_ref: format!("file:{export_id}.aead"),
            nonce: vec![0; 12],
            ciphertext: None,
            manifest_digest: format!(
                "sha256:{:x}",
                <sha2::Sha256 as sha2::Digest>::digest(plaintext)
            ),
            content_type: "application/zip".into(),
            filename: "export.zip".into(),
            plaintext_size: i64::try_from(plaintext.len()).unwrap(),
        }
    }

    #[test]
    fn claimed_file_export_reads_decrypts_then_cleans_after_integrity() {
        let plaintext = b"verified export".to_vec();
        let artifacts = RecordingExportArtifacts {
            events: std::cell::RefCell::new(Vec::new()),
            plaintext: plaintext.clone(),
            failure: None,
        };
        let opened = super::open_claimed_privacy_export(export_claim(&plaintext), &artifacts)
            .expect("open verified export");
        assert_eq!(opened.plaintext, plaintext);
        assert_eq!(
            *artifacts.events.borrow(),
            vec!["read", "decrypt", "delete"]
        );
    }

    #[test]
    fn integrity_failure_never_deletes_the_claimed_artifact() {
        let artifacts = RecordingExportArtifacts {
            events: std::cell::RefCell::new(Vec::new()),
            plaintext: b"tampered".to_vec(),
            failure: None,
        };
        assert!(matches!(
            super::open_claimed_privacy_export(export_claim(b"expected"), &artifacts),
            Err(super::PlatformError::StoredContract)
        ));
        assert_eq!(*artifacts.events.borrow(), vec!["read", "decrypt"]);
    }

    #[test]
    fn artifact_read_failure_stops_before_decrypt_and_cleanup() {
        let artifacts = RecordingExportArtifacts {
            events: std::cell::RefCell::new(Vec::new()),
            plaintext: b"unused".to_vec(),
            failure: Some("read"),
        };
        assert!(matches!(
            super::open_claimed_privacy_export(export_claim(b"expected"), &artifacts),
            Err(super::PlatformError::StoredContract)
        ));
        assert_eq!(*artifacts.events.borrow(), vec!["read"]);
    }

    #[test]
    fn decrypt_failure_stops_before_cleanup() {
        let artifacts = RecordingExportArtifacts {
            events: std::cell::RefCell::new(Vec::new()),
            plaintext: b"unused".to_vec(),
            failure: Some("decrypt"),
        };
        assert!(matches!(
            super::open_claimed_privacy_export(export_claim(b"expected"), &artifacts),
            Err(super::PlatformError::StoredContract)
        ));
        assert_eq!(*artifacts.events.borrow(), vec!["read", "decrypt"]);
    }

    #[test]
    fn cleanup_failure_preserves_success_and_bounded_evidence() {
        let plaintext = b"verified export".to_vec();
        let artifacts = RecordingExportArtifacts {
            events: std::cell::RefCell::new(Vec::new()),
            plaintext: plaintext.clone(),
            failure: Some("delete"),
        };
        let opened = super::open_claimed_privacy_export(export_claim(&plaintext), &artifacts)
            .expect("cleanup is best effort");
        assert!(matches!(
            opened.cleanup_error,
            Some(super::PrivacyExportArtifactError::Unavailable)
        ));
        assert_eq!(
            *artifacts.events.borrow(),
            vec!["read", "decrypt", "delete"]
        );
    }
}
