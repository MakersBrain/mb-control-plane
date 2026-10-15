//! Typed public OpenAPI schema registry owned by the API application.

use crate::release_ci::{BuildRequest, CiBuildRequestResponse, CiBuildResponse, CiBuildsResponse};
use serde_json::Value;
use utoipa::OpenApi;

use crate::carrier_secrets::http::{
    CarrierCredentials, CarrierSecretBody, CarrierSecretDeleteResponse, CarrierSecretResponse,
    CarrierTargetResponse,
};
use crate::contracts::{
    ApplicationReleaseDetailResponse, ApplicationReleaseResponse, AttentionOperationResponse,
    AuditEventResponse, BackupStatusResponse, CommandInProgressResponse, CountDisabledResponse,
    CountHealthResponse, CountOperationsResponse, DataSubjectExportStatusResponse,
    DatabaseResponse, DuplicateCommandResponse, DuplicateDatabaseResponse, EmailDeliveryResponse,
    EntitlementResponse, ErasureRestoreReplayResponse, IntegrationResponse,
    InvitationAcceptanceResponse, InvitationCreateResponse, InvitationResendResponse,
    InvitationResponse, InvitationValidationResponse, LegalHoldCreateResponse, LegalHoldResponse,
    LegalHoldScopeResponse, MeResponse, MemberDetailResponse, MemberResponse,
    MemberUpdateCommandResponse, ModuleResponse, OperationCommandResponse, OperationResponse,
    OperationRetryResponse, OwnershipTransferAcceptResponse, OwnershipTransferCreateResponse,
    OwnershipTransferResponse, PlatformMemberResponse, PlatformOperationResponse,
    PlatformOverviewResponse, PlatformReleaseIdentityResponse, PlatformRoleResponse,
    PlatformServiceInstanceResponse, PlatformStatusResponse, PlatformUserResponse,
    PlatformWorkshopDetailResponse, PlatformWorkshopResponse, PrimaryDatabaseResponse,
    PrivacyDecisionCommandResponse, PrivacyIncidentAssessmentResponse,
    PrivacyIncidentCreateResponse, PrivacyIncidentResponse, PrivacyOverviewResponse,
    PrivacyPlatformStateResponse, PrivacyPolicyVersionResponse, PrivacyRequestCommandResponse,
    PrivacyRequestResponse, ProcessorApprovalResponse, ProcessorTaskResponse, QueueStatusResponse,
    RecoveryPointCommandResponse, RecoveryPointResponse, RehearsalStatusResponse,
    ReleaseAdoptionCommandResponse, ReleasePreflightCommandResponse, ReleasePublicationResponse,
    ReleasedCommandResponse, ReplayResponse, RestoreCommandResponse, RetentionRunCommandResponse,
    RetentionRunResponse, RoleGrantCommandResponse, RoleRevokeCommandResponse,
    RuntimeReleaseSlotResponse, ServiceStatusResponse, StateCommandResponse, TargetStateResponse,
    TenantReleaseAdoptionResponse, UsageCounterResponse, VersionedOperationCommandResponse,
    WorkerStatusResponse, WorkshopCreateCommandResponse, WorkshopDeletionCommandResponse,
    WorkshopDeletionResponse, WorkshopRoleSchema, WorkshopSummaryResponse,
};
use crate::domains::{CustomDomainCreateBody, WebshopDomainResponse};
use crate::email_domains::{EmailDomainCreateBody, EmailDomainResponse};
use crate::local_release_builds::{
    LocalReleaseBuild, LocalReleaseBuildList, LocalReleaseBuildRequest, LocalReleaseBuildStatus,
};
use crate::platform::{
    CreateLegalHold, CreatePrivacyIncident, CreatePrivacyRequest, CreateRetentionRun,
    PlatformRoleGrant, PlatformRoleRevoke, PrivacyDecision, PrivacyIncidentAssessment,
    ProcessorTaskAcknowledgement, ReleaseLegalHold,
};
use crate::recovery::{DuplicateBody, RecoveryPointBody, RestoreBody};
use crate::router::PublicRouteSpec;
use crate::smtp::{WebshopSmtpBody, WebshopSmtpResponse};
use crate::webshop::{
    WebshopCheckResponse, WebshopDashboardResponse, WebshopIssueResponse,
    WebshopOnboardingCommandResponse,
};
use crate::workshops::{CreateWorkshop, InvitationTokenBody, InviteBody, RoleBody, TransferBody};

#[derive(OpenApi)]
#[openapi(components(schemas(
    MeResponse,
    BuildRequest,
    ReleasePublicationResponse,
    CiBuildResponse,
    CiBuildRequestResponse,
    CiBuildsResponse,
    LocalReleaseBuildList,
    LocalReleaseBuild,
    LocalReleaseBuildStatus,
    LocalReleaseBuildRequest,
    WorkshopRoleSchema,
    WorkshopSummaryResponse,
    TargetStateResponse,
    MemberResponse,
    MemberDetailResponse,
    IntegrationResponse,
    InvitationResponse,
    OwnershipTransferResponse,
    ModuleResponse,
    PrimaryDatabaseResponse,
    DuplicateDatabaseResponse,
    RecoveryPointResponse,
    DatabaseResponse,
    OperationResponse,
    ApplicationReleaseResponse,
    PrivacyRequestResponse,
    DataSubjectExportStatusResponse,
    PlatformOperationResponse,
    PlatformUserResponse,
    PlatformReleaseIdentityResponse,
    QueueStatusResponse,
    ServiceStatusResponse,
    BackupStatusResponse,
    RehearsalStatusResponse,
    WorkerStatusResponse,
    PlatformStatusResponse,
    PlatformRoleResponse,
    EmailDeliveryResponse,
    AuditEventResponse,
    CountHealthResponse,
    CountDisabledResponse,
    CountOperationsResponse,
    AttentionOperationResponse,
    PlatformOverviewResponse,
    PlatformWorkshopResponse,
    RuntimeReleaseSlotResponse,
    ApplicationReleaseDetailResponse,
    TenantReleaseAdoptionResponse,
    PrivacyPlatformStateResponse,
    PrivacyPolicyVersionResponse,
    ProcessorApprovalResponse,
    RetentionRunResponse,
    PrivacyIncidentResponse,
    ProcessorTaskResponse,
    LegalHoldScopeResponse,
    LegalHoldResponse,
    ErasureRestoreReplayResponse,
    PrivacyOverviewResponse,
    PlatformMemberResponse,
    PlatformServiceInstanceResponse,
    EntitlementResponse,
    UsageCounterResponse,
    WorkshopDeletionResponse,
    PlatformWorkshopDetailResponse,
    RetentionRunCommandResponse,
    CommandInProgressResponse,
    ReplayResponse,
    OperationCommandResponse,
    VersionedOperationCommandResponse,
    RoleGrantCommandResponse,
    RoleRevokeCommandResponse,
    PrivacyRequestCommandResponse,
    PrivacyDecisionCommandResponse,
    StateCommandResponse,
    PrivacyIncidentCreateResponse,
    PrivacyIncidentAssessmentResponse,
    LegalHoldCreateResponse,
    ReleasedCommandResponse,
    WorkshopDeletionCommandResponse,
    ReleasePreflightCommandResponse,
    ReleaseAdoptionCommandResponse,
    WorkshopCreateCommandResponse,
    InvitationCreateResponse,
    InvitationResendResponse,
    InvitationValidationResponse,
    InvitationAcceptanceResponse,
    MemberUpdateCommandResponse,
    OwnershipTransferCreateResponse,
    OwnershipTransferAcceptResponse,
    crate::contracts::ModuleEnableCommandResponse,
    RecoveryPointCommandResponse,
    RestoreCommandResponse,
    DuplicateCommandResponse,
    OperationRetryResponse,
    crate::platform::DeleteWorkshopBody,
    crate::platform::AdoptReleaseBody,
    CreateWorkshop,
    InviteBody,
    InvitationTokenBody,
    RoleBody,
    TransferBody,
    RecoveryPointBody,
    RestoreBody,
    DuplicateBody,
    PlatformRoleGrant,
    PlatformRoleRevoke,
    CreatePrivacyRequest,
    CreateRetentionRun,
    PrivacyDecision,
    ProcessorTaskAcknowledgement,
    CreatePrivacyIncident,
    PrivacyIncidentAssessment,
    CreateLegalHold,
    ReleaseLegalHold,
    CarrierCredentials,
    CarrierSecretBody,
    CarrierSecretDeleteResponse,
    CarrierSecretResponse,
    CarrierTargetResponse,
    CustomDomainCreateBody,
    WebshopDomainResponse,
    EmailDomainCreateBody,
    EmailDomainResponse,
    WebshopSmtpBody,
    WebshopSmtpResponse,
    WebshopCheckResponse,
    WebshopIssueResponse,
    WebshopDashboardResponse,
    WebshopOnboardingCommandResponse
)))]
struct PublicSchemas;

/// Builds the complete public OpenAPI document from executable route metadata.
///
/// Route ownership remains with the composition root because it depends on
/// executable adapters. Schema ownership and OpenAPI policy remain in this
/// application crate so generated contracts cannot drift from handler types.
#[must_use]
pub fn document(routes: impl IntoIterator<Item = PublicRouteSpec>) -> Value {
    let schemas = serde_json::to_value(PublicSchemas::openapi()).expect("serialize typed schemas")
        ["components"]["schemas"]
        .as_object()
        .expect("typed schemas")
        .clone();
    crate::openapi::document(routes, schemas)
}
