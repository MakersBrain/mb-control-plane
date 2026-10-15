//! Platform-administration persistence workflows.
//!
//! Each public method owns its complete SQL read or transaction so the API
//! application never receives a pool or executor.

use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api_commands::{
    CommandAdmission, CommandError, CommandResult, CommandTransaction as _, NewCommand,
};
use crate::{NewOperation, TenantStore, W3cTraceContext};
use crate::{PersistenceError, Store};
use control_domain::OperationKind;
use serde_json::json;
use thiserror::Error;

/// Opaque current platform-role evidence read from durable assignments.
#[derive(Debug, Clone)]
pub struct CurrentPlatformRoles {
    roles: Vec<String>,
}

impl CurrentPlatformRoles {
    /// Returns whether at least one exact accepted role is current.
    #[must_use]
    pub fn has_any(&self, accepted: &[&str]) -> bool {
        self.roles
            .iter()
            .any(|role| accepted.contains(&role.as_str()))
    }

    /// Returns whether any durable platform role is current.
    #[must_use]
    pub fn is_authorized_reader(&self) -> bool {
        !self.roles.is_empty()
    }
}

/// Aggregate workshop health counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkshopHealthCounts {
    /// Workshops not durably deleted.
    pub total: i64,
    /// Active or trial workshops.
    pub healthy: i64,
    /// Workshops requiring operational attention.
    pub attention: i64,
}

/// Aggregate user counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserCounts {
    /// All users.
    pub total: i64,
    /// Disabled users.
    pub disabled: i64,
}

/// Aggregate durable-operation counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationCounts {
    /// Pending or reconciliation-pending operations.
    pub queued: i64,
    /// In-flight operations.
    pub running: i64,
    /// Dead-letter operations.
    pub failed: i64,
}

/// One operation currently requiring operator attention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionOperation {
    /// Durable operation identifier.
    pub id: Uuid,
    /// Operation kind.
    pub kind: String,
    /// Durable state.
    pub state: String,
    /// Bounded failure class, when present.
    pub failure_class: Option<String>,
    /// Workshop scope, when present.
    pub workshop_id: Option<Uuid>,
    /// Workshop display name, when present.
    pub workshop_name: Option<String>,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Durable progress percentage.
    pub progress_percent: i16,
}

/// Coherent platform-overview persistence projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformOverviewSnapshot {
    /// Workshop counts.
    pub workshops: WorkshopHealthCounts,
    /// User counts.
    pub users: UserCounts,
    /// Operation counts.
    pub operations: OperationCounts,
    /// Number of degraded or failed services.
    pub degraded_services: i64,
    /// Bounded list of operations requiring attention.
    pub attention: Vec<AttentionOperation>,
}

/// One workshop in the platform-wide workshop listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformWorkshopListRow {
    /// Workshop identifier.
    pub id: Uuid,
    /// Stable workshop slug.
    pub slug: String,
    /// Workshop display name.
    pub display_name: String,
    /// Durable lifecycle status.
    pub status: String,
    /// Commercial plan identifier.
    pub plan: String,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Active member count.
    pub member_count: i64,
    /// Degraded or failed service count.
    pub degraded_service_count: i64,
}

/// One user in the platform-wide user listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformUserRow {
    /// User identifier.
    pub id: Uuid,
    /// Normalized email.
    pub email: String,
    /// Optional display name.
    pub display_name: Option<String>,
    /// Preferred locale.
    pub locale: String,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Disablement timestamp, when disabled.
    pub disabled_at: Option<OffsetDateTime>,
    /// Whether an enabled external identity is linked.
    pub identity_linked: bool,
    /// Active workshop membership count.
    pub workshop_count: i64,
}

/// One durable platform-role assignment in the operator listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformRoleRow {
    /// Assignment identifier.
    pub id: Uuid,
    /// Assigned user identifier.
    pub user_id: Uuid,
    /// Assigned user email.
    pub email: String,
    /// Exact platform role.
    pub role: String,
    /// Granting actor email, when still linkable.
    pub granted_by_email: Option<String>,
    /// Bounded grant reason code.
    pub grant_reason_code: String,
    /// Grant timestamp.
    pub granted_at: OffsetDateTime,
    /// Revocation timestamp, when revoked.
    pub revoked_at: Option<OffsetDateTime>,
    /// Bounded revocation reason code, when revoked.
    pub revoke_reason_code: Option<String>,
    /// Optimistic-concurrency version.
    pub version: i64,
}

/// Durable privacy platform policy state.
pub struct PrivacyPlatformStateRow {
    /// Controller policy reference.
    pub controller_ref: Option<String>,
    /// Data-protection officer reference.
    pub dpo_ref: Option<String>,
    /// Whether production personal-data processing is approved.
    pub production_personal_data_allowed: bool,
    /// Approved retention-policy version.
    pub approved_retention_policy_version: Option<i32>,
    /// Approved processing-register version.
    pub approved_processing_register_version: Option<i32>,
    /// DPIA approval reference.
    pub dpia_approval_ref: Option<String>,
    /// Optimistic-concurrency version.
    pub version: i64,
    /// Last update timestamp.
    pub updated_at: OffsetDateTime,
}

/// One retention-policy or processing-register version.
pub struct PrivacyPolicyVersionRow {
    /// Policy version.
    pub version: i32,
    /// Approval state.
    pub status: String,
    /// Canonical policy digest.
    pub digest: String,
    /// Approval reference, when approved.
    pub approval_ref: Option<String>,
    /// Approval timestamp, when approved.
    pub approved_at: Option<OffsetDateTime>,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
}

/// One approved or proposed subprocessor purpose.
pub struct ProcessorApprovalRow {
    /// Provider key.
    pub provider_key: String,
    /// Processing purpose key.
    pub purpose_key: String,
    /// Processing region.
    pub region: String,
    /// Whether processing stays in the EEA.
    pub eea: bool,
    /// Approval state.
    pub status: String,
    /// Approval expiry, when bounded.
    pub valid_until: Option<OffsetDateTime>,
}

/// One recent retention execution.
pub struct PrivacyRetentionRunRow {
    /// Run identifier.
    pub id: Uuid,
    /// Applied policy version.
    pub policy_version: Option<i32>,
    /// Whether the run was non-mutating.
    pub dry_run: bool,
    /// Durable run state.
    pub state: String,
    /// Structured run evidence.
    pub evidence: Value,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Completion timestamp, when complete.
    pub completed_at: Option<OffsetDateTime>,
}

/// One recent privacy incident.
pub struct PrivacyIncidentRow {
    /// Incident identifier.
    pub id: Uuid,
    /// Discovery timestamp.
    pub discovered_at: OffsetDateTime,
    /// Controller-awareness timestamp.
    pub controller_awareness_at: Option<OffsetDateTime>,
    /// Notification deadline.
    pub authority_deadline_at: Option<OffsetDateTime>,
    /// Containment state.
    pub containment_state: String,
    /// Assessed risk level.
    pub risk_level: Option<String>,
    /// Whether notification is required.
    pub notification_required: Option<bool>,
    /// Optimistic-concurrency version.
    pub version: i64,
}

/// One recent data-subject processor task.
pub struct PrivacyProcessorTaskRow {
    /// Task identifier.
    pub id: Uuid,
    /// Owning data-subject request.
    pub data_subject_request_id: Uuid,
    /// Processor key.
    pub processor_key: String,
    /// Requested action.
    pub action: String,
    /// Durable task state.
    pub state: String,
    /// Processor acknowledgement reference.
    pub acknowledgement_ref: Option<String>,
    /// Bounded safe failure class.
    pub safe_error_class: Option<String>,
    /// Optimistic-concurrency version.
    pub version: i64,
    /// Last update timestamp.
    pub updated_at: OffsetDateTime,
}

/// One recent legal hold.
pub struct PrivacyLegalHoldRow {
    /// Hold identifier.
    pub id: Uuid,
    /// Structured hold scope.
    pub scope: Value,
    /// Imposition reason code.
    pub reason_code: String,
    /// Approval reference.
    pub approval_ref: String,
    /// Imposition timestamp.
    pub imposed_at: OffsetDateTime,
    /// Expiry timestamp.
    pub expires_at: OffsetDateTime,
    /// Release timestamp, when released.
    pub released_at: Option<OffsetDateTime>,
    /// Release reason code, when released.
    pub release_reason_code: Option<String>,
    /// Optimistic-concurrency version.
    pub version: i64,
}

/// One recent erasure restore replay.
pub struct ErasureRestoreReplayRow {
    /// Replay identifier.
    pub id: Uuid,
    /// Erasure tombstone identifier.
    pub tombstone_id: Uuid,
    /// Recovery point identifier.
    pub recovery_point_id: Uuid,
    /// Recovery operation identifier.
    pub operation_id: Uuid,
    /// Locations required for completion.
    pub required_locations: Vec<String>,
    /// Locations already completed.
    pub completed_locations: Vec<String>,
    /// Durable replay state.
    pub state: String,
    /// Bounded safe failure class.
    pub safe_error_class: Option<String>,
    /// Start timestamp, when started.
    pub started_at: Option<OffsetDateTime>,
    /// Completion timestamp, when complete.
    pub completed_at: Option<OffsetDateTime>,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
}

/// Complete bounded privacy overview projection.
pub struct PrivacyOverviewSnapshot {
    /// Platform privacy policy state.
    pub state: PrivacyPlatformStateRow,
    /// Retention-policy history.
    pub retention_policies: Vec<PrivacyPolicyVersionRow>,
    /// Processing-register history.
    pub processing_registers: Vec<PrivacyPolicyVersionRow>,
    /// Processor approvals.
    pub processors: Vec<ProcessorApprovalRow>,
    /// Newest retention runs.
    pub retention_runs: Vec<PrivacyRetentionRunRow>,
    /// Newest privacy incidents.
    pub incidents: Vec<PrivacyIncidentRow>,
    /// Newest processor tasks.
    pub processor_tasks: Vec<PrivacyProcessorTaskRow>,
    /// Newest legal holds.
    pub legal_holds: Vec<PrivacyLegalHoldRow>,
    /// Newest erasure restore replays.
    pub erasure_restore_replays: Vec<ErasureRestoreReplayRow>,
}

/// One durable data-subject request used by privacy request reads.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PrivacyRequestRow {
    /// Request identifier.
    pub id: Uuid,
    /// Subject user identifier.
    pub subject_user_id: Uuid,
    /// Current subject email.
    pub subject_email: String,
    /// GDPR request type.
    pub request_type: String,
    /// Durable request state.
    pub status: String,
    /// Request receipt timestamp.
    pub requested_at: OffsetDateTime,
    /// Statutory response deadline.
    pub due_at: OffsetDateTime,
    /// Extended deadline, when approved.
    pub extended_due_at: Option<OffsetDateTime>,
    /// Bounded controller decision code.
    pub decision_code: Option<String>,
    /// Optimistic-concurrency version.
    pub version: i64,
    /// Last update timestamp.
    pub updated_at: OffsetDateTime,
}

/// Public status of one data-subject export associated with a request.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PrivacyRequestExportRow {
    /// Owning request identifier.
    pub data_subject_request_id: Uuid,
    /// Export identifier.
    pub id: Uuid,
    /// Durable or time-projected export state.
    pub state: String,
    /// Timestamp when the export became ready.
    pub ready_at: Option<OffsetDateTime>,
    /// Export expiry timestamp.
    pub expires_at: OffsetDateTime,
    /// Timestamp when the export was consumed.
    pub consumed_at: Option<OffsetDateTime>,
    /// Safe download filename.
    pub filename: Option<String>,
    /// Plaintext byte length.
    pub plaintext_size: Option<i64>,
}

/// Complete persistence result for a scoped privacy-request read.
#[derive(Debug, Clone)]
pub struct PrivacyRequestsSnapshot {
    /// Requests in established newest-first order.
    pub requests: Vec<PrivacyRequestRow>,
    /// Export statuses keyed to the returned requests.
    pub exports: Vec<PrivacyRequestExportRow>,
}

/// One application release in the platform release listing.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ApplicationReleaseRow {
    /// Shared runtime maintenance/quarantine state; identity is not a health probe.
    pub runtime_availability: String,
    /// Immutable release identifier.
    pub id: String,
    /// Durable release state.
    pub status: String,
    /// Frozen deployment scope, or the current eligible fleet before deployment.
    pub affected_workshops: i64,
    /// Latest fleet deployment state, when deployment has begun.
    pub fleet_state: Option<String>,
    /// Latest deployment operation state, including reconciliation or terminal failure.
    pub fleet_operation_state: Option<String>,
    /// Latest automatic readiness operation state.
    pub readiness_state: Option<String>,
    /// Source commit identifier.
    pub source_commit: String,
    /// Odoo image subject digest.
    pub odoo_subject_digest: String,
    /// Extension image subject digest.
    pub extension_subject_digest: String,
    /// Release change class.
    pub change_class: String,
    /// Odoo version.
    pub odoo_version: String,
    /// Optimistic-concurrency version.
    pub version: i64,
    /// Publication timestamp.
    pub published_at: OffsetDateTime,
    /// Last update timestamp.
    pub updated_at: OffsetDateTime,
}

/// One bounded transactional-mail delivery projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailDeliveryRow {
    /// Outbox identifier.
    pub id: Uuid,
    /// Recipient address.
    pub recipient: String,
    /// Template key.
    pub template: String,
    /// Durable delivery state.
    pub state: String,
    /// Delivery attempts.
    pub attempts: i32,
    /// Next eligible attempt.
    pub next_attempt_at: OffsetDateTime,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Successful delivery timestamp.
    pub sent_at: Option<OffsetDateTime>,
}

/// One durable operation in the platform operator listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformOperationRow {
    /// Operation identifier.
    pub id: Uuid,
    /// Operation kind.
    pub kind: String,
    /// Durable operation state.
    pub state: String,
    /// Bounded failure class.
    pub failure_class: Option<String>,
    /// Optional workshop scope.
    pub workshop_id: Option<Uuid>,
    /// Optional workshop display name.
    pub workshop_name: Option<String>,
    /// Current attempt number.
    pub attempt: i32,
    /// Maximum attempts.
    pub max_attempts: i32,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Completion timestamp.
    pub finished_at: Option<OffsetDateTime>,
    /// Durable progress percentage.
    pub progress_percent: i16,
    /// Bounded progress phase.
    pub progress_phase: Option<String>,
    /// Bounded progress message.
    pub progress_message: Option<String>,
}

/// Aggregate status for one durable operation queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueStatusRow {
    /// Queue name.
    pub queue: String,
    /// Queued operation count.
    pub queued: i64,
    /// Running operation count.
    pub running: i64,
    /// Failed operation count.
    pub failed: i64,
    /// Oldest active operation timestamp.
    pub oldest_active_at: Option<OffsetDateTime>,
    /// Newest completion timestamp.
    pub last_finished_at: Option<OffsetDateTime>,
}

/// Aggregate status for one service and health pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStatusRow {
    /// Service name.
    pub service: String,
    /// Durable health state.
    pub health: String,
    /// Instance count.
    pub count: i64,
}

/// Newest verified backup visible in platform status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupStatusRow {
    /// Recovery-point identifier.
    pub id: Uuid,
    /// Workshop identifier.
    pub workshop_id: Uuid,
    /// Workshop display name.
    pub workshop_name: String,
    /// Backup-ready timestamp.
    pub ready_at: OffsetDateTime,
    /// Source release, when known.
    pub source_release: Option<String>,
}

/// Latest recovery rehearsal visible in platform status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RehearsalStatusRow {
    /// Rehearsal identifier.
    pub id: Uuid,
    /// Workshop identifier.
    pub workshop_id: Uuid,
    /// Durable rehearsal state.
    pub state: String,
    /// Safe bounded failure, when present.
    pub safe_error: Option<String>,
    /// Start timestamp.
    pub started_at: OffsetDateTime,
    /// Finish timestamp.
    pub finished_at: Option<OffsetDateTime>,
}

/// One worker heartbeat visible in platform status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerStatusRow {
    /// Worker identifier.
    pub worker_id: String,
    /// Claimed queue.
    pub queue: String,
    /// Worker release identifier.
    pub release_id: String,
    /// Worker start timestamp.
    pub started_at: OffsetDateTime,
    /// Last heartbeat timestamp.
    pub last_heartbeat_at: OffsetDateTime,
    /// Active operation, when present.
    pub active_operation_id: Option<Uuid>,
    /// Graceful shutdown timestamp.
    pub shutdown_at: Option<OffsetDateTime>,
    /// Whether the heartbeat is currently fresh.
    pub fresh: bool,
}

/// Coherent platform status persistence projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformStatusSnapshot {
    /// Known queue aggregates.
    pub queues: Vec<QueueStatusRow>,
    /// Service-health aggregates.
    pub services: Vec<ServiceStatusRow>,
    /// Newest verified backup.
    pub newest_verified_backup: Option<BackupStatusRow>,
    /// Latest recovery rehearsal.
    pub latest_rehearsal: Option<RehearsalStatusRow>,
    /// Known worker heartbeats.
    pub workers: Vec<WorkerStatusRow>,
}

/// One runtime slot associated with a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeReleaseSlotRow {
    /// Runtime key.
    pub runtime_key: String,
    /// Runtime slot name.
    pub slot: String,
    /// Release identifier.
    pub release_id: String,
    /// Durable slot state.
    pub state: String,
    /// Odoo image digest.
    pub odoo_subject_digest: String,
    /// Extension image digest.
    pub extension_subject_digest: String,
    /// Extension volume.
    pub extension_volume: String,
    /// Pair qualification digest.
    pub pair_qualification_digest: String,
    /// Optimistic-concurrency version.
    pub version: i64,
    /// Slot evidence.
    pub evidence: Value,
}

/// Complete release detail and its runtime slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationReleaseDetailRow {
    /// Shared runtime maintenance/quarantine state.
    pub runtime_availability: String,
    /// Release identifier.
    pub id: String,
    /// Durable release state.
    pub status: String,
    /// Frozen deployment scope, or the current eligible fleet before deployment.
    pub affected_workshops: i64,
    /// Latest fleet deployment state, when deployment has begun.
    pub fleet_state: Option<String>,
    /// Latest deployment operation state, including reconciliation or terminal failure.
    pub fleet_operation_state: Option<String>,
    /// Latest automatic readiness operation state.
    pub readiness_state: Option<String>,
    /// Source commit.
    pub source_commit: String,
    /// Odoo image digest.
    pub odoo_subject_digest: String,
    /// Extension image digest.
    pub extension_subject_digest: String,
    /// Canonical manifest digest.
    pub manifest_digest: String,
    /// Release change class.
    pub change_class: String,
    /// Add-on versions.
    pub addon_versions: Value,
    /// Compatibility declaration.
    pub compatibility: Value,
    /// Bridge contract identifier.
    pub bridge_contract: String,
    /// Schema epoch.
    pub schema_epoch: i64,
    /// Required postconditions.
    pub required_postconditions: Value,
    /// Canonical manifest.
    pub manifest: Value,
    /// Optimistic-concurrency version.
    pub version: i64,
    /// Publication timestamp.
    pub published_at: OffsetDateTime,
    /// Last update timestamp.
    pub updated_at: OffsetDateTime,
    /// Runtime slots for this release.
    pub runtime_slots: Vec<RuntimeReleaseSlotRow>,
}

/// One tenant's adoption state for a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantReleaseAdoptionRow {
    /// Workshop identifier.
    pub workshop_id: Uuid,
    /// Workshop display name.
    pub workshop_name: String,
    /// Tenant database identifier.
    pub database_id: Uuid,
    /// Target release identifier.
    pub release_id: String,
    /// Source release identifier.
    pub source_release_id: Option<String>,
    /// Durable adoption state.
    pub state: String,
    /// Adoption operation identifier.
    pub operation_id: Option<Uuid>,
    /// Required backup recovery point.
    pub backup_recovery_id: Option<Uuid>,
    /// Bounded failure class.
    pub failure_class: Option<String>,
    /// Adoption evidence.
    pub evidence: Value,
    /// Optimistic-concurrency version.
    pub version: i64,
    /// Last update timestamp.
    pub updated_at: OffsetDateTime,
}

/// Release existence plus its tenant adoption rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseTenantsSnapshot {
    /// Whether the release exists.
    pub exists: bool,
    /// Ordered tenant adoption rows.
    pub tenants: Vec<TenantReleaseAdoptionRow>,
}

/// One immutable platform audit event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEventRow {
    /// Audit event identifier.
    pub id: Uuid,
    /// Actor email, when still linkable.
    pub actor_email: Option<String>,
    /// Workshop identifier.
    pub workshop_id: Option<Uuid>,
    /// Workshop display name.
    pub workshop_name: Option<String>,
    /// Audited action.
    pub action: String,
    /// Target type.
    pub target_type: Option<String>,
    /// Target identifier.
    pub target_id: Option<String>,
    /// Request correlation identifier.
    pub correlation_id: Uuid,
    /// Audited outcome.
    pub outcome: String,
    /// Structured audit detail.
    pub detail: Value,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
}

/// Durable workshop identity and lifecycle fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformWorkshopDetailRow {
    /// Stable slug.
    pub slug: String,
    /// Display name.
    pub display_name: String,
    /// Lifecycle status.
    pub status: String,
    /// Commercial plan.
    pub plan: String,
    /// Legal name.
    pub legal_name: Option<String>,
    /// Country code.
    pub country_code: Option<String>,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Optimistic-concurrency version.
    pub version: i64,
}

/// One workshop membership in the operator detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformMemberRow {
    /// User identifier.
    pub id: Uuid,
    /// User email.
    pub email: String,
    /// User display name.
    pub display_name: Option<String>,
    /// Constrained membership role.
    pub role: String,
    /// Membership status.
    pub status: String,
}

/// One workshop service instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformServiceInstanceRow {
    /// Service name.
    pub service: String,
    /// Internal base URL.
    pub base_url: String,
    /// Health state.
    pub health: String,
    /// Applied release identifier.
    pub release_id: Option<String>,
    /// Safe bounded error class.
    pub safe_error_class: Option<String>,
    /// Desired reconciliation epoch.
    pub desired_epoch: i32,
    /// Applied reconciliation epoch.
    pub applied_epoch: i32,
}

/// Workshop entitlement projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformEntitlementRow {
    /// Entitlement version.
    pub version: i64,
    /// Commercial plan.
    pub plan: String,
    /// Entitlement state.
    pub status: String,
    /// Structured limits.
    pub limits: Value,
    /// Optional expiry timestamp.
    pub expires_at: Option<OffsetDateTime>,
    /// Last update timestamp.
    pub updated_at: OffsetDateTime,
}

/// Current-period workshop usage counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformUsageRow {
    /// Usage metric.
    pub metric: String,
    /// Current quantity.
    pub quantity: i64,
    /// Last update timestamp.
    pub updated_at: OffsetDateTime,
}

/// Scheduled workshop deletion state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformWorkshopDeletionRow {
    /// Deletion state.
    pub state: String,
    /// Owning operation identifier.
    pub operation_id: Uuid,
    /// Final recovery point identifier.
    pub final_recovery_point_id: Uuid,
    /// Request timestamp.
    pub requested_at: OffsetDateTime,
    /// Quarantine timestamp.
    pub quarantined_at: Option<OffsetDateTime>,
    /// Earliest purge timestamp.
    pub purge_after: OffsetDateTime,
    /// Bounded failure class.
    pub failure_class: Option<String>,
}

/// Complete workshop operator detail persistence projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformWorkshopDetailSnapshot {
    /// Workshop identity and lifecycle.
    pub workshop: PlatformWorkshopDetailRow,
    /// Ordered memberships.
    pub members: Vec<PlatformMemberRow>,
    /// Ordered service instances.
    pub services: Vec<PlatformServiceInstanceRow>,
    /// Current entitlement.
    pub entitlement: Option<PlatformEntitlementRow>,
    /// Current-period usage.
    pub usage: Vec<PlatformUsageRow>,
    /// Primary public hostname.
    pub primary_hostname: Option<String>,
    /// Newest workshop operations.
    pub operations: Vec<PlatformOperationRow>,
    /// Scheduled deletion state.
    pub deletion: Option<PlatformWorkshopDeletionRow>,
}

/// Named persistence capability for platform overview reads.
#[derive(Clone)]
pub struct PlatformOverviewStore {
    store: Store,
}

/// Narrow persistence capability for the production personal-data gate.
#[derive(Clone)]
pub struct PrivacyProductionGateStore {
    store: Store,
}

/// Persistence capability for atomic platform mutation workflows.
#[derive(Clone)]
pub struct PlatformMutationStore {
    store: Store,
    tenant_store: TenantStore,
}

/// Exact durable HTTP result, including replay and in-progress responses.
pub struct PlatformMutationOutcome {
    /// Stored or newly selected HTTP status.
    pub status: u16,
    /// Stable response body.
    pub body: Value,
}

/// Exact durable HTTP result for a versioned platform resource.
pub struct VersionedPlatformMutationOutcome {
    /// Stored or newly selected HTTP status.
    pub status: u16,
    /// Resource version used to construct the response validator.
    pub version: i64,
    /// Stable response body.
    pub body: Value,
}

/// Fully validated application-release publication record.
pub struct NewApplicationRelease {
    /// Stable release identity from the signed manifest.
    pub id: String,
    /// Source revision used to build the release.
    pub source_commit: String,
    /// Supported Odoo release series.
    pub odoo_version: String,
    /// Immutable Odoo image subject digest.
    pub odoo_subject_digest: String,
    /// Immutable extension image subject digest.
    pub extension_subject_digest: String,
    /// Signed Odoo runtime descriptor.
    pub odoo_runtime: Value,
    /// Signed extension bundle descriptor.
    pub extension_bundle: Value,
    /// Signed qualification evidence for the paired images.
    pub pair_qualifications: Value,
    /// Digest of the canonical signed manifest.
    pub manifest_digest: String,
    /// Addon version map extracted from the manifest.
    pub addon_versions: Value,
    /// Compatibility constraints extracted from the manifest.
    pub compatibility: Value,
    /// Required bridge contract version.
    pub bridge_contract: String,
    /// Target database schema epoch.
    pub schema_epoch: i64,
    /// Classified release change type.
    pub change_class: String,
    /// Required postcondition identifiers.
    pub required_postconditions: Value,
    /// Complete signed manifest value.
    pub manifest: Value,
    /// Reference to the Odoo signature bundle.
    pub signature_bundle_ref: String,
    /// Reference to the extension signature bundle.
    pub extension_signature_ref: String,
    /// Reference to the release software bill of materials.
    pub sbom_ref: String,
    /// Manifest build time used as the publication time.
    pub published_at: OffsetDateTime,
    /// Validated publication idempotency key.
    pub idempotency_key: String,
    /// Digest of publication request semantics.
    pub request_digest: [u8; 32],
    /// Correlation identity recorded in the publication audit event.
    pub correlation_id: Uuid,
}

/// Trusted inputs for one atomic fleet release-adoption workflow.
pub struct ReleaseAdoptionCommand<'a> {
    /// Current platform actor whose durable roles must be revalidated.
    pub actor: Uuid,
    /// Release selected for adoption.
    pub release_id: &'a str,
    /// Exact destructive confirmation, revalidated under the transaction.
    pub confirmation: &'a str,
    /// Validated command idempotency key.
    pub idempotency_key: &'a str,
    /// Optimistic release version supplied by the caller.
    pub expected_version: i64,
    /// Maximum fleet snapshot accepted by the synchronous transaction.
    pub max_fleet_tenants: usize,
    /// Identity allocated for the fleet operation.
    pub operation_id: Uuid,
    /// Identity allocated for the fleet run.
    pub fleet_run_id: Uuid,
    /// Request correlation identity.
    pub correlation_id: Uuid,
    /// Validated current trace context.
    pub trace_context: W3cTraceContext,
}

/// Trusted inputs for one atomic platform-role grant.
pub struct PlatformRoleGrantCommand<'a> {
    /// Current technical administrator granting the role.
    pub actor: Uuid,
    /// User receiving the role.
    pub user_id: Uuid,
    /// Validated platform role name.
    pub role: &'a str,
    /// Validated bounded grant reason.
    pub reason_code: &'a str,
    /// Validated command idempotency key.
    pub idempotency_key: &'a str,
    /// Identity allocated for a newly created assignment.
    pub assignment_id: Uuid,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Trusted inputs for one atomic platform-role revocation.
pub struct PlatformRoleRevokeCommand<'a> {
    /// Current technical administrator revoking the role.
    pub actor: Uuid,
    /// Assignment being revoked.
    pub assignment_id: Uuid,
    /// Validated bounded revocation reason.
    pub reason_code: &'a str,
    /// Validated command idempotency key.
    pub idempotency_key: &'a str,
    /// Optimistic assignment version supplied by the caller.
    pub expected_version: i64,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Trusted inputs for one atomic privacy-request decision workflow.
pub struct PrivacyRequestDecisionCommand<'a> {
    /// Current privacy reviewer whose durable role must be revalidated.
    pub actor: Uuid,
    /// Data-subject request being reviewed.
    pub request_id: Uuid,
    /// Validated transition name.
    pub decision: &'a str,
    /// Validated bounded decision reason, required for terminal decisions.
    pub decision_code: Option<&'a str>,
    /// Validated command idempotency key.
    pub idempotency_key: &'a str,
    /// Optimistic request version supplied by the caller.
    pub expected_version: i64,
    /// Request correlation identity.
    pub correlation_id: Uuid,
    /// Validated current trace context for an approval operation.
    pub trace_context: W3cTraceContext,
}

/// Trusted inputs for one atomic processor-task acknowledgement.
pub struct ProcessorTaskAcknowledgementCommand<'a> {
    /// Current privacy reviewer whose durable role must be revalidated.
    pub actor: Uuid,
    /// Processor task being finalized.
    pub task_id: Uuid,
    /// Validated final state.
    pub state: &'a str,
    /// Validated bounded evidence or disposition reference.
    pub evidence_ref: &'a str,
    /// Validated command idempotency key.
    pub idempotency_key: &'a str,
    /// Optimistic task version supplied by the caller.
    pub expected_version: i64,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Trusted inputs for one atomic legal-hold release.
pub struct LegalHoldReleaseCommand<'a> {
    /// Current privacy reviewer whose durable role must be revalidated.
    pub actor: Uuid,
    /// Legal hold being released.
    pub hold_id: Uuid,
    /// Validated bounded release reason.
    pub reason_code: &'a str,
    /// Validated command idempotency key.
    pub idempotency_key: &'a str,
    /// Optimistic legal-hold version supplied by the caller.
    pub expected_version: i64,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Trusted inputs for one atomic legal-hold creation.
pub struct LegalHoldCreationCommand<'a> {
    /// Current privacy reviewer whose durable role must be revalidated.
    pub actor: Uuid,
    /// Validated dataset inventory scope.
    pub datasets: &'a [String],
    /// Validated workshop scope.
    pub workshop_ids: &'a [Uuid],
    /// Validated data-subject scope.
    pub subject_user_ids: &'a [Uuid],
    /// Validated bounded hold reason.
    pub reason_code: &'a str,
    /// Validated bounded approval evidence.
    pub approval_ref: &'a str,
    /// Validated future expiry.
    pub expires_at: OffsetDateTime,
    /// Validated command idempotency key.
    pub idempotency_key: &'a str,
    /// Identity allocated for the new hold.
    pub hold_id: Uuid,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Trusted inputs for one atomic privacy-incident assessment.
pub struct PrivacyIncidentAssessmentCommand<'a> {
    /// Current assessor whose durable role must be revalidated.
    pub actor: Uuid,
    /// Privacy incident being assessed.
    pub incident_id: Uuid,
    /// Optional first controller-awareness timestamp.
    pub controller_awareness_at: Option<OffsetDateTime>,
    /// Validated containment state.
    pub containment_state: &'a str,
    /// Validated risk classification.
    pub risk_level: &'a str,
    /// Whether notification is required.
    pub notification_required: bool,
    /// Validated bounded decision evidence.
    pub decision_ref: &'a str,
    /// Optional bounded authority-notification evidence.
    pub authority_notification_ref: Option<&'a str>,
    /// Optional bounded subject-notification evidence.
    pub subject_notification_ref: Option<&'a str>,
    /// Validated command idempotency key.
    pub idempotency_key: &'a str,
    /// Optimistic incident version supplied by the caller.
    pub expected_version: i64,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Trusted inputs for one atomic privacy-incident creation.
pub struct PrivacyIncidentCreationCommand<'a> {
    /// Current security responder whose durable role must be revalidated.
    pub actor: Uuid,
    /// Validated discovery timestamp.
    pub discovered_at: OffsetDateTime,
    /// Validated affected data categories.
    pub affected_categories: &'a [String],
    /// Validated affected workshop scope.
    pub affected_workshop_ids: &'a [Uuid],
    /// Optional non-negative estimated subject count.
    pub estimated_subject_count: Option<i64>,
    /// Validated initial containment state.
    pub containment_state: &'a str,
    /// Optional validated risk classification.
    pub risk_level: Option<&'a str>,
    /// Validated command idempotency key.
    pub idempotency_key: &'a str,
    /// Identity allocated for the new incident.
    pub incident_id: Uuid,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Trusted inputs for one atomic retention-run creation.
pub struct RetentionRunCreationCommand<'a> {
    /// Current operator whose durable role must be revalidated.
    pub actor: Uuid,
    /// Existing retention-policy version.
    pub policy_version: i32,
    /// Whether the run only reports prospective effects.
    pub dry_run: bool,
    /// Validated command idempotency key.
    pub idempotency_key: &'a str,
    /// Identity allocated for the new retention run.
    pub run_id: Uuid,
    /// Request correlation identity.
    pub correlation_id: Uuid,
    /// Validated W3C trace context propagated to the operation.
    pub trace_context: W3cTraceContext,
}

/// Trusted inputs for one atomic data-subject request creation.
pub struct PrivacyRequestCreationCommand<'a> {
    /// Authenticated data subject.
    pub actor: Uuid,
    /// Validated request category.
    pub request_type: &'a str,
    /// Authorized workshop scope.
    pub workshop_ids: &'a [Uuid],
    /// Validated command idempotency key.
    pub idempotency_key: &'a str,
    /// Identity allocated for the new request.
    pub request_id: Uuid,
    /// Request correlation identity.
    pub correlation_id: Uuid,
}

/// Claimed single-use export material and exact response metadata.
pub struct ClaimedPrivacyExport {
    /// Export identity used as AEAD associated data.
    pub export_id: Uuid,
    /// Encryption key identity, including retained-key selection.
    pub encryption_key_ref: String,
    /// Exact supported storage reference.
    pub storage_ref: String,
    /// AEAD nonce.
    pub nonce: Vec<u8>,
    /// Inline ciphertext for PostgreSQL storage.
    pub ciphertext: Option<Vec<u8>>,
    /// Expected plaintext SHA-256 digest.
    pub manifest_digest: String,
    /// Exact response media type.
    pub content_type: String,
    /// Exact response filename.
    pub filename: String,
    /// Expected plaintext length.
    pub plaintext_size: i64,
}

/// Failure from an atomic platform mutation workflow.
#[derive(Debug, Error)]
pub enum PlatformMutationError {
    /// The actor no longer holds the required current platform role.
    #[error("platform authority is no longer current")]
    Forbidden,
    /// The workshop or its primary tenant no longer exists.
    #[error("platform workshop was not found")]
    NotFound,
    /// The addressed object existed but can no longer be consumed.
    #[error("platform object is gone")]
    Gone(&'static str),
    /// A caller-supplied optimistic version no longer matches durable state.
    #[error("platform precondition no longer matches")]
    PreconditionFailed(&'static str),
    /// A bounded request value disagrees with locked durable state.
    #[error("platform mutation validation failed")]
    Validation(&'static str),
    /// Current durable state does not admit the requested transition.
    #[error("platform mutation conflicts with durable state")]
    Conflict(&'static str),
    /// A database capability returned evidence for a different request.
    #[error("platform persistence returned invalid capability evidence")]
    StoredContract,
    /// Idempotent command admission or completion failed.
    #[error(transparent)]
    Command(#[from] CommandError),
    /// Durable persistence failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

impl PlatformMutationStore {
    /// Builds the named mutation capability from unscoped and tenant stores.
    #[must_use]
    pub fn new(store: Store, tenant_store: TenantStore) -> Self {
        Self {
            store,
            tenant_store,
        }
    }

    /// Checks the deletion confirmation without exposing the stored slug.
    pub async fn deletion_confirmation_matches(
        &self,
        workshop_id: Uuid,
        confirmation: &str,
    ) -> Result<Option<bool>, PersistenceError> {
        sqlx::query_scalar::<_, bool>("select slug=$2 from control.workshops where id=$1")
            .bind(workshop_id)
            .bind(confirmation)
            .fetch_optional(self.store.pool())
            .await
            .map_err(PersistenceError::from)
    }

    /// Reads the Odoo modules required by one capability-registry version.
    pub async fn release_registry_modules(
        &self,
        registry_version: i32,
    ) -> Result<Vec<Vec<String>>, PersistenceError> {
        sqlx::query_scalar(
            "select odoo_modules from control.capability_registry_entries where registry_version=$1 order by capability_key",
        )
        .bind(registry_version)
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)
    }

    /// Atomically publishes or exactly replays an application release.
    pub async fn publish_release(
        &self,
        release: NewApplicationRelease,
    ) -> Result<VersionedPlatformMutationOutcome, PlatformMutationError> {
        let mut tx = self.store.begin().await?;
        let inserted = sqlx::query(
            "insert into control.application_releases(
              id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,
              odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,
              compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,
              manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,
              publication_idempotency_key,publication_request_digest
            ) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
            on conflict do nothing",
        )
        .bind(&release.id)
        .bind(&release.source_commit)
        .bind(&release.odoo_version)
        .bind(&release.odoo_subject_digest)
        .bind(&release.extension_subject_digest)
        .bind(&release.odoo_runtime)
        .bind(&release.extension_bundle)
        .bind(&release.pair_qualifications)
        .bind(&release.manifest_digest)
        .bind(&release.addon_versions)
        .bind(&release.compatibility)
        .bind(&release.bridge_contract)
        .bind(release.schema_epoch)
        .bind(&release.change_class)
        .bind(&release.required_postconditions)
        .bind(&release.manifest)
        .bind(&release.signature_bundle_ref)
        .bind(&release.extension_signature_ref)
        .bind(&release.sbom_ref)
        .bind(release.published_at)
        .bind(&release.idempotency_key)
        .bind(release.request_digest.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected()
            == 1;
        let stored = sqlx::query_as::<_, (String, Vec<u8>, i64, String)>(
            "select id,publication_request_digest,version,status from control.application_releases where id=$1 or publication_idempotency_key=$2 for update",
        )
        .bind(&release.id)
        .bind(&release.idempotency_key)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if stored.len() != 1
            || stored[0].0 != release.id
            || stored[0].1.as_slice() != release.request_digest
        {
            return Err(PlatformMutationError::Conflict(
                "release identity or idempotency key was already used for another manifest",
            ));
        }
        if inserted {
            sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome) values($1,null,null,'release.publish','application_release',$2,$3,'accepted')")
                .bind(Uuid::new_v4()).bind(&release.id).bind(release.correlation_id)
                .execute(&mut *tx).await.map_err(PersistenceError::from)?;
        }
        let scheduled_version = crate::worker_release::enqueue_candidate_preflight(
            &mut tx,
            &release.id,
            release.correlation_id,
            W3cTraceContext::default(),
        )
        .await?;
        let version = scheduled_version.unwrap_or(stored[0].2);
        let status = if scheduled_version.is_some() {
            "preflighting"
        } else {
            &stored[0].3
        };
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        let body = json!({"id":release.id,"manifest_digest":release.manifest_digest,"status":status,"version":version,"replayed":!inserted});
        Ok(VersionedPlatformMutationOutcome {
            status: if inserted { 201 } else { 200 },
            version,
            body,
        })
    }

    /// Atomically admits, creates, audits, and completes a platform-role grant.
    pub async fn grant_platform_role(
        &self,
        command: PlatformRoleGrantCommand<'_>,
    ) -> Result<PlatformMutationOutcome, PlatformMutationError> {
        let semantic = json!({
            "user_id": command.user_id,
            "role": command.role,
            "reason_code": command.reason_code,
        });
        let mut tx = self.store.begin().await?;
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role for share",
        )
        .bind(command.actor)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if !roles.iter().any(|role| role == "technical_admin") {
            return Err(PlatformMutationError::Forbidden);
        }
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: command.actor,
                scope: "platform:roles",
                command_kind: "platform.role.grant",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(PlatformMutationOutcome {
                    status: response_status,
                    body: response_body.unwrap_or_else(|| json!({"replayed":true})),
                });
            }
            CommandAdmission::InProgress { command_id, .. } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(PlatformMutationOutcome {
                    status: 202,
                    body: json!({"command_id":command_id,"in_progress":true}),
                });
            }
        };
        let exists = sqlx::query_scalar::<_, bool>(
            "select exists(select 1 from control.platform_role_assignments where user_id=$1 and role=$2 and revoked_at is null)",
        )
        .bind(command.user_id)
        .bind(command.role)
        .fetch_one(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if exists {
            return Err(PlatformMutationError::Conflict(
                "this active role is already assigned",
            ));
        }
        sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,$3,$4,$5)")
            .bind(command.assignment_id).bind(command.user_id).bind(command.role)
            .bind(command.actor).bind(command.reason_code).execute(&mut *tx).await
            .map_err(PersistenceError::from)?;
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),null,'platform.role.grant','platform_role_assignment',$3,$4,'accepted',jsonb_build_object('command_id',$5,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$5")
            .bind(Uuid::new_v4()).bind(command.actor).bind(command.assignment_id.to_string())
            .bind(command.correlation_id).bind(command_id).execute(&mut *tx).await
            .map_err(PersistenceError::from)?;
        let body = json!({"id":command.assignment_id,"user_id":command.user_id,"role":command.role,"version":1});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: None,
                response_status: 201,
                response_body: Some(&body),
                result_ref: None,
            },
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(PlatformMutationOutcome { status: 201, body })
    }

    /// Atomically admits, revokes, audits, and completes a platform-role command.
    pub async fn revoke_platform_role(
        &self,
        command: PlatformRoleRevokeCommand<'_>,
    ) -> Result<VersionedPlatformMutationOutcome, PlatformMutationError> {
        let semantic = json!({"reason_code": command.reason_code});
        let command_scope = format!("platform:role:{}", command.assignment_id);
        let mut tx = self.store.begin().await?;
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role for share",
        )
        .bind(command.actor)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if !roles.iter().any(|role| role == "technical_admin") {
            return Err(PlatformMutationError::Forbidden);
        }
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: command.actor,
                scope: &command_scope,
                command_kind: "platform.role.revoke",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: Some(command.expected_version),
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                let body = response_body.unwrap_or_else(|| json!({"replayed":true}));
                let version = body["version"].as_i64().unwrap_or(command.expected_version);
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: response_status,
                    version,
                    body,
                });
            }
            CommandAdmission::InProgress { command_id, .. } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: 200,
                    version: command.expected_version,
                    body: json!({"command_id":command_id,"in_progress":true}),
                });
            }
        };
        let changed = sqlx::query(
            "update control.platform_role_assignments set revoked_at=now(),revoked_by=$2,revoke_reason_code=$3,version=version+1 where id=$1 and revoked_at is null and version=$4",
        )
        .bind(command.assignment_id)
        .bind(command.actor)
        .bind(command.reason_code)
        .bind(command.expected_version)
        .execute(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected();
        if changed != 1 {
            return Err(PlatformMutationError::PreconditionFailed(
                "If-Match is stale or role is already revoked",
            ));
        }
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),null,'platform.role.revoke','platform_role_assignment',$3,$4,'accepted',jsonb_build_object('command_id',$5,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$5")
            .bind(Uuid::new_v4()).bind(command.actor).bind(command.assignment_id.to_string())
            .bind(command.correlation_id).bind(command_id).execute(&mut *tx).await
            .map_err(PersistenceError::from)?;
        let version = command.expected_version + 1;
        let body = json!({"id":command.assignment_id,"revoked":true,"version":version});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: None,
                response_status: 200,
                response_body: Some(&body),
                result_ref: None,
            },
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(VersionedPlatformMutationOutcome {
            status: 200,
            version,
            body,
        })
    }

    /// Atomically admits, transitions, fans out, audits, and completes a
    /// privacy-request decision.
    pub async fn decide_privacy_request(
        &self,
        command: PrivacyRequestDecisionCommand<'_>,
    ) -> Result<VersionedPlatformMutationOutcome, PlatformMutationError> {
        let semantic = json!({
            "decision": command.decision,
            "decision_code": command.decision_code,
        });
        let command_scope = format!("platform:privacy-request:{}", command.request_id);
        let mut tx = self.store.begin().await?;
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role for share",
        )
        .bind(command.actor)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if !roles.iter().any(|role| role == "privacy_reviewer") {
            return Err(PlatformMutationError::Forbidden);
        }
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: command.actor,
                scope: &command_scope,
                command_kind: "privacy.request.decision",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: Some(command.expected_version),
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                let body = response_body.unwrap_or_else(|| json!({"replayed":true}));
                let version = body["version"].as_i64().unwrap_or(command.expected_version);
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: response_status,
                    version,
                    body,
                });
            }
            CommandAdmission::InProgress {
                command_id,
                operation_id,
            } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: 202,
                    version: command.expected_version,
                    body: json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true}),
                });
            }
        };
        let current = sqlx::query_as::<_, (String, String, Uuid, i64)>(
            "select status,request_type,subject_user_id,version from control.data_subject_requests where id=$1 for update",
        )
        .bind(command.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(PlatformMutationError::NotFound)?;
        if current.3 != command.expected_version {
            return Err(PlatformMutationError::PreconditionFailed(
                "If-Match is stale",
            ));
        }
        let (from, to) = match command.decision {
            "review" if matches!(current.0.as_str(), "received" | "identity_verification") => {
                (current.0.as_str(), "controller_review")
            }
            "approve" if current.0 == "controller_review" => ("controller_review", "approved"),
            "refuse"
                if matches!(
                    current.0.as_str(),
                    "identity_verification" | "controller_review"
                ) =>
            {
                (current.0.as_str(), "refused")
            }
            _ => {
                return Err(PlatformMutationError::Conflict(
                    "decision is not legal in the current request state",
                ));
            }
        };
        let changed = sqlx::query(
            "update control.data_subject_requests set status=$3,decision_code=case when $3 in ('approved','refused') then $4 else decision_code end,approver_user_id=case when $3 in ('approved','refused') then $5 else approver_user_id end,decided_at=case when $3 in ('approved','refused') then now() else decided_at end,version=version+1 where id=$1 and status=$2 and version=$6",
        )
        .bind(command.request_id)
        .bind(from)
        .bind(to)
        .bind(command.decision_code)
        .bind(command.actor)
        .bind(command.expected_version)
        .execute(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected();
        if changed != 1 {
            return Err(PlatformMutationError::PreconditionFailed(
                "If-Match is stale",
            ));
        }
        let mut operation_id = None;
        if to == "approved" {
            let action = match current.1.as_str() {
                "access" | "portability" => "export",
                "rectification" => "rectify",
                "erasure" => "erase",
                "restriction" => "restrict",
                "objection" => "object",
                _ => return Err(PlatformMutationError::Validation("unknown request type")),
            };
            sqlx::query("insert into control.data_subject_processor_tasks(id,data_subject_request_id,processor_key,action) values($1,$2,'control',$3) on conflict do nothing")
                .bind(Uuid::new_v4()).bind(command.request_id).bind(action)
                .execute(&mut *tx).await.map_err(PersistenceError::from)?;
            let processors = sqlx::query_scalar::<_, String>("select distinct p.provider_key from control.processor_approvals p join control.privacy_platform_state s on s.approved_processing_register_version=p.processing_register_version where s.singleton and p.status='approved' and p.valid_from<=now() and (p.valid_until is null or p.valid_until>now()) order by p.provider_key")
                .fetch_all(&mut *tx).await.map_err(PersistenceError::from)?;
            for processor in processors {
                sqlx::query("insert into control.data_subject_processor_tasks(id,data_subject_request_id,processor_key,action) values($1,$2,$3,$4) on conflict do nothing")
                    .bind(Uuid::new_v4()).bind(command.request_id).bind(processor).bind(action)
                    .execute(&mut *tx).await.map_err(PersistenceError::from)?;
            }
            let payload = json!({"request_id":command.request_id});
            let idempotency_key = format!("command:{command_id}");
            let op = Store::enqueue(
                &mut tx,
                NewOperation {
                    kind: OperationKind::PrivacyDataSubjectRequest,
                    workshop_id: None,
                    target_user_id: Some(current.2),
                    desired_epoch: None,
                    payload: &payload,
                    requested_by: Some(command.actor),
                    correlation_id: command.correlation_id,
                    idempotency_key: &idempotency_key,
                },
                command.trace_context,
            )
            .await?;
            sqlx::query("update control.data_subject_requests set operation_id=$2,version=version+1 where id=$1 and status='approved'")
                .bind(command.request_id).bind(op).execute(&mut *tx).await
                .map_err(PersistenceError::from)?;
            operation_id = Some(op);
        }
        let version = command.expected_version + if to == "approved" { 2 } else { 1 };
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),null,'privacy.request.decision','data_subject_request',$3,$4,'accepted',jsonb_build_object('command_id',$5,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$5")
            .bind(Uuid::new_v4()).bind(command.actor).bind(command.request_id.to_string())
            .bind(command.correlation_id).bind(command_id).execute(&mut *tx).await
            .map_err(PersistenceError::from)?;
        let body = json!({"id":command.request_id,"status":to,"version":version,"operation_id":operation_id});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id,
                response_status: if operation_id.is_some() { 202 } else { 200 },
                response_body: Some(&body),
                result_ref: None,
            },
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(VersionedPlatformMutationOutcome {
            status: if operation_id.is_some() { 202 } else { 200 },
            version,
            body,
        })
    }

    /// Atomically admits, finalizes, audits, and completes one processor task.
    pub async fn acknowledge_processor_task(
        &self,
        command: ProcessorTaskAcknowledgementCommand<'_>,
    ) -> Result<VersionedPlatformMutationOutcome, PlatformMutationError> {
        if !matches!(command.state, "acknowledged" | "not_applicable") {
            return Err(PlatformMutationError::Validation(
                "state must be acknowledged or not_applicable",
            ));
        }
        if command.evidence_ref.trim().is_empty() || command.evidence_ref.len() > 500 {
            return Err(PlatformMutationError::Validation(
                "a bounded evidence_ref is required",
            ));
        }
        let semantic = json!({
            "state": command.state,
            "evidence_ref": command.evidence_ref,
        });
        let command_scope = format!("platform:privacy:processor-task:{}", command.task_id);
        let mut tx = self.store.begin().await?;
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role for share",
        )
        .bind(command.actor)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if !roles.iter().any(|role| role == "privacy_reviewer") {
            return Err(PlatformMutationError::Forbidden);
        }
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: command.actor,
                scope: &command_scope,
                command_kind: "privacy.processor_task.acknowledge",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: Some(command.expected_version),
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                let body = response_body.unwrap_or_else(|| json!({"replayed":true}));
                let version = body["version"].as_i64().unwrap_or(command.expected_version);
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: response_status,
                    version,
                    body,
                });
            }
            CommandAdmission::InProgress { command_id, .. } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: 200,
                    version: command.expected_version,
                    body: json!({"command_id":command_id,"in_progress":true}),
                });
            }
        };
        let changed = sqlx::query(
            "update control.data_subject_processor_tasks set state=$2,acknowledgement_ref=case when $2='acknowledged' then $3 else null end,safe_error_class=case when $2='not_applicable' then $3 else null end,version=version+1 where id=$1 and state in ('pending','sent','failed') and version=$4",
        )
        .bind(command.task_id)
        .bind(command.state)
        .bind(command.evidence_ref)
        .bind(command.expected_version)
        .execute(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected();
        if changed != 1 {
            return Err(PlatformMutationError::PreconditionFailed(
                "If-Match is stale or task is already final",
            ));
        }
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),null,'privacy.processor_task.acknowledge','data_subject_processor_task',$3,$4,'accepted',jsonb_build_object('command_id',$5,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$5")
            .bind(Uuid::new_v4()).bind(command.actor).bind(command.task_id.to_string())
            .bind(command.correlation_id).bind(command_id).execute(&mut *tx).await
            .map_err(PersistenceError::from)?;
        let version = command.expected_version + 1;
        let body = json!({"id":command.task_id,"state":command.state,"version":version});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: None,
                response_status: 200,
                response_body: Some(&body),
                result_ref: None,
            },
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(VersionedPlatformMutationOutcome {
            status: 200,
            version,
            body,
        })
    }

    /// Atomically admits, releases, audits, and completes one legal hold.
    pub async fn release_legal_hold(
        &self,
        command: LegalHoldReleaseCommand<'_>,
    ) -> Result<VersionedPlatformMutationOutcome, PlatformMutationError> {
        let semantic = json!({"reason_code": command.reason_code});
        let command_scope = format!("platform:privacy:legal-hold:{}", command.hold_id);
        let mut tx = self.store.begin().await?;
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role for share",
        )
        .bind(command.actor)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if !roles.iter().any(|role| role == "privacy_reviewer") {
            return Err(PlatformMutationError::Forbidden);
        }
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: command.actor,
                scope: &command_scope,
                command_kind: "privacy.legal_hold.release",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: Some(command.expected_version),
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                let body = response_body.unwrap_or_else(|| json!({"replayed":true}));
                let version = body["version"].as_i64().unwrap_or(command.expected_version);
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: response_status,
                    version,
                    body,
                });
            }
            CommandAdmission::InProgress { command_id, .. } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: 200,
                    version: command.expected_version,
                    body: json!({"command_id":command_id,"in_progress":true}),
                });
            }
        };
        let changed = sqlx::query(
            "update control.legal_holds set released_at=now(),released_by=$2,release_reason_code=$3,version=version+1 where id=$1 and released_at is null and version=$4",
        )
        .bind(command.hold_id)
        .bind(command.actor)
        .bind(command.reason_code)
        .bind(command.expected_version)
        .execute(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected();
        if changed != 1 {
            return Err(PlatformMutationError::PreconditionFailed(
                "If-Match is stale or hold is already released",
            ));
        }
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),null,'privacy.legal_hold.release','legal_hold',$3,$4,'accepted',jsonb_build_object('command_id',$5,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$5")
            .bind(Uuid::new_v4()).bind(command.actor).bind(command.hold_id.to_string())
            .bind(command.correlation_id).bind(command_id).execute(&mut *tx).await
            .map_err(PersistenceError::from)?;
        let version = command.expected_version + 1;
        let body = json!({"id":command.hold_id,"released":true,"version":version});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: None,
                response_status: 200,
                response_body: Some(&body),
                result_ref: None,
            },
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(VersionedPlatformMutationOutcome {
            status: 200,
            version,
            body,
        })
    }

    /// Atomically admits, creates, audits, and completes one legal hold.
    pub async fn create_legal_hold(
        &self,
        command: LegalHoldCreationCommand<'_>,
    ) -> Result<VersionedPlatformMutationOutcome, PlatformMutationError> {
        let hold_scope = json!({
            "datasets": command.datasets,
            "workshop_ids": command.workshop_ids,
            "subject_user_ids": command.subject_user_ids,
        });
        let semantic = json!({
            "scope": hold_scope,
            "reason_code": command.reason_code,
            "approval_ref": command.approval_ref,
            "expires_at": command.expires_at,
        });
        let mut tx = self.store.begin().await?;
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role for share",
        )
        .bind(command.actor)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if !roles.iter().any(|role| role == "privacy_reviewer") {
            return Err(PlatformMutationError::Forbidden);
        }
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: command.actor,
                scope: "platform:privacy:legal-holds",
                command_kind: "privacy.legal_hold.create",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                let body = response_body.unwrap_or_else(|| json!({"replayed":true}));
                let version = body["version"]
                    .as_i64()
                    .ok_or(PlatformMutationError::StoredContract)?;
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: response_status,
                    version,
                    body,
                });
            }
            CommandAdmission::InProgress { command_id, .. } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: 202,
                    version: 1,
                    body: json!({"command_id":command_id,"in_progress":true}),
                });
            }
        };
        if !command.workshop_ids.is_empty() {
            let count = sqlx::query_scalar::<_, i64>(
                "select count(*) from control.workshops where id=any($1)",
            )
            .bind(command.workshop_ids)
            .fetch_one(&mut *tx)
            .await
            .map_err(PersistenceError::from)?;
            if usize::try_from(count).ok() != Some(command.workshop_ids.len()) {
                return Err(PlatformMutationError::Validation(
                    "a scoped workshop does not exist",
                ));
            }
        }
        if !command.subject_user_ids.is_empty() {
            let count =
                sqlx::query_scalar::<_, i64>("select count(*) from control.users where id=any($1)")
                    .bind(command.subject_user_ids)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(PersistenceError::from)?;
            if usize::try_from(count).ok() != Some(command.subject_user_ids.len()) {
                return Err(PlatformMutationError::Validation(
                    "a scoped subject does not exist",
                ));
            }
        }
        sqlx::query("insert into control.legal_holds(id,scope,reason_code,approval_ref,imposed_by,expires_at) values($1,$2,$3,$4,$5,$6)")
            .bind(command.hold_id).bind(&hold_scope).bind(command.reason_code)
            .bind(command.approval_ref).bind(command.actor).bind(command.expires_at)
            .execute(&mut *tx).await.map_err(PersistenceError::from)?;
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),null,'privacy.legal_hold.create','legal_hold',$3,$4,'accepted',jsonb_build_object('command_id',$5,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$5")
            .bind(Uuid::new_v4()).bind(command.actor).bind(command.hold_id.to_string())
            .bind(command.correlation_id).bind(command_id).execute(&mut *tx).await
            .map_err(PersistenceError::from)?;
        let body = json!({"id":command.hold_id,"version":1,"expires_at":command.expires_at});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: None,
                response_status: 201,
                response_body: Some(&body),
                result_ref: None,
            },
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(VersionedPlatformMutationOutcome {
            status: 201,
            version: 1,
            body,
        })
    }

    /// Atomically admits, assesses, audits, and completes one privacy incident.
    pub async fn assess_privacy_incident(
        &self,
        command: PrivacyIncidentAssessmentCommand<'_>,
    ) -> Result<VersionedPlatformMutationOutcome, PlatformMutationError> {
        let semantic = json!({
            "controller_awareness_at": command.controller_awareness_at,
            "containment_state": command.containment_state,
            "risk_level": command.risk_level,
            "notification_required": command.notification_required,
            "decision_ref": command.decision_ref,
            "authority_notification_ref": command.authority_notification_ref,
            "subject_notification_ref": command.subject_notification_ref,
        });
        let command_scope = format!("platform:privacy:incident:{}", command.incident_id);
        let mut tx = self.store.begin().await?;
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role for share",
        )
        .bind(command.actor)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if !roles
            .iter()
            .any(|role| matches!(role.as_str(), "security_responder" | "privacy_reviewer"))
        {
            return Err(PlatformMutationError::Forbidden);
        }
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: command.actor,
                scope: &command_scope,
                command_kind: "privacy.incident.assess",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: Some(command.expected_version),
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                let body = response_body.unwrap_or_else(|| json!({"replayed":true}));
                let version = body["version"].as_i64().unwrap_or(command.expected_version);
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: response_status,
                    version,
                    body,
                });
            }
            CommandAdmission::InProgress { command_id, .. } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: 200,
                    version: command.expected_version,
                    body: json!({"command_id":command_id,"in_progress":true}),
                });
            }
        };
        let changed = sqlx::query("update control.privacy_incidents set controller_awareness_at=coalesce($2,controller_awareness_at),containment_state=$3,risk_level=$4,notification_required=$5,decision_ref=$6,authority_notification_ref=$7,subject_notification_ref=$8,version=version+1 where id=$1 and version=$9")
            .bind(command.incident_id).bind(command.controller_awareness_at)
            .bind(command.containment_state).bind(command.risk_level)
            .bind(command.notification_required).bind(command.decision_ref)
            .bind(command.authority_notification_ref).bind(command.subject_notification_ref)
            .bind(command.expected_version).execute(&mut *tx).await
            .map_err(PersistenceError::from)?.rows_affected();
        if changed != 1 {
            return Err(PlatformMutationError::PreconditionFailed(
                "If-Match is stale",
            ));
        }
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),null,'privacy.incident.assess','privacy_incident',$3,$4,'accepted',jsonb_build_object('command_id',$5,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$5")
            .bind(Uuid::new_v4()).bind(command.actor).bind(command.incident_id.to_string())
            .bind(command.correlation_id).bind(command_id).execute(&mut *tx).await
            .map_err(PersistenceError::from)?;
        let version = command.expected_version + 1;
        let body = json!({"id":command.incident_id,"containment_state":command.containment_state,"notification_required":command.notification_required,"version":version});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: None,
                response_status: 200,
                response_body: Some(&body),
                result_ref: None,
            },
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(VersionedPlatformMutationOutcome {
            status: 200,
            version,
            body,
        })
    }

    /// Claims one subject-owned export and commits its single-use transition.
    pub async fn claim_privacy_export(
        &self,
        request_id: Uuid,
        subject_user_id: Uuid,
    ) -> Result<ClaimedPrivacyExport, PlatformMutationError> {
        let mut tx = self.store.begin().await?;
        let export_id = sqlx::query_scalar::<_, Uuid>(
            "select e.id from control.data_subject_export_status e join control.data_subject_requests r on r.id=e.data_subject_request_id where r.id=$1 and r.subject_user_id=$2",
        )
        .bind(request_id)
        .bind(subject_user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(PlatformMutationError::NotFound)?;
        let row = sqlx::query_as::<_, (Uuid, String, String, Vec<u8>, Option<Vec<u8>>, String, String, String, i64)>(
            "select export_id,encryption_key_ref,storage_ref,nonce,ciphertext,manifest_digest,content_type,filename,plaintext_size from control.consume_data_subject_export($1,$2)",
        )
        .bind(export_id)
        .bind(subject_user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        let row = row.ok_or(PlatformMutationError::Gone(
            "the export is expired, consumed, or unavailable",
        ))?;
        Ok(ClaimedPrivacyExport {
            export_id: row.0,
            encryption_key_ref: row.1,
            storage_ref: row.2,
            nonce: row.3,
            ciphertext: row.4,
            manifest_digest: row.5,
            content_type: row.6,
            filename: row.7,
            plaintext_size: row.8,
        })
    }

    /// Confirms current active membership in every requested tenant scope.
    pub async fn preflight_subject_workshops(
        &self,
        actor: Uuid,
        workshop_ids: &[Uuid],
    ) -> Result<(), PlatformMutationError> {
        for &workshop_id in workshop_ids {
            let mut tx = self.tenant_store.begin(workshop_id).await?;
            let authorized = sqlx::query_scalar::<_, bool>(
                "select exists(select 1 from control.memberships where workshop_id=$1 and user_id=$2 and status='active')",
            )
            .bind(workshop_id)
            .bind(actor)
            .fetch_one(&mut *tx)
            .await
            .map_err(PersistenceError::from)?;
            tx.commit()
                .await
                .map_err(|_| PersistenceError::AmbiguousCommit)?;
            if !authorized {
                return Err(PlatformMutationError::Forbidden);
            }
        }
        Ok(())
    }

    /// Atomically admits, creates restriction holds, audits, and completes a request.
    pub async fn create_privacy_request(
        &self,
        command: PrivacyRequestCreationCommand<'_>,
    ) -> Result<PlatformMutationOutcome, PlatformMutationError> {
        let semantic = json!({
            "request_type": command.request_type,
            "workshop_ids": command.workshop_ids,
        });
        let command_scope = format!("privacy:subject:{}", command.actor);
        let mut tx = self.store.begin().await?;
        let locked = sqlx::query_scalar::<_, Uuid>(
            "select workshop_id from control.memberships where workshop_id=any($1) and user_id=$2 and status='active' order by workshop_id for share",
        )
        .bind(command.workshop_ids)
        .bind(command.actor)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if locked.len() != command.workshop_ids.len()
            || locked.iter().any(|id| !command.workshop_ids.contains(id))
        {
            return Err(PlatformMutationError::Forbidden);
        }
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: command.actor,
                scope: &command_scope,
                command_kind: "privacy.request.create",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                let body = response_body.ok_or(PlatformMutationError::StoredContract)?;
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(PlatformMutationOutcome {
                    status: response_status,
                    body,
                });
            }
            CommandAdmission::InProgress { command_id, .. } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(PlatformMutationOutcome {
                    status: 202,
                    body: json!({"command_id":command_id,"in_progress":true}),
                });
            }
        };
        sqlx::query("insert into control.data_subject_requests(id,subject_user_id,request_type,scope) values($1,$2,$3,$4)")
            .bind(command.request_id).bind(command.actor).bind(command.request_type).bind(&semantic)
            .execute(&mut *tx).await.map_err(PersistenceError::from)?;
        if command.request_type == "restriction" {
            if command.workshop_ids.is_empty() {
                sqlx::query("insert into control.processing_holds(id,data_subject_request_id,subject_user_id) values($1,$2,$3)")
                    .bind(Uuid::new_v4()).bind(command.request_id).bind(command.actor)
                    .execute(&mut *tx).await.map_err(PersistenceError::from)?;
            } else {
                for &workshop_id in command.workshop_ids {
                    sqlx::query("insert into control.processing_holds(id,data_subject_request_id,subject_user_id,workshop_id) values($1,$2,$3,$4)")
                        .bind(Uuid::new_v4()).bind(command.request_id).bind(command.actor).bind(workshop_id)
                        .execute(&mut *tx).await.map_err(PersistenceError::from)?;
                }
            }
        }
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),null,'privacy.request.create','data_subject_request',$3,$4,'accepted',jsonb_build_object('command_id',$5,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$5")
            .bind(Uuid::new_v4()).bind(command.actor).bind(command.request_id.to_string())
            .bind(command.correlation_id).bind(command_id).execute(&mut *tx).await.map_err(PersistenceError::from)?;
        let body = json!({"id":command.request_id,"request_type":command.request_type,"status":"received","version":1});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: None,
                response_status: 201,
                response_body: Some(&body),
                result_ref: None,
            },
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(PlatformMutationOutcome { status: 201, body })
    }

    /// Atomically admits, enqueues, creates, audits, and completes a retention run.
    pub async fn create_retention_run(
        &self,
        command: RetentionRunCreationCommand<'_>,
    ) -> Result<PlatformMutationOutcome, PlatformMutationError> {
        let semantic = json!({
            "policy_version": command.policy_version,
            "dry_run": command.dry_run,
        });
        let mut tx = self.store.begin().await?;
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role for share",
        )
        .bind(command.actor)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if !roles
            .iter()
            .any(|role| matches!(role.as_str(), "technical_admin" | "privacy_reviewer"))
        {
            return Err(PlatformMutationError::Forbidden);
        }
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: command.actor,
                scope: "platform:privacy:retention",
                command_kind: "privacy.retention.start",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                let body = response_body.ok_or(PlatformMutationError::StoredContract)?;
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(PlatformMutationOutcome {
                    status: response_status,
                    body,
                });
            }
            CommandAdmission::InProgress {
                command_id,
                operation_id,
            } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(PlatformMutationOutcome {
                    status: 202,
                    body: json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true}),
                });
            }
        };
        let policy_status = sqlx::query_scalar::<_, String>(
            "select status from control.retention_policy_versions where version=$1 for share",
        )
        .bind(command.policy_version)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(PlatformMutationError::NotFound)?;
        if !command.dry_run && policy_status != "approved" {
            return Err(PlatformMutationError::Conflict(
                "live retention requires an approved policy version",
            ));
        }
        let payload = json!({"retention_run_id":command.run_id});
        let operation_id = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: OperationKind::PrivacyRetention,
                workshop_id: None,
                target_user_id: None,
                desired_epoch: None,
                payload: &payload,
                requested_by: Some(command.actor),
                correlation_id: command.correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            command.trace_context,
        )
        .await?;
        sqlx::query("insert into control.retention_runs(id,policy_version,operation_id,dry_run) values($1,$2,$3,$4)")
            .bind(command.run_id)
            .bind(command.policy_version)
            .bind(operation_id)
            .bind(command.dry_run)
            .execute(&mut *tx)
            .await
            .map_err(PersistenceError::from)?;
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),null,'privacy.retention.start','retention_run',$3,$4,'accepted',jsonb_build_object('command_id',$5,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$5")
            .bind(Uuid::new_v4()).bind(command.actor).bind(command.run_id.to_string())
            .bind(command.correlation_id).bind(command_id).execute(&mut *tx).await.map_err(PersistenceError::from)?;
        let body = json!({
            "id": command.run_id,
            "operation_id": operation_id,
            "policy_version": command.policy_version,
            "dry_run": command.dry_run,
            "state": "queued",
        });
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: Some(operation_id),
                response_status: 202,
                response_body: Some(&body),
                result_ref: None,
            },
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(PlatformMutationOutcome { status: 202, body })
    }

    /// Atomically admits, validates workshop scope, creates, audits, and completes an incident.
    pub async fn create_privacy_incident(
        &self,
        command: PrivacyIncidentCreationCommand<'_>,
    ) -> Result<VersionedPlatformMutationOutcome, PlatformMutationError> {
        let semantic = json!({"discovered_at":command.discovered_at,"affected_categories":command.affected_categories,"affected_workshop_ids":command.affected_workshop_ids,"estimated_subject_count":command.estimated_subject_count,"containment_state":command.containment_state,"risk_level":command.risk_level});
        let mut tx = self.store.begin().await?;
        let roles = sqlx::query_scalar::<_, String>("select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role for share")
            .bind(command.actor).fetch_all(&mut *tx).await.map_err(PersistenceError::from)?;
        if !roles.iter().any(|role| role == "security_responder") {
            return Err(PlatformMutationError::Forbidden);
        }
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: command.actor,
                scope: "platform:privacy:incidents",
                command_kind: "privacy.incident.create",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                let body = response_body.unwrap_or_else(|| json!({"replayed":true}));
                let version = body["version"].as_i64().unwrap_or(1);
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: response_status,
                    version,
                    body,
                });
            }
            CommandAdmission::InProgress { command_id, .. } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: 202,
                    version: 1,
                    body: json!({"command_id":command_id,"in_progress":true}),
                });
            }
        };
        if !command.affected_workshop_ids.is_empty() {
            let locked = sqlx::query_scalar::<_, Uuid>(
                "select id from control.workshops where id=any($1) order by id for share",
            )
            .bind(command.affected_workshop_ids)
            .fetch_all(&mut *tx)
            .await
            .map_err(PersistenceError::from)?;
            if locked.len() != command.affected_workshop_ids.len()
                || locked
                    .iter()
                    .any(|id| !command.affected_workshop_ids.contains(id))
            {
                return Err(PlatformMutationError::Validation(
                    "an affected workshop does not exist",
                ));
            }
        }
        sqlx::query("insert into control.privacy_incidents(id,discovered_at,affected_categories,affected_workshop_ids,estimated_subject_count,containment_state,risk_level,created_by) values($1,$2,$3,$4,$5,$6,$7,$8)")
            .bind(command.incident_id).bind(command.discovered_at).bind(command.affected_categories)
            .bind(command.affected_workshop_ids).bind(command.estimated_subject_count)
            .bind(command.containment_state).bind(command.risk_level).bind(command.actor)
            .execute(&mut *tx).await.map_err(PersistenceError::from)?;
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),null,'privacy.incident.create','privacy_incident',$3,$4,'accepted',jsonb_build_object('command_id',$5,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$5")
            .bind(Uuid::new_v4()).bind(command.actor).bind(command.incident_id.to_string())
            .bind(command.correlation_id).bind(command_id).execute(&mut *tx).await.map_err(PersistenceError::from)?;
        let body = json!({"id":command.incident_id,"version":1,"containment_state":command.containment_state});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: None,
                response_status: 201,
                response_body: Some(&body),
                result_ref: None,
            },
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(VersionedPlatformMutationOutcome {
            status: 201,
            version: 1,
            body,
        })
    }

    /// Atomically admits and prepares an application release for fleet adoption.
    pub async fn adopt_release(
        &self,
        command: ReleaseAdoptionCommand<'_>,
    ) -> Result<VersionedPlatformMutationOutcome, PlatformMutationError> {
        let semantic = json!({
            "release_id": command.release_id,
            "phase": "adopt",
            "confirmation": command.confirmation,
        });
        let command_scope = format!("platform:release:{}", command.release_id);
        let mut tx = self.store.begin().await?;
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role for share",
        )
        .bind(command.actor)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if !roles
            .iter()
            .any(|role| role == "technical_admin" || role == "release_operator")
        {
            return Err(PlatformMutationError::Forbidden);
        }
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: command.actor,
                scope: &command_scope,
                command_kind: "release.adopt",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: Some(command.expected_version),
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                let body = response_body.unwrap_or_else(|| json!({"replayed":true}));
                let version = body["version"].as_i64().unwrap_or(command.expected_version);
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: response_status,
                    version,
                    body,
                });
            }
            CommandAdmission::InProgress {
                command_id,
                operation_id,
            } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: 202,
                    version: command.expected_version,
                    body: json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true}),
                });
            }
        };
        let release = sqlx::query_as::<_, (String, i64, i64, i32)>(
            "select status,version,schema_epoch,(manifest->>'capability_registry_version')::integer from control.application_releases where id=$1 for update",
        )
        .bind(command.release_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(PlatformMutationError::NotFound)?;
        if release.1 != command.expected_version {
            return Err(PlatformMutationError::PreconditionFailed(
                "If-Match is stale",
            ));
        }
        if release.0 != "prepared" {
            return Err(PlatformMutationError::Conflict(
                "release preflight must be prepared before adoption",
            ));
        }
        if command.confirmation != command.release_id {
            return Err(PlatformMutationError::Validation(
                "confirmation must exactly match the release id",
            ));
        }
        let existing_run = sqlx::query_scalar::<_, bool>(
            "select exists(select 1 from control.release_fleet_runs where release_id=$1)",
        )
        .bind(command.release_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if existing_run {
            return Err(PlatformMutationError::Conflict(
                "deployment has already started; inspect its progress or recovery requirements",
            ));
        }
        let fleet_limit = i64::try_from(command.max_fleet_tenants.saturating_add(1))
            .map_err(|_| PlatformMutationError::StoredContract)?;
        let tenants = sqlx::query_as::<_, (Uuid, Uuid, String, bool)>(
            "select w.id,d.id,d.database_ref,exists(select 1 from control.workshop_modules m where m.workshop_id=w.id and m.module_key='documents' and m.state='enabled') from control.workshops w join control.odoo_databases d on d.workshop_id=w.id where w.status<>'deleted' and d.kind='primary' and d.deleted_at is null and not control.initial_release_bootstrap_eligible() order by w.created_at,w.id limit $1 for share of w,d",
        )
        .bind(fleet_limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if tenants.len() > command.max_fleet_tenants {
            return Err(PlatformMutationError::Conflict(
                "fleet release exceeds the bounded tenant snapshot; chunked adoption is required",
            ));
        }
        for tenant in &tenants {
            sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
                .bind(tenant.0.to_string())
                .execute(&mut *tx)
                .await
                .map_err(PersistenceError::from)?;
            let active = sqlx::query_scalar::<_, bool>("select exists(select 1 from control.operations where workshop_id=$1 and kind='tenant.lifecycle' and state in ('pending','in_flight','awaiting_reconciliation')) or exists(select 1 from control.tenant_release_adoptions where workshop_id=$1 and state in ('pending','isolating','backing_up','upgrading','verifying','prepared','failed','restoring'))")
                .bind(tenant.0).fetch_one(&mut *tx).await.map_err(PersistenceError::from)?;
            if active {
                return Err(PlatformMutationError::Conflict(
                    "another database operation is already running",
                ));
            }
            let module_change = sqlx::query_scalar::<_, bool>(
                "select exists(select 1 from control.workshop_modules where workshop_id=$1 and state='requested')",
            )
            .bind(tenant.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(PersistenceError::from)?;
            if module_change {
                return Err(PlatformMutationError::Conflict(
                    "a capability activation is already running for a fleet tenant",
                ));
            }
        }
        let readiness_inputs: Value =
            sqlx::query_scalar("select control.release_readiness_inputs()")
                .fetch_one(&mut *tx)
                .await
                .map_err(PersistenceError::from)?;
        let latest_check = sqlx::query_as::<_, (String, Option<Value>)>(
            "select state,checkpoint->'readiness_inputs' from control.operations
             where kind='odoo.release.adopt' and payload->>'release_id'=$1
               and payload->>'phase'='preflight'
             order by created_at desc,id desc limit 1",
        )
        .bind(command.release_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if latest_check
            .as_ref()
            .is_some_and(|(state, _)| state != "succeeded")
        {
            return Err(PlatformMutationError::Conflict(
                "readiness checks have not completed; inspect progress before deploying",
            ));
        }
        let checked_inputs = latest_check.and_then(|(_, inputs)| inputs);
        let selected_tenants = tenants
            .iter()
            .map(|tenant| (tenant.0, tenant.1, tenant.2.as_str(), tenant.3))
            .collect::<Vec<_>>();
        let current_tenants: Vec<crate::worker_release::ReleaseTenant> =
            serde_json::from_value(readiness_inputs["tenants"].clone())
                .map_err(|_| PlatformMutationError::StoredContract)?;
        let current_tenants = current_tenants
            .iter()
            .enumerate()
            .map(|(index, tenant)| {
                (
                    tenant.workshop_id,
                    tenant.database_id,
                    tenant.database_ref.as_str(),
                    readiness_inputs["tenants"][index]["modules"]
                        .as_array()
                        .is_some_and(|modules| {
                            modules.iter().any(|module| {
                                module["key"] == "documents" && module["state"] == "enabled"
                            })
                        }),
                )
            })
            .collect::<Vec<_>>();
        if checked_inputs.as_ref() != Some(&readiness_inputs) || selected_tenants != current_tenants
        {
            let payload = json!({"release_id":command.release_id,"phase":"preflight"});
            let operation_id = Store::enqueue(
                &mut tx,
                NewOperation {
                    kind: OperationKind::OdooReleaseAdopt,
                    workshop_id: None,
                    target_user_id: None,
                    desired_epoch: None,
                    payload: &payload,
                    requested_by: Some(command.actor),
                    correlation_id: command.correlation_id,
                    idempotency_key: &format!("command:{command_id}"),
                },
                command.trace_context,
            )
            .await?;
            let version = sqlx::query_scalar::<_, i64>(
                "update control.application_releases set status='preflighting',version=version+1 where id=$1 returning version",
            ).bind(command.release_id).fetch_one(&mut *tx).await.map_err(PersistenceError::from)?;
            let body = json!({"operation_id":operation_id,"status":"preflighting","version":version,
                "tenant_count":readiness_inputs["tenants"].as_array().map_or(0, Vec::len),
                "message":"Fleet inputs changed. Readiness checks are running again; confirm deployment when ready."});
            sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,action,target_type,target_id,correlation_id,outcome,detail) values($1,(select audit_subject_id from control.users where id=$2),'release.readiness_refresh','application_release',$3,$4,'accepted',jsonb_build_object('command_id',$5::uuid,'operation_id',$6::uuid))")
                .bind(Uuid::new_v4()).bind(command.actor).bind(command.release_id)
                .bind(command.correlation_id).bind(command_id).bind(operation_id)
                .execute(&mut *tx).await.map_err(PersistenceError::from)?;
            tx.complete_command(
                command_id,
                CommandResult {
                    operation_id: Some(operation_id),
                    response_status: 202,
                    response_body: Some(&body),
                    result_ref: None,
                },
            )
            .await?;
            tx.commit()
                .await
                .map_err(|_| PersistenceError::AmbiguousCommit)?;
            return Ok(VersionedPlatformMutationOutcome {
                status: 202,
                version,
                body,
            });
        }
        if tenants.is_empty() {
            let activation = crate::activate_initial_release(&mut tx, command.release_id)
                .await
                .map_err(|error| match error {
                    crate::InitialReleaseActivationError::Conflict(message) => {
                        PlatformMutationError::Conflict(message)
                    }
                    crate::InitialReleaseActivationError::Database(error) => {
                        PlatformMutationError::Persistence(error)
                    }
                })?;
            sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),null,'release.activate_initial','application_release',$3,$4,'accepted',jsonb_build_object('command_id',$5,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$5")
                .bind(Uuid::new_v4()).bind(command.actor).bind(command.release_id)
                .bind(command.correlation_id).bind(command_id).execute(&mut *tx).await
                .map_err(PersistenceError::from)?;
            let body = json!({"release_id":command.release_id,"runtime_key":"shared-odoo","slot":activation.slot,"tenant_count":0,"status":"active","version":activation.version});
            tx.complete_command(
                command_id,
                CommandResult {
                    operation_id: None,
                    response_status: 200,
                    response_body: Some(&body),
                    result_ref: None,
                },
            )
            .await?;
            tx.commit()
                .await
                .map_err(|_| PersistenceError::AmbiguousCommit)?;
            return Ok(VersionedPlatformMutationOutcome {
                status: 200,
                version: activation.version,
                body,
            });
        }
        sqlx::query("insert into control.operations(id,kind,queue,payload,requested_by,correlation_id,idempotency_key,trace_parent,trace_state) values($1,'odoo.release.adopt','release-adoption',$2,$3,$4,$5,$6,$7)")
            .bind(command.operation_id).bind(&semantic).bind(command.actor)
            .bind(command.correlation_id).bind(format!("command:{command_id}"))
            .bind(command.trace_context.trace_parent).bind(command.trace_context.trace_state)
            .execute(&mut *tx).await.map_err(PersistenceError::from)?;
        let generation = sqlx::query_scalar::<_, i64>(
            "select coalesce(max(fleet_generation),0)+1 from control.release_fleet_runs",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        let mut snapshot_tenants = tenants.iter().collect::<Vec<_>>();
        snapshot_tenants.sort_by_key(|tenant| (tenant.0, tenant.1));
        let snapshot = Value::Array(
            snapshot_tenants
                .into_iter()
                .map(|tenant| json!({"workshop_id":tenant.0,"database_id":tenant.1,"database_ref":tenant.2,"paperless_enabled":tenant.3}))
                .collect(),
        );
        sqlx::query("insert into control.release_fleet_runs(id,release_id,operation_id,fleet_generation,state,tenant_snapshot,canary_workshop_id) values($1,$2,$3,$4,'preparing',$5,$6)")
            .bind(command.fleet_run_id).bind(command.release_id).bind(command.operation_id)
            .bind(generation).bind(&snapshot).bind(tenants[0].0).execute(&mut *tx).await
            .map_err(PersistenceError::from)?;
        for tenant in &tenants {
            let adoption_id = Uuid::new_v4();
            let recovery_id = Uuid::new_v4();
            let inserted_recovery = sqlx::query_as::<_, (Uuid, Option<String>)>(
                "select recovery_id,source_release_id from control.insert_platform_release_recovery_point($1,$2,$3,$4,$5,$6)",
            )
            .bind(recovery_id).bind(command.fleet_run_id).bind(tenant.0).bind(tenant.1)
            .bind(command.operation_id).bind(command.release_id).fetch_one(&mut *tx).await
            .map_err(PersistenceError::from)?;
            if inserted_recovery.0 != recovery_id {
                return Err(PlatformMutationError::StoredContract);
            }
            sqlx::query("insert into control.tenant_release_adoptions(id,workshop_id,database_id,release_id,source_release_id,registry_version,state,operation_id,backup_recovery_id,target_schema_epoch) values($1,$2,$3,$4,$5,$6,'pending',$7,$8,$9)")
                .bind(adoption_id).bind(tenant.0).bind(tenant.1).bind(command.release_id)
                .bind(inserted_recovery.1).bind(release.3).bind(command.operation_id)
                .bind(recovery_id).bind(release.2).execute(&mut *tx).await
                .map_err(PersistenceError::from)?;
        }
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),null,'release.adopt','application_release',$3,$4,'accepted',jsonb_build_object('command_id',$5,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$5")
            .bind(Uuid::new_v4()).bind(command.actor).bind(command.release_id)
            .bind(command.correlation_id).bind(command_id).execute(&mut *tx).await
            .map_err(PersistenceError::from)?;
        let body = json!({"operation_id":command.operation_id,"fleet_run_id":command.fleet_run_id,"tenant_count":tenants.len(),"status":"prepared","version":command.expected_version});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: Some(command.operation_id),
                response_status: 202,
                response_body: Some(&body),
                result_ref: None,
            },
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(VersionedPlatformMutationOutcome {
            status: 202,
            version: command.expected_version,
            body,
        })
    }

    /// Observes failed tenant adoptions under current fleet authority.
    ///
    /// Retry is deliberately closed until restore or forward-repair policy is
    /// implemented, so every successful observation produces a bounded
    /// conflict after the read transaction commits.
    pub async fn retry_failed_release(
        &self,
        actor: Uuid,
        release_id: &str,
    ) -> Result<(), PlatformMutationError> {
        let mut tx = self.store.begin().await?;
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role for share",
        )
        .bind(actor)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if !roles
            .iter()
            .any(|role| role == "technical_admin" || role == "release_operator")
        {
            return Err(PlatformMutationError::Forbidden);
        }
        let failed = sqlx::query_scalar::<_, i64>(
            "select count(*) from control.tenant_release_adoptions where release_id=$1 and state='failed'",
        )
        .bind(release_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        if failed == 0 {
            return Err(PlatformMutationError::Conflict(
                "release has no failed tenant adoptions",
            ));
        }
        Err(PlatformMutationError::Conflict(
            "failed tenants must be restored or explicitly forward-repaired before retry",
        ))
    }

    /// Atomically admits a release-preflight command, queues its operation,
    /// advances the release, records its audit event, and completes the command.
    pub async fn preflight_release(
        &self,
        actor: Uuid,
        release_id: &str,
        idempotency_key: &str,
        expected_version: i64,
        correlation_id: Uuid,
        trace_context: W3cTraceContext,
    ) -> Result<VersionedPlatformMutationOutcome, PlatformMutationError> {
        let semantic = json!({"release_id":release_id,"phase":"preflight"});
        let command_scope = format!("platform:release:{release_id}");
        let mut tx = self.store.begin().await?;
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role for share",
        )
        .bind(actor)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if !roles
            .iter()
            .any(|role| role == "technical_admin" || role == "release_operator")
        {
            return Err(PlatformMutationError::Forbidden);
        }
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: actor,
                scope: &command_scope,
                command_kind: "release.preflight",
                idempotency_key,
                semantic_request: &semantic,
                expected_version: Some(expected_version),
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                let body = response_body.unwrap_or_else(|| json!({"replayed":true}));
                let version = body["version"].as_i64().unwrap_or(expected_version);
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: response_status,
                    version,
                    body,
                });
            }
            CommandAdmission::InProgress {
                command_id,
                operation_id,
            } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(VersionedPlatformMutationOutcome {
                    status: 202,
                    version: expected_version,
                    body: json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true}),
                });
            }
        };
        let release = sqlx::query_as::<_, (String, i64)>(
            "select status,version from control.application_releases where id=$1 for update",
        )
        .bind(release_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(PlatformMutationError::NotFound)?;
        if release.1 != expected_version {
            return Err(PlatformMutationError::PreconditionFailed(
                "If-Match is stale",
            ));
        }
        if release.0 != "candidate" {
            return Err(PlatformMutationError::Conflict(
                "only a candidate release can be preflighted",
            ));
        }
        let operation_id = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: OperationKind::OdooReleaseAdopt,
                workshop_id: None,
                target_user_id: None,
                desired_epoch: None,
                payload: &semantic,
                requested_by: Some(actor),
                correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            trace_context,
        )
        .await?;
        let changed = sqlx::query(
            "update control.application_releases set status='preflighting',version=version+1 where id=$1 and version=$2 and status='candidate'",
        )
        .bind(release_id)
        .bind(expected_version)
        .execute(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected();
        if changed != 1 {
            return Err(PlatformMutationError::PreconditionFailed(
                "If-Match is stale",
            ));
        }
        let version = expected_version + 1;
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),null,'release.preflight','application_release',$3,$4,'accepted',jsonb_build_object('command_id',$5,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$5")
            .bind(Uuid::new_v4()).bind(actor).bind(release_id).bind(correlation_id).bind(command_id)
            .execute(&mut *tx).await.map_err(PersistenceError::from)?;
        let body = json!({"operation_id":operation_id,"status":"preflighting","version":version});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: Some(operation_id),
                response_status: 202,
                response_body: Some(&body),
                result_ref: None,
            },
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(VersionedPlatformMutationOutcome {
            status: 202,
            version,
            body,
        })
    }

    /// Atomically schedules workshop deletion and its required final backup.
    #[expect(
        clippy::too_many_arguments,
        reason = "the persistence boundary binds every immutable command identity explicitly"
    )]
    pub async fn schedule_workshop_deletion(
        &self,
        actor: Uuid,
        workshop_id: Uuid,
        confirmation: &str,
        idempotency_key: &str,
        expected_version: i64,
        recovery_id: Uuid,
        correlation_id: Uuid,
        trace_context: W3cTraceContext,
    ) -> Result<PlatformMutationOutcome, PlatformMutationError> {
        let semantic = json!({"confirmation":confirmation});
        let command_scope = format!("platform:workshop:{workshop_id}");
        let mut tx = self.store.begin().await?;
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role for share",
        )
        .bind(actor)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if !roles.iter().any(|role| role == "technical_admin") {
            return Err(PlatformMutationError::Forbidden);
        }
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: actor,
                scope: &command_scope,
                command_kind: "workshop.delete.schedule",
                idempotency_key,
                semantic_request: &semantic,
                expected_version: Some(expected_version),
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(PlatformMutationOutcome {
                    status: response_status,
                    body: response_body.unwrap_or_else(|| json!({"replayed":true})),
                });
            }
            CommandAdmission::InProgress {
                command_id,
                operation_id,
            } => {
                tx.commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(PlatformMutationOutcome {
                    status: 202,
                    body: json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true}),
                });
            }
        };
        sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind(workshop_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(PersistenceError::from)?;
        let workshop = sqlx::query_as::<_, (String, String, i64)>(
            "select slug,status,version from control.workshops where id=$1 for update",
        )
        .bind(workshop_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(PlatformMutationError::NotFound)?;
        if workshop.2 != expected_version {
            return Err(PlatformMutationError::PreconditionFailed(
                "If-Match is stale",
            ));
        }
        if workshop.0 != confirmation {
            return Err(PlatformMutationError::Validation(
                "confirmation must exactly match the workshop slug",
            ));
        }
        let deletion_exists = sqlx::query_scalar::<_, bool>(
            "select exists(select 1 from control.workshop_deletions where workshop_id=$1)",
        )
        .bind(workshop_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if matches!(workshop.1.as_str(), "deleting" | "deleted") || deletion_exists {
            return Err(PlatformMutationError::Conflict(
                "workshop deletion is already scheduled",
            ));
        }
        let database_id = sqlx::query_scalar::<_, Uuid>(
            "select id from control.odoo_databases where workshop_id=$1 and kind='primary' and deleted_at is null",
        )
        .bind(workshop_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(PlatformMutationError::Conflict(
            "Odoo database is not provisioned",
        ))?;
        let lifecycle_active = sqlx::query_scalar::<_, bool>(
            "select exists(select 1 from control.operations where workshop_id=$1 and kind='tenant.lifecycle' and state in ('pending','in_flight','awaiting_reconciliation')) or exists(select 1 from control.tenant_release_adoptions where workshop_id=$1 and state in ('pending','isolating','backing_up','upgrading','verifying','prepared','failed','restoring'))",
        )
        .bind(workshop_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if lifecycle_active {
            return Err(PlatformMutationError::Conflict(
                "another database operation is already running",
            ));
        }
        let payload =
            json!({"action":"delete","database_id":database_id,"recovery_point_id":recovery_id});
        let operation_id = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: OperationKind::TenantLifecycle,
                workshop_id: Some(workshop_id),
                target_user_id: None,
                desired_epoch: None,
                payload: &payload,
                requested_by: Some(actor),
                correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            trace_context,
        )
        .await?;
        let inserted_recovery = sqlx::query_scalar::<_, Uuid>(
            "select control.insert_platform_deletion_recovery_point($1,$2,$3,$4)",
        )
        .bind(recovery_id)
        .bind(workshop_id)
        .bind(database_id)
        .bind(operation_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if inserted_recovery != recovery_id {
            return Err(PlatformMutationError::StoredContract);
        }
        sqlx::query("insert into control.workshop_deletions(workshop_id,previous_status,requested_by,operation_id,final_recovery_point_id,purge_after) values($1,$2,$3,$4,$5,now()+interval '30 days')")
            .bind(workshop_id).bind(&workshop.1).bind(actor).bind(operation_id).bind(recovery_id).execute(&mut *tx).await.map_err(PersistenceError::from)?;
        let changed = sqlx::query(
            "update control.workshops set status='restricted',version=version+1 where id=$1 and version=$2",
        )
        .bind(workshop_id)
        .bind(expected_version)
        .execute(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected();
        if changed != 1 {
            return Err(PlatformMutationError::PreconditionFailed(
                "If-Match is stale",
            ));
        }
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),$3,'workshop.delete.schedule','workshop',$4,$5,'accepted',jsonb_build_object('command_id',$6,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$6")
            .bind(Uuid::new_v4()).bind(actor).bind(workshop_id).bind(workshop_id.to_string()).bind(correlation_id).bind(command_id).execute(&mut *tx).await.map_err(PersistenceError::from)?;
        let body = json!({"operation_id":operation_id,"recovery_point_id":recovery_id,"retention_days":30,"version":expected_version+1});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: Some(operation_id),
                response_status: 202,
                response_body: Some(&body),
                result_ref: None,
            },
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(PlatformMutationOutcome { status: 202, body })
    }

    /// Atomically admits a tenant-reconciliation command and its operation.
    pub async fn reconcile_workshop(
        &self,
        actor: Uuid,
        workshop_id: Uuid,
        idempotency_key: &str,
        tenant_domain: &str,
        correlation_id: Uuid,
        trace_context: W3cTraceContext,
    ) -> Result<PlatformMutationOutcome, PlatformMutationError> {
        let semantic = json!({"workshop_id":workshop_id});
        let command_scope = format!("platform:workshop:{workshop_id}");
        let mut tx = self.store.begin().await?;
        let roles = sqlx::query_scalar::<_, String>("select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role for share")
            .bind(actor).fetch_all(&mut *tx).await.map_err(PersistenceError::from)?;
        if !roles
            .iter()
            .any(|role| role == "technical_admin" || role == "release_operator")
        {
            return Err(PlatformMutationError::Forbidden);
        }
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: actor,
                scope: &command_scope,
                command_kind: "tenant.reconcile",
                idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                tx.commit().await.map_err(PersistenceError::from)?;
                return Ok(PlatformMutationOutcome {
                    status: response_status,
                    body: response_body.unwrap_or_else(|| json!({"replayed":true})),
                });
            }
            CommandAdmission::InProgress {
                command_id,
                operation_id,
            } => {
                tx.commit().await.map_err(PersistenceError::from)?;
                return Ok(PlatformMutationOutcome {
                    status: 202,
                    body: json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true}),
                });
            }
        };
        let mut tenant_tx = self.tenant_store.begin(workshop_id).await?;
        let tenant = sqlx::query_as::<_,(Uuid,String,String,String)>("select d.id,w.slug,d.database_ref,d.public_hostname from control.workshops w join control.odoo_databases d on d.workshop_id=w.id where w.id=$1 and w.status<>'deleted' and d.kind='primary' and d.deleted_at is null and d.public_hostname is not null")
            .bind(workshop_id).fetch_optional(&mut *tenant_tx).await.map_err(PersistenceError::from)?.ok_or(PlatformMutationError::NotFound)?;
        let paperless_enabled = sqlx::query_scalar::<_,bool>("select exists(select 1 from control.workshop_modules where workshop_id=$1 and module_key='documents' and state='enabled')")
            .bind(workshop_id).fetch_one(&mut *tenant_tx).await.map_err(PersistenceError::from)?;
        let custom_hostnames =
            crate::route_projection::routable_custom_hostnames(&mut tenant_tx).await?;
        tenant_tx.commit().await?;
        let payload = json!({"database_id":tenant.0,"database_ref":tenant.2,"public_hostname":tenant.3,"paperless_hostname":format!("docs-{}.{}",tenant.1,tenant_domain),"paperless_enabled":paperless_enabled,"custom_hostnames":custom_hostnames});
        let operation_id = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: OperationKind::TenantReconcile,
                workshop_id: Some(workshop_id),
                target_user_id: None,
                desired_epoch: None,
                payload: &payload,
                requested_by: Some(actor),
                correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            trace_context,
        )
        .await?;
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail) select $1,(select audit_subject_id from control.users where id=$2),$3,'tenant.reconcile','workshop',$4,$5,'accepted',jsonb_build_object('command_id',$6,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted') from control.commands c where c.id=$6")
            .bind(Uuid::new_v4()).bind(actor).bind(workshop_id).bind(workshop_id.to_string()).bind(correlation_id).bind(command_id).execute(&mut *tx).await.map_err(PersistenceError::from)?;
        let body = json!({"operation_id":operation_id});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: Some(operation_id),
                response_status: 202,
                response_body: Some(&body),
                result_ref: None,
            },
        )
        .await?;
        tx.commit().await.map_err(PersistenceError::from)?;
        Ok(PlatformMutationOutcome { status: 202, body })
    }
}

impl PlatformOverviewStore {
    /// Builds the named capability from the application store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Reads opaque current platform-role evidence for one principal.
    pub async fn current_roles(
        &self,
        principal_id: Uuid,
    ) -> Result<CurrentPlatformRoles, PersistenceError> {
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role",
        )
        .bind(principal_id)
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)?;
        Ok(CurrentPlatformRoles { roles })
    }

    /// Returns whether a formal data-controller reference is currently stored.
    pub async fn privacy_controller_is_recorded(&self) -> Result<bool, PersistenceError> {
        sqlx::query_scalar(
            "select controller_ref is not null and btrim(controller_ref)<>'' from control.privacy_platform_state where singleton",
        )
        .fetch_one(self.store.pool())
        .await
        .map_err(PersistenceError::from)
    }

    /// Reads the platform overview using the established query order.
    ///
    /// # Errors
    ///
    /// Returns a bounded persistence error when any required projection cannot
    /// be read. No partial projection is returned.
    pub async fn overview(&self) -> Result<PlatformOverviewSnapshot, PersistenceError> {
        let (workshops_total, workshops_healthy, workshops_attention) =
            sqlx::query_as::<_, (i64, i64, i64)>(
                "select count(*),count(*) filter(where status in ('active','trial')),count(*) filter(where status in ('past_due','restricted','suspended','deleting')) from control.workshops where status<>'deleted'",
            )
            .fetch_one(self.store.pool())
            .await
            .map_err(PersistenceError::from)?;
        let (users_total, users_disabled) = sqlx::query_as::<_, (i64, i64)>(
            "select count(*),count(*) filter(where disabled_at is not null) from control.users",
        )
        .fetch_one(self.store.pool())
        .await
        .map_err(PersistenceError::from)?;
        let (operations_queued, operations_running, operations_failed) =
            sqlx::query_as::<_, (i64, i64, i64)>(
                "select count(*) filter(where state in ('pending','awaiting_reconciliation')),count(*) filter(where state='in_flight'),count(*) filter(where state='dead_letter') from control.operations",
            )
            .fetch_one(self.store.pool())
            .await
            .map_err(PersistenceError::from)?;
        let degraded_services = sqlx::query_scalar::<_, i64>(
            "select count(*) from control.service_instances where health in ('degraded','failed')",
        )
        .fetch_one(self.store.pool())
        .await
        .map_err(PersistenceError::from)?;
        let attention = sqlx::query_as::<
            _,
            (
                Uuid,
                String,
                String,
                Option<String>,
                Option<Uuid>,
                Option<String>,
                OffsetDateTime,
                i16,
            ),
        >(
            "select o.id,o.kind,o.state,o.failure_class,o.workshop_id,w.display_name,o.created_at,o.progress_percent from control.operations o left join control.workshops w on w.id=o.workshop_id where o.state in ('dead_letter','in_flight','awaiting_reconciliation') order by case when o.state='dead_letter' then 0 else 1 end,o.created_at limit 12",
        )
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)?
        .into_iter()
        .map(|row| AttentionOperation {
            id: row.0,
            kind: row.1,
            state: row.2,
            failure_class: row.3,
            workshop_id: row.4,
            workshop_name: row.5,
            created_at: row.6,
            progress_percent: row.7,
        })
        .collect();

        Ok(PlatformOverviewSnapshot {
            workshops: WorkshopHealthCounts {
                total: workshops_total,
                healthy: workshops_healthy,
                attention: workshops_attention,
            },
            users: UserCounts {
                total: users_total,
                disabled: users_disabled,
            },
            operations: OperationCounts {
                queued: operations_queued,
                running: operations_running,
                failed: operations_failed,
            },
            degraded_services,
            attention,
        })
    }

    /// Lists every non-deleted workshop with coherent aggregate counts.
    pub async fn workshops(&self) -> Result<Vec<PlatformWorkshopListRow>, PersistenceError> {
        sqlx::query_as::<_, (Uuid, String, String, String, String, OffsetDateTime, i64, i64)>(
            "select w.id,w.slug,w.display_name,w.status,w.plan,w.created_at,count(distinct m.user_id) filter(where m.status='active'),count(distinct s.id) filter(where s.health in ('degraded','failed')) from control.workshops w left join control.memberships m on m.workshop_id=w.id left join control.service_instances s on s.workshop_id=w.id where w.status<>'deleted' group by w.id order by w.created_at desc,w.id",
        )
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)
        .map(|rows| {
            rows.into_iter()
                .map(|row| PlatformWorkshopListRow {
                    id: row.0,
                    slug: row.1,
                    display_name: row.2,
                    status: row.3,
                    plan: row.4,
                    created_at: row.5,
                    member_count: row.6,
                    degraded_service_count: row.7,
                })
                .collect()
        })
    }

    /// Lists every user with identity and active-membership aggregates.
    pub async fn users(&self) -> Result<Vec<PlatformUserRow>, PersistenceError> {
        sqlx::query_as::<
            _,
            (
                Uuid,
                String,
                Option<String>,
                String,
                OffsetDateTime,
                Option<OffsetDateTime>,
                bool,
                i64,
            ),
        >(
            "select u.id,u.email,u.display_name,u.locale,u.created_at,u.disabled_at,exists(select 1 from control.external_identities i where i.user_id=u.id and i.disabled_at is null),count(m.workshop_id) filter(where m.status='active') from control.users u left join control.memberships m on m.user_id=u.id group by u.id order by u.created_at desc,u.id",
        )
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)
        .map(|rows| {
            rows.into_iter()
                .map(|row| PlatformUserRow {
                    id: row.0,
                    email: row.1,
                    display_name: row.2,
                    locale: row.3,
                    created_at: row.4,
                    disabled_at: row.5,
                    identity_linked: row.6,
                    workshop_count: row.7,
                })
                .collect()
        })
    }

    /// Lists all durable platform-role assignments in stable newest-first order.
    pub async fn platform_roles(&self) -> Result<Vec<PlatformRoleRow>, PersistenceError> {
        sqlx::query_as::<
            _,
            (
                Uuid,
                Uuid,
                String,
                String,
                Option<String>,
                String,
                OffsetDateTime,
                Option<OffsetDateTime>,
                Option<String>,
                i64,
            ),
        >(
            "select r.id,r.user_id,u.email,r.role,g.email,r.grant_reason_code,r.granted_at,r.revoked_at,r.revoke_reason_code,r.version from control.platform_role_assignments r join control.users u on u.id=r.user_id left join control.users g on g.id=r.granted_by order by r.granted_at desc,r.id",
        )
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)
        .map(|rows| {
            rows.into_iter()
                .map(|row| PlatformRoleRow {
                    id: row.0,
                    user_id: row.1,
                    email: row.2,
                    role: row.3,
                    granted_by_email: row.4,
                    grant_reason_code: row.5,
                    granted_at: row.6,
                    revoked_at: row.7,
                    revoke_reason_code: row.8,
                    version: row.9,
                })
                .collect()
        })
    }

    /// Reads the complete bounded platform privacy overview in established query order.
    pub async fn privacy_overview(&self) -> Result<PrivacyOverviewSnapshot, PersistenceError> {
        let platform = sqlx::query_as::<_, (Option<String>,Option<String>,bool,Option<i32>,Option<i32>,Option<String>,i64,OffsetDateTime)>(
            "select controller_ref,dpo_ref,production_personal_data_allowed,approved_retention_policy_version,approved_processing_register_version,dpia_approval_ref,version,updated_at from control.privacy_platform_state where singleton",
        ).fetch_one(self.store.pool()).await.map_err(PersistenceError::from)?;
        let policies = sqlx::query_as::<_, (i32,String,String,Option<String>,Option<OffsetDateTime>,OffsetDateTime)>(
            "select version,status,policy_digest,approval_ref,approved_at,created_at from control.retention_policy_versions order by version desc",
        ).fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?;
        let registers = sqlx::query_as::<_, (i32,String,String,Option<String>,Option<OffsetDateTime>,OffsetDateTime)>(
            "select version,status,register_digest,approval_ref,approved_at,created_at from control.processing_register_versions order by version desc",
        ).fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?;
        let processors = sqlx::query_as::<_, (String,String,String,bool,String,Option<OffsetDateTime>)>(
            "select provider_key,purpose_key,region,eea,status,valid_until from control.processor_approvals order by provider_key,purpose_key",
        ).fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?;
        let retention_runs = sqlx::query_as::<_, (Uuid,Option<i32>,bool,String,Value,OffsetDateTime,Option<OffsetDateTime>)>(
            "select id,policy_version,dry_run,state,evidence,created_at,completed_at from control.retention_runs order by created_at desc,id desc limit 25",
        ).fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?;
        let incidents = sqlx::query_as::<_, (Uuid,OffsetDateTime,Option<OffsetDateTime>,Option<OffsetDateTime>,String,Option<String>,Option<bool>,i64)>(
            "select id,discovered_at,controller_awareness_at,authority_deadline_at,containment_state,risk_level,notification_required,version from control.privacy_incidents order by discovered_at desc,id desc limit 50",
        ).fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?;
        let processor_tasks=sqlx::query_as::<_,(Uuid,Uuid,String,String,String,Option<String>,Option<String>,i64,OffsetDateTime)>("select id,data_subject_request_id,processor_key,action,state,acknowledgement_ref,safe_error_class,version,updated_at from control.data_subject_processor_tasks order by updated_at desc,id desc limit 200")
            .fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?;
        let legal_holds=sqlx::query_as::<_,(Uuid,Value,String,String,OffsetDateTime,OffsetDateTime,Option<OffsetDateTime>,Option<String>,i64)>("select id,scope,reason_code,approval_ref,imposed_at,expires_at,released_at,release_reason_code,version from control.legal_holds order by imposed_at desc,id desc limit 100")
            .fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?;
        let erasure_restore_replays=sqlx::query_as::<_,(Uuid,Uuid,Uuid,Uuid,Vec<String>,Vec<String>,String,Option<String>,Option<OffsetDateTime>,Option<OffsetDateTime>,OffsetDateTime)>("select id,tombstone_id,recovery_point_id,operation_id,required_locations,completed_locations,state,safe_error_class,started_at,completed_at,created_at from control.erasure_restore_replays order by created_at desc,id desc limit 200")
            .fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?;
        Ok(PrivacyOverviewSnapshot {
            state: PrivacyPlatformStateRow {
                controller_ref: platform.0,
                dpo_ref: platform.1,
                production_personal_data_allowed: platform.2,
                approved_retention_policy_version: platform.3,
                approved_processing_register_version: platform.4,
                dpia_approval_ref: platform.5,
                version: platform.6,
                updated_at: platform.7,
            },
            retention_policies: policies
                .into_iter()
                .map(|row| PrivacyPolicyVersionRow {
                    version: row.0,
                    status: row.1,
                    digest: row.2,
                    approval_ref: row.3,
                    approved_at: row.4,
                    created_at: row.5,
                })
                .collect(),
            processing_registers: registers
                .into_iter()
                .map(|row| PrivacyPolicyVersionRow {
                    version: row.0,
                    status: row.1,
                    digest: row.2,
                    approval_ref: row.3,
                    approved_at: row.4,
                    created_at: row.5,
                })
                .collect(),
            processors: processors
                .into_iter()
                .map(|row| ProcessorApprovalRow {
                    provider_key: row.0,
                    purpose_key: row.1,
                    region: row.2,
                    eea: row.3,
                    status: row.4,
                    valid_until: row.5,
                })
                .collect(),
            retention_runs: retention_runs
                .into_iter()
                .map(|row| PrivacyRetentionRunRow {
                    id: row.0,
                    policy_version: row.1,
                    dry_run: row.2,
                    state: row.3,
                    evidence: row.4,
                    created_at: row.5,
                    completed_at: row.6,
                })
                .collect(),
            incidents: incidents
                .into_iter()
                .map(|row| PrivacyIncidentRow {
                    id: row.0,
                    discovered_at: row.1,
                    controller_awareness_at: row.2,
                    authority_deadline_at: row.3,
                    containment_state: row.4,
                    risk_level: row.5,
                    notification_required: row.6,
                    version: row.7,
                })
                .collect(),
            processor_tasks: processor_tasks
                .into_iter()
                .map(|row| PrivacyProcessorTaskRow {
                    id: row.0,
                    data_subject_request_id: row.1,
                    processor_key: row.2,
                    action: row.3,
                    state: row.4,
                    acknowledgement_ref: row.5,
                    safe_error_class: row.6,
                    version: row.7,
                    updated_at: row.8,
                })
                .collect(),
            legal_holds: legal_holds
                .into_iter()
                .map(|row| PrivacyLegalHoldRow {
                    id: row.0,
                    scope: row.1,
                    reason_code: row.2,
                    approval_ref: row.3,
                    imposed_at: row.4,
                    expires_at: row.5,
                    released_at: row.6,
                    release_reason_code: row.7,
                    version: row.8,
                })
                .collect(),
            erasure_restore_replays: erasure_restore_replays
                .into_iter()
                .map(|row| ErasureRestoreReplayRow {
                    id: row.0,
                    tombstone_id: row.1,
                    recovery_point_id: row.2,
                    operation_id: row.3,
                    required_locations: row.4,
                    completed_locations: row.5,
                    state: row.6,
                    safe_error_class: row.7,
                    started_at: row.8,
                    completed_at: row.9,
                    created_at: row.10,
                })
                .collect(),
        })
    }

    /// Purges expired export ciphertext before reading privacy requests and export statuses.
    pub async fn privacy_requests(
        &self,
        subject: Option<Uuid>,
    ) -> Result<PrivacyRequestsSnapshot, PersistenceError> {
        sqlx::query_scalar::<_, i64>("select control.purge_expired_data_subject_exports()")
            .fetch_one(self.store.pool())
            .await
            .map_err(PersistenceError::from)?;
        let requests = sqlx::query_as::<_, PrivacyRequestRow>(
            "select r.id,r.subject_user_id,u.email as subject_email,r.request_type,r.status,r.requested_at,r.due_at,r.extended_due_at,r.decision_code,r.version,r.updated_at from control.data_subject_requests r join control.users u on u.id=r.subject_user_id where $1::uuid is null or r.subject_user_id=$1 order by r.requested_at desc,r.id",
        )
        .bind(subject)
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)?;
        let exports = sqlx::query_as::<_, PrivacyRequestExportRow>(
            "select e.data_subject_request_id,e.id,e.state,e.ready_at,e.expires_at,e.consumed_at,e.filename,e.plaintext_size from control.data_subject_export_status e join control.data_subject_requests r on r.id=e.data_subject_request_id where $1::uuid is null or r.subject_user_id=$1",
        )
        .bind(subject)
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)?;
        Ok(PrivacyRequestsSnapshot { requests, exports })
    }

    /// Lists all application releases in stable newest-first order.
    pub async fn releases(&self) -> Result<Vec<ApplicationReleaseRow>, PersistenceError> {
        sqlx::query_as::<_, ApplicationReleaseRow>(
            "select control.shared_runtime_availability() as runtime_availability,r.id,r.status,r.source_commit,r.odoo_subject_digest,r.extension_subject_digest,r.change_class,r.odoo_version,r.version,r.published_at,r.updated_at,coalesce(jsonb_array_length(f.tenant_snapshot)::bigint,(select count(*) from control.workshops w join control.odoo_databases d on d.workshop_id=w.id where w.status<>'deleted' and d.kind='primary' and d.deleted_at is null)) as affected_workshops,f.state as fleet_state,p.state as readiness_state,o.state as fleet_operation_state from control.application_releases r left join lateral (select state,tenant_snapshot,operation_id from control.release_fleet_runs where release_id=r.id order by created_at desc,id desc limit 1) f on true left join control.operations o on o.id=f.operation_id left join lateral (select state from control.operations where kind='odoo.release.adopt' and payload->>'release_id'=r.id and payload->>'phase'='preflight' order by created_at desc,id desc limit 1) p on true order by r.published_at desc,r.id desc",
        )
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)
    }

    /// Lists the newest 200 transactional-mail delivery records.
    pub async fn email_deliveries(&self) -> Result<Vec<EmailDeliveryRow>, PersistenceError> {
        sqlx::query_as::<
            _,
            (
                Uuid,
                String,
                String,
                String,
                i32,
                OffsetDateTime,
                OffsetDateTime,
                Option<OffsetDateTime>,
            ),
        >(
            "select id,recipient,template,state,attempts,next_attempt_at,created_at,sent_at from control.outbox order by created_at desc,id desc limit 200",
        )
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)
        .map(|rows| {
            rows.into_iter()
                .map(|row| EmailDeliveryRow {
                    id: row.0,
                    recipient: row.1,
                    template: row.2,
                    state: row.3,
                    attempts: row.4,
                    next_attempt_at: row.5,
                    created_at: row.6,
                    sent_at: row.7,
                })
                .collect()
        })
    }

    /// Lists durable operations with optional workshop and state filters.
    pub async fn operations(
        &self,
        workshop_id: Option<Uuid>,
        state: Option<&str>,
        limit: i64,
    ) -> Result<Vec<PlatformOperationRow>, PersistenceError> {
        sqlx::query_as::<
            _,
            (
                Uuid,
                String,
                String,
                Option<String>,
                Option<Uuid>,
                Option<String>,
                i32,
                i32,
                OffsetDateTime,
                Option<OffsetDateTime>,
                i16,
                Option<String>,
                Option<String>,
            ),
        >(
            "select o.id,o.kind,o.state,o.failure_class,o.workshop_id,w.display_name,o.attempt,o.max_attempts,o.created_at,o.finished_at,o.progress_percent,o.progress_phase,o.progress_message from control.operations o left join control.workshops w on w.id=o.workshop_id where ($1::uuid is null or o.workshop_id=$1) and ($2::text is null or o.state=$2) order by o.created_at desc,o.id desc limit $3",
        )
        .bind(workshop_id)
        .bind(state)
        .bind(limit)
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)
        .map(|rows| {
            rows.into_iter()
                .map(|row| PlatformOperationRow {
                    id: row.0,
                    kind: row.1,
                    state: row.2,
                    failure_class: row.3,
                    workshop_id: row.4,
                    workshop_name: row.5,
                    attempt: row.6,
                    max_attempts: row.7,
                    created_at: row.8,
                    finished_at: row.9,
                    progress_percent: row.10,
                    progress_phase: row.11,
                    progress_message: row.12,
                })
                .collect()
        })
    }

    /// Reads the complete operator status projection in established query order.
    pub async fn status(&self) -> Result<PlatformStatusSnapshot, PersistenceError> {
        let queues = sqlx::query_as::<_, (String,i64,i64,i64,Option<OffsetDateTime>,Option<OffsetDateTime>)>(
            "with known(queue) as (values ('tenant-provisioning'),('membership-provisioning'),('invoice-capture'),('inventory-capture'),('email-delivery'),('tenant-reconciliation'),('tenant-lifecycle'),('release-adoption'),('privacy-operations')) select known.queue,count(o.id) filter(where o.state in ('pending','awaiting_reconciliation')),count(o.id) filter(where o.state='in_flight'),count(o.id) filter(where o.state='dead_letter'),min(o.created_at) filter(where o.state in ('pending','in_flight','awaiting_reconciliation')),max(o.finished_at) from known left join control.operations o on o.queue=known.queue group by known.queue order by known.queue",
        ).fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?
            .into_iter().map(|r| QueueStatusRow { queue:r.0, queued:r.1, running:r.2, failed:r.3, oldest_active_at:r.4, last_finished_at:r.5 }).collect();
        let services = sqlx::query_as::<_, (String,String,i64)>(
            "select service,health,count(*) from control.service_instances group by service,health order by service,health",
        ).fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?
            .into_iter().map(|r| ServiceStatusRow { service:r.0, health:r.1, count:r.2 }).collect();
        let newest_verified_backup = sqlx::query_as::<_, (Uuid,Uuid,String,OffsetDateTime,Option<String>)>(
            "select r.id,r.workshop_id,w.display_name,r.ready_at,r.source_release from control.workshop_recovery_points r join control.workshops w on w.id=r.workshop_id where r.kind='backup' and r.state='ready' and r.verification_state='verified' order by r.ready_at desc nulls last limit 1",
        ).fetch_optional(self.store.pool()).await.map_err(PersistenceError::from)?
            .map(|r| BackupStatusRow { id:r.0, workshop_id:r.1, workshop_name:r.2, ready_at:r.3, source_release:r.4 });
        let latest_rehearsal = sqlx::query_as::<_, (Uuid,Uuid,String,Option<String>,OffsetDateTime,Option<OffsetDateTime>)>(
            "select h.id,h.workshop_id,h.state,h.safe_error,h.started_at,h.finished_at from control.workshop_recovery_rehearsals h order by h.started_at desc limit 1",
        ).fetch_optional(self.store.pool()).await.map_err(PersistenceError::from)?
            .map(|r| RehearsalStatusRow { id:r.0, workshop_id:r.1, state:r.2, safe_error:r.3, started_at:r.4, finished_at:r.5 });
        let workers = sqlx::query_as::<_,(String,String,String,OffsetDateTime,OffsetDateTime,Option<Uuid>,Option<OffsetDateTime>,bool)>(
            "select worker_id,queue,release_id,started_at,last_heartbeat_at,active_operation_id,shutdown_at,shutdown_at is null and last_heartbeat_at>now()-interval '30 seconds' from control.worker_heartbeats order by queue,last_heartbeat_at desc",
        ).fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?
            .into_iter().map(|r| WorkerStatusRow { worker_id:r.0, queue:r.1, release_id:r.2, started_at:r.3, last_heartbeat_at:r.4, active_operation_id:r.5, shutdown_at:r.6, fresh:r.7 }).collect();
        Ok(PlatformStatusSnapshot {
            queues,
            services,
            newest_verified_backup,
            latest_rehearsal,
            workers,
        })
    }

    /// Reads one release and all of its runtime slots.
    pub async fn release(
        &self,
        id: &str,
    ) -> Result<Option<ApplicationReleaseDetailRow>, PersistenceError> {
        let row = sqlx::query_as::<_, (String,String,String,String,String,String,String,Value,Value,String,i64,Value,Value,i64,OffsetDateTime,OffsetDateTime)>(
            "select id,status,source_commit,odoo_subject_digest,extension_subject_digest,manifest_digest,change_class,addon_versions,compatibility,bridge_contract,schema_epoch,required_postconditions,manifest,version,published_at,updated_at from control.application_releases where id=$1",
        ).bind(id).fetch_optional(self.store.pool()).await.map_err(PersistenceError::from)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let summary = sqlx::query_as::<_, (i64, Option<String>, Option<String>, Option<String>)>(
            "select coalesce(jsonb_array_length(f.tenant_snapshot)::bigint,(select count(*) from control.workshops w join control.odoo_databases d on d.workshop_id=w.id where w.status<>'deleted' and d.kind='primary' and d.deleted_at is null)) as affected_workshops,f.state as fleet_state,p.state as readiness_state,o.state as fleet_operation_state from control.application_releases r left join lateral (select state,tenant_snapshot,operation_id from control.release_fleet_runs where release_id=r.id order by created_at desc,id desc limit 1) f on true left join control.operations o on o.id=f.operation_id left join lateral (select state from control.operations where kind='odoo.release.adopt' and payload->>'release_id'=r.id and payload->>'phase'='preflight' order by created_at desc,id desc limit 1) p on true where r.id=$1",
        )
        .bind(id)
        .fetch_one(self.store.pool())
        .await
        .map_err(PersistenceError::from)?;
        let runtime_availability: String =
            sqlx::query_scalar("select control.shared_runtime_availability()")
                .fetch_one(self.store.pool())
                .await
                .map_err(PersistenceError::from)?;
        let slots = sqlx::query_as::<_, (String,String,String,String,String,String,String,String,i64,Value)>(
            "select runtime_key,slot,release_id,state,odoo_subject_digest,extension_subject_digest,extension_volume,pair_qualification_digest,version,evidence from control.runtime_release_slots where release_id=$1 order by runtime_key,slot",
        ).bind(id).fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?
            .into_iter().map(|s| RuntimeReleaseSlotRow { runtime_key:s.0, slot:s.1, release_id:s.2, state:s.3, odoo_subject_digest:s.4, extension_subject_digest:s.5, extension_volume:s.6, pair_qualification_digest:s.7, version:s.8, evidence:s.9 }).collect();
        Ok(Some(ApplicationReleaseDetailRow {
            runtime_availability,
            id: row.0,
            status: row.1,
            affected_workshops: summary.0,
            fleet_state: summary.1,
            fleet_operation_state: summary.3,
            readiness_state: summary.2,
            source_commit: row.2,
            odoo_subject_digest: row.3,
            extension_subject_digest: row.4,
            manifest_digest: row.5,
            change_class: row.6,
            addon_versions: row.7,
            compatibility: row.8,
            bridge_contract: row.9,
            schema_epoch: row.10,
            required_postconditions: row.11,
            manifest: row.12,
            version: row.13,
            published_at: row.14,
            updated_at: row.15,
            runtime_slots: slots,
        }))
    }

    /// Reads release existence before its ordered tenant adoption projection.
    pub async fn release_tenants(
        &self,
        id: &str,
    ) -> Result<ReleaseTenantsSnapshot, PersistenceError> {
        let exists = sqlx::query_scalar::<_, bool>(
            "select exists(select 1 from control.application_releases where id=$1)",
        )
        .bind(id)
        .fetch_one(self.store.pool())
        .await
        .map_err(PersistenceError::from)?;
        if !exists {
            return Ok(ReleaseTenantsSnapshot {
                exists,
                tenants: Vec::new(),
            });
        }
        let tenants = sqlx::query_as::<_, (Uuid,String,Uuid,String,Option<String>,String,Option<Uuid>,Option<Uuid>,Option<String>,Value,i64,OffsetDateTime)>(
            "select a.workshop_id,w.display_name,a.database_id,a.release_id,a.source_release_id,a.state,a.operation_id,a.backup_recovery_id,a.failure_class,a.evidence,a.version,a.updated_at from control.tenant_release_adoptions a join control.workshops w on w.id=a.workshop_id where a.release_id=$1 order by w.created_at,w.id",
        ).bind(id).fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?
            .into_iter().map(|r| TenantReleaseAdoptionRow { workshop_id:r.0, workshop_name:r.1, database_id:r.2, release_id:r.3, source_release_id:r.4, state:r.5, operation_id:r.6, backup_recovery_id:r.7, failure_class:r.8, evidence:r.9, version:r.10, updated_at:r.11 }).collect();
        Ok(ReleaseTenantsSnapshot { exists, tenants })
    }

    /// Lists newest audit events with a caller-bounded limit.
    pub async fn audit_events(&self, limit: i64) -> Result<Vec<AuditEventRow>, PersistenceError> {
        sqlx::query_as::<_, (Uuid,Option<String>,Option<Uuid>,Option<String>,String,Option<String>,Option<String>,Uuid,String,Value,OffsetDateTime)>(
            "select a.id,u.email,a.workshop_id,w.display_name,a.action,a.target_type,a.target_id,a.correlation_id,a.outcome,a.detail,a.created_at from control.audit_events a left join control.users u on u.audit_subject_id=a.actor_audit_subject_id left join control.workshops w on w.id=a.workshop_id order by a.created_at desc,a.id desc limit $1",
        ).bind(limit).fetch_all(self.store.pool()).await.map_err(PersistenceError::from)
            .map(|rows| rows.into_iter().map(|r| AuditEventRow { id:r.0, actor_email:r.1, workshop_id:r.2, workshop_name:r.3, action:r.4, target_type:r.5, target_id:r.6, correlation_id:r.7, outcome:r.8, detail:r.9, created_at:r.10 }).collect())
    }

    /// Reads the complete workshop detail in the established query order.
    pub async fn workshop_detail(
        &self,
        id: Uuid,
    ) -> Result<Option<PlatformWorkshopDetailSnapshot>, PersistenceError> {
        let workshop = sqlx::query_as::<_, (String,String,String,String,Option<String>,Option<String>,OffsetDateTime,i64)>(
            "select slug,display_name,status,plan,legal_name,country_code,created_at,version from control.workshops where id=$1",
        ).bind(id).fetch_optional(self.store.pool()).await.map_err(PersistenceError::from)?;
        let Some(workshop) = workshop else {
            return Ok(None);
        };
        let members = sqlx::query_as::<_, (Uuid,String,Option<String>,String,String)>(
            "select u.id,u.email,u.display_name,m.role,m.status from control.memberships m join control.users u on u.id=m.user_id where m.workshop_id=$1 order by u.email",
        ).bind(id).fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?
            .into_iter().map(|r| PlatformMemberRow { id:r.0,email:r.1,display_name:r.2,role:r.3,status:r.4 }).collect();
        let services = sqlx::query_as::<_, (String,String,String,Option<String>,Option<String>,i32,i32)>(
            "select service,base_url,health,release_id,safe_error_class,desired_epoch,applied_epoch from control.service_instances where workshop_id=$1 order by service",
        ).bind(id).fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?
            .into_iter().map(|r| PlatformServiceInstanceRow { service:r.0,base_url:r.1,health:r.2,release_id:r.3,safe_error_class:r.4,desired_epoch:r.5,applied_epoch:r.6 }).collect();
        let entitlement = sqlx::query_as::<_, (i64,String,String,Value,Option<OffsetDateTime>,OffsetDateTime)>(
            "select version,plan,status,limits,expires_at,updated_at from control.entitlements where workshop_id=$1",
        ).bind(id).fetch_optional(self.store.pool()).await.map_err(PersistenceError::from)?
            .map(|r| PlatformEntitlementRow { version:r.0,plan:r.1,status:r.2,limits:r.3,expires_at:r.4,updated_at:r.5 });
        let usage = sqlx::query_as::<_, (String,i64,OffsetDateTime)>(
            "select metric,quantity,updated_at from control.usage_counters where workshop_id=$1 and period=date_trunc('month',current_date)::date order by metric",
        ).bind(id).fetch_all(self.store.pool()).await.map_err(PersistenceError::from)?
            .into_iter().map(|r| PlatformUsageRow { metric:r.0,quantity:r.1,updated_at:r.2 }).collect();
        let primary_hostname = sqlx::query_scalar::<_, String>(
            "select public_hostname from control.odoo_databases where workshop_id=$1 and kind='primary' and deleted_at is null and public_hostname is not null",
        ).bind(id).fetch_optional(self.store.pool()).await.map_err(PersistenceError::from)?;
        let operations = self.operations(Some(id), None, 30).await?;
        let deletion = sqlx::query_as::<_, (String,Uuid,Uuid,OffsetDateTime,Option<OffsetDateTime>,OffsetDateTime,Option<String>)>(
            "select state,operation_id,final_recovery_point_id,requested_at,quarantined_at,purge_after,failure_class from control.workshop_deletions where workshop_id=$1",
        ).bind(id).fetch_optional(self.store.pool()).await.map_err(PersistenceError::from)?
            .map(|r| PlatformWorkshopDeletionRow { state:r.0,operation_id:r.1,final_recovery_point_id:r.2,requested_at:r.3,quarantined_at:r.4,purge_after:r.5,failure_class:r.6 });
        Ok(Some(PlatformWorkshopDetailSnapshot {
            workshop: PlatformWorkshopDetailRow {
                slug: workshop.0,
                display_name: workshop.1,
                status: workshop.2,
                plan: workshop.3,
                legal_name: workshop.4,
                country_code: workshop.5,
                created_at: workshop.6,
                version: workshop.7,
            },
            members,
            services,
            entitlement,
            usage,
            primary_hostname,
            operations,
            deletion,
        }))
    }
}

impl PrivacyProductionGateStore {
    /// Builds the gate capability from the application store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Reads the singleton production personal-data approval decision.
    pub async fn production_personal_data_allowed(&self) -> Result<bool, PersistenceError> {
        sqlx::query_scalar(
            "select production_personal_data_allowed from control.privacy_platform_state where singleton",
        )
        .fetch_one(self.store.pool())
        .await
        .map_err(PersistenceError::from)
    }
}

/// Durable build-dispatch admission. Only the inserted caller may contact CI.
impl PlatformMutationStore {
    /// Atomically claims a build dispatch before any external effect.
    pub async fn claim_release_build(
        &self,
        id: Uuid,
        key: &str,
        repository: &str,
        workflow: &str,
        branch: &str,
        actor: Uuid,
    ) -> Result<bool, PersistenceError> {
        let result=sqlx::query("insert into control.release_build_requests(id,idempotency_key,repository,workflow,branch,actor_id,status) values($1,$2,$3,$4,$5,$6,'dispatching') on conflict do nothing")
            .bind(id).bind(key).bind(repository).bind(workflow).bind(branch).bind(actor).execute(self.store.pool()).await?;
        Ok(result.rows_affected() == 1)
    }
    /// Reads a durable dispatch by idempotency key.
    pub async fn release_build_request(
        &self,
        key: &str,
    ) -> Result<Option<Value>, PersistenceError> {
        Ok(sqlx::query_scalar("select to_jsonb(r) - 'idempotency_key' from control.release_build_requests r where idempotency_key=$1")
            .bind(key).fetch_optional(self.store.pool()).await?)
    }
    /// Lists recent build dispatch receipts.
    pub async fn release_build_requests(&self) -> Result<Vec<Value>, PersistenceError> {
        Ok(sqlx::query_scalar("select to_jsonb(r) - 'idempotency_key' from control.release_build_requests r order by created_at desc limit 100")
            .fetch_all(self.store.pool()).await?)
    }
    /// Records a dispatch result or reconciled run identity.
    pub async fn update_release_build(
        &self,
        id: Uuid,
        status: &str,
        run_id: Option<i64>,
        error: Option<&str>,
    ) -> Result<(), PersistenceError> {
        sqlx::query("update control.release_build_requests set status=$2,run_id=coalesce($3,run_id),error=$4,updated_at=now() where id=$1 and status<>'linked'")
            .bind(id).bind(status).bind(run_id).bind(error).execute(self.store.pool()).await?;
        Ok(())
    }
}

/// API-only admission and progress reads for the separate development build runner.
impl PlatformMutationStore {
    /// Inserts a durable build without updating a previously admitted command.
    pub async fn enqueue_local_release_build(
        &self,
        id: Uuid,
        key: &str,
        workspace: &str,
        actor: Uuid,
    ) -> Result<(), PersistenceError> {
        sqlx::query("insert into control.local_release_builds(id,idempotency_key,workspace,actor_id) values($1,$2,$3,$4) on conflict do nothing")
            .bind(id).bind(key).bind(workspace).bind(actor).execute(self.store.pool()).await?;
        Ok(())
    }
    /// Returns only public build fields for this workspace and idempotency key.
    pub async fn local_release_build(
        &self,
        key: &str,
        workspace: &str,
    ) -> Result<Option<Value>, PersistenceError> {
        Ok(sqlx::query_scalar("select (to_jsonb(b)-'idempotency_key'-'actor_id') || jsonb_build_object('source','local') from control.local_release_builds b where idempotency_key=$1 and workspace=$2")
            .bind(key).bind(workspace).fetch_optional(self.store.pool()).await?)
    }
    /// Lists at most one hundred recent builds for the fixed configured workspace.
    pub async fn local_release_builds(
        &self,
        workspace: &str,
    ) -> Result<Vec<Value>, PersistenceError> {
        Ok(sqlx::query_scalar("select (to_jsonb(b)-'idempotency_key'-'actor_id') || jsonb_build_object('source','local') from control.local_release_builds b where workspace=$1 order by created_at desc,id desc limit 100")
            .bind(workspace).fetch_all(self.store.pool()).await?)
    }
}
