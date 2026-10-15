//! Durable shared-runtime release operation authority.

use std::collections::BTreeMap;

use control_domain::release::Postcondition;
use serde_json::Value;
use sqlx::{AssertSqlSafe, Connection, FromRow, PgConnection, PgPool, Postgres, Transaction};
use thiserror::Error;
use uuid::Uuid;

use crate::{PersistenceError, Store, TenantStore};

/// Persistence or commit-ambiguous release-operation failure.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ReleaseOperationError {
    /// Supplied identity or bounded protocol value is invalid.
    #[error("release operation request is invalid")]
    InvalidRequest,
    /// PostgreSQL deterministically rejected the operation.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// A fenced mutation may have committed before its response was lost.
    #[error("release operation outcome is unknown")]
    OutcomeUnknown,
}

/// Exact release-operation admission request.
pub struct AdmissionRequest<'a> {
    /// Upstream operation identity.
    pub control_operation_id: Uuid,
    /// Positive upstream attempt.
    pub control_operation_attempt: i32,
    /// Current upstream owner.
    pub control_operation_owner: &'a str,
    /// Original idempotency key.
    pub idempotency_key: &'a str,
    /// Initial or fleet target key.
    pub target_key: &'a str,
    /// Fleet run for non-initial release.
    pub fleet_run_id: Option<Uuid>,
    /// Original bare request digest.
    pub request_digest: &'a str,
    /// Driver instance owner.
    pub instance_owner: Uuid,
    /// Fresh execution token.
    pub execution_token: Uuid,
    /// Fresh shared-resource token.
    pub resource_lease_token: Uuid,
    /// Bounded lease duration.
    pub ttl_seconds: i32,
}

/// Closed database response from release admission.
pub struct AdmissionResult {
    /// Closed admission outcome.
    pub outcome: String,
    /// Stored terminal response for replay.
    pub stored_response: Option<Value>,
    /// Exact route reservations frozen by admission.
    pub reserved_workshops: Vec<Uuid>,
    authority: Option<Lease>,
}

impl AdmissionResult {
    /// Consumes an acquired result and returns its non-forgeable authority.
    #[must_use]
    pub fn into_authority(self) -> Option<Lease> {
        self.authority
    }
}

/// Exact fenced release authority minted only by acquired admission.
pub struct Lease {
    driver_operation_id: Uuid,
    control_operation_id: Uuid,
    control_operation_attempt: i32,
    control_operation_owner: String,
    instance_owner: Uuid,
    execution_token: Uuid,
    resource_lease_token: Uuid,
    fence_token: i64,
    fleet_run_id: Option<Uuid>,
}

impl Lease {
    /// Durable driver operation identity.
    #[must_use]
    pub const fn driver_operation_id(&self) -> Uuid {
        self.driver_operation_id
    }
    /// Upstream control operation identity.
    #[must_use]
    pub const fn control_operation_id(&self) -> Uuid {
        self.control_operation_id
    }
    /// Upstream operation attempt.
    #[must_use]
    pub const fn control_operation_attempt(&self) -> i32 {
        self.control_operation_attempt
    }
    /// Upstream operation owner.
    #[must_use]
    pub fn control_operation_owner(&self) -> &str {
        &self.control_operation_owner
    }
    /// Driver instance owner.
    #[must_use]
    pub const fn instance_owner(&self) -> Uuid {
        self.instance_owner
    }
    /// Execution capability.
    #[must_use]
    pub const fn execution_token(&self) -> Uuid {
        self.execution_token
    }
    /// Shared-resource capability.
    #[must_use]
    pub const fn resource_lease_token(&self) -> Uuid {
        self.resource_lease_token
    }
    /// Positive global fence.
    #[must_use]
    pub const fn fence_token(&self) -> i64 {
        self.fence_token
    }
}

/// Exact immutable extension-volume preparation identity.
pub struct ExtensionVolumePreparationRequest<'a> {
    /// Deterministic engine volume name.
    pub volume_name: &'a str,
    /// Application release that owns the preparation.
    pub release_id: &'a str,
    /// Selected extension manifest digest.
    pub extension_manifest_digest: &'a str,
    /// Verified extension payload digest.
    pub payload_digest: &'a str,
}

/// Opaque live authority for one external extension-volume preparation effect.
pub struct ExtensionVolumePreparation {
    volume_name: String,
    release_id: String,
    extension_manifest_digest: String,
    payload_digest: String,
    lease_id: Uuid,
}

impl ExtensionVolumePreparation {
    /// Deterministic engine volume name authorized by this capability.
    #[must_use]
    pub fn volume_name(&self) -> &str {
        &self.volume_name
    }
}

/// Closed result of extension-volume preparation admission.
pub enum ExtensionVolumeAdmission {
    /// A fresh preparation lease was acquired.
    Acquired(ExtensionVolumePreparation),
    /// The exact preparation lease was already acquired by this driver attempt.
    Replayed(ExtensionVolumePreparation),
    /// Another live attempt owns the exact immutable volume preparation.
    Busy,
    /// The deterministic volume name is bound to different immutable content.
    IdentityConflict,
    /// The release-operation authority or fence is no longer live.
    AuthorityLost,
}

/// Closed result of recording successful external volume verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtensionVolumeVerification {
    /// Verification was recorded exactly once.
    Recorded,
    /// The exact capability had already recorded verification.
    Replayed,
    /// The release-operation authority or fence is no longer live.
    AuthorityLost,
    /// The preparation lease expired or was replaced.
    LeaseLost,
}

/// Opaque claim authorizing one failed-release extension-volume deletion effect.
pub struct ExtensionVolumeGcClaim {
    volume_name: String,
    release_id: String,
    extension_manifest_digest: String,
    payload_digest: String,
    lease_id: Uuid,
}

impl ExtensionVolumeGcClaim {
    /// Engine volume selected for guarded deletion.
    #[must_use]
    pub fn volume_name(&self) -> &str {
        &self.volume_name
    }
}

/// Closed result of claiming the next failed-release extension volume.
pub enum ExtensionVolumeGcClaimOutcome {
    /// A fresh garbage-collection claim was acquired.
    Claimed(ExtensionVolumeGcClaim),
    /// The exact claim was already acquired before its response was lost.
    Replayed(ExtensionVolumeGcClaim),
    /// No eligible failed-release volume remains.
    Empty,
    /// The release-operation authority or fence is no longer live.
    AuthorityLost,
}

/// Closed result of completing a definite Docker deletion or absence observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtensionVolumeGcCompletion {
    /// The durable preparation row was removed.
    Completed,
    /// The exact claimed row was already removed.
    Replayed,
    /// The release-operation authority or fence is no longer live.
    AuthorityLost,
    /// The claim was replaced, conflicted, or became referenced.
    ClaimLost,
}

/// One tenant frozen into an admitted fleet release snapshot.
#[derive(Debug, FromRow)]
pub struct ReleaseTenant {
    /// Tenant release-adoption identity.
    pub id: Uuid,
    /// Owning workshop.
    pub workshop_id: Uuid,
    /// Durable database identity.
    pub database_id: Uuid,
    /// Physical database identifier.
    pub database_ref: String,
    /// Public Odoo hostname.
    pub public_hostname: String,
    /// Recovery point reserved by release preparation.
    pub backup_recovery_id: Uuid,
    /// Closed component scope.
    pub component_scope: Vec<String>,
}

/// Closed resumable phase of one tenant's release preparation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseTenantPreparationPhase {
    /// No external preparation effect has started.
    Pending,
    /// Maintenance and database isolation are the current effect.
    Isolating,
    /// Creation of the verified recovery point is the current effect.
    BackingUp,
    /// The Odoo upgrade job is the current effect.
    Upgrading,
    /// Exact database postconditions are the current effect.
    Verifying,
    /// Every tenant preparation effect has been verified.
    Prepared,
}

impl ReleaseTenantPreparationPhase {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Isolating => "isolating",
            Self::BackingUp => "backing_up",
            Self::Upgrading => "upgrading",
            Self::Verifying => "verifying",
            Self::Prepared => "prepared",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "isolating" => Some(Self::Isolating),
            "backing_up" => Some(Self::BackingUp),
            "upgrading" => Some(Self::Upgrading),
            "verifying" => Some(Self::Verifying),
            "prepared" => Some(Self::Prepared),
            _ => None,
        }
    }
}

/// Opaque authority-bound snapshot used across one external preparation effect.
#[derive(Debug)]
pub struct ReleaseTenantPreparation {
    adoption_id: Uuid,
    workshop_id: Uuid,
    database_id: Uuid,
    database_ref: String,
    release_id: String,
    phase: ReleaseTenantPreparationPhase,
    version: i64,
}

impl ReleaseTenantPreparation {
    /// Returns the exact resumable phase authorized by this snapshot.
    #[must_use]
    pub const fn phase(&self) -> ReleaseTenantPreparationPhase {
        self.phase
    }
}

/// Exact evidence accepted after database postcondition verification.
pub struct VerifiedReleaseTenant<'a> {
    /// Odoo runtime subject digest.
    pub odoo_subject_digest: &'a str,
    /// Extension bundle subject digest.
    pub extension_subject_digest: &'a str,
    /// Exact installed addon versions.
    pub addon_versions: &'a BTreeMap<String, String>,
    /// Exact release-required postconditions.
    pub postconditions: &'a [Postcondition],
}

/// Closed legal advancement after one external preparation effect.
pub enum ReleaseTenantPreparationAdvance<'a> {
    /// Persist intent before maintenance and isolation begin.
    BeginIsolation,
    /// Record verified revocation of old runtime access.
    IsolationCompleted,
    /// Record the exact verified recovery point.
    BackupCompleted {
        /// Recovery point reserved by the admitted fleet snapshot.
        recovery_point_id: Uuid,
    },
    /// Record successful completion of the Odoo upgrade process.
    UpgradeCompleted,
    /// Record exact database verification evidence.
    VerificationCompleted(VerifiedReleaseTenant<'a>),
}

/// Closed observation or advancement result for tenant preparation.
pub enum ReleaseTenantPreparationOutcome {
    /// Exact authority and identity produced a usable snapshot.
    Ready(ReleaseTenantPreparation),
    /// The admitted release authority is no longer live or exact.
    AuthorityLost,
    /// Tenant or database identity differs from the admitted fleet snapshot.
    IdentityMismatch,
    /// Durable phase, version, or replay evidence is not the exact requested edge.
    PhaseConflict,
}

/// Closed failure classification for a preparation whose recovery was attempted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseTenantPreparationFailure {
    /// Fleet-wide recovery must verify all databases before any runtime restart.
    RecoveryRequired,
    /// The preparation effect failed and verified recovery completed.
    RolledBack,
    /// Both preparation and verified recovery failed.
    RollbackFailed,
}

impl ReleaseTenantPreparationFailure {
    const fn as_str(self) -> &'static str {
        match self {
            Self::RecoveryRequired => "release_recovery_required",
            Self::RolledBack => "release_preparation_failed_rolled_back",
            Self::RollbackFailed => "release_preparation_rollback_failed",
        }
    }
}

/// Closed result from authority-bound tenant preparation failure recording.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseTenantPreparationFailureOutcome {
    /// The exact failure was recorded.
    Recorded,
    /// The identical failure was already durably recorded.
    Replayed,
    /// The admitted release authority is no longer live or exact.
    AuthorityLost,
    /// Tenant or database identity differs from the admitted fleet snapshot.
    IdentityMismatch,
    /// Durable phase or failure evidence conflicts with this request.
    PhaseConflict,
}

/// Durable fleet run state read before materialization begins.
pub struct FleetRun {
    fleet_run_id: Uuid,
    release_id: String,
    state: String,
    tenant_snapshot: Value,
    fleet_generation: i64,
    evidence: Value,
}

impl FleetRun {
    /// Closed fleet state.
    #[must_use]
    pub fn state(&self) -> &str {
        &self.state
    }

    /// Canonical tenant snapshot.
    #[must_use]
    pub const fn tenant_snapshot(&self) -> &Value {
        &self.tenant_snapshot
    }

    /// Monotonic fleet generation.
    #[must_use]
    pub const fn fleet_generation(&self) -> i64 {
        self.fleet_generation
    }

    /// Stored terminal evidence for an active replay.
    #[must_use]
    pub const fn evidence(&self) -> &Value {
        &self.evidence
    }
}

/// Stored application-release materialization inputs.
pub struct ApplicationRelease {
    /// Signed manifest document.
    pub manifest: Value,
    /// Closed release status.
    pub status: String,
    /// Odoo subject digest bound to the manifest.
    pub odoo_subject_digest: String,
}

/// Stored inputs used to prepare the first shared runtime.
pub struct InitialApplicationRelease {
    /// Signed manifest document.
    pub manifest: Value,
    /// Closed release status.
    pub status: String,
    /// Odoo subject digest bound to the manifest.
    pub odoo_subject_digest: String,
    /// Canonical manifest digest bound to the driver request.
    pub manifest_digest: String,
}

/// A previously prepared initial runtime observed under live authority.
pub struct PreparedInitialRuntime {
    /// Odoo subject digest stored with the prepared runtime.
    pub odoo_subject_digest: String,
    /// Durable preparation evidence.
    pub evidence: Value,
}

/// Inputs for recording an externally verified initial runtime.
pub struct NewPreparedInitialRuntime<'a> {
    /// Selected reusable runtime slot.
    pub target_slot: &'a str,
    /// Exact application-release identity.
    pub release_id: &'a str,
    /// Active capability-registry version required by the manifest.
    pub registry_version: i32,
    /// Odoo runtime subject digest.
    pub odoo_subject_digest: &'a str,
    /// Odoo platform-manifest digest.
    pub odoo_manifest_digest: &'a str,
    /// Odoo image-config digest.
    pub odoo_config_digest: &'a str,
    /// Extension bundle subject digest.
    pub extension_subject_digest: &'a str,
    /// Extension platform-manifest digest.
    pub extension_manifest_digest: &'a str,
    /// Extension image-config digest.
    pub extension_config_digest: &'a str,
    /// Verified extension payload digest.
    pub payload_digest: &'a str,
    /// Materialized extension volume identity.
    pub extension_volume: &'a str,
    /// Qualified runtime and extension pair digest.
    pub pair_qualification_digest: &'a str,
    /// Required bridge contract digest.
    pub bridge_contract_digest: &'a str,
    /// Exact installed addon-version map.
    pub installed_addon_versions: &'a Value,
    /// Driver evidence recorded with the prepared runtime.
    pub evidence: &'a Value,
}

/// Closed result from the authority-fenced initial-runtime write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrepareInitialRuntimeOutcome {
    /// The exact live release authority recorded the prepared runtime.
    Recorded,
    /// The admitted release authority is no longer live or exact.
    AuthorityLost,
    /// The fleet is no longer empty or the registry is no longer active.
    NotPreparable,
    /// Both shared runtime slots are occupied by non-reusable state.
    SlotOccupied,
}

/// Closed reusable-slot selection under initial-release authority.
#[derive(Debug, PartialEq, Eq)]
pub enum InitialRuntimeSlotSelection {
    /// A reusable slot is available for the external runtime effect.
    Available(String),
    /// The admitted release authority is no longer live or exact.
    AuthorityLost,
    /// The fleet is no longer empty or the registry is no longer active.
    NotPreparable,
    /// Neither shared runtime slot is reusable.
    Unavailable,
}

/// Opaque runtime role derived from the release selected by durable authority.
#[derive(Debug, PartialEq, Eq)]
pub struct ReleaseRuntimeRole {
    name: String,
}

impl ReleaseRuntimeRole {
    /// Exact deployment-managed PostgreSQL role name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Closed observation of a deployment-managed release runtime role.
#[derive(Debug, PartialEq, Eq)]
pub enum RuntimeRoleObservation {
    /// The role already exists and its retained credential may be replayed.
    Present(ReleaseRuntimeRole),
    /// The role is absent and may be created after credential preparation.
    Absent(ReleaseRuntimeRole),
    /// The admitted release authority is no longer live or exact.
    AuthorityLost,
    /// The requested role was not derived from the authority's exact release.
    RoleMismatch,
}

/// Closed result from release runtime role creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeRoleCreation {
    /// The role was created while exact release authority was locked.
    Created,
    /// The admitted release authority is no longer live or exact.
    AuthorityLost,
    /// The opaque role belongs to a different durable release identity.
    RoleMismatch,
}

/// Opaque database identity isolated for one exact fleet release tenant.
pub struct IsolatedReleaseDatabase {
    adoption_id: Uuid,
    workshop_id: Uuid,
    database_id: Uuid,
    database_ref: String,
    runtime_role: String,
}

/// Closed result from changing one release tenant's database access.
pub enum ReleaseDatabaseIsolation {
    /// Exact durable identity was locked and database access was changed.
    Isolated(IsolatedReleaseDatabase),
    /// The admitted release authority is no longer live or exact.
    AuthorityLost,
    /// The tenant, database, or runtime role differs from durable release identity.
    IdentityMismatch,
}

/// Closed post-drain proof of one release database isolation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseDatabaseIsolationProof {
    /// Only the exact target runtime role retains database access.
    Verified,
    /// The admitted release authority is no longer live or exact.
    AuthorityLost,
    /// The isolated capability no longer matches durable release identity.
    IdentityMismatch,
    /// External database privileges do not match the isolated state.
    PrivilegeDrift,
}

/// Opaque rollback capability for one exact fleet release database.
pub struct ReleaseDatabaseRollback {
    adoption_id: Uuid,
    workshop_id: Uuid,
    database_id: Uuid,
    database_ref: String,
    recovery_point_id: Uuid,
    failed_runtime_role: String,
    prior_slot: String,
    prior_subject_digest: String,
    prior_runtime_role: String,
    recovery_storage_ref: String,
    recovery_component_scope: Vec<String>,
    recovery_format_version: String,
}

/// Opaque exact rollback admission that retains durable row locks across restore.
pub struct AdmittedReleaseDatabaseRollback<'a> {
    authority: Transaction<'a, Postgres>,
    rollback: ReleaseDatabaseRollback,
}

impl AdmittedReleaseDatabaseRollback<'_> {
    /// Exact workshop authorized for recovery restore.
    #[must_use]
    pub const fn workshop_id(&self) -> Uuid {
        self.rollback.workshop_id
    }

    /// Exact physical database authorized for recovery restore.
    #[must_use]
    pub fn database_ref(&self) -> &str {
        &self.rollback.database_ref
    }

    /// Authenticated recovery storage reference.
    #[must_use]
    pub fn recovery_storage_ref(&self) -> &str {
        &self.rollback.recovery_storage_ref
    }

    /// Authenticated recovery component scope.
    #[must_use]
    pub fn recovery_component_scope(&self) -> &[String] {
        &self.rollback.recovery_component_scope
    }

    /// Authenticated recovery format version.
    #[must_use]
    pub fn recovery_format_version(&self) -> &str {
        &self.rollback.recovery_format_version
    }
}

impl ReleaseDatabaseRollback {
    /// Exact workshop authenticated before recovery restore.
    #[must_use]
    pub const fn workshop_id(&self) -> Uuid {
        self.workshop_id
    }

    /// Exact physical database authenticated before recovery restore.
    #[must_use]
    pub fn database_ref(&self) -> &str {
        &self.database_ref
    }

    /// Previously active runtime slot used for the rollback smoke probe.
    #[must_use]
    pub fn prior_slot(&self) -> &str {
        &self.prior_slot
    }
}

/// Closed result from restoring database access to the prior runtime.
pub enum ReleaseDatabaseRollbackAdmission<'a> {
    /// Exact authority and identities are locked across the restore effect.
    Admitted(Box<AdmittedReleaseDatabaseRollback<'a>>),
    /// The admitted release authority is no longer live or exact.
    AuthorityLost,
    /// The tenant, database, failed role, or prior runtime identity differs.
    IdentityMismatch,
}

/// Closed post-drain proof of rollback database privileges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseDatabaseRollbackProof {
    /// The prior role can connect and the failed role cannot.
    Verified,
    /// The admitted release authority is no longer live or exact.
    AuthorityLost,
    /// The rollback capability no longer matches durable identity.
    IdentityMismatch,
    /// External database privileges differ from the rollback state.
    PrivilegeDrift,
}

/// Closed outcome from recording successful rollback evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseDatabaseRollbackRecording {
    /// Evidence was recorded for the exact adoption.
    Recorded,
    /// The admitted release authority is no longer live or exact.
    AuthorityLost,
    /// The rollback capability no longer matches durable identity.
    IdentityMismatch,
}

/// Inputs for one immutable fleet activation-publication intent.
pub struct NewActivationIntent<'a> {
    /// Fresh durable intent identity.
    pub id: Uuid,
    /// Selected inactive runtime slot.
    pub target_slot: &'a str,
    /// Odoo runtime subject identity.
    pub odoo_subject_digest: &'a str,
    /// Extension bundle subject identity.
    pub extension_subject_digest: &'a str,
    /// Qualified runtime/bundle pair identity.
    pub pair_qualification_digest: &'a str,
    /// Canonical prepared-tenant evidence.
    pub prepared_tenants: &'a Value,
    /// Exact gateway configuration to publish.
    pub gateway_configuration_digest: &'a str,
    /// Idempotent external publication action identity.
    pub driver_action_id: Uuid,
}

/// Durable activation-publication authority minted under a live release lease.
pub struct ActivationIntent {
    id: Uuid,
    fleet_run_id: Uuid,
    gateway_configuration_digest: String,
    driver_action_id: Uuid,
    prepared_tenants: Value,
    driver_fence_token: Option<i64>,
    target_slot: String,
    gateway_identity_version: Option<i16>,
}

impl ActivationIntent {
    /// Exact gateway configuration to publish.
    #[must_use]
    pub fn gateway_configuration_digest(&self) -> &str {
        &self.gateway_configuration_digest
    }

    /// Idempotent external publication action identity.
    #[must_use]
    pub const fn driver_action_id(&self) -> Uuid {
        self.driver_action_id
    }

    /// Canonical prepared-tenant evidence.
    #[must_use]
    pub const fn prepared_tenants(&self) -> &Value {
        &self.prepared_tenants
    }

    /// Durable release fence bound to the intent.
    #[must_use]
    pub const fn driver_fence_token(&self) -> Option<i64> {
        self.driver_fence_token
    }

    /// Selected runtime slot.
    #[must_use]
    pub fn target_slot(&self) -> &str {
        &self.target_slot
    }

    /// Closed gateway identity protocol version.
    #[must_use]
    pub const fn gateway_identity_version(&self) -> Option<i16> {
        self.gateway_identity_version
    }
}

/// Admits a release and mints authority only for an exact acquired response.
///
/// # Errors
///
/// Returns deterministic persistence or ambiguous-write failure.
pub async fn admit(
    store: &Store,
    request: &AdmissionRequest<'_>,
) -> Result<AdmissionResult, ReleaseOperationError> {
    // The durable function owns admission classification. In particular,
    // malformed and stale upstream authority have distinct public outcomes;
    // intercepting them here would collapse the existing HTTP contract.
    let row = if request.fleet_run_id.is_some() {
        sqlx::query_as::<
            _,
            (
                String,
                Option<Uuid>,
                Option<i64>,
                Option<Value>,
                Option<Vec<Uuid>>,
            ),
        >(
            "select outcome,driver_operation_id,fence_token,stored_response,reserved_workshops
         from control.admit_release_driver_operation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
        )
        .bind(request.control_operation_id)
        .bind(request.control_operation_attempt)
        .bind(request.control_operation_owner)
        .bind(request.idempotency_key)
        .bind(request.target_key)
        .bind(request.fleet_run_id)
        .bind(request.request_digest)
        .bind(request.instance_owner)
        .bind(request.execution_token)
        .bind(request.resource_lease_token)
        .bind(request.ttl_seconds)
        .bind(1_i16)
        .bind(2_i16)
        .fetch_one(store.pool())
        .await
        .map_err(mutation_error)?
    } else {
        sqlx::query_as::<
            _,
            (
                String,
                Option<Uuid>,
                Option<i64>,
                Option<Value>,
                Option<Vec<Uuid>>,
            ),
        >(
            "select outcome,driver_operation_id,fence_token,stored_response,reserved_workshops
         from control.admit_release_driver_operation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
        )
        .bind(request.control_operation_id)
        .bind(request.control_operation_attempt)
        .bind(request.control_operation_owner)
        .bind(request.idempotency_key)
        .bind(request.target_key)
        .bind(request.fleet_run_id)
        .bind(request.request_digest)
        .bind(request.instance_owner)
        .bind(request.execution_token)
        .bind(request.resource_lease_token)
        .bind(request.ttl_seconds)
        .bind(1_i16)
        .fetch_one(store.pool())
        .await
        .map_err(mutation_error)?
    };
    let authority = (row.0 == "acquired")
        .then(|| {
            Some(Lease {
                driver_operation_id: row.1?,
                control_operation_id: request.control_operation_id,
                control_operation_attempt: request.control_operation_attempt,
                control_operation_owner: request.control_operation_owner.to_owned(),
                instance_owner: request.instance_owner,
                execution_token: request.execution_token,
                resource_lease_token: request.resource_lease_token,
                fence_token: row.2?,
                fleet_run_id: request.fleet_run_id,
            })
        })
        .flatten();
    Ok(AdmissionResult {
        outcome: row.0,
        stored_response: row.3,
        reserved_workshops: row.4.unwrap_or_default(),
        authority,
    })
}

/// Renews exact release authority.
pub async fn renew(
    store: &Store,
    lease: &Lease,
    ttl_seconds: i32,
) -> Result<bool, ReleaseOperationError> {
    if !(60..=1_200).contains(&ttl_seconds) {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    sqlx::query_scalar("select control.renew_release_driver_lease($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(lease.driver_operation_id)
        .bind(lease.control_operation_id)
        .bind(lease.control_operation_attempt)
        .bind(lease.control_operation_owner.as_str())
        .bind(lease.instance_owner)
        .bind(lease.execution_token)
        .bind(lease.resource_lease_token)
        .bind(lease.fence_token)
        .bind(ttl_seconds)
        .fetch_one(store.pool())
        .await
        .map_err(mutation_error)
}

/// Admits one immutable extension-volume preparation under the exact release fence.
pub async fn admit_extension_volume_preparation(
    store: &Store,
    lease: &Lease,
    request: &ExtensionVolumePreparationRequest<'_>,
) -> Result<ExtensionVolumeAdmission, ReleaseOperationError> {
    // The definer helper locks the upstream operation and shared resource in
    // recovery's order without granting direct lease-table UPDATE privileges.
    // The locks remain held by this transaction until the barrier commits.
    let mut transaction = store.begin().await?;
    let authorized = sqlx::query_scalar::<_, bool>(
        "select control.lock_release_preparation_authority($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_one(&mut *transaction)
    .await
    .map_err(mutation_error)?;
    if !authorized {
        return Ok(ExtensionVolumeAdmission::AuthorityLost);
    }
    let row = sqlx::query_as::<_, (bool, Option<String>, Option<String>, Option<String>, Option<Uuid>, Option<Uuid>)>(
        "with authority as (
           select 1
             from control.deployment_driver_operations driver
             join control.operations operation on operation.id=driver.control_operation_id
             join control.deployment_driver_resource_leases resource
               on resource.resource_key='runtime/shared-odoo'
              and resource.driver_operation_id=driver.id
            where driver.id=$6 and driver.action='release'
              and driver.control_operation_id=$7
              and driver.control_operation_attempt=$8
              and driver.control_operation_lease_owner=$9
              and driver.execution_token=$5 and driver.state='in_progress'
              and driver.lease_expires_at>clock_timestamp()
              and operation.id=$7 and operation.state='in_flight'
              and operation.attempt=$8 and operation.leased_by=$9
              and operation.lease_expires_at>clock_timestamp()
              and resource.state='held' and resource.authority_kind='release'
              and resource.lease_owner=$10 and resource.lease_token=$11
              and resource.fence_token=$12 and resource.lease_expires_at>clock_timestamp()
              and (($13::uuid is null and driver.target_key='initial/'||$2)
                or ($13::uuid is not null and driver.target_key='fleet/'||$13::text
                  and exists(select 1 from control.release_fleet_runs fleet
                              where fleet.id=$13 and fleet.operation_id=$7
                                and fleet.release_id=$2)))
         ), prior as materialized (
           select preparation.release_id,preparation.extension_manifest_digest,
                  preparation.payload_digest,preparation.lease_id
             from control.extension_volume_preparations preparation
            where preparation.volume_name=$1 and exists(select 1 from authority)
            for update
         ), admitted as (
           insert into control.extension_volume_preparations(
             volume_name,release_id,extension_manifest_digest,payload_digest,lease_id,lease_expires_at)
           select $1,$2,$3,$4,$5,clock_timestamp()+interval '2 hours' from authority
           on conflict(volume_name) do update set
             release_id=excluded.release_id,lease_id=excluded.lease_id,
             lease_expires_at=excluded.lease_expires_at,verified_at=null,updated_at=now()
           where control.extension_volume_preparations.extension_manifest_digest=excluded.extension_manifest_digest
             and control.extension_volume_preparations.payload_digest=excluded.payload_digest
             and (control.extension_volume_preparations.lease_id=excluded.lease_id
               or control.extension_volume_preparations.lease_expires_at<=now()
               or control.extension_volume_preparations.verified_at is not null)
           returning lease_id
         )
         select exists(select 1 from authority),prior.release_id,
                prior.extension_manifest_digest,prior.payload_digest,prior.lease_id,
                (select lease_id from admitted)
           from (values(1)) singleton(value) left join prior on true",
    )
    .bind(request.volume_name)
    .bind(request.release_id)
    .bind(request.extension_manifest_digest)
    .bind(request.payload_digest)
    .bind(lease.execution_token)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .bind(lease.fleet_run_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(mutation_error)?;
    if !row.0 {
        return Ok(ExtensionVolumeAdmission::AuthorityLost);
    }
    let exact_prior = row.1.as_deref().is_some_and(|release_id| {
        release_id == request.release_id
            && row.2.as_deref() == Some(request.extension_manifest_digest)
            && row.3.as_deref() == Some(request.payload_digest)
    });
    let Some(admitted_lease) = row.5 else {
        return Ok(if exact_prior {
            ExtensionVolumeAdmission::Busy
        } else {
            ExtensionVolumeAdmission::IdentityConflict
        });
    };
    // This retained marker survives preparation GC. A lost commit response
    // never authorizes effects, and recovery must refuse a committed marker.
    let marked = sqlx::query_scalar::<_, bool>(
        "select control.mark_release_preparation_effects_started($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .bind(request.volume_name)
    .fetch_one(&mut *transaction)
    .await
    .map_err(mutation_error)?;
    if !marked {
        return Ok(ExtensionVolumeAdmission::AuthorityLost);
    }
    transaction.commit().await.map_err(mutation_error)?;
    let preparation = ExtensionVolumePreparation {
        volume_name: request.volume_name.to_owned(),
        release_id: request.release_id.to_owned(),
        extension_manifest_digest: request.extension_manifest_digest.to_owned(),
        payload_digest: request.payload_digest.to_owned(),
        lease_id: admitted_lease,
    };
    Ok(if exact_prior && row.4 == Some(admitted_lease) {
        ExtensionVolumeAdmission::Replayed(preparation)
    } else {
        ExtensionVolumeAdmission::Acquired(preparation)
    })
}

/// Records successful read-only verification under an exact live preparation capability.
pub async fn record_verified_extension_volume(
    store: &Store,
    lease: &Lease,
    preparation: &ExtensionVolumePreparation,
) -> Result<ExtensionVolumeVerification, ReleaseOperationError> {
    let (authorized, exact, already_verified, recorded) =
        sqlx::query_as::<_, (bool, bool, bool, bool)>(
            "with authority as (
           select 1
             from control.deployment_driver_operations driver
             join control.operations operation on operation.id=driver.control_operation_id
             join control.deployment_driver_resource_leases resource
               on resource.resource_key='runtime/shared-odoo'
              and resource.driver_operation_id=driver.id
            where driver.id=$6 and driver.action='release'
              and driver.control_operation_id=$7
              and driver.control_operation_attempt=$8
              and driver.control_operation_lease_owner=$9
              and driver.execution_token=$5 and driver.state='in_progress'
              and driver.lease_expires_at>now()
              and operation.id=$7 and operation.state='in_flight'
              and operation.attempt=$8 and operation.leased_by=$9
              and operation.lease_expires_at>now()
              and resource.state='held' and resource.authority_kind='release'
              and resource.lease_owner=$10 and resource.lease_token=$11
              and resource.fence_token=$12 and resource.lease_expires_at>now()
         ), prior as materialized (
           select verified_at,lease_expires_at
             from control.extension_volume_preparations
            where volume_name=$1 and release_id=$2
              and extension_manifest_digest=$3 and payload_digest=$4 and lease_id=$5
              and exists(select 1 from authority)
            for update
         ), recorded as (
           update control.extension_volume_preparations preparation
              set verified_at=now(),updated_at=now()
            where preparation.volume_name=$1 and preparation.release_id=$2
              and preparation.extension_manifest_digest=$3 and preparation.payload_digest=$4
              and preparation.lease_id=$5 and preparation.lease_expires_at>now()
              and preparation.verified_at is null and exists(select 1 from authority)
           returning 1
         )
         select exists(select 1 from authority),exists(select 1 from prior),
                coalesce((select verified_at is not null from prior),false),
                exists(select 1 from recorded)",
        )
        .bind(&preparation.volume_name)
        .bind(&preparation.release_id)
        .bind(&preparation.extension_manifest_digest)
        .bind(&preparation.payload_digest)
        .bind(preparation.lease_id)
        .bind(lease.driver_operation_id)
        .bind(lease.control_operation_id)
        .bind(lease.control_operation_attempt)
        .bind(lease.control_operation_owner.as_str())
        .bind(lease.instance_owner)
        .bind(lease.resource_lease_token)
        .bind(lease.fence_token)
        .fetch_one(store.pool())
        .await
        .map_err(mutation_error)?;
    Ok(if !authorized {
        ExtensionVolumeVerification::AuthorityLost
    } else if recorded {
        ExtensionVolumeVerification::Recorded
    } else if exact && already_verified {
        ExtensionVolumeVerification::Replayed
    } else {
        ExtensionVolumeVerification::LeaseLost
    })
}

/// Claims the next unreferenced extension volume owned by a terminal failed release.
pub async fn claim_failed_extension_volume_gc(
    store: &Store,
    lease: &Lease,
    claim_token: Uuid,
) -> Result<ExtensionVolumeGcClaimOutcome, ReleaseOperationError> {
    if claim_token.is_nil() {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    let row = sqlx::query_as::<
        _,
        (
            bool,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<Uuid>,
            bool,
        ),
    >(
        "with authority as (
           select 1
             from control.deployment_driver_operations driver
             join control.operations operation on operation.id=driver.control_operation_id
             join control.deployment_driver_resource_leases resource
               on resource.resource_key='runtime/shared-odoo'
              and resource.driver_operation_id=driver.id
            where driver.id=$2 and driver.action='release'
              and driver.control_operation_id=$3
              and driver.control_operation_attempt=$4
              and driver.control_operation_lease_owner=$5
              and driver.execution_token=$6 and driver.state='in_progress'
              and driver.lease_expires_at>now()
              and operation.id=$3 and operation.state='in_flight'
              and operation.attempt=$4 and operation.leased_by=$5
              and operation.lease_expires_at>now()
              and resource.state='held' and resource.authority_kind='release'
              and resource.lease_owner=$7 and resource.lease_token=$8
              and resource.fence_token=$9 and resource.lease_expires_at>now()
         ), replay as materialized (
           select preparation.volume_name,preparation.release_id,
                  preparation.extension_manifest_digest,preparation.payload_digest,
                  preparation.lease_id,true as replayed
             from control.extension_volume_preparations preparation
             join control.application_releases release on release.id=preparation.release_id
            where preparation.lease_id=$1 and preparation.lease_expires_at>now()
              and release.status='failed'
              and not exists(select 1 from control.runtime_release_slots runtime
                              where runtime.extension_volume=preparation.volume_name)
              and exists(select 1 from authority)
            for update of preparation
         ), candidate as materialized (
           select preparation.volume_name
             from control.extension_volume_preparations preparation
             join control.application_releases release on release.id=preparation.release_id
            where preparation.lease_expires_at<=now() and release.status='failed'
              and not exists(select 1 from control.runtime_release_slots runtime
                              where runtime.extension_volume=preparation.volume_name)
              and not exists(select 1 from replay) and exists(select 1 from authority)
            order by preparation.updated_at,preparation.volume_name
            for update of preparation skip locked limit 1
         ), claimed as (
           update control.extension_volume_preparations preparation
              set lease_id=$1,lease_expires_at=now()+interval '10 minutes',updated_at=now()
             from candidate
            where preparation.volume_name=candidate.volume_name
              and not exists(select 1 from control.runtime_release_slots runtime
                              where runtime.extension_volume=preparation.volume_name)
           returning preparation.volume_name,preparation.release_id,
                     preparation.extension_manifest_digest,preparation.payload_digest,
                     preparation.lease_id,false as replayed
         ), result as (
           select * from replay union all select * from claimed
         )
         select exists(select 1 from authority),result.volume_name,result.release_id,
                result.extension_manifest_digest,result.payload_digest,result.lease_id,
                coalesce(result.replayed,false)
           from (values(1)) singleton(value) left join result on true",
    )
    .bind(claim_token)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.execution_token)
    .bind(lease.instance_owner)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    if !row.0 {
        return Ok(ExtensionVolumeGcClaimOutcome::AuthorityLost);
    }
    let (
        Some(volume_name),
        Some(release_id),
        Some(extension_manifest_digest),
        Some(payload_digest),
        Some(lease_id),
    ) = (row.1, row.2, row.3, row.4, row.5)
    else {
        return Ok(ExtensionVolumeGcClaimOutcome::Empty);
    };
    let claim = ExtensionVolumeGcClaim {
        volume_name,
        release_id,
        extension_manifest_digest,
        payload_digest,
        lease_id,
    };
    Ok(if row.6 {
        ExtensionVolumeGcClaimOutcome::Replayed(claim)
    } else {
        ExtensionVolumeGcClaimOutcome::Claimed(claim)
    })
}

/// Finalizes a claim only after Docker reported definite deletion or absence.
pub async fn complete_extension_volume_gc(
    store: &Store,
    lease: &Lease,
    claim: &ExtensionVolumeGcClaim,
) -> Result<ExtensionVolumeGcCompletion, ReleaseOperationError> {
    let (authorized, present, completed) = sqlx::query_as::<_, (bool, bool, bool)>(
        "with authority as (
           select 1
             from control.deployment_driver_operations driver
             join control.operations operation on operation.id=driver.control_operation_id
             join control.deployment_driver_resource_leases resource
               on resource.resource_key='runtime/shared-odoo'
              and resource.driver_operation_id=driver.id
            where driver.id=$6 and driver.action='release'
              and driver.control_operation_id=$7
              and driver.control_operation_attempt=$8
              and driver.control_operation_lease_owner=$9
              and driver.execution_token=$10 and driver.state='in_progress'
              and driver.lease_expires_at>now()
              and operation.id=$7 and operation.state='in_flight'
              and operation.attempt=$8 and operation.leased_by=$9
              and operation.lease_expires_at>now()
              and resource.state='held' and resource.authority_kind='release'
              and resource.lease_owner=$11 and resource.lease_token=$12
              and resource.fence_token=$13 and resource.lease_expires_at>now()
         ), prior as materialized (
           select 1 from control.extension_volume_preparations
            where volume_name=$1 and exists(select 1 from authority) for update
         ), completed as (
           delete from control.extension_volume_preparations preparation
           using control.application_releases release
            where preparation.volume_name=$1 and preparation.release_id=$2
              and preparation.extension_manifest_digest=$3 and preparation.payload_digest=$4
              and preparation.lease_id=$5 and preparation.lease_expires_at>now()
              and release.id=preparation.release_id
              and release.status='failed' and exists(select 1 from authority)
              and not exists(select 1 from control.runtime_release_slots runtime
                              where runtime.extension_volume=preparation.volume_name)
           returning 1
         )
         select exists(select 1 from authority),exists(select 1 from prior),
                exists(select 1 from completed)",
    )
    .bind(&claim.volume_name)
    .bind(&claim.release_id)
    .bind(&claim.extension_manifest_digest)
    .bind(&claim.payload_digest)
    .bind(claim.lease_id)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.execution_token)
    .bind(lease.instance_owner)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    Ok(if !authorized {
        ExtensionVolumeGcCompletion::AuthorityLost
    } else if completed {
        ExtensionVolumeGcCompletion::Completed
    } else if !present {
        ExtensionVolumeGcCompletion::Replayed
    } else {
        ExtensionVolumeGcCompletion::ClaimLost
    })
}

/// Reads the fleet tenant snapshot under exact admitted release authority.
///
/// # Errors
///
/// Returns a deterministic persistence failure when durable authority or fleet
/// identity no longer matches.
pub async fn tenants(
    store: &Store,
    lease: &Lease,
    fleet_run_id: Uuid,
    release_id: &str,
) -> Result<Vec<ReleaseTenant>, ReleaseOperationError> {
    if lease.fleet_run_id != Some(fleet_run_id) {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    sqlx::query_as(
        "select * from control.read_release_driver_tenants(
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(fleet_run_id)
    .bind(release_id)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_all(store.pool())
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))
}

type LockedTenantPreparation = (
    String,
    i64,
    Value,
    Option<time::OffsetDateTime>,
    Option<time::OffsetDateTime>,
    Option<String>,
);

async fn locked_tenant_preparation(
    transaction: &mut Transaction<'_, Postgres>,
    lease: &Lease,
    tenant: &ReleaseTenant,
    release_id: &str,
) -> Result<Option<LockedTenantPreparation>, ReleaseOperationError> {
    sqlx::query_as(
        "select adoption.state,adoption.version,adoption.evidence,
                adoption.started_at,adoption.verified_at,adoption.failure_class
           from control.tenant_release_adoptions adoption
           join control.odoo_databases database
             on database.id=adoption.database_id
            and database.workshop_id=adoption.workshop_id
           join control.workshop_recovery_points recovery
             on recovery.id=adoption.backup_recovery_id
            and recovery.workshop_id=adoption.workshop_id
            and recovery.database_id=adoption.database_id
           join control.release_fleet_runs fleet
             on fleet.id=$10 and fleet.operation_id=adoption.operation_id
            and fleet.release_id=adoption.release_id
          where adoption.id=$1 and adoption.workshop_id=$2
            and adoption.database_id=$3 and adoption.release_id=$4
            and adoption.operation_id=$5 and database.database_ref=$6
            and database.public_hostname=$7 and recovery.id=$8
            and recovery.component_scope=$9
            and fleet.tenant_snapshot @> jsonb_build_array(jsonb_build_object(
                  'workshop_id',$2::uuid,'database_id',$3::uuid,'database_ref',$6::text))
          for update of adoption,database,recovery",
    )
    .bind(tenant.id)
    .bind(tenant.workshop_id)
    .bind(tenant.database_id)
    .bind(release_id)
    .bind(lease.control_operation_id)
    .bind(&tenant.database_ref)
    .bind(&tenant.public_hostname)
    .bind(tenant.backup_recovery_id)
    .bind(&tenant.component_scope)
    .bind(lease.fleet_run_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))
}

async fn locked_backup_recovery_is_usable(
    transaction: &mut Transaction<'_, Postgres>,
    tenant: &ReleaseTenant,
) -> Result<bool, ReleaseOperationError> {
    sqlx::query_scalar(
        "select kind='backup' and state='ready' and ready_at is not null
                and (expires_at is null or expires_at>now())
                and verification_state='verified' and verified_at is not null
                and storage_ref is not null and btrim(storage_ref)<>''
                and format_version='mb-workshop-recovery-v2'
           from control.workshop_recovery_points
          where id=$1 and workshop_id=$2 and database_id=$3
          for share",
    )
    .bind(tenant.backup_recovery_id)
    .bind(tenant.workshop_id)
    .bind(tenant.database_id)
    .fetch_optional(&mut **transaction)
    .await
    .map(|usable| usable.unwrap_or(false))
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))
}

fn preparation_from_locked(
    tenant: &ReleaseTenant,
    release_id: String,
    phase: ReleaseTenantPreparationPhase,
    version: i64,
) -> ReleaseTenantPreparation {
    ReleaseTenantPreparation {
        adoption_id: tenant.id,
        workshop_id: tenant.workshop_id,
        database_id: tenant.database_id,
        database_ref: tenant.database_ref.clone(),
        release_id,
        phase,
        version,
    }
}

fn preparation_matches_tenant(
    preparation: &ReleaseTenantPreparation,
    tenant: &ReleaseTenant,
) -> bool {
    preparation.adoption_id == tenant.id
        && preparation.workshop_id == tenant.workshop_id
        && preparation.database_id == tenant.database_id
        && preparation.database_ref == tenant.database_ref
}

fn tenant_mutation_commit(error: PersistenceError) -> ReleaseOperationError {
    if error == PersistenceError::AmbiguousCommit {
        ReleaseOperationError::OutcomeUnknown
    } else {
        ReleaseOperationError::Persistence(error)
    }
}

/// Observes the exact resumable tenant preparation under live release authority.
pub async fn release_tenant_preparation(
    tenant_store: &TenantStore,
    lease: &Lease,
    tenant: &ReleaseTenant,
) -> Result<ReleaseTenantPreparationOutcome, ReleaseOperationError> {
    if lease.fleet_run_id.is_none() {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    let mut transaction = tenant_store.begin(tenant.workshop_id).await?;
    let Some((release_id, _)) =
        locked_release_database_authority(transaction.as_transaction(), lease).await?
    else {
        transaction.commit().await?;
        return Ok(ReleaseTenantPreparationOutcome::AuthorityLost);
    };
    let Some((state, version, _, _, _, _)) =
        locked_tenant_preparation(transaction.as_transaction(), lease, tenant, &release_id).await?
    else {
        transaction.commit().await?;
        return Ok(ReleaseTenantPreparationOutcome::IdentityMismatch);
    };
    let Some(phase) = ReleaseTenantPreparationPhase::parse(&state) else {
        transaction.commit().await?;
        return Ok(ReleaseTenantPreparationOutcome::PhaseConflict);
    };
    transaction.commit().await?;
    Ok(ReleaseTenantPreparationOutcome::Ready(
        preparation_from_locked(tenant, release_id, phase, version),
    ))
}

/// Reads the immutable required addon set captured before tenant upgrade.
pub async fn required_tenant_addons(
    tenant_store: &TenantStore,
    workshop: Uuid,
    adoption: Uuid,
) -> Result<Option<BTreeMap<String, String>>, ReleaseOperationError> {
    let mut tx = tenant_store.begin(workshop).await?;
    let value: Option<Value> = sqlx::query_scalar(
        "select evidence->'required_addon_versions' from control.tenant_release_adoptions where id=$1 and workshop_id=$2")
        .bind(adoption).bind(workshop).fetch_optional(&mut *tx).await
        .map_err(mutation_error)?.flatten();
    tx.commit().await?;
    value
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| ReleaseOperationError::InvalidRequest)
}

/// Records the frozen installed-module target under the exact release authority.
/// Replays must match; an upgrade can never invent a new expectation afterward.
pub async fn record_required_tenant_addons(
    tenant_store: &TenantStore,
    lease: &Lease,
    tenant: &ReleaseTenant,
    required: &BTreeMap<String, String>,
) -> Result<(), ReleaseOperationError> {
    if required.is_empty() {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    let mut tx = tenant_store.begin(tenant.workshop_id).await?;
    let (release_id, _) = locked_release_database_authority(tx.as_transaction(), lease)
        .await?
        .ok_or(ReleaseOperationError::InvalidRequest)?;
    let (phase, _, evidence, _, _, _) =
        locked_tenant_preparation(tx.as_transaction(), lease, tenant, &release_id)
            .await?
            .ok_or(ReleaseOperationError::InvalidRequest)?;
    let value =
        serde_json::to_value(required).map_err(|_| ReleaseOperationError::InvalidRequest)?;
    if let Some(existing) = evidence.get("required_addon_versions") {
        if existing != &value {
            return Err(ReleaseOperationError::InvalidRequest);
        }
    } else {
        if !matches!(phase.as_str(), "pending" | "isolating" | "backing_up") {
            return Err(ReleaseOperationError::InvalidRequest);
        }
        sqlx::query("update control.tenant_release_adoptions set version=version+1,evidence=evidence || jsonb_build_object('required_addon_versions',$3::jsonb) where id=$1 and workshop_id=$2")
            .bind(tenant.id).bind(tenant.workshop_id).bind(value).execute(&mut *tx).await.map_err(mutation_error)?;
    }
    tx.commit().await.map_err(tenant_mutation_commit)
}

/// Durably marks possible database mutation before dispatching the upgrade job.
pub async fn mark_tenant_upgrade_started(
    tenant_store: &TenantStore,
    lease: &Lease,
    tenant: &ReleaseTenant,
) -> Result<(), ReleaseOperationError> {
    let mut tx = tenant_store.begin(tenant.workshop_id).await?;
    let (release_id, _) = locked_release_database_authority(tx.as_transaction(), lease)
        .await?
        .ok_or(ReleaseOperationError::InvalidRequest)?;
    let (phase, _, evidence, _, _, _) =
        locked_tenant_preparation(tx.as_transaction(), lease, tenant, &release_id)
            .await?
            .ok_or(ReleaseOperationError::InvalidRequest)?;
    if phase != "upgrading"
        || evidence.get("verified_recovery_point_id")
            != Some(&serde_json::json!(tenant.backup_recovery_id))
    {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    sqlx::query("update control.tenant_release_adoptions set version=version+1,evidence=evidence || '{\"upgrade_started\":true}'::jsonb where id=$1 and workshop_id=$2")
        .bind(tenant.id).bind(tenant.workshop_id).execute(&mut *tx).await.map_err(mutation_error)?;
    tx.commit().await.map_err(tenant_mutation_commit)
}

fn preparation_advance_contract(
    advance: &ReleaseTenantPreparationAdvance<'_>,
) -> (
    ReleaseTenantPreparationPhase,
    ReleaseTenantPreparationPhase,
    Value,
) {
    match advance {
        ReleaseTenantPreparationAdvance::BeginIsolation => (
            ReleaseTenantPreparationPhase::Pending,
            ReleaseTenantPreparationPhase::Isolating,
            serde_json::json!({}),
        ),
        ReleaseTenantPreparationAdvance::IsolationCompleted => (
            ReleaseTenantPreparationPhase::Isolating,
            ReleaseTenantPreparationPhase::BackingUp,
            serde_json::json!({"old_runtime_access_revoked":true}),
        ),
        ReleaseTenantPreparationAdvance::BackupCompleted { recovery_point_id } => (
            ReleaseTenantPreparationPhase::BackingUp,
            ReleaseTenantPreparationPhase::Upgrading,
            serde_json::json!({"verified_recovery_point_id":recovery_point_id}),
        ),
        ReleaseTenantPreparationAdvance::UpgradeCompleted => (
            ReleaseTenantPreparationPhase::Upgrading,
            ReleaseTenantPreparationPhase::Verifying,
            serde_json::json!({}),
        ),
        ReleaseTenantPreparationAdvance::VerificationCompleted(verified) => (
            ReleaseTenantPreparationPhase::Verifying,
            ReleaseTenantPreparationPhase::Prepared,
            serde_json::json!({
                "odoo_subject_digest":verified.odoo_subject_digest,
                "extension_subject_digest":verified.extension_subject_digest,
                "addon_versions":verified.addon_versions,
                "postconditions":verified.postconditions,
            }),
        ),
    }
}

fn evidence_contains(stored: &Value, expected: &Value) -> bool {
    let (Some(stored), Some(expected)) = (stored.as_object(), expected.as_object()) else {
        return false;
    };
    expected
        .iter()
        .all(|(key, value)| stored.get(key) == Some(value))
}

/// Advances one exact preparation edge after its external effect is verified.
pub async fn advance_release_tenant_preparation(
    tenant_store: &TenantStore,
    lease: &Lease,
    tenant: &ReleaseTenant,
    preparation: &ReleaseTenantPreparation,
    advance: ReleaseTenantPreparationAdvance<'_>,
) -> Result<ReleaseTenantPreparationOutcome, ReleaseOperationError> {
    if lease.fleet_run_id.is_none() || !preparation_matches_tenant(preparation, tenant) {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    let (from, to, evidence) = preparation_advance_contract(&advance);
    if preparation.phase != from
        || matches!(
            advance,
            ReleaseTenantPreparationAdvance::BackupCompleted { recovery_point_id }
                if recovery_point_id != tenant.backup_recovery_id
        )
    {
        return Ok(ReleaseTenantPreparationOutcome::PhaseConflict);
    }

    let mut transaction = tenant_store.begin(tenant.workshop_id).await?;
    let Some((release_id, _)) =
        locked_release_database_authority(transaction.as_transaction(), lease).await?
    else {
        transaction.commit().await?;
        return Ok(ReleaseTenantPreparationOutcome::AuthorityLost);
    };
    if release_id != preparation.release_id {
        transaction.commit().await?;
        return Ok(ReleaseTenantPreparationOutcome::IdentityMismatch);
    }
    let Some((state, version, stored_evidence, started_at, verified_at, _)) =
        locked_tenant_preparation(transaction.as_transaction(), lease, tenant, &release_id).await?
    else {
        transaction.commit().await?;
        return Ok(ReleaseTenantPreparationOutcome::IdentityMismatch);
    };
    if matches!(
        advance,
        ReleaseTenantPreparationAdvance::BackupCompleted { .. }
    ) && !locked_backup_recovery_is_usable(transaction.as_transaction(), tenant).await?
    {
        transaction.commit().await?;
        return Ok(ReleaseTenantPreparationOutcome::PhaseConflict);
    }

    if state == to.as_str() {
        let exact_replay = version == preparation.version + 1
            && evidence_contains(&stored_evidence, &evidence)
            && (to != ReleaseTenantPreparationPhase::Isolating || started_at.is_some())
            && (to != ReleaseTenantPreparationPhase::Prepared || verified_at.is_some());
        transaction.commit().await?;
        return Ok(if exact_replay {
            ReleaseTenantPreparationOutcome::Ready(preparation_from_locked(
                tenant, release_id, to, version,
            ))
        } else {
            ReleaseTenantPreparationOutcome::PhaseConflict
        });
    }
    if state != from.as_str() || version != preparation.version {
        transaction.commit().await?;
        return Ok(ReleaseTenantPreparationOutcome::PhaseConflict);
    }

    let changed = sqlx::query(
        "update control.tenant_release_adoptions
            set state=$4,version=version+1,
                started_at=case when $4='isolating' then coalesce(started_at,now()) else started_at end,
                verified_at=case when $4='prepared' then now() else verified_at end,
                evidence=evidence || $6
          where id=$1 and workshop_id=$2 and state=$3 and version=$5",
    )
    .bind(tenant.id)
    .bind(tenant.workshop_id)
    .bind(from.as_str())
    .bind(to.as_str())
    .bind(preparation.version)
    .bind(&evidence)
    .execute(&mut *transaction)
    .await
    .map_err(mutation_error)?
    .rows_affected();
    if changed != 1 {
        transaction.rollback().await?;
        return Ok(ReleaseTenantPreparationOutcome::PhaseConflict);
    }
    transaction.commit().await.map_err(tenant_mutation_commit)?;
    Ok(ReleaseTenantPreparationOutcome::Ready(
        preparation_from_locked(tenant, release_id, to, version + 1),
    ))
}

/// Records an exact preparation failure under a current release fence.
pub async fn fail_release_tenant_preparation(
    tenant_store: &TenantStore,
    lease: &Lease,
    tenant: &ReleaseTenant,
    failure: ReleaseTenantPreparationFailure,
) -> Result<ReleaseTenantPreparationFailureOutcome, ReleaseOperationError> {
    if lease.fleet_run_id.is_none() {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    let mut transaction = tenant_store.begin(tenant.workshop_id).await?;
    let Some((release_id, _)) =
        locked_release_database_authority(transaction.as_transaction(), lease).await?
    else {
        transaction.commit().await?;
        return Ok(ReleaseTenantPreparationFailureOutcome::AuthorityLost);
    };
    let Some((state, version, _, _, _, stored_failure)) =
        locked_tenant_preparation(transaction.as_transaction(), lease, tenant, &release_id).await?
    else {
        transaction.commit().await?;
        return Ok(ReleaseTenantPreparationFailureOutcome::IdentityMismatch);
    };
    if state == "failed" {
        transaction.commit().await?;
        return Ok(if stored_failure.as_deref() == Some(failure.as_str()) {
            ReleaseTenantPreparationFailureOutcome::Replayed
        } else {
            ReleaseTenantPreparationFailureOutcome::PhaseConflict
        });
    }
    if !matches!(
        ReleaseTenantPreparationPhase::parse(&state),
        Some(
            ReleaseTenantPreparationPhase::Pending
                | ReleaseTenantPreparationPhase::Isolating
                | ReleaseTenantPreparationPhase::BackingUp
                | ReleaseTenantPreparationPhase::Upgrading
                | ReleaseTenantPreparationPhase::Verifying
        )
    ) {
        transaction.commit().await?;
        return Ok(ReleaseTenantPreparationFailureOutcome::PhaseConflict);
    }

    let changed = sqlx::query(
        "update control.tenant_release_adoptions
            set state='failed',failure_class=$4,version=version+1
          where id=$1 and workshop_id=$2 and state=$3 and version=$5",
    )
    .bind(tenant.id)
    .bind(tenant.workshop_id)
    .bind(&state)
    .bind(failure.as_str())
    .bind(version)
    .execute(&mut *transaction)
    .await
    .map_err(mutation_error)?
    .rows_affected();
    if changed != 1 {
        transaction.rollback().await?;
        return Ok(ReleaseTenantPreparationFailureOutcome::PhaseConflict);
    }
    transaction.commit().await.map_err(tenant_mutation_commit)?;
    Ok(ReleaseTenantPreparationFailureOutcome::Recorded)
}

/// Reads an exact fleet run under admitted release authority.
pub async fn fleet_run(
    store: &Store,
    lease: &Lease,
    fleet_run_id: Uuid,
    release_id: &str,
) -> Result<Option<FleetRun>, ReleaseOperationError> {
    if lease.fleet_run_id != Some(fleet_run_id) {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    sqlx::query_as::<_, (String, Value, i64, Value)>(
        "select fleet.state,fleet.tenant_snapshot,fleet.fleet_generation,fleet.evidence
           from control.release_fleet_runs fleet
           join control.operations operation on operation.id=fleet.operation_id
           join control.deployment_driver_operations driver
             on driver.id=$3 and driver.control_operation_id=operation.id
           join control.deployment_driver_resource_leases resource
             on resource.resource_key='runtime/shared-odoo'
            and resource.driver_operation_id=driver.id
          where fleet.id=$1 and fleet.release_id=$2
            and operation.id=$4 and operation.state='in_flight'
            and operation.attempt=$5 and operation.leased_by=$6
            and operation.lease_expires_at>now()
            and driver.state='in_progress' and driver.control_operation_attempt=$5
            and driver.control_operation_lease_owner=$6
            and driver.execution_token=$8 and driver.lease_expires_at>now()
            and resource.state='held' and resource.authority_kind='release'
            and resource.lease_owner=$7 and resource.lease_token=$9
            and resource.fence_token=$10 and resource.lease_expires_at>now()",
    )
    .bind(fleet_run_id)
    .bind(release_id)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_optional(store.pool())
    .await
    .map(|row| {
        row.map(|row| FleetRun {
            fleet_run_id,
            release_id: release_id.to_owned(),
            state: row.0,
            tenant_snapshot: row.1,
            fleet_generation: row.2,
            evidence: row.3,
        })
    })
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))
}

/// Binds a preparing or activating fleet run to the exact release fence.
pub async fn fence_fleet_run(
    store: &Store,
    lease: &Lease,
    run: &FleetRun,
) -> Result<bool, ReleaseOperationError> {
    if lease.fleet_run_id != Some(run.fleet_run_id) {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    sqlx::query(
        "update control.release_fleet_runs set driver_fence_token=$3,updated_at=now()
          from control.operations operation,
               control.deployment_driver_operations driver,
               control.deployment_driver_resource_leases resource
         where release_fleet_runs.id=$1 and release_fleet_runs.release_id=$2
           and release_fleet_runs.operation_id=operation.id
           and release_fleet_runs.state in ('preparing','activating')
           and (release_fleet_runs.driver_fence_token is null
                or release_fleet_runs.driver_fence_token=$3)
           and operation.id=$5 and operation.state='in_flight'
           and operation.attempt=$6 and operation.leased_by=$7
           and operation.lease_expires_at>now()
           and driver.id=$4 and driver.control_operation_id=operation.id
           and driver.state='in_progress' and driver.control_operation_attempt=$6
           and driver.control_operation_lease_owner=$7
           and driver.execution_token=$9 and driver.lease_expires_at>now()
           and resource.resource_key='runtime/shared-odoo'
           and resource.driver_operation_id=driver.id and resource.state='held'
           and resource.authority_kind='release' and resource.lease_owner=$8
           and resource.lease_token=$10 and resource.fence_token=$3
           and resource.lease_expires_at>now()",
    )
    .bind(run.fleet_run_id)
    .bind(&run.release_id)
    .bind(lease.fence_token)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .execute(store.pool())
    .await
    .map(|result| result.rows_affected() == 1)
    .map_err(mutation_error)
}

/// Reads materialization inputs for an exact application release.
pub async fn application_release(
    store: &Store,
    lease: &Lease,
    run: &FleetRun,
) -> Result<Option<ApplicationRelease>, ReleaseOperationError> {
    if lease.fleet_run_id != Some(run.fleet_run_id) {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    sqlx::query_as::<_, (Value, String, String)>(
        "select release.manifest,release.status,release.odoo_subject_digest
           from control.application_releases release
           join control.release_fleet_runs fleet on fleet.release_id=release.id
           join control.operations operation on operation.id=fleet.operation_id
           join control.deployment_driver_operations driver
             on driver.id=$3 and driver.control_operation_id=operation.id
           join control.deployment_driver_resource_leases resource
             on resource.resource_key='runtime/shared-odoo'
            and resource.driver_operation_id=driver.id
          where release.id=$1 and fleet.id=$2
            and operation.id=$4 and operation.state='in_flight'
            and operation.attempt=$5 and operation.leased_by=$6
            and operation.lease_expires_at>now()
            and driver.state='in_progress' and driver.control_operation_attempt=$5
            and driver.control_operation_lease_owner=$6
            and driver.execution_token=$8 and driver.lease_expires_at>now()
            and resource.state='held' and resource.authority_kind='release'
            and resource.lease_owner=$7 and resource.lease_token=$9
            and resource.fence_token=$10 and resource.lease_expires_at>now()",
    )
    .bind(&run.release_id)
    .bind(run.fleet_run_id)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_optional(store.pool())
    .await
    .map(|row| {
        row.map(|row| ApplicationRelease {
            manifest: row.0,
            status: row.1,
            odoo_subject_digest: row.2,
        })
    })
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))
}

/// Reads the exact initial-release contract under a live initial-release lease.
pub async fn initial_application_release(
    store: &Store,
    lease: &Lease,
    release_id: &str,
) -> Result<Option<InitialApplicationRelease>, ReleaseOperationError> {
    if lease.fleet_run_id.is_some() {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    let row = sqlx::query_as::<
        _,
        (
            Option<Value>,
            Option<String>,
            Option<String>,
            Option<String>,
        ),
    >(
        "select release.manifest,release.status,release.odoo_subject_digest,
                release.manifest_digest
           from control.deployment_driver_operations driver
           join control.operations operation on operation.id=driver.control_operation_id
           join control.deployment_driver_resource_leases resource
             on resource.resource_key='runtime/shared-odoo'
            and resource.driver_operation_id=driver.id
           left join control.application_releases release on release.id=$1
          where driver.id=$2 and driver.action='release'
            and driver.target_key='initial/'||$1
            and driver.control_operation_attempt=$4
            and driver.control_operation_lease_owner=$5
            and driver.execution_token=$7 and driver.state='in_progress'
            and driver.lease_expires_at>now()
            and operation.id=$3 and operation.kind='odoo.release.adopt'
            and operation.state='in_flight' and operation.attempt=$4
            and operation.leased_by=$5 and operation.lease_expires_at>now()
            and resource.state='held' and resource.authority_kind='release'
            and resource.lease_owner=$6 and resource.lease_token=$8
            and resource.fence_token=$9 and resource.lease_expires_at>now()",
    )
    .bind(release_id)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_optional(store.pool())
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))?
    .ok_or(ReleaseOperationError::InvalidRequest)?;
    match row {
        (Some(manifest), Some(status), Some(odoo_subject_digest), Some(manifest_digest)) => {
            Ok(Some(InitialApplicationRelease {
                manifest,
                status,
                odoo_subject_digest,
                manifest_digest,
            }))
        }
        (None, None, None, None) => Ok(None),
        _ => Err(ReleaseOperationError::InvalidRequest),
    }
}

/// Revalidates the empty-fleet and active-registry gate under live authority.
pub async fn initial_release_preparable(
    store: &Store,
    lease: &Lease,
    release_id: &str,
    registry_version: i32,
) -> Result<bool, ReleaseOperationError> {
    if lease.fleet_run_id.is_some() {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    sqlx::query_scalar(
        "select control.initial_release_preparable($1,$2)
           from control.deployment_driver_operations driver
           join control.operations operation on operation.id=driver.control_operation_id
           join control.deployment_driver_resource_leases resource
             on resource.resource_key='runtime/shared-odoo'
            and resource.driver_operation_id=driver.id
          where driver.id=$3 and driver.action='release'
            and driver.target_key='initial/'||$1
            and driver.control_operation_attempt=$5
            and driver.control_operation_lease_owner=$6
            and driver.execution_token=$8 and driver.state='in_progress'
            and driver.lease_expires_at>now()
            and operation.id=$4 and operation.state='in_flight'
            and operation.attempt=$5 and operation.leased_by=$6
            and operation.lease_expires_at>now()
            and resource.state='held' and resource.authority_kind='release'
            and resource.lease_owner=$7 and resource.lease_token=$9
            and resource.fence_token=$10 and resource.lease_expires_at>now()",
    )
    .bind(release_id)
    .bind(registry_version)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_optional(store.pool())
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))?
    .ok_or(ReleaseOperationError::InvalidRequest)
}

/// Reads replayable initial-runtime evidence under the exact live lease.
pub async fn prepared_initial_runtime(
    store: &Store,
    lease: &Lease,
    release_id: &str,
) -> Result<Option<PreparedInitialRuntime>, ReleaseOperationError> {
    if lease.fleet_run_id.is_some() {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    let row = sqlx::query_as::<_, (Option<String>, Option<Value>)>(
        "select slot.odoo_subject_digest,slot.evidence
           from control.deployment_driver_operations driver
           join control.operations operation on operation.id=driver.control_operation_id
           join control.deployment_driver_resource_leases resource
             on resource.resource_key='runtime/shared-odoo'
            and resource.driver_operation_id=driver.id
           left join lateral (
             select runtime.odoo_subject_digest,runtime.evidence
               from control.runtime_release_slots runtime
              where runtime.runtime_key='shared-odoo' and runtime.release_id=$1
                and runtime.state='prepared'
              limit 1
           ) slot on true
          where driver.id=$2 and driver.action='release'
            and driver.target_key='initial/'||$1
            and driver.control_operation_attempt=$4
            and driver.control_operation_lease_owner=$5
            and driver.execution_token=$7 and driver.state='in_progress'
            and driver.lease_expires_at>now()
            and operation.id=$3 and operation.state='in_flight'
            and operation.attempt=$4 and operation.leased_by=$5
            and operation.lease_expires_at>now()
            and resource.state='held' and resource.authority_kind='release'
            and resource.lease_owner=$6 and resource.lease_token=$8
            and resource.fence_token=$9 and resource.lease_expires_at>now()",
    )
    .bind(release_id)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_optional(store.pool())
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))?
    .ok_or(ReleaseOperationError::InvalidRequest)?;
    match row {
        (Some(odoo_subject_digest), Some(evidence)) => Ok(Some(PreparedInitialRuntime {
            odoo_subject_digest,
            evidence,
        })),
        (None, None) => Ok(None),
        _ => Err(ReleaseOperationError::InvalidRequest),
    }
}

/// Selects a reusable initial-runtime slot while revalidating empty-fleet authority.
pub async fn initial_runtime_slot(
    store: &Store,
    lease: &Lease,
    release_id: &str,
    registry_version: i32,
) -> Result<InitialRuntimeSlotSelection, ReleaseOperationError> {
    if lease.fleet_run_id.is_some() {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    let (authorized, preparable, slot) = sqlx::query_as::<_, (bool, bool, Option<String>)>(
        "with authority as (
           select 1
             from control.deployment_driver_operations driver
             join control.operations operation on operation.id=driver.control_operation_id
             join control.deployment_driver_resource_leases resource
               on resource.resource_key='runtime/shared-odoo'
              and resource.driver_operation_id=driver.id
            where driver.id=$3 and driver.action='release'
              and driver.target_key='initial/'||$1
              and driver.control_operation_attempt=$5
              and driver.control_operation_lease_owner=$6
              and driver.execution_token=$8 and driver.state='in_progress'
              and driver.lease_expires_at>now()
              and operation.id=$4 and operation.state='in_flight'
              and operation.attempt=$5 and operation.leased_by=$6
              and operation.lease_expires_at>now()
              and resource.state='held' and resource.authority_kind='release'
              and resource.lease_owner=$7 and resource.lease_token=$9
              and resource.fence_token=$10 and resource.lease_expires_at>now()
         ), preparable as (
           select 1 from authority
            where control.initial_release_preparable($1,$2)
         ), candidate as (
             select choice.slot
               from (values ('blue',1),('green',2)) choice(slot,preference)
               left join control.runtime_release_slots existing
                 on existing.runtime_key='shared-odoo' and existing.slot=choice.slot
              where existing.slot is null
                 or existing.state in ('inactive','retained','failed')
              order by choice.preference limit 1
         )
         select exists(select 1 from authority),exists(select 1 from preparable),
                (select slot from candidate where exists(select 1 from preparable))",
    )
    .bind(release_id)
    .bind(registry_version)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_one(store.pool())
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))?;
    Ok(if !authorized {
        InitialRuntimeSlotSelection::AuthorityLost
    } else if !preparable {
        InitialRuntimeSlotSelection::NotPreparable
    } else if let Some(slot) = slot {
        InitialRuntimeSlotSelection::Available(slot)
    } else {
        InitialRuntimeSlotSelection::Unavailable
    })
}

/// Records an externally verified initial runtime under the same live fence.
pub async fn record_prepared_initial_runtime(
    store: &Store,
    lease: &Lease,
    request: &NewPreparedInitialRuntime<'_>,
) -> Result<PrepareInitialRuntimeOutcome, ReleaseOperationError> {
    if lease.fleet_run_id.is_some() {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    let (authorized, preparable, recorded) = sqlx::query_as::<_, (bool, bool, bool)>(
        "with authority as (
           select 1
             from control.deployment_driver_operations driver
             join control.operations operation on operation.id=driver.control_operation_id
             join control.deployment_driver_resource_leases resource
               on resource.resource_key='runtime/shared-odoo'
              and resource.driver_operation_id=driver.id
            where driver.id=$16 and driver.action='release'
              and driver.target_key='initial/'||$2
              and driver.control_operation_attempt=$18
              and driver.control_operation_lease_owner=$19
              and driver.execution_token=$21 and driver.state='in_progress'
              and driver.lease_expires_at>now()
              and operation.id=$17 and operation.state='in_flight'
              and operation.attempt=$18 and operation.leased_by=$19
              and operation.lease_expires_at>now()
              and resource.state='held' and resource.authority_kind='release'
              and resource.lease_owner=$20 and resource.lease_token=$22
              and resource.fence_token=$23 and resource.lease_expires_at>now()
         ), preparable as (
           select 1 from authority
            where control.initial_release_preparable($2,$3)
         ), recorded as (
           insert into control.runtime_release_slots(
             runtime_key,slot,release_id,state,odoo_subject_digest,odoo_manifest_digest,
             odoo_config_digest,extension_subject_digest,extension_manifest_digest,
             extension_config_digest,payload_digest,extension_volume,pair_qualification_digest,
             bridge_contract_digest,installed_addon_versions,started_at,verified_at,evidence)
           select 'shared-odoo',$1,$2,'prepared',$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,
                  now(),now(),$15
             from preparable
           on conflict(runtime_key,slot) do update set
             release_id=excluded.release_id,state='prepared',
             odoo_subject_digest=excluded.odoo_subject_digest,
             odoo_manifest_digest=excluded.odoo_manifest_digest,
             odoo_config_digest=excluded.odoo_config_digest,
             extension_subject_digest=excluded.extension_subject_digest,
             extension_manifest_digest=excluded.extension_manifest_digest,
             extension_config_digest=excluded.extension_config_digest,
             payload_digest=excluded.payload_digest,extension_volume=excluded.extension_volume,
             pair_qualification_digest=excluded.pair_qualification_digest,
             bridge_contract_digest=excluded.bridge_contract_digest,
             installed_addon_versions=excluded.installed_addon_versions,
             started_at=excluded.started_at,verified_at=excluded.verified_at,
             activated_at=null,evidence=excluded.evidence,
             version=control.runtime_release_slots.version+1
           where control.runtime_release_slots.state in ('inactive','retained','failed')
           returning 1
         )
         select exists(select 1 from authority),exists(select 1 from preparable),
                exists(select 1 from recorded)",
    )
    .bind(request.target_slot)
    .bind(request.release_id)
    .bind(request.registry_version)
    .bind(request.odoo_subject_digest)
    .bind(request.odoo_manifest_digest)
    .bind(request.odoo_config_digest)
    .bind(request.extension_subject_digest)
    .bind(request.extension_manifest_digest)
    .bind(request.extension_config_digest)
    .bind(request.payload_digest)
    .bind(request.extension_volume)
    .bind(request.pair_qualification_digest)
    .bind(request.bridge_contract_digest)
    .bind(request.installed_addon_versions)
    .bind(request.evidence)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)?;
    Ok(if !authorized {
        PrepareInitialRuntimeOutcome::AuthorityLost
    } else if !preparable {
        PrepareInitialRuntimeOutcome::NotPreparable
    } else if recorded {
        PrepareInitialRuntimeOutcome::Recorded
    } else {
        PrepareInitialRuntimeOutcome::SlotOccupied
    })
}

async fn lock_release_preparation_authority(
    authority: &mut Transaction<'_, Postgres>,
    lease: &Lease,
) -> Result<bool, ReleaseOperationError> {
    let authorized = sqlx::query_scalar::<_, bool>(
        "select control.lock_release_preparation_authority($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_one(&mut **authority)
    .await
    .map_err(mutation_error)?;
    Ok(authorized)
}

async fn locked_release_runtime_role(
    authority: &mut Transaction<'_, Postgres>,
    lease: &Lease,
) -> Result<Option<String>, ReleaseOperationError> {
    let authorized = lock_release_preparation_authority(authority, lease).await?;
    if !authorized {
        return Ok(None);
    }
    let expected_role = if let Some(fleet_run_id) = lease.fleet_run_id {
        sqlx::query_scalar::<_, String>(
            "select 'mb_runtime_'||substr(release.odoo_subject_digest,8,16)
           from control.deployment_driver_operations driver
           join control.operations operation on operation.id=driver.control_operation_id
           join control.deployment_driver_resource_leases resource
             on resource.resource_key='runtime/shared-odoo'
            and resource.driver_operation_id=driver.id
           join control.release_fleet_runs fleet
             on fleet.id=$9 and driver.target_key='fleet/'||fleet.id::text
            and fleet.operation_id=operation.id
           join control.application_releases release on release.id=fleet.release_id
          where driver.id=$1 and driver.action='release' and driver.state='in_progress'
            and driver.control_operation_id=$2 and driver.control_operation_attempt=$3
            and driver.control_operation_lease_owner=$4
            and driver.execution_token=$6 and driver.lease_expires_at>now()
            and operation.id=$2 and operation.state='in_flight'
            and operation.attempt=$3 and operation.leased_by=$4
            and operation.lease_expires_at>now()
            and resource.state='held' and resource.authority_kind='release'
            and resource.lease_owner=$5 and resource.lease_token=$7
            and resource.fence_token=$8 and resource.lease_expires_at>now()
          for share of driver,operation,fleet,release",
        )
        .bind(lease.driver_operation_id)
        .bind(lease.control_operation_id)
        .bind(lease.control_operation_attempt)
        .bind(lease.control_operation_owner.as_str())
        .bind(lease.instance_owner)
        .bind(lease.execution_token)
        .bind(lease.resource_lease_token)
        .bind(lease.fence_token)
        .bind(fleet_run_id)
        .fetch_optional(&mut **authority)
        .await
    } else {
        sqlx::query_scalar::<_, String>(
            "select 'mb_runtime_'||substr(release.odoo_subject_digest,8,16)
           from control.deployment_driver_operations driver
           join control.operations operation on operation.id=driver.control_operation_id
           join control.deployment_driver_resource_leases resource
             on resource.resource_key='runtime/shared-odoo'
            and resource.driver_operation_id=driver.id
           join control.application_releases release
             on driver.target_key='initial/'||release.id
          where driver.id=$1 and driver.action='release' and driver.state='in_progress'
            and driver.control_operation_id=$2 and driver.control_operation_attempt=$3
            and driver.control_operation_lease_owner=$4
            and driver.execution_token=$6 and driver.lease_expires_at>now()
            and operation.id=$2 and operation.state='in_flight'
            and operation.attempt=$3 and operation.leased_by=$4
            and operation.lease_expires_at>now()
            and resource.state='held' and resource.authority_kind='release'
            and resource.lease_owner=$5 and resource.lease_token=$7
            and resource.fence_token=$8 and resource.lease_expires_at>now()
          for share of driver,operation,release",
        )
        .bind(lease.driver_operation_id)
        .bind(lease.control_operation_id)
        .bind(lease.control_operation_attempt)
        .bind(lease.control_operation_owner.as_str())
        .bind(lease.instance_owner)
        .bind(lease.execution_token)
        .bind(lease.resource_lease_token)
        .bind(lease.fence_token)
        .fetch_optional(&mut **authority)
        .await
    };
    expected_role.map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))
}

/// Observes a release runtime role while holding the exact durable lease rows.
pub async fn release_runtime_role(
    store: &Store,
    postgres: &PgPool,
    lease: &Lease,
    role: &str,
) -> Result<RuntimeRoleObservation, ReleaseOperationError> {
    if !crate::driver_postgres::safe_identifier(role) {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    let mut authority = store.begin().await?;
    let expected_role = locked_release_runtime_role(&mut authority, lease).await?;
    let Some(expected_role) = expected_role else {
        return Ok(RuntimeRoleObservation::AuthorityLost);
    };
    if role != expected_role {
        return Ok(RuntimeRoleObservation::RoleMismatch);
    }
    let exists =
        sqlx::query_scalar::<_, bool>("select exists(select 1 from pg_roles where rolname=$1)")
            .bind(role)
            .fetch_one(postgres)
            .await
            .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))?;
    Ok(if exists {
        RuntimeRoleObservation::Present(ReleaseRuntimeRole {
            name: expected_role,
        })
    } else {
        RuntimeRoleObservation::Absent(ReleaseRuntimeRole {
            name: expected_role,
        })
    })
}

/// Creates a release runtime role while holding the exact durable lease rows.
pub async fn create_release_runtime_role(
    store: &Store,
    postgres: &PgPool,
    lease: &Lease,
    role: &ReleaseRuntimeRole,
    password: &str,
) -> Result<RuntimeRoleCreation, ReleaseOperationError> {
    if password.is_empty()
        || password.len() > 128
        || !password.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    let mut authority = store.begin().await?;
    let expected_role = locked_release_runtime_role(&mut authority, lease).await?;
    let Some(expected_role) = expected_role else {
        return Ok(RuntimeRoleCreation::AuthorityLost);
    };
    if role.name != expected_role {
        return Ok(RuntimeRoleCreation::RoleMismatch);
    }
    sqlx::query(AssertSqlSafe(format!(
        "create role \"{expected_role}\" login password '{password}' in role odoo"
    )))
    .execute(postgres)
    .await
    .map_err(mutation_error)?;
    Ok(RuntimeRoleCreation::Created)
}

async fn locked_release_database_authority(
    authority: &mut Transaction<'_, Postgres>,
    lease: &Lease,
) -> Result<Option<(String, String)>, ReleaseOperationError> {
    let Some(fleet_run_id) = lease.fleet_run_id else {
        return Err(ReleaseOperationError::InvalidRequest);
    };
    if !lock_release_preparation_authority(authority, lease).await? {
        return Ok(None);
    }
    sqlx::query_as::<_, (String, String)>(
        "select release.id,
                'mb_runtime_'||substr(release.odoo_subject_digest,8,16)
           from control.deployment_driver_operations driver
           join control.operations operation on operation.id=driver.control_operation_id
           join control.deployment_driver_resource_leases resource
             on resource.resource_key='runtime/shared-odoo'
            and resource.driver_operation_id=driver.id
           join control.release_fleet_runs fleet
             on fleet.id=$9 and fleet.operation_id=operation.id
            and driver.target_key='fleet/'||fleet.id::text
           join control.application_releases release on release.id=fleet.release_id
          where driver.id=$1 and driver.action='release' and driver.state='in_progress'
            and driver.safe_error is null
            and driver.control_operation_id=$2 and driver.control_operation_attempt=$3
            and driver.control_operation_lease_owner=$4
            and driver.execution_token=$6 and driver.lease_expires_at>now()
            and operation.id=$2 and operation.kind='odoo.release.adopt'
            and operation.queue='release-adoption' and operation.workshop_id is null
            and operation.state='in_flight' and operation.attempt=$3
            and operation.leased_by=$4 and operation.lease_expires_at>now()
            and operation.payload->>'phase'='adopt'
            and operation.payload->>'release_id'=release.id
            and fleet.state in ('preparing','activating')
            and fleet.driver_fence_token=$8
            and resource.state='held' and resource.authority_kind='release'
            and resource.lease_owner=$5 and resource.lease_token=$7
            and resource.fence_token=$8 and resource.lease_expires_at>now()
          for share of driver,operation,fleet,release",
    )
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .bind(fleet_run_id)
    .fetch_optional(&mut **authority)
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))
}

async fn locked_release_database_identity(
    authority: &mut Transaction<'_, Postgres>,
    lease: &Lease,
    release_id: &str,
    adoption_id: Uuid,
    workshop_id: Uuid,
    database_id: Uuid,
    database_ref: &str,
) -> Result<Option<String>, ReleaseOperationError> {
    sqlx::query_scalar::<_, String>(
        "select database.database_ref
           from control.tenant_release_adoptions adoption
           join control.odoo_databases database
             on database.id=adoption.database_id
            and database.workshop_id=adoption.workshop_id
            and database.database_ref=$6
          where adoption.id=$2 and adoption.workshop_id=$3
            and adoption.database_id=$4 and adoption.operation_id=$1
            and adoption.release_id=$5 and adoption.state='isolating'
          for share of adoption,database",
    )
    .bind(lease.control_operation_id)
    .bind(adoption_id)
    .bind(workshop_id)
    .bind(database_id)
    .bind(release_id)
    .bind(database_ref)
    .fetch_optional(&mut **authority)
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))
}

#[derive(FromRow)]
struct LockedReleaseRollbackIdentity {
    database_ref: String,
    recovery_storage_ref: String,
    recovery_component_scope: Vec<String>,
    recovery_format_version: String,
    prior_slot: String,
    prior_subject_digest: String,
    prior_runtime_role: String,
}

struct ReleaseRollbackIdentityKey<'a> {
    adoption_id: Uuid,
    workshop_id: Uuid,
    database_id: Uuid,
    database_ref: &'a str,
    recovery_point_id: Uuid,
}

async fn locked_release_rollback_identity(
    authority: &mut Transaction<'_, Postgres>,
    lease: &Lease,
    release_id: &str,
    key: ReleaseRollbackIdentityKey<'_>,
) -> Result<Option<LockedReleaseRollbackIdentity>, ReleaseOperationError> {
    sqlx::query_as(
        "select database.database_ref,
                recovery.storage_ref as recovery_storage_ref,
                recovery.component_scope as recovery_component_scope,
                recovery.format_version as recovery_format_version,
                runtime.slot as prior_slot,
                runtime.odoo_subject_digest as prior_subject_digest,
                'mb_runtime_'||substr(runtime.odoo_subject_digest,8,16) as prior_runtime_role
           from control.tenant_release_adoptions adoption
           join control.odoo_databases database
             on database.id=adoption.database_id
            and database.workshop_id=adoption.workshop_id
            and database.database_ref=$6
           join control.workshop_recovery_points recovery
             on recovery.id=adoption.backup_recovery_id
            and recovery.workshop_id=adoption.workshop_id
            and recovery.database_id=adoption.database_id
            and recovery.state='ready' and recovery.ready_at is not null
            and (recovery.expires_at is null or recovery.expires_at>now())
            and recovery.verification_state='verified' and recovery.verified_at is not null
            and recovery.storage_ref is not null
           join control.runtime_release_slots runtime
             on runtime.runtime_key='shared-odoo' and runtime.state='active'
          where adoption.id=$2 and adoption.workshop_id=$3
            and adoption.database_id=$4 and adoption.operation_id=$1
            and adoption.release_id=$5 and adoption.backup_recovery_id=$7
            and adoption.state in ('backing_up','upgrading','verifying')
          for share of adoption,database,recovery,runtime",
    )
    .bind(lease.control_operation_id)
    .bind(key.adoption_id)
    .bind(key.workshop_id)
    .bind(key.database_id)
    .bind(release_id)
    .bind(key.database_ref)
    .bind(key.recovery_point_id)
    .fetch_optional(&mut **authority)
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))
}

async fn rollback_identity_is_live(
    authority: &mut Transaction<'_, Postgres>,
    lease: &Lease,
    release_id: &str,
    expected_failed_role: &str,
    rollback: &ReleaseDatabaseRollback,
) -> Result<bool, ReleaseOperationError> {
    if expected_failed_role != rollback.failed_runtime_role {
        return Ok(false);
    }
    Ok(locked_release_rollback_identity(
        authority,
        lease,
        release_id,
        ReleaseRollbackIdentityKey {
            adoption_id: rollback.adoption_id,
            workshop_id: rollback.workshop_id,
            database_id: rollback.database_id,
            database_ref: &rollback.database_ref,
            recovery_point_id: rollback.recovery_point_id,
        },
    )
    .await?
    .is_some_and(|identity| {
        identity.database_ref == rollback.database_ref
            && identity.recovery_storage_ref == rollback.recovery_storage_ref
            && identity.recovery_component_scope == rollback.recovery_component_scope
            && identity.recovery_format_version == rollback.recovery_format_version
            && identity.prior_slot == rollback.prior_slot
            && identity.prior_subject_digest == rollback.prior_subject_digest
            && identity.prior_runtime_role == rollback.prior_runtime_role
    }))
}

/// Authenticates and locks one exact rollback identity before recovery restore.
///
/// # Errors
///
/// Returns an error when persistence fails or an input identity is unsafe.
pub async fn admit_release_database_rollback<'a>(
    store: &'a Store,
    lease: &Lease,
    tenant: &ReleaseTenant,
    failed_role: &ReleaseRuntimeRole,
) -> Result<ReleaseDatabaseRollbackAdmission<'a>, ReleaseOperationError> {
    let mut authority = store.begin().await?;
    let Some((release_id, expected_failed_role)) =
        locked_release_database_authority(&mut authority, lease).await?
    else {
        authority.rollback().await.map_err(mutation_error)?;
        return Ok(ReleaseDatabaseRollbackAdmission::AuthorityLost);
    };
    if failed_role.name != expected_failed_role {
        authority.rollback().await.map_err(mutation_error)?;
        return Ok(ReleaseDatabaseRollbackAdmission::IdentityMismatch);
    }
    let Some(identity) = locked_release_rollback_identity(
        &mut authority,
        lease,
        &release_id,
        ReleaseRollbackIdentityKey {
            adoption_id: tenant.id,
            workshop_id: tenant.workshop_id,
            database_id: tenant.database_id,
            database_ref: &tenant.database_ref,
            recovery_point_id: tenant.backup_recovery_id,
        },
    )
    .await?
    else {
        authority.rollback().await.map_err(mutation_error)?;
        return Ok(ReleaseDatabaseRollbackAdmission::IdentityMismatch);
    };
    if !crate::driver_postgres::safe_identifier(&identity.database_ref)
        || !crate::driver_postgres::safe_identifier(&identity.prior_runtime_role)
    {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    Ok(ReleaseDatabaseRollbackAdmission::Admitted(Box::new(
        AdmittedReleaseDatabaseRollback {
            authority,
            rollback: ReleaseDatabaseRollback {
                adoption_id: tenant.id,
                workshop_id: tenant.workshop_id,
                database_id: tenant.database_id,
                database_ref: identity.database_ref,
                recovery_point_id: tenant.backup_recovery_id,
                failed_runtime_role: expected_failed_role,
                prior_slot: identity.prior_slot,
                prior_subject_digest: identity.prior_subject_digest,
                prior_runtime_role: identity.prior_runtime_role,
                recovery_storage_ref: identity.recovery_storage_ref,
                recovery_component_scope: identity.recovery_component_scope,
                recovery_format_version: identity.recovery_format_version,
            },
        },
    )))
}

/// Restores database privileges while the pre-restore durable authority stays locked.
///
/// # Errors
///
/// Returns an error when an atomic PostgreSQL privilege mutation fails or its commit is unknown.
pub async fn apply_release_database_rollback(
    postgres: &PgPool,
    admitted: Box<AdmittedReleaseDatabaseRollback<'_>>,
) -> Result<ReleaseDatabaseRollback, ReleaseOperationError> {
    let AdmittedReleaseDatabaseRollback {
        authority,
        rollback,
        ..
    } = *admitted;
    let mut database = postgres.begin().await.map_err(mutation_error)?;
    sqlx::query(AssertSqlSafe(format!(
        "alter database \"{}\" owner to postgres",
        rollback.database_ref
    )))
    .execute(&mut *database)
    .await
    .map_err(mutation_error)?;
    sqlx::query(AssertSqlSafe(format!(
        "revoke connect on database \"{}\" from public,odoo,\"{}\"",
        rollback.database_ref, rollback.failed_runtime_role
    )))
    .execute(&mut *database)
    .await
    .map_err(mutation_error)?;
    sqlx::query(AssertSqlSafe(format!(
        "grant connect on database \"{}\" to \"{}\"",
        rollback.database_ref, rollback.prior_runtime_role
    )))
    .execute(&mut *database)
    .await
    .map_err(mutation_error)?;
    database
        .commit()
        .await
        .map_err(|_| ReleaseOperationError::OutcomeUnknown)?;
    authority
        .commit()
        .await
        .map_err(|_| ReleaseOperationError::OutcomeUnknown)?;
    Ok(rollback)
}

/// Reauthenticates and proves rollback privileges after session drain.
///
/// # Errors
///
/// Returns an error when durable reauthentication or PostgreSQL privilege inspection fails.
pub async fn verify_release_database_rollback(
    store: &Store,
    postgres: &PgPool,
    lease: &Lease,
    rollback: &ReleaseDatabaseRollback,
) -> Result<ReleaseDatabaseRollbackProof, ReleaseOperationError> {
    let mut authority = store.begin().await?;
    let Some((release_id, expected_failed_role)) =
        locked_release_database_authority(&mut authority, lease).await?
    else {
        return Ok(ReleaseDatabaseRollbackProof::AuthorityLost);
    };
    if !rollback_identity_is_live(
        &mut authority,
        lease,
        &release_id,
        &expected_failed_role,
        rollback,
    )
    .await?
    {
        return Ok(ReleaseDatabaseRollbackProof::IdentityMismatch);
    }
    let privileges_are_exact = sqlx::query_scalar::<_, bool>(
        "select has_database_privilege($1,$3,'connect')
            and not has_database_privilege($2,$3,'connect')
            and not has_database_privilege('odoo',$3,'connect')
            and not exists(
              select 1 from pg_database database
              cross join lateral aclexplode(coalesce(database.datacl,
                acldefault('d',database.datdba))) privilege
              where database.datname=$3 and privilege.grantee=0
                and privilege.privilege_type='CONNECT')
            and not exists(
              select 1 from pg_roles
               where left(rolname,length('mb_runtime_'))='mb_runtime_'
                 and rolname<>$1 and rolname<>$2
                 and has_database_privilege(rolname,$3,'connect'))",
    )
    .bind(&rollback.prior_runtime_role)
    .bind(&rollback.failed_runtime_role)
    .bind(&rollback.database_ref)
    .fetch_one(postgres)
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))?;
    Ok(if privileges_are_exact {
        ReleaseDatabaseRollbackProof::Verified
    } else {
        ReleaseDatabaseRollbackProof::PrivilegeDrift
    })
}

/// Records rollback evidence after recovery, smoke, and maintenance exit succeed.
///
/// # Errors
///
/// Returns an error when durable reauthentication, mutation, or commit fails.
pub async fn record_release_database_rollback(
    store: &Store,
    lease: &Lease,
    rollback: &ReleaseDatabaseRollback,
) -> Result<ReleaseDatabaseRollbackRecording, ReleaseOperationError> {
    let mut authority = store.begin().await?;
    let Some((release_id, expected_failed_role)) =
        locked_release_database_authority(&mut authority, lease).await?
    else {
        return Ok(ReleaseDatabaseRollbackRecording::AuthorityLost);
    };
    if !rollback_identity_is_live(
        &mut authority,
        lease,
        &release_id,
        &expected_failed_role,
        rollback,
    )
    .await?
    {
        return Ok(ReleaseDatabaseRollbackRecording::IdentityMismatch);
    }
    let evidence = serde_json::json!({
        "rollback_recovery_point_id": rollback.recovery_point_id,
        "prior_runtime_subject_digest": rollback.prior_subject_digest,
        "prior_runtime_reconnected": true,
        "maintenance_removed_after_reconnect": true,
    });
    let changed = sqlx::query(
        "update control.tenant_release_adoptions
            set evidence=evidence || $3::jsonb,version=version+1
          where id=$1 and workshop_id=$2
            and state in ('backing_up','upgrading','verifying')",
    )
    .bind(rollback.adoption_id)
    .bind(rollback.workshop_id)
    .bind(evidence)
    .execute(&mut *authority)
    .await
    .map_err(mutation_error)?
    .rows_affected();
    if changed != 1 {
        return Ok(ReleaseDatabaseRollbackRecording::IdentityMismatch);
    }
    authority
        .commit()
        .await
        .map_err(|_| ReleaseOperationError::OutcomeUnknown)?;
    Ok(ReleaseDatabaseRollbackRecording::Recorded)
}

/// Changes one exact fleet tenant database to its release runtime role.
pub async fn isolate_release_database(
    store: &Store,
    postgres: &PgPool,
    lease: &Lease,
    tenant: &ReleaseTenant,
    runtime_role: &ReleaseRuntimeRole,
) -> Result<ReleaseDatabaseIsolation, ReleaseOperationError> {
    let mut authority = store.begin().await?;
    let live_authority = locked_release_database_authority(&mut authority, lease).await?;
    let Some((release_id, expected_role)) = live_authority else {
        return Ok(ReleaseDatabaseIsolation::AuthorityLost);
    };
    if runtime_role.name != expected_role {
        return Ok(ReleaseDatabaseIsolation::IdentityMismatch);
    }
    let identity = locked_release_database_identity(
        &mut authority,
        lease,
        &release_id,
        tenant.id,
        tenant.workshop_id,
        tenant.database_id,
        &tenant.database_ref,
    )
    .await?;
    let Some(database_ref) = identity else {
        return Ok(ReleaseDatabaseIsolation::IdentityMismatch);
    };
    if !crate::driver_postgres::safe_identifier(&database_ref) {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    sqlx::query(AssertSqlSafe(format!(
        "alter database \"{database_ref}\" owner to postgres"
    )))
    .execute(postgres)
    .await
    .map_err(mutation_error)?;
    sqlx::query(AssertSqlSafe(format!(
        "revoke connect on database \"{database_ref}\" from public,odoo"
    )))
    .execute(postgres)
    .await
    .map_err(mutation_error)?;
    let old_roles = sqlx::query_scalar::<_, String>(
        "select rolname from pg_roles
          where left(rolname,length('mb_runtime_'))='mb_runtime_' and rolname<>$1",
    )
    .bind(&expected_role)
    .fetch_all(postgres)
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))?;
    for role in old_roles {
        if !crate::driver_postgres::safe_identifier(&role) {
            return Err(ReleaseOperationError::InvalidRequest);
        }
        sqlx::query(AssertSqlSafe(format!(
            "revoke connect on database \"{database_ref}\" from \"{role}\""
        )))
        .execute(postgres)
        .await
        .map_err(mutation_error)?;
    }
    sqlx::query(AssertSqlSafe(format!(
        "grant connect on database \"{database_ref}\" to \"{expected_role}\""
    )))
    .execute(postgres)
    .await
    .map_err(mutation_error)?;
    // Database ownership was deliberately removed from the runtime. Public is
    // owned by pg_database_owner on modern PostgreSQL, so CONNECT alone cannot
    // authorize Odoo's schema migrations, even CREATE TABLE IF NOT EXISTS.
    let options = postgres
        .connect_options()
        .as_ref()
        .clone()
        .database(&database_ref);
    let mut database = PgConnection::connect_with(&options)
        .await
        .map_err(mutation_error)?;
    sqlx::query(AssertSqlSafe(format!(
        r#"grant usage,create on schema public to "{expected_role}""#
    )))
    .execute(&mut database)
    .await
    .map_err(mutation_error)?;
    let can_upgrade: bool = sqlx::query_scalar("select has_schema_privilege($1,'public','USAGE') and has_schema_privilege($1,'public','CREATE')")
        .bind(&expected_role).fetch_one(&mut database).await.map_err(mutation_error)?;
    if !can_upgrade {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    database.close().await.map_err(mutation_error)?;
    Ok(ReleaseDatabaseIsolation::Isolated(
        IsolatedReleaseDatabase {
            adoption_id: tenant.id,
            workshop_id: tenant.workshop_id,
            database_id: tenant.database_id,
            database_ref,
            runtime_role: expected_role,
        },
    ))
}

/// Reauthenticates and proves exact release-database privileges after session drain.
pub async fn verify_release_database_isolation(
    store: &Store,
    postgres: &PgPool,
    lease: &Lease,
    isolated: &IsolatedReleaseDatabase,
) -> Result<ReleaseDatabaseIsolationProof, ReleaseOperationError> {
    let mut authority = store.begin().await?;
    let live_authority = locked_release_database_authority(&mut authority, lease).await?;
    let Some((release_id, expected_role)) = live_authority else {
        return Ok(ReleaseDatabaseIsolationProof::AuthorityLost);
    };
    if expected_role != isolated.runtime_role {
        return Ok(ReleaseDatabaseIsolationProof::IdentityMismatch);
    }
    let identity = locked_release_database_identity(
        &mut authority,
        lease,
        &release_id,
        isolated.adoption_id,
        isolated.workshop_id,
        isolated.database_id,
        &isolated.database_ref,
    )
    .await?;
    let Some(database_ref) = identity else {
        return Ok(ReleaseDatabaseIsolationProof::IdentityMismatch);
    };
    let old_odoo_can_connect =
        sqlx::query_scalar::<_, bool>("select has_database_privilege('odoo',$1,'connect')")
            .bind(&database_ref)
            .fetch_one(postgres)
            .await
            .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))?;
    let target_can_connect =
        sqlx::query_scalar::<_, bool>("select has_database_privilege($1,$2,'connect')")
            .bind(&expected_role)
            .bind(&database_ref)
            .fetch_one(postgres)
            .await
            .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))?;
    let old_runtime_can_connect = sqlx::query_scalar::<_, bool>(
        "select exists(
           select 1 from pg_roles
            where left(rolname,length('mb_runtime_'))='mb_runtime_'
              and rolname<>$1 and has_database_privilege(rolname,$2,'connect'))",
    )
    .bind(&expected_role)
    .bind(&database_ref)
    .fetch_one(postgres)
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))?;
    Ok(
        if old_odoo_can_connect || !target_can_connect || old_runtime_can_connect {
            ReleaseDatabaseIsolationProof::PrivilegeDrift
        } else {
            ReleaseDatabaseIsolationProof::Verified
        },
    )
}

/// Reads the currently active shared runtime slot, when any.
pub async fn active_runtime_slot(
    store: &Store,
    lease: &Lease,
) -> Result<Option<(String, String)>, ReleaseOperationError> {
    let fleet_run_id = lease
        .fleet_run_id
        .ok_or(ReleaseOperationError::InvalidRequest)?;
    sqlx::query_as::<_, (Option<String>, Option<String>)>(
        "select runtime.slot,runtime.release_id
           from control.release_fleet_runs fleet
           join control.operations operation on operation.id=fleet.operation_id
           join control.deployment_driver_operations driver
             on driver.id=$2 and driver.control_operation_id=operation.id
           join control.deployment_driver_resource_leases resource
             on resource.resource_key='runtime/shared-odoo'
            and resource.driver_operation_id=driver.id
           left join control.runtime_release_slots runtime
             on runtime.runtime_key='shared-odoo' and runtime.state='active'
          where fleet.id=$1
            and operation.id=$3 and operation.state='in_flight'
            and operation.attempt=$4 and operation.leased_by=$5
            and operation.lease_expires_at>now()
            and driver.state='in_progress' and driver.control_operation_attempt=$4
            and driver.control_operation_lease_owner=$5
            and driver.execution_token=$7 and driver.lease_expires_at>now()
            and resource.state='held' and resource.authority_kind='release'
            and resource.lease_owner=$6 and resource.lease_token=$8
            and resource.fence_token=$9 and resource.lease_expires_at>now()",
    )
    .bind(fleet_run_id)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_optional(store.pool())
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))?
    .ok_or(ReleaseOperationError::InvalidRequest)
    .map(|row| row.0.zip(row.1))
}

/// Exact durable identity of the prior shared runtime under release authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveReleaseRuntimeIdentity {
    /// Selected runtime slot.
    pub slot: String,
    /// Selected application release.
    pub release_id: String,
    /// Qualified image reference used by the runtime.
    pub deployment_ref: String,
    /// Runtime configuration digest.
    pub config_digest: String,
}

/// Reads the exact prior runtime identity under the live fleet release lease.
pub async fn active_runtime_identity(
    store: &Store,
    lease: &Lease,
) -> Result<Option<ActiveReleaseRuntimeIdentity>, ReleaseOperationError> {
    let fleet_run_id = lease
        .fleet_run_id
        .ok_or(ReleaseOperationError::InvalidRequest)?;
    sqlx::query_as::<
        _,
        (
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        ),
    >(
        "select runtime.slot,runtime.release_id,
                runtime.evidence->>'runtime_deployment_ref',runtime.evidence->>'runtime_config_digest'
           from control.release_fleet_runs fleet
           join control.operations operation on operation.id=fleet.operation_id
           join control.deployment_driver_operations driver
             on driver.id=$2 and driver.control_operation_id=operation.id
           join control.deployment_driver_resource_leases resource
             on resource.resource_key='runtime/shared-odoo'
            and resource.driver_operation_id=driver.id
           left join control.runtime_release_slots runtime
             on runtime.runtime_key='shared-odoo' and runtime.state='active'
          where fleet.id=$1
            and operation.id=$3 and operation.state='in_flight'
            and operation.attempt=$4 and operation.leased_by=$5
            and operation.lease_expires_at>now()
            and driver.state='in_progress' and driver.control_operation_attempt=$4
            and driver.control_operation_lease_owner=$5
            and driver.execution_token=$7 and driver.lease_expires_at>now()
            and resource.state='held' and resource.authority_kind='release'
            and resource.lease_owner=$6 and resource.lease_token=$8
            and resource.fence_token=$9 and resource.lease_expires_at>now()",
    )
    .bind(fleet_run_id)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_optional(store.pool())
    .await
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))?
    .ok_or(ReleaseOperationError::InvalidRequest)
    .and_then(|row| match row {
        (None, None, None, None) => Ok(None),
        (Some(slot), Some(release_id), Some(deployment_ref), Some(config_digest))
            if matches!(slot.as_str(), "blue" | "green")
                && !deployment_ref.is_empty()
                && !config_digest.is_empty() =>
        {
            Ok(Some(ActiveReleaseRuntimeIdentity {
                slot,
                release_id,
                deployment_ref,
                config_digest,
            }))
        }
        _ => Err(ReleaseOperationError::InvalidRequest),
    })
}

/// Pauses a preparing fleet after tenant materialization fails.
pub async fn pause_fleet_run(
    store: &Store,
    lease: &Lease,
    run: &FleetRun,
) -> Result<bool, ReleaseOperationError> {
    if lease.fleet_run_id != Some(run.fleet_run_id) {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    sqlx::query("update control.release_fleet_runs set state='paused',failure_class='tenant_preparation_failed',updated_at=now()
                  from control.operations operation,
                       control.deployment_driver_operations driver,
                       control.deployment_driver_resource_leases resource
                 where release_fleet_runs.id=$1 and release_fleet_runs.state='preparing'
                   and release_fleet_runs.operation_id=operation.id
                   and operation.id=$3 and operation.state='in_flight'
                   and operation.attempt=$4 and operation.leased_by=$5
                   and operation.lease_expires_at>now()
                   and driver.id=$2 and driver.control_operation_id=operation.id
                   and driver.state='in_progress' and driver.control_operation_attempt=$4
                   and driver.control_operation_lease_owner=$5
                   and driver.execution_token=$7 and driver.lease_expires_at>now()
                   and resource.resource_key='runtime/shared-odoo'
                   and resource.driver_operation_id=driver.id and resource.state='held'
                   and resource.authority_kind='release' and resource.lease_owner=$6
                   and resource.lease_token=$8 and resource.fence_token=$9
                   and resource.lease_expires_at>now()")
        .bind(run.fleet_run_id)
        .bind(lease.driver_operation_id)
        .bind(lease.control_operation_id)
        .bind(lease.control_operation_attempt)
        .bind(lease.control_operation_owner.as_str())
        .bind(lease.instance_owner)
        .bind(lease.execution_token)
        .bind(lease.resource_lease_token)
        .bind(lease.fence_token)
        .execute(store.pool()).await.map(|result| result.rows_affected() == 1).map_err(mutation_error)
}

/// Advances a prepared fleet to activation with its selected runtime slot.
pub async fn begin_activation(
    store: &Store,
    lease: &Lease,
    run: &FleetRun,
    target_slot: &str,
) -> Result<bool, ReleaseOperationError> {
    if lease.fleet_run_id != Some(run.fleet_run_id) {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    sqlx::query(
        "update control.release_fleet_runs set state='activating',target_slot=$2,updated_at=now()
          from control.operations operation,
               control.deployment_driver_operations driver,
               control.deployment_driver_resource_leases resource
         where release_fleet_runs.id=$1 and release_fleet_runs.state='preparing'
           and release_fleet_runs.operation_id=operation.id
           and operation.id=$4 and operation.state='in_flight'
           and operation.attempt=$5 and operation.leased_by=$6
           and operation.lease_expires_at>now()
           and driver.id=$3 and driver.control_operation_id=operation.id
           and driver.state='in_progress' and driver.control_operation_attempt=$5
           and driver.control_operation_lease_owner=$6
           and driver.execution_token=$8 and driver.lease_expires_at>now()
           and resource.resource_key='runtime/shared-odoo'
           and resource.driver_operation_id=driver.id and resource.state='held'
           and resource.authority_kind='release' and resource.lease_owner=$7
           and resource.lease_token=$9 and resource.fence_token=$10
           and resource.lease_expires_at>now()",
    )
    .bind(run.fleet_run_id)
    .bind(target_slot)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .execute(store.pool())
    .await
    .map(|result| result.rows_affected() == 1)
    .map_err(mutation_error)
}

type ActivationIntentRow = (Uuid, String, Uuid, Value, Option<i64>, String, Option<i16>);

fn activation_intent_from_row(fleet_run_id: Uuid, row: ActivationIntentRow) -> ActivationIntent {
    ActivationIntent {
        id: row.0,
        fleet_run_id,
        gateway_configuration_digest: row.1,
        driver_action_id: row.2,
        prepared_tenants: row.3,
        driver_fence_token: row.4,
        target_slot: row.5,
        gateway_identity_version: row.6,
    }
}

/// Reads the un-abandoned publication intent for an exact live fleet release.
pub async fn activation_intent(
    store: &Store,
    lease: &Lease,
    run: &FleetRun,
) -> Result<Option<ActivationIntent>, ReleaseOperationError> {
    if lease.fleet_run_id != Some(run.fleet_run_id) {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    sqlx::query_as::<_, ActivationIntentRow>(
        "select intent.id,intent.gateway_configuration_digest,intent.driver_action_id,
                intent.prepared_tenants,intent.driver_fence_token,intent.target_slot,
                intent.gateway_identity_version
           from control.fleet_activation_intents intent
           join control.release_fleet_runs fleet on fleet.id=intent.fleet_run_id
           join control.operations operation on operation.id=fleet.operation_id
           join control.deployment_driver_operations driver
             on driver.id=$2 and driver.control_operation_id=operation.id
           join control.deployment_driver_resource_leases resource
             on resource.resource_key='runtime/shared-odoo'
            and resource.driver_operation_id=driver.id
          where intent.fleet_run_id=$1 and intent.abandoned_at is null
            and fleet.release_id=$3 and fleet.driver_fence_token=$10
            and operation.id=$4 and operation.state='in_flight'
            and operation.attempt=$5 and operation.leased_by=$6
            and operation.lease_expires_at>now()
            and driver.state='in_progress' and driver.control_operation_attempt=$5
            and driver.control_operation_lease_owner=$6
            and driver.execution_token=$8 and driver.lease_expires_at>now()
            and resource.state='held' and resource.authority_kind='release'
            and resource.lease_owner=$7 and resource.lease_token=$9
            and resource.fence_token=$10 and resource.lease_expires_at>now()",
    )
    .bind(run.fleet_run_id)
    .bind(lease.driver_operation_id)
    .bind(&run.release_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .bind(lease.fence_token)
    .fetch_optional(store.pool())
    .await
    .map(|row| row.map(|row| activation_intent_from_row(run.fleet_run_id, row)))
    .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))
}

/// Creates an immutable publication intent under exact live fleet authority.
pub async fn create_activation_intent(
    store: &Store,
    lease: &Lease,
    run: &FleetRun,
    request: &NewActivationIntent<'_>,
) -> Result<Option<ActivationIntent>, ReleaseOperationError> {
    if lease.fleet_run_id != Some(run.fleet_run_id) {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    sqlx::query_as::<_, ActivationIntentRow>(
        "insert into control.fleet_activation_intents(
             id,fleet_run_id,release_id,runtime_key,target_slot,odoo_subject_digest,
             extension_subject_digest,pair_qualification_digest,prepared_tenants,
             gateway_configuration_digest,driver_action_id,driver_fence_token,
             gateway_identity_version)
         select $1,fleet.id,fleet.release_id,'shared-odoo',$3,$4,$5,$6,$7,$8,$9,$10,1
           from control.release_fleet_runs fleet
           join control.operations operation on operation.id=fleet.operation_id
           join control.deployment_driver_operations driver
             on driver.id=$11 and driver.control_operation_id=operation.id
           join control.deployment_driver_resource_leases resource
             on resource.resource_key='runtime/shared-odoo'
            and resource.driver_operation_id=driver.id
          where fleet.id=$2 and fleet.release_id=$12 and fleet.state='activating'
            and fleet.driver_fence_token=$10
            and operation.id=$13 and operation.state='in_flight'
            and operation.attempt=$14 and operation.leased_by=$15
            and operation.lease_expires_at>now()
            and driver.state='in_progress' and driver.control_operation_attempt=$14
            and driver.control_operation_lease_owner=$15
            and driver.execution_token=$17 and driver.lease_expires_at>now()
            and resource.state='held' and resource.authority_kind='release'
            and resource.lease_owner=$16 and resource.lease_token=$18
            and resource.fence_token=$10 and resource.lease_expires_at>now()
         returning id,gateway_configuration_digest,driver_action_id,prepared_tenants,
                   driver_fence_token,target_slot,gateway_identity_version",
    )
    .bind(request.id)
    .bind(run.fleet_run_id)
    .bind(request.target_slot)
    .bind(request.odoo_subject_digest)
    .bind(request.extension_subject_digest)
    .bind(request.pair_qualification_digest)
    .bind(request.prepared_tenants)
    .bind(request.gateway_configuration_digest)
    .bind(request.driver_action_id)
    .bind(lease.fence_token)
    .bind(lease.driver_operation_id)
    .bind(&run.release_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .fetch_optional(store.pool())
    .await
    .map(|row| row.map(|row| activation_intent_from_row(run.fleet_run_id, row)))
    .map_err(mutation_error)
}

/// Marks the exact publication intent observed after the gateway generation runs.
pub async fn observe_activation_intent(
    store: &Store,
    lease: &Lease,
    intent: &ActivationIntent,
) -> Result<bool, ReleaseOperationError> {
    if lease.fleet_run_id != Some(intent.fleet_run_id) {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    sqlx::query(
        "update control.fleet_activation_intents
            set observed_configuration_digest=$2,activated_at=coalesce(activated_at,now())
           from control.release_fleet_runs fleet,
                control.operations operation,
                control.deployment_driver_operations driver,
                control.deployment_driver_resource_leases resource
          where fleet_activation_intents.id=$1
            and fleet_activation_intents.fleet_run_id=$3
            and fleet_activation_intents.gateway_configuration_digest=$2
            and fleet_activation_intents.driver_fence_token=$4
            and fleet_activation_intents.gateway_identity_version=1
            and fleet_activation_intents.abandoned_at is null
            and fleet.id=fleet_activation_intents.fleet_run_id
            and fleet.operation_id=operation.id and fleet.driver_fence_token=$4
            and operation.id=$6 and operation.state='in_flight'
            and operation.attempt=$7 and operation.leased_by=$8
            and operation.lease_expires_at>now()
            and driver.id=$5 and driver.control_operation_id=operation.id
            and driver.state='in_progress' and driver.control_operation_attempt=$7
            and driver.control_operation_lease_owner=$8
            and driver.execution_token=$10 and driver.lease_expires_at>now()
            and resource.resource_key='runtime/shared-odoo'
            and resource.driver_operation_id=driver.id and resource.state='held'
            and resource.authority_kind='release' and resource.lease_owner=$9
            and resource.lease_token=$11 and resource.fence_token=$4
            and resource.lease_expires_at>now()",
    )
    .bind(intent.id)
    .bind(&intent.gateway_configuration_digest)
    .bind(intent.fleet_run_id)
    .bind(lease.fence_token)
    .bind(lease.driver_operation_id)
    .bind(lease.control_operation_id)
    .bind(lease.control_operation_attempt)
    .bind(lease.control_operation_owner.as_str())
    .bind(lease.instance_owner)
    .bind(lease.execution_token)
    .bind(lease.resource_lease_token)
    .execute(store.pool())
    .await
    .map(|result| result.rows_affected() == 1)
    .map_err(mutation_error)
}

async fn finish(
    store: &Store,
    lease: &Lease,
    outcome: &'static str,
    response: Option<&Value>,
    safe_error: Option<&'static str>,
) -> Result<bool, ReleaseOperationError> {
    sqlx::query_scalar("select control.finish_release_driver_operation($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(lease.driver_operation_id)
        .bind(lease.instance_owner)
        .bind(lease.execution_token)
        .bind(lease.resource_lease_token)
        .bind(lease.fence_token)
        .bind(outcome)
        .bind(response)
        .bind(safe_error)
        .fetch_one(store.pool())
        .await
        .map_err(mutation_error)
}

/// Finalizes successful dispatch with its exact response.
pub async fn finish_succeeded(
    store: &Store,
    lease: &Lease,
    response: &Value,
) -> Result<bool, ReleaseOperationError> {
    finish(store, lease, "succeeded", Some(response), None).await
}

/// Quarantines authority after any failed or uncertain dispatch.
pub async fn finish_dispatch_uncertain(
    store: &Store,
    lease: &Lease,
) -> Result<bool, ReleaseOperationError> {
    finish(
        store,
        lease,
        "unknown",
        None,
        Some("runtime_outcome_unknown"),
    )
    .await
}

fn mutation_error(error: sqlx::Error) -> ReleaseOperationError {
    match error {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            ReleaseOperationError::Persistence(PersistenceError::from(error))
        }
        _ => ReleaseOperationError::OutcomeUnknown,
    }
}

/// ```compile_fail
/// use control_persistence::driver_release_operation::Lease;
/// # use uuid::Uuid;
/// let _forged = Lease { driver_operation_id: Uuid::nil(), control_operation_id: Uuid::nil(),
/// control_operation_attempt: 1, control_operation_owner: String::new(), instance_owner: Uuid::nil(),
/// execution_token: Uuid::nil(), resource_lease_token: Uuid::nil(), fence_token: 1,
/// fleet_run_id: None };
/// ```
pub struct LeaseCannotBeForged;

/// ```compile_fail
/// use control_persistence::driver_release_operation::FleetRun;
/// # use serde_json::json;
/// # use uuid::Uuid;
/// let _forged = FleetRun { fleet_run_id: Uuid::nil(), release_id: String::new(),
/// state: "preparing".into(), tenant_snapshot: json!([]), fleet_generation: 1,
/// evidence: json!({}) };
/// ```
pub struct FleetRunCannotBeForged;

/// ```compile_fail
/// use control_persistence::driver_release_operation::ActivationIntent;
/// # use serde_json::json;
/// # use uuid::Uuid;
/// let _forged = ActivationIntent { id: Uuid::nil(), fleet_run_id: Uuid::nil(),
/// gateway_configuration_digest: String::new(), driver_action_id: Uuid::nil(),
/// prepared_tenants: json!([]), driver_fence_token: Some(1), target_slot: "blue".into(),
/// gateway_identity_version: Some(1) };
/// ```
pub struct ActivationIntentCannotBeForged;

/// Reacquires an initial release only after durable proof that no effects began.
/// The database records the aborted attempt and mints a strictly higher fence.
///
/// # Errors
/// Returns a persistence failure or an ambiguous mutation outcome.
pub async fn reacquire_unprepared_initial(
    store: &Store,
    request: &AdmissionRequest<'_>,
) -> Result<AdmissionResult, ReleaseOperationError> {
    if request.fleet_run_id.is_some() {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    let row = sqlx::query_as::<_, (String, Option<Uuid>, Option<i64>)>(
        "select outcome,driver_operation_id,fence_token from control.reacquire_unprepared_initial_release($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(request.control_operation_id)
    .bind(request.control_operation_attempt)
    .bind(request.control_operation_owner)
    .bind(request.idempotency_key)
    .bind(request.target_key)
    .bind(request.request_digest)
    .bind(request.instance_owner)
    .bind(request.execution_token)
    .bind(request.resource_lease_token)
    .bind(request.ttl_seconds)
    .fetch_one(store.pool()).await.map_err(mutation_error)?;
    let authority = (row.0 == "acquired")
        .then(|| {
            Some(Lease {
                driver_operation_id: row.1?,
                control_operation_id: request.control_operation_id,
                control_operation_attempt: request.control_operation_attempt,
                control_operation_owner: request.control_operation_owner.to_owned(),
                instance_owner: request.instance_owner,
                execution_token: request.execution_token,
                resource_lease_token: request.resource_lease_token,
                fence_token: row.2?,
                fleet_run_id: None,
            })
        })
        .flatten();
    Ok(AdmissionResult {
        outcome: row.0,
        stored_response: None,
        reserved_workshops: vec![],
        authority,
    })
}

/// Durable identity read before observing a stopped bootstrap candidate.
#[derive(sqlx::FromRow)]
pub struct InitialForwardRecoveryContext {
    /// Original fenced operation.
    pub driver_operation_id: Uuid,
    /// Exact quarantined fence.
    pub fence_token: i64,
    /// Admitted immutable release manifest.
    pub manifest: Value,
    /// Admitted manifest digest.
    pub manifest_digest: String,
    /// Verified preparation volume.
    pub volume_name: String,
    /// Verified extension manifest.
    pub extension_manifest_digest: String,
    /// Verified extension payload.
    pub payload_digest: String,
}

/// Reads an exact unknown initial preparation; mutation rechecks every identity.
///
/// # Errors
/// Returns database errors.
pub async fn initial_forward_recovery_context(
    store: &Store,
    request: &AdmissionRequest<'_>,
) -> Result<Option<InitialForwardRecoveryContext>, ReleaseOperationError> {
    sqlx::query_as::<_, InitialForwardRecoveryContext>(
        "select d.id as driver_operation_id,r.fence_token,a.manifest,a.manifest_digest,
                p.volume_name,p.extension_manifest_digest,p.payload_digest
         from control.deployment_driver_operations d
         join control.deployment_driver_resource_leases r on r.driver_operation_id=d.id
         join control.application_releases a on d.target_key='initial/'||a.id
         join control.extension_volume_preparations p on p.release_id=a.id and p.verified_at is not null
         where r.resource_key='runtime/shared-odoo' and r.state='quarantined'
           and r.authority_kind='release' and d.action='release' and d.state='in_progress'
           and d.safe_error='runtime_outcome_unknown' and d.control_operation_id=$1
           and d.idempotency_key=$2 and d.target_key=$3 and d.request_digest=$4
           and a.status='preflighting' and (select count(*) from control.extension_volume_preparations)=1",
    ).bind(request.control_operation_id).bind(request.idempotency_key)
     .bind(request.target_key).bind(request.request_digest).fetch_optional(store.pool()).await
     .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))
}

/// Reacquires only the exact forward recovery observed under the shared host guard.
///
/// # Errors
/// Returns a persistence failure or an ambiguous mutation outcome.
pub async fn reacquire_observed_initial(
    store: &Store,
    request: &AdmissionRequest<'_>,
    context: &InitialForwardRecoveryContext,
    observation: &Value,
) -> Result<AdmissionResult, ReleaseOperationError> {
    if request.fleet_run_id.is_some() {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    let row = sqlx::query_as::<_, (String, Option<Uuid>, Option<i64>)>(
        "select outcome,driver_operation_id,fence_token from control.reacquire_prepared_initial_release($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
    ).bind(request.control_operation_id).bind(request.control_operation_attempt)
    .bind(request.control_operation_owner).bind(request.idempotency_key)
    .bind(request.target_key).bind(request.request_digest).bind(request.instance_owner)
    .bind(request.execution_token).bind(request.resource_lease_token).bind(request.ttl_seconds)
    .bind(context.driver_operation_id).bind(context.fence_token).bind(&context.manifest_digest)
    .bind(&context.volume_name).bind(observation).fetch_one(store.pool()).await.map_err(mutation_error)?;
    let authority = (row.0 == "acquired")
        .then(|| {
            Some(Lease {
                driver_operation_id: row.1?,
                control_operation_id: request.control_operation_id,
                control_operation_attempt: request.control_operation_attempt,
                control_operation_owner: request.control_operation_owner.to_owned(),
                instance_owner: request.instance_owner,
                execution_token: request.execution_token,
                resource_lease_token: request.resource_lease_token,
                fence_token: row.2?,
                fleet_run_id: None,
            })
        })
        .flatten();
    Ok(AdmissionResult {
        outcome: row.0,
        stored_response: None,
        reserved_workshops: vec![],
        authority,
    })
}

/// Reads an exact quarantined fleet that has not begun any tenant preparation.
///
/// # Errors
/// Returns a bounded database failure.
pub async fn pending_fleet_recovery_context(
    store: &Store,
    request: &AdmissionRequest<'_>,
) -> Result<Option<Value>, ReleaseOperationError> {
    let fleet = request
        .fleet_run_id
        .ok_or(ReleaseOperationError::InvalidRequest)?;
    sqlx::query_scalar("select control.read_pending_fleet_release_recovery($1,$2,$3,$4,$5,$6)")
        .bind(request.control_operation_id)
        .bind(request.control_operation_attempt)
        .bind(request.control_operation_owner)
        .bind(fleet)
        .bind(request.idempotency_key)
        .bind(request.request_digest)
        .fetch_one(store.pool())
        .await
        .map_err(|error| ReleaseOperationError::Persistence(PersistenceError::from(error)))
}

/// Reacquires the same pending fleet after exact runtime observation under the host guard.
///
/// # Errors
/// Returns an invalid request or bounded mutation failure.
pub async fn reacquire_pending_fleet(
    store: &Store,
    request: &AdmissionRequest<'_>,
    expected: &Value,
    observed: &Value,
) -> Result<AdmissionResult, ReleaseOperationError> {
    let fleet = request
        .fleet_run_id
        .ok_or(ReleaseOperationError::InvalidRequest)?;
    let row: (String, Option<Uuid>, Option<i64>, Option<Vec<Uuid>>) = sqlx::query_as(
        "select outcome,driver_operation_id,fence_token,reserved_workshops from control.reacquire_pending_fleet_release($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)")
        .bind(request.control_operation_id).bind(request.control_operation_attempt)
        .bind(request.control_operation_owner).bind(fleet).bind(request.idempotency_key)
        .bind(request.request_digest).bind(request.instance_owner).bind(request.execution_token)
        .bind(request.resource_lease_token).bind(request.ttl_seconds).bind(expected).bind(observed)
        .fetch_one(store.pool()).await.map_err(mutation_error)?;
    let authority = if row.0 == "acquired" {
        Some(Lease {
            driver_operation_id: row.1.ok_or(ReleaseOperationError::InvalidRequest)?,
            control_operation_id: request.control_operation_id,
            control_operation_attempt: request.control_operation_attempt,
            control_operation_owner: request.control_operation_owner.to_owned(),
            instance_owner: request.instance_owner,
            execution_token: request.execution_token,
            resource_lease_token: request.resource_lease_token,
            fence_token: row.2.ok_or(ReleaseOperationError::InvalidRequest)?,
            fleet_run_id: Some(fleet),
        })
    } else {
        None
    };
    Ok(AdmissionResult {
        outcome: row.0,
        stored_response: None,
        reserved_workshops: row.3.unwrap_or_default(),
        authority,
    })
}

/// Persists a verified backup before the release can advance to database upgrade.
/// The current release lease and exact tenant preparation remain locked through commit.
pub async fn record_release_backup_receipt(
    tenant_store: &TenantStore,
    lease: &Lease,
    tenant: &ReleaseTenant,
    preparation: &ReleaseTenantPreparation,
    receipt: &Value,
) -> Result<bool, ReleaseOperationError> {
    if !preparation_matches_tenant(preparation, tenant)
        || preparation.phase != ReleaseTenantPreparationPhase::BackingUp
        || !valid_release_backup_receipt(tenant, receipt)
    {
        return Err(ReleaseOperationError::InvalidRequest);
    }
    let mut tx = tenant_store.begin(tenant.workshop_id).await?;
    let Some((release_id, _)) =
        locked_release_database_authority(tx.as_transaction(), lease).await?
    else {
        return Ok(false);
    };
    let Some((phase, version, _, _, _, _)) =
        locked_tenant_preparation(tx.as_transaction(), lease, tenant, &release_id).await?
    else {
        return Ok(false);
    };
    if phase != "backing_up"
        || version != preparation.version
        || release_id != preparation.release_id
    {
        return Ok(false);
    }
    let changed = sqlx::query("update control.workshop_recovery_points r set state='ready',storage_ref=$4::jsonb->>'storage_ref',size_bytes=($4::jsonb->>'size_bytes')::bigint,ready_at=coalesce(ready_at,now()),verification_state='verified',verified_at=coalesce(verified_at,now()),manifest_digest=$4::jsonb->>'manifest_digest',format_version=$4::jsonb->>'format_version',storage_location=$4::jsonb->>'storage_location',source_release=$4::jsonb->>'source_release',paperless_version=$4::jsonb->>'paperless_version',encryption_key_id=$4::jsonb->>'encryption_key_id',object_prefix=$4::jsonb->>'object_prefix',expires_at=coalesce(expires_at,now()+make_interval(days=>($4::jsonb->>'retention_days')::integer)),archive_object_key=$4::jsonb->>'archive_object_key',archive_size_bytes=($4::jsonb->>'archive_size_bytes')::bigint,archive_digest=$4::jsonb->>'archive_digest' where r.id=$1 and r.workshop_id=$2 and r.database_id=$3 and r.kind='backup' and r.state in ('queued','creating') and exists(select 1 from control.tenant_release_adoptions a where a.id=$5 and a.backup_recovery_id=r.id and a.source_release_id=$4::jsonb->>'source_release')")
        .bind(tenant.backup_recovery_id).bind(tenant.workshop_id).bind(tenant.database_id).bind(receipt).bind(tenant.id)
        .execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected();
    if changed != 1 {
        let exact: bool = sqlx::query_scalar("select exists(select 1 from control.workshop_recovery_points r where r.id=$1 and r.workshop_id=$2 and r.state='ready' and r.verification_state='verified' and r.source_release=$3::jsonb->>'source_release' and r.storage_ref=$3::jsonb->>'storage_ref' and r.size_bytes=($3::jsonb->>'size_bytes')::bigint and r.manifest_digest=$3::jsonb->>'manifest_digest' and r.archive_object_key=$3::jsonb->>'archive_object_key' and r.archive_size_bytes=($3::jsonb->>'archive_size_bytes')::bigint and r.archive_digest=$3::jsonb->>'archive_digest' and r.object_prefix=$3::jsonb->>'object_prefix' and r.encryption_key_id=$3::jsonb->>'encryption_key_id' and r.paperless_version is not distinct from ($3::jsonb->>'paperless_version') and (select count(*) from control.workshop_recovery_components c where c.recovery_point_id=r.id)=jsonb_array_length($3::jsonb->'components') and not exists(select 1 from jsonb_array_elements($3::jsonb->'components') item(value) where not exists(select 1 from control.workshop_recovery_components c where c.recovery_point_id=r.id and c.component=item.value->>'name' and c.object_key=item.value->>'path' and c.size_bytes=(item.value->>'size_bytes')::bigint and c.digest=item.value->>'sha256' and c.plaintext_digest is not distinct from (item.value->>'plaintext_sha256') and c.state='verified')))")
            .bind(tenant.backup_recovery_id).bind(tenant.workshop_id).bind(receipt).fetch_one(&mut *tx).await.map_err(PersistenceError::from)?;
        tx.commit().await.map_err(tenant_mutation_commit)?;
        return Ok(exact);
    }

    for component in receipt["components"]
        .as_array()
        .expect("validated components")
    {
        sqlx::query("insert into control.workshop_recovery_components(recovery_point_id,workshop_id,component,object_key,size_bytes,digest,plaintext_digest,state,verified_at) values($1,$2,$3::jsonb->>'name',$3::jsonb->>'path',($3::jsonb->>'size_bytes')::bigint,$3::jsonb->>'sha256',$3::jsonb->>'plaintext_sha256','verified',now())")
            .bind(tenant.backup_recovery_id).bind(tenant.workshop_id).bind(component)
            .execute(&mut *tx).await.map_err(PersistenceError::from)?;
    }
    tx.commit().await.map_err(tenant_mutation_commit)?;
    Ok(true)
}

/// Validates the complete S3 backup receipt before accepting release recovery evidence.
pub fn valid_release_backup_receipt(tenant: &ReleaseTenant, receipt: &Value) -> bool {
    let digest = |value: &Value| {
        value.as_str().is_some_and(|text| {
            text.len() == 64
                && text
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    };
    let text = |key: &str| {
        receipt[key]
            .as_str()
            .is_some_and(|v| !v.is_empty() && v.len() <= 1024)
    };
    let prefix = format!(
        "workshops/{}/recovery/{}",
        tenant.workshop_id, tenant.backup_recovery_id
    );
    let Some(parts) = receipt["components"].as_array() else {
        return false;
    };
    let expected = if tenant.component_scope.iter().any(|v| v == "paperless") {
        vec![
            "odoo-database",
            "odoo-filestore",
            "paperless-database",
            "paperless-data",
            "paperless-media",
            "paperless-consume",
            "manifest",
            "commit-marker",
            "portable-archive",
        ]
    } else {
        vec![
            "odoo-database",
            "odoo-filestore",
            "manifest",
            "commit-marker",
            "portable-archive",
        ]
    };
    receipt["format_version"] == "mb-workshop-recovery-v2"
        && receipt["storage_location"] == "s3"
        && text("storage_ref")
        && receipt["storage_ref"]
            .as_str()
            .is_some_and(|v| v.starts_with("s3://") && v.ends_with(&format!("/{prefix}")))
        && text("source_release")
        && text("encryption_key_id")
        && receipt["object_prefix"] == prefix
        && receipt["archive_object_key"] == format!("{prefix}/mb-workshop-backup.tar")
        && digest(&receipt["manifest_digest"])
        && digest(&receipt["archive_digest"])
        && receipt["size_bytes"].as_i64().is_some_and(|n| n > 0)
        && receipt["archive_size_bytes"] == receipt["size_bytes"]
        && receipt["retention_days"]
            .as_i64()
            .is_some_and(|n| (1..=3650).contains(&n))
        && parts.len() == expected.len()
        && expected
            .iter()
            .all(|name| parts.iter().filter(|p| p["name"] == *name).count() == 1)
        && parts.iter().all(|p| {
            digest(&p["sha256"])
                && (p["plaintext_sha256"].is_null() || digest(&p["plaintext_sha256"]))
                && p["size_bytes"].as_i64().is_some_and(|n| n > 0)
                && p["path"].as_str().is_some_and(|v| {
                    !v.is_empty()
                        && v.len() <= 1024
                        && !v.starts_with('/')
                        && !v.split('/').any(|s| s == "..")
                })
        })
        && parts.iter().any(|p| {
            p["name"] == "portable-archive"
                && p["path"] == "mb-workshop-backup.tar"
                && p["sha256"] == receipt["archive_digest"]
                && p["size_bytes"] == receipt["archive_size_bytes"]
        })
        && parts
            .iter()
            .any(|p| p["name"] == "manifest" && p["sha256"] == receipt["manifest_digest"])
}
