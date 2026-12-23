//! Pure policy types, identifiers, validation, and bounded error vocabulary for
//! the MakersBrain control plane.
#![deny(missing_docs)]

use serde::{Deserialize, Serialize};
use std::str::FromStr;
use thiserror::Error;
use uuid::Uuid;

/// Stable wire contracts shared by the control plane and extraction clients.
pub mod contracts;
/// Authenticated, bounded extraction-broker transport shared by control-plane applications.
pub mod extraction_client;
/// Shared bounded HTTP transport policy for control-plane applications.
pub mod http_client;
/// Provider-neutral invoice review policy.
pub mod invoice;
/// Immutable workshop capability catalogue.
pub mod modules;
/// Typed, credential-safe client for the tenant-owned Odoo control bridge.
pub mod odoo_client;
/// Audited operating-system capabilities used by the deployment driver.
pub mod os;
/// Authenticated, bounded client for workshop-owned Paperless services.
pub mod paperless_client;
/// Dependency-light process shutdown and service-drain supervision.
pub mod process_runtime;
/// Signed application-release manifest contracts and validation.
pub mod release;
/// Bounded runtime-secret resolution for process composition.
pub mod runtime_secrets;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// A workshop member's stable authorization role.
pub enum WorkshopRole {
    /// Read-only workshop member.
    Viewer,
    /// Workshop member performing operational work.
    Artisan,
    /// Workshop member responsible for accounting work.
    Accountant,
    /// Workshop manager permitted to administer members and modules.
    StudioManager,
    /// Workshop owner with full workshop authority.
    Owner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// A capability checked at a workshop authorization boundary.
pub enum WorkshopPermission {
    /// Read workshop state.
    ViewWorkshop,
    /// Add, update, or remove workshop members.
    ManageMembers,
    /// Enable or restrict workshop modules.
    ManageModules,
    /// Manage workshop database lifecycle.
    ManageDatabase,
    /// Transfer workshop ownership.
    TransferOwnership,
}

impl WorkshopRole {
    /// Roles that an existing manager may grant through an invitation.
    pub const INVITABLE: [Self; 4] = [
        Self::Viewer,
        Self::Artisan,
        Self::Accountant,
        Self::StudioManager,
    ];

    /// Stable wire and persistence spelling for this role.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Artisan => "artisan",
            Self::Accountant => "accountant",
            Self::StudioManager => "studio_manager",
            Self::Owner => "owner",
        }
    }

    /// Whether this role may administer workshop membership.
    pub fn can_manage_members(self) -> bool {
        matches!(self, Self::Owner | Self::StudioManager)
    }

    /// Whether this role may issue invitations.
    pub fn can_invite(self) -> bool {
        Self::INVITABLE.contains(&self)
    }

    /// Whether this role may manage workshop databases.
    pub fn can_manage_database(self) -> bool {
        self == Self::Owner
    }

    /// Whether this role may administer enabled modules.
    pub fn can_manage_modules(self) -> bool {
        matches!(self, Self::Owner | Self::StudioManager)
    }

    /// Whether this role grants a specific workshop capability.
    pub fn allows(self, permission: WorkshopPermission) -> bool {
        match permission {
            WorkshopPermission::ViewWorkshop => true,
            WorkshopPermission::ManageMembers => self.can_manage_members(),
            WorkshopPermission::ManageModules => self.can_manage_modules(),
            WorkshopPermission::ManageDatabase => self.can_manage_database(),
            WorkshopPermission::TransferOwnership => self == Self::Owner,
        }
    }
}

/// Derives the stable opaque physical database reference for an identifier.
pub fn opaque_database_ref(id: uuid::Uuid) -> String {
    format!("mb_{}", id.simple())
}

impl FromStr for WorkshopRole {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "viewer" => Ok(Self::Viewer),
            "artisan" => Ok(Self::Artisan),
            "accountant" => Ok(Self::Accountant),
            "studio_manager" => Ok(Self::StudioManager),
            "owner" => Ok(Self::Owner),
            _ => Err("unknown workshop role"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// A closed durable operation kind and its protocol identity.
pub enum OperationKind {
    /// Provision a new tenant.
    TenantProvision,
    /// Reconcile membership state into tenant services.
    MembershipReconcile,
    /// Apply an entitlement change.
    EntitlementApply,
    /// Extract and persist an invoice capture.
    InvoiceCapture,
    /// Extract an inventory capture.
    InventoryCaptureExtract,
    /// Reconcile general tenant state.
    TenantReconcile,
    /// Execute a tenant lifecycle transition.
    TenantLifecycle,
    /// Deliver a queued email.
    EmailDelivery,
    /// Enable a tenant module.
    ModuleEnable,
    /// Restrict a tenant module.
    ModuleRestrict,
    /// Adopt an Odoo application release.
    OdooReleaseAdopt,
    /// Apply the privacy retention policy.
    PrivacyRetention,
    /// Process a data-subject privacy request.
    PrivacyDataSubjectRequest,
    /// Reconcile a webshop custom domain.
    WebshopDomainReconcile,
    /// Reconcile a webshop email domain.
    WebshopEmailDomainReconcile,
    /// Reconcile webshop onboarding.
    WebshopOnboardingReconcile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// The authority scope required to execute a durable operation.
pub enum OperationExecutionScope {
    /// Execution is authorized for one workshop.
    Workshop(Uuid),
    /// Execution is authorized against fleet-wide state.
    Fleet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
/// Bounded reasons that an operation cannot be assigned an execution scope.
pub enum OperationScopeError {
    /// The durable operation name is not recognized.
    #[error("unknown operation kind")]
    UnknownKind,
    /// The operation was leased from a queue other than its canonical queue.
    #[error("operation was leased from the wrong queue")]
    QueueMismatch,
    /// The presence or absence of a workshop does not match the operation kind.
    #[error("operation workshop scope does not match its kind")]
    WorkshopScopeMismatch,
}

impl OperationKind {
    /// Stable durable protocol spelling for this operation kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TenantProvision => "tenant.provision",
            Self::MembershipReconcile => "membership.reconcile",
            Self::EntitlementApply => "entitlement.apply",
            Self::InvoiceCapture => "invoice.capture",
            Self::InventoryCaptureExtract => "inventory.capture.extract",
            Self::TenantReconcile => "tenant.reconcile",
            Self::TenantLifecycle => "tenant.lifecycle",
            Self::EmailDelivery => "email.delivery",
            Self::ModuleEnable => "module.enable",
            Self::ModuleRestrict => "module.restrict",
            Self::OdooReleaseAdopt => "odoo.release.adopt",
            Self::PrivacyRetention => "privacy.retention",
            Self::PrivacyDataSubjectRequest => "privacy.data_subject_request",
            Self::WebshopDomainReconcile => "webshop-domain.reconcile",
            Self::WebshopEmailDomainReconcile => "webshop-email-domain.reconcile",
            Self::WebshopOnboardingReconcile => "webshop-onboarding.reconcile",
        }
    }

    /// Canonical durable queue for this operation kind.
    pub fn queue(self) -> &'static str {
        match self {
            Self::TenantProvision => "tenant-provisioning",
            Self::MembershipReconcile => "membership-provisioning",
            Self::EntitlementApply => "membership-provisioning",
            Self::InvoiceCapture => "invoice-capture",
            Self::InventoryCaptureExtract => "inventory-capture",
            Self::TenantReconcile => "tenant-reconciliation",
            Self::TenantLifecycle => "tenant-lifecycle",
            Self::EmailDelivery => "email-delivery",
            Self::ModuleEnable => "tenant-reconciliation",
            Self::ModuleRestrict => "tenant-reconciliation",
            Self::OdooReleaseAdopt => "release-adoption",
            Self::PrivacyRetention | Self::PrivacyDataSubjectRequest => "privacy-operations",
            Self::WebshopDomainReconcile => "tenant-reconciliation",
            Self::WebshopEmailDomainReconcile => "tenant-reconciliation",
            Self::WebshopOnboardingReconcile => "tenant-reconciliation",
        }
    }

    /// Whether execution requires a non-nil workshop identifier.
    pub const fn requires_workshop(self) -> bool {
        !matches!(
            self,
            Self::OdooReleaseAdopt | Self::PrivacyRetention | Self::PrivacyDataSubjectRequest
        )
    }

    /// Validates the leased queue and resolves the operation execution scope.
    pub fn execution_scope(
        self,
        leased_queue: &str,
        workshop_id: Option<Uuid>,
    ) -> Result<OperationExecutionScope, OperationScopeError> {
        if leased_queue != self.queue() {
            return Err(OperationScopeError::QueueMismatch);
        }
        match (self.requires_workshop(), workshop_id) {
            (true, Some(workshop_id)) if !workshop_id.is_nil() => {
                Ok(OperationExecutionScope::Workshop(workshop_id))
            }
            (false, None) => Ok(OperationExecutionScope::Fleet),
            _ => Err(OperationScopeError::WorkshopScopeMismatch),
        }
    }
}

impl FromStr for OperationKind {
    type Err = OperationScopeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "tenant.provision" => Ok(Self::TenantProvision),
            "membership.reconcile" => Ok(Self::MembershipReconcile),
            "entitlement.apply" => Ok(Self::EntitlementApply),
            "invoice.capture" => Ok(Self::InvoiceCapture),
            "inventory.capture.extract" => Ok(Self::InventoryCaptureExtract),
            "tenant.reconcile" => Ok(Self::TenantReconcile),
            "tenant.lifecycle" => Ok(Self::TenantLifecycle),
            "email.delivery" => Ok(Self::EmailDelivery),
            "module.enable" => Ok(Self::ModuleEnable),
            "module.restrict" => Ok(Self::ModuleRestrict),
            "odoo.release.adopt" => Ok(Self::OdooReleaseAdopt),
            "privacy.retention" => Ok(Self::PrivacyRetention),
            "privacy.data_subject_request" => Ok(Self::PrivacyDataSubjectRequest),
            "webshop-domain.reconcile" => Ok(Self::WebshopDomainReconcile),
            "webshop-email-domain.reconcile" => Ok(Self::WebshopEmailDomainReconcile),
            "webshop-onboarding.reconcile" => Ok(Self::WebshopOnboardingReconcile),
            _ => Err(OperationScopeError::UnknownKind),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// The stable lifecycle states of a durable operation.
pub enum OperationState {
    /// The operation is waiting for a worker.
    Pending,
    /// A worker currently holds the operation lease.
    InFlight,
    /// The operation awaits reconciliation after an ambiguous outcome.
    AwaitingReconciliation,
    /// The operation completed successfully.
    Succeeded,
    /// The operation exhausted its retry policy.
    DeadLetter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
/// Bounded integration failures used for retry and outcome policy.
pub enum IntegrationError {
    /// Provider credentials were rejected.
    #[error("provider authentication failed")]
    Unauthorized,
    /// The requested provider target does not exist.
    #[error("provider target not found")]
    NotFound,
    /// The provider rejected a validly delivered request.
    #[error("provider rejected the request")]
    Rejected,
    /// The provider requested rate limiting, optionally with a retry delay.
    #[error("provider rate limited the request")]
    RateLimited {
        /// Provider-supplied minimum delay before retrying.
        retry_after_seconds: Option<u64>,
    },
    /// The provider cannot currently serve the request.
    #[error("provider is unavailable")]
    Unavailable,
    /// Delivery occurred but the final outcome cannot be determined.
    #[error("provider outcome is unknown")]
    UnknownOutcome,
    /// The provider response violated the expected contract.
    #[error("provider contract drift")]
    ContractDrift,
    /// The submitted document exceeds the supported size.
    #[error("document exceeds the size limit")]
    TooLarge,
}

impl IntegrationError {
    /// Stable privacy-safe failure classification.
    pub fn failure_class(self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::NotFound => "not_found",
            Self::Rejected => "rejected",
            Self::RateLimited { .. } => "rate_limited",
            Self::Unavailable => "upstream_unavailable",
            Self::UnknownOutcome => "unknown_outcome",
            Self::ContractDrift => "contract_drift",
            Self::TooLarge => "document_too_large",
        }
    }

    /// Whether retry policy may retry this error.
    pub fn retryable(self) -> bool {
        matches!(
            self,
            Self::RateLimited { .. } | Self::Unavailable | Self::UnknownOutcome
        )
    }

    /// Provider-requested retry delay, when one was supplied.
    pub fn retry_after_seconds(self) -> Option<u64> {
        match self {
            Self::RateLimited {
                retry_after_seconds,
            } => retry_after_seconds,
            Self::Unauthorized
            | Self::NotFound
            | Self::Rejected
            | Self::Unavailable
            | Self::UnknownOutcome
            | Self::ContractDrift
            | Self::TooLarge => None,
        }
    }
}

/// Normalizes and validates an email address for identity comparison.
pub fn normalize_email(value: &str) -> Result<String, &'static str> {
    let normalized = value.trim().to_lowercase();
    if normalized.is_empty()
        || normalized.len() > 320
        || !normalized.contains('@')
        || normalized.chars().any(char::is_whitespace)
    {
        return Err("invalid email address");
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_is_never_an_invitation_role() {
        assert!(!WorkshopRole::Owner.can_invite());
        assert!(WorkshopRole::StudioManager.can_invite());
    }

    #[test]
    fn workshop_permissions_are_capability_oriented_and_fail_closed() {
        use WorkshopPermission::{
            ManageDatabase, ManageMembers, ManageModules, TransferOwnership, ViewWorkshop,
        };

        for role in [
            WorkshopRole::Viewer,
            WorkshopRole::Artisan,
            WorkshopRole::Accountant,
            WorkshopRole::StudioManager,
            WorkshopRole::Owner,
        ] {
            assert!(role.allows(ViewWorkshop));
        }
        assert!(WorkshopRole::StudioManager.allows(ManageMembers));
        assert!(WorkshopRole::StudioManager.allows(ManageModules));
        assert!(!WorkshopRole::StudioManager.allows(ManageDatabase));
        assert!(!WorkshopRole::StudioManager.allows(TransferOwnership));
        assert!(WorkshopRole::Owner.allows(ManageDatabase));
        assert!(WorkshopRole::Owner.allows(TransferOwnership));
        assert!(!WorkshopRole::Viewer.allows(ManageMembers));
        assert!(!WorkshopRole::Accountant.allows(ManageModules));
    }

    #[test]
    fn physical_database_reference_is_opaque() {
        let id = uuid::Uuid::parse_str("80f7149c-9215-48e8-88ce-8d1fe50bd656").unwrap();
        let reference = opaque_database_ref(id);
        assert_eq!(reference, "mb_80f7149c921548e888ce8d1fe50bd656");
        assert!(!reference.contains("workshop"));
    }

    #[test]
    fn each_operation_has_one_named_queue() {
        for kind in [
            OperationKind::TenantProvision,
            OperationKind::MembershipReconcile,
            OperationKind::EntitlementApply,
            OperationKind::InvoiceCapture,
            OperationKind::InventoryCaptureExtract,
            OperationKind::TenantReconcile,
            OperationKind::TenantLifecycle,
            OperationKind::EmailDelivery,
            OperationKind::ModuleEnable,
            OperationKind::ModuleRestrict,
            OperationKind::OdooReleaseAdopt,
            OperationKind::PrivacyRetention,
            OperationKind::PrivacyDataSubjectRequest,
            OperationKind::WebshopDomainReconcile,
            OperationKind::WebshopEmailDomainReconcile,
            OperationKind::WebshopOnboardingReconcile,
        ] {
            assert!(!kind.as_str().is_empty());
            assert!(!kind.queue().is_empty());
            assert_eq!(kind.as_str().parse::<OperationKind>(), Ok(kind));
        }
    }

    #[test]
    fn operation_execution_scope_is_closed_and_fail_closed() {
        let workshop = Uuid::new_v4();
        for kind in [
            OperationKind::TenantProvision,
            OperationKind::MembershipReconcile,
            OperationKind::EntitlementApply,
            OperationKind::InvoiceCapture,
            OperationKind::InventoryCaptureExtract,
            OperationKind::TenantReconcile,
            OperationKind::TenantLifecycle,
            OperationKind::EmailDelivery,
            OperationKind::ModuleEnable,
            OperationKind::ModuleRestrict,
            OperationKind::WebshopDomainReconcile,
            OperationKind::WebshopEmailDomainReconcile,
            OperationKind::WebshopOnboardingReconcile,
        ] {
            assert_eq!(
                kind.execution_scope(kind.queue(), Some(workshop)),
                Ok(OperationExecutionScope::Workshop(workshop))
            );
            assert_eq!(
                kind.execution_scope(kind.queue(), None),
                Err(OperationScopeError::WorkshopScopeMismatch)
            );
        }
        for kind in [
            OperationKind::OdooReleaseAdopt,
            OperationKind::PrivacyRetention,
            OperationKind::PrivacyDataSubjectRequest,
        ] {
            assert_eq!(
                kind.execution_scope(kind.queue(), None),
                Ok(OperationExecutionScope::Fleet)
            );
            assert_eq!(
                kind.execution_scope(kind.queue(), Some(workshop)),
                Err(OperationScopeError::WorkshopScopeMismatch)
            );
        }
        assert_eq!(
            OperationKind::MembershipReconcile
                .execution_scope("privacy-operations", Some(workshop)),
            Err(OperationScopeError::QueueMismatch)
        );
        assert_eq!(
            OperationKind::TenantLifecycle.execution_scope("tenant-lifecycle", Some(Uuid::nil())),
            Err(OperationScopeError::WorkshopScopeMismatch)
        );
        assert_eq!(
            "private.operation".parse::<OperationKind>(),
            Err(OperationScopeError::UnknownKind)
        );
    }

    #[test]
    fn email_normalization_is_deterministic() {
        assert_eq!(
            normalize_email("  ARTISAN@Example.Test ").unwrap(),
            "artisan@example.test"
        );
        assert!(normalize_email("not an address").is_err());
    }
}
