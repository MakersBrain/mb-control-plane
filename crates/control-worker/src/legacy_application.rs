//! Application orchestration for membership and entitlement worker operations.

use async_trait::async_trait;
use control_domain::IntegrationError;
use control_persistence::LeasedOperation;
use control_persistence::TenantStore;
use control_persistence::worker_application::{
    EntitlementSnapshot, MembershipReconciliation, MembershipSnapshot, MembershipTarget,
    MembershipTargetOutcome, WorkerApplicationPersistenceError, load_entitlement_application,
    load_membership_reconciliation, record_membership_target,
};
use uuid::Uuid;

/// External effects required by membership and entitlement reconciliation.
#[async_trait]
pub trait LegacyWorkerEffects: Sync {
    /// Observes identity state and revokes sessions for inactive users.
    async fn reconcile_identity(
        &self,
        snapshot: &MembershipSnapshot,
    ) -> Result<(), IntegrationError>;
    /// Reconciles membership into Odoo.
    async fn reconcile_odoo_membership(
        &self,
        workshop: Uuid,
        user: Uuid,
        epoch: i32,
        snapshot: &MembershipSnapshot,
    ) -> Result<(), IntegrationError>;
    /// Reconciles membership into Paperless.
    async fn reconcile_paperless_membership(
        &self,
        snapshot: &MembershipSnapshot,
    ) -> Result<(), IntegrationError>;
    /// Applies the current entitlement to Odoo.
    async fn apply_entitlement(
        &self,
        workshop: Uuid,
        snapshot: &EntitlementSnapshot,
    ) -> Result<(), IntegrationError>;
}

fn persistence(error: WorkerApplicationPersistenceError) -> IntegrationError {
    match error {
        WorkerApplicationPersistenceError::NotFound => IntegrationError::NotFound,
        WorkerApplicationPersistenceError::ContractDrift => IntegrationError::ContractDrift,
        WorkerApplicationPersistenceError::Rejected => IntegrationError::Rejected,
        WorkerApplicationPersistenceError::UnknownOutcome => IntegrationError::UnknownOutcome,
        WorkerApplicationPersistenceError::Persistence(_) => IntegrationError::Unavailable,
    }
}

fn target_outcome(
    active: bool,
    result: &Result<(), IntegrationError>,
) -> MembershipTargetOutcome<'_> {
    match result {
        Ok(()) if active => MembershipTargetOutcome::Ready,
        Ok(()) => MembershipTargetOutcome::Disabled,
        Err(error) => MembershipTargetOutcome::Degraded(error.failure_class()),
    }
}

/// Returns the exact Paperless group set for a durable membership role.
pub fn paperless_groups(role: &str) -> Result<&'static [&'static str], IntegrationError> {
    match role {
        "viewer" => Ok(&["MakersBrain Viewer"]),
        "artisan" => Ok(&["MakersBrain Artisan"]),
        "accountant" => Ok(&["MakersBrain Accountant"]),
        "studio_manager" | "owner" => Ok(&["MakersBrain Studio Manager"]),
        _ => Err(IntegrationError::ContractDrift),
    }
}

/// Reconciles every required membership target and records each result before
/// proceeding to the next effect.
pub async fn reconcile_membership<E: LegacyWorkerEffects>(
    tenant_store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    effects: &E,
) -> Result<(), IntegrationError> {
    let user = operation
        .target_user_id
        .ok_or(IntegrationError::ContractDrift)?;
    let epoch = operation
        .desired_epoch
        .ok_or(IntegrationError::ContractDrift)?;
    let MembershipReconciliation::Current(snapshot) =
        load_membership_reconciliation(tenant_store, workshop, user, epoch)
            .await
            .map_err(persistence)?
    else {
        return Ok(());
    };

    let identity = effects.reconcile_identity(&snapshot).await;
    record_membership_target(
        tenant_store,
        workshop,
        user,
        MembershipTarget::Rauthy,
        epoch,
        target_outcome(snapshot.active, &identity),
    )
    .await
    .map_err(persistence)?;
    let odoo = effects
        .reconcile_odoo_membership(workshop, user, epoch, &snapshot)
        .await;
    record_membership_target(
        tenant_store,
        workshop,
        user,
        MembershipTarget::Odoo,
        epoch,
        target_outcome(snapshot.active, &odoo),
    )
    .await
    .map_err(persistence)?;
    let paperless = if snapshot.paperless_service.is_some() {
        let result = effects.reconcile_paperless_membership(&snapshot).await;
        record_membership_target(
            tenant_store,
            workshop,
            user,
            MembershipTarget::Paperless,
            epoch,
            target_outcome(snapshot.active, &result),
        )
        .await
        .map_err(persistence)?;
        Some(result)
    } else {
        None
    };
    identity?;
    odoo?;
    if let Some(result) = paperless {
        result?;
    }
    Ok(())
}

/// Loads and applies one tenant entitlement after its snapshot transaction commits.
pub async fn apply_entitlement<E: LegacyWorkerEffects>(
    tenant_store: &TenantStore,
    workshop: Uuid,
    effects: &E,
) -> Result<(), IntegrationError> {
    let snapshot = load_entitlement_application(tenant_store, workshop)
        .await
        .map_err(persistence)?;
    effects.apply_entitlement(workshop, &snapshot).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paperless_roles_are_closed_and_preserve_exact_groups() {
        assert_eq!(paperless_groups("viewer"), Ok(&["MakersBrain Viewer"][..]));
        assert_eq!(
            paperless_groups("artisan"),
            Ok(&["MakersBrain Artisan"][..])
        );
        assert_eq!(
            paperless_groups("accountant"),
            Ok(&["MakersBrain Accountant"][..])
        );
        for role in ["studio_manager", "owner"] {
            assert_eq!(
                paperless_groups(role),
                Ok(&["MakersBrain Studio Manager"][..])
            );
        }
        assert_eq!(
            paperless_groups("administrator"),
            Err(IntegrationError::ContractDrift)
        );
    }
}
