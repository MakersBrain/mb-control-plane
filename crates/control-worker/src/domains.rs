//! Webshop custom-domain reconciliation application workflow.

use async_trait::async_trait;
use control_domain::IntegrationError;
use control_persistence::domains::{
    self, DomainAction, DomainObservation, DomainPersistenceError, DomainSnapshot,
    ProviderDeletionAction, ProviderDeletionState,
};
use control_persistence::route_projection::CommittedRouteProjection;
use control_persistence::service_instances::ServiceEndpoint;
use control_persistence::{LeasedOperation, PersistenceError, TenantStore};
use serde_json::{Value, json};
use uuid::Uuid;

/// One provider DNS validation record.
pub struct ValidationRecord {
    /// DNS record type.
    pub record_type: String,
    /// DNS owner name.
    pub name: String,
    /// DNS record value.
    pub value: String,
}

/// Provider-neutral custom-hostname observation.
pub struct CustomHostnameObservation {
    /// Stable provider identifier.
    pub provider_ref: String,
    /// Observed hostname.
    pub hostname: String,
    /// Provider hostname status.
    pub hostname_status: String,
    /// Provider certificate status.
    pub certificate_status: String,
    /// DNS validation records.
    pub validation_records: Vec<ValidationRecord>,
    /// Bounded provider error class.
    pub error_class: Option<String>,
}

/// Provider-neutral deletion observation.
pub enum CustomHostnameDeletionObservation {
    /// The provider confirms the hostname is absent.
    Absent,
    /// The provider still exposes the hostname.
    Present(CustomHostnameObservation),
}

/// Narrow custom-hostname provider capability.
#[async_trait]
pub trait CustomHostnameProvider: Sync {
    /// Creates a hostname.
    async fn create(
        &self,
        hostname: &str,
        workshop_id: Uuid,
        domain_id: Uuid,
    ) -> Result<CustomHostnameObservation, IntegrationError>;
    /// Finds a hostname by its exact name.
    async fn find(
        &self,
        hostname: &str,
    ) -> Result<Option<CustomHostnameObservation>, IntegrationError>;
    /// Observes a hostname by provider identifier.
    async fn observe(
        &self,
        provider_ref: &str,
    ) -> Result<CustomHostnameObservation, IntegrationError>;
    /// Observes deletion by provider identifier.
    async fn observe_deletion(
        &self,
        provider_ref: &str,
    ) -> Result<CustomHostnameDeletionObservation, IntegrationError>;
    /// Deletes a hostname by provider identifier.
    async fn delete(&self, provider_ref: &str) -> Result<(), IntegrationError>;
}

/// Narrow route-application capability requiring committed projection evidence.
#[async_trait]
pub trait RouteApplication: Sync {
    /// Applies the exact committed projection and validates driver evidence.
    async fn apply(
        &self,
        operation: &LeasedOperation,
        workshop_id: Uuid,
        key_prefix: &str,
        route: &CommittedRouteProjection,
    ) -> Result<crate::routes::ConfirmedRouteApplication, IntegrationError>;
}

/// Narrow Odoo projection capability used only after matching route evidence.
#[async_trait]
pub trait OdooDomainProjection: Sync {
    /// Projects the selected hostname into Odoo.
    async fn project(
        &self,
        workshop_id: Uuid,
        domain_id: Uuid,
        hostname: String,
        provider_ref: &str,
        service: ServiceEndpoint,
    ) -> Result<(), IntegrationError>;
}

fn map_domain_error(error: DomainPersistenceError) -> IntegrationError {
    match error {
        DomainPersistenceError::LeaseLost => IntegrationError::UnknownOutcome,
        DomainPersistenceError::ContractDrift => IntegrationError::ContractDrift,
        DomainPersistenceError::NotFound => IntegrationError::NotFound,
        DomainPersistenceError::Persistence(PersistenceError::AmbiguousCommit) => {
            IntegrationError::UnknownOutcome
        }
        DomainPersistenceError::Persistence(
            PersistenceError::Unavailable
            | PersistenceError::Constraint
            | PersistenceError::Authorization
            | PersistenceError::Serialization
            | PersistenceError::NotFound,
        ) => IntegrationError::Unavailable,
    }
}

fn certificate_state(status: &str) -> &'static str {
    match status {
        "active" | "staging_active" | "backup_issued" => "active",
        "expired" | "pending_expiration" => "expired",
        value if value.ends_with("_timed_out") || matches!(value, "inactive" | "deleted") => {
            "failed"
        }
        "initializing" | "pending_validation" => "pending",
        _ => "provisioning",
    }
}

async fn action_required(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    domain_id: Uuid,
    class: &str,
) -> Result<(), IntegrationError> {
    domains::record_action_required(tenant_store, workshop_id, operation, domain_id, class)
        .await
        .map_err(map_domain_error)
}

async fn advance(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    snapshot: &DomainSnapshot,
    reference: &str,
    action: ProviderDeletionAction,
) -> Result<domains::ProviderDeletionAdvance, IntegrationError> {
    domains::advance_provider_deletion(
        tenant_store,
        workshop_id,
        operation,
        snapshot,
        reference,
        action,
    )
    .await
    .map_err(map_domain_error)
}

async fn delete_provider(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    snapshot: &DomainSnapshot,
    _route_confirmation: &crate::routes::ConfirmedRouteApplication,
    provider: &impl CustomHostnameProvider,
) -> Result<bool, IntegrationError> {
    let Some(reference) = snapshot.provider_ref.as_deref() else {
        return Ok(true);
    };
    let intent = advance(
        tenant_store,
        workshop_id,
        operation,
        snapshot,
        reference,
        ProviderDeletionAction::Begin,
    )
    .await?;
    if intent.state == ProviderDeletionState::BudgetExhausted {
        action_required(
            tenant_store,
            workshop_id,
            operation,
            snapshot.id,
            "provider_deletion_budget_exhausted",
        )
        .await?;
        return Ok(false);
    }
    if intent.state == ProviderDeletionState::AbsenceConfirmed {
        return Ok(true);
    }
    match provider.observe_deletion(reference).await? {
        CustomHostnameDeletionObservation::Absent => {
            return Ok(advance(
                tenant_store,
                workshop_id,
                operation,
                snapshot,
                reference,
                ProviderDeletionAction::ObserveAbsent,
            )
            .await?
            .state
                == ProviderDeletionState::AbsenceConfirmed);
        }
        CustomHostnameDeletionObservation::Present(observation)
            if observation.provider_ref == reference
                && observation.hostname == snapshot.hostname => {}
        CustomHostnameDeletionObservation::Present(_) => {
            return Err(IntegrationError::ContractDrift);
        }
    }
    let observed = advance(
        tenant_store,
        workshop_id,
        operation,
        snapshot,
        reference,
        ProviderDeletionAction::ObservePresent,
    )
    .await?;
    if observed.state == ProviderDeletionState::BudgetExhausted {
        action_required(
            tenant_store,
            workshop_id,
            operation,
            snapshot.id,
            "provider_deletion_budget_exhausted",
        )
        .await?;
        return Ok(false);
    }
    let dispatch = advance(
        tenant_store,
        workshop_id,
        operation,
        snapshot,
        reference,
        ProviderDeletionAction::DispatchDelete,
    )
    .await?;
    if dispatch.state == ProviderDeletionState::BudgetExhausted {
        action_required(
            tenant_store,
            workshop_id,
            operation,
            snapshot.id,
            "provider_deletion_budget_exhausted",
        )
        .await?;
        return Ok(false);
    }
    if !dispatch.dispatch_authorized {
        return Ok(false);
    }
    match provider.delete(reference).await {
        Ok(()) => {}
        // The durable dispatch claim is the recovery boundary. An ambiguous
        // provider result must be reconciled by a later lease, not converted
        // into another effect or observation in this execution.
        Err(IntegrationError::UnknownOutcome) => return Ok(false),
        Err(error) => return Err(error),
    }
    match provider.observe_deletion(reference).await? {
        CustomHostnameDeletionObservation::Absent => {
            if advance(
                tenant_store,
                workshop_id,
                operation,
                snapshot,
                reference,
                ProviderDeletionAction::ObserveAbsent,
            )
            .await?
            .state
                != ProviderDeletionState::AbsenceConfirmed
            {
                return Err(IntegrationError::UnknownOutcome);
            }
            Ok(true)
        }
        CustomHostnameDeletionObservation::Present(observation)
            if observation.provider_ref == reference
                && observation.hostname == snapshot.hostname =>
        {
            let observed = advance(
                tenant_store,
                workshop_id,
                operation,
                snapshot,
                reference,
                ProviderDeletionAction::ObservePresent,
            )
            .await?;
            if observed.state == ProviderDeletionState::BudgetExhausted {
                action_required(
                    tenant_store,
                    workshop_id,
                    operation,
                    snapshot.id,
                    "provider_deletion_budget_exhausted",
                )
                .await?;
            }
            Ok(false)
        }
        CustomHostnameDeletionObservation::Present(_) => Err(IntegrationError::ContractDrift),
    }
}

async fn finalize_after_route_confirmation(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    domain_id: Uuid,
    action: DomainAction,
    _confirmation: crate::routes::ConfirmedRouteApplication,
) -> Result<(), IntegrationError> {
    domains::finalize(tenant_store, workshop_id, operation, domain_id, action)
        .await
        .map_err(map_domain_error)
}

/// Reconciles one operation-owned custom domain.
pub async fn run(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    tenant_domain: &str,
    provider: &impl CustomHostnameProvider,
    routes: &impl RouteApplication,
    odoo: &impl OdooDomainProjection,
) -> Result<(), IntegrationError> {
    let domain_id = crate::payload_uuid(&operation.payload, "domain_id")?;
    let snapshot = domains::load_snapshot(
        tenant_store,
        workshop_id,
        operation,
        domain_id,
        tenant_domain,
    )
    .await
    .map_err(map_domain_error)?;
    match snapshot.action {
        DomainAction::Disconnect => {
            let committed = snapshot
                .route
                .as_ref()
                .ok_or(IntegrationError::ContractDrift)?;
            let confirmation = routes
                .apply(
                    operation,
                    workshop_id,
                    &format!("webshop-domain-disconnect-route:{domain_id}"),
                    committed,
                )
                .await?;
            let route = committed.projection();
            if let Some(service) = route.odoo.clone() {
                let hostname = route
                    .payload
                    .get("public_hostname")
                    .and_then(Value::as_str)
                    .ok_or(IntegrationError::ContractDrift)?
                    .to_owned();
                odoo.project(
                    workshop_id,
                    domain_id,
                    hostname,
                    "restore-platform",
                    service,
                )
                .await?;
            }
            if !delete_provider(
                tenant_store,
                workshop_id,
                operation,
                &snapshot,
                &confirmation,
                provider,
            )
            .await?
            {
                return Ok(());
            }
            finalize_after_route_confirmation(
                tenant_store,
                workshop_id,
                operation,
                domain_id,
                DomainAction::Disconnect,
                confirmation,
            )
            .await
        }
        DomainAction::Activate => {
            let observation = match snapshot.provider_ref.as_deref() {
                Some(reference) => provider.observe(reference).await,
                None => match provider.find(&snapshot.hostname).await? {
                    Some(value) => Ok(value),
                    None => {
                        provider
                            .create(&snapshot.hostname, workshop_id, domain_id)
                            .await
                    }
                },
            };
            let observation = match observation {
                Ok(value) if value.hostname == snapshot.hostname => value,
                Ok(_) => return Err(IntegrationError::ContractDrift),
                Err(error) if !error.retryable() => {
                    action_required(
                        tenant_store,
                        workshop_id,
                        operation,
                        domain_id,
                        error.failure_class(),
                    )
                    .await?;
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            let hostname_ready = matches!(
                observation.hostname_status.as_str(),
                "active"
                    | "active_redeploying"
                    | "provisioned"
                    | "test_active"
                    | "test_active_apex"
            );
            let certificate = certificate_state(&observation.certificate_status);
            let ready = hostname_ready && certificate == "active";
            let next_state = if ready {
                "testing"
            } else if observation.error_class.is_some() || certificate == "failed" {
                "action_required"
            } else if hostname_ready {
                "certificate_pending"
            } else {
                "dns_pending"
            };
            let records = Value::Array(observation.validation_records.iter().map(|record| json!({"type":record.record_type,"name":record.name,"value":record.value})).collect());
            let Some(route) = domains::record_observation(
                tenant_store,
                workshop_id,
                operation,
                &snapshot,
                DomainObservation {
                    provider_ref: &observation.provider_ref,
                    next_state,
                    hostname_ready,
                    certificate_state: certificate,
                    validation_records: records,
                    error_class: observation.error_class.as_deref(),
                },
                tenant_domain,
            )
            .await
            .map_err(map_domain_error)?
            else {
                return Ok(());
            };
            let confirmation = routes
                .apply(
                    operation,
                    workshop_id,
                    &format!("webshop-domain-route:{domain_id}"),
                    &route,
                )
                .await?;
            let projection = route.projection();
            if let Some(service) = projection.odoo.clone() {
                odoo.project(
                    workshop_id,
                    domain_id,
                    snapshot.hostname,
                    &observation.provider_ref,
                    service,
                )
                .await?;
            }
            finalize_after_route_confirmation(
                tenant_store,
                workshop_id,
                operation,
                domain_id,
                DomainAction::Activate,
                confirmation,
            )
            .await
        }
    }
}

/// Records a bounded terminal domain failure.
pub async fn failed(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    action_required(
        tenant_store,
        workshop_id,
        operation,
        crate::payload_uuid(&operation.payload, "domain_id")?,
        "reconciliation_failed",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_certificate_states_are_fail_closed() {
        assert_eq!(certificate_state("active"), "active");
        assert_eq!(certificate_state("pending_issuance"), "provisioning");
        assert_eq!(certificate_state("validation_timed_out"), "failed");
        assert_eq!(certificate_state("unknown_new_state"), "provisioning");
    }

    #[test]
    fn ambiguous_commits_require_reconciliation() {
        assert_eq!(
            map_domain_error(DomainPersistenceError::Persistence(
                PersistenceError::AmbiguousCommit
            )),
            IntegrationError::UnknownOutcome
        );
    }
}
