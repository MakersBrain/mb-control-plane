//! Legacy module and tenant convergence orchestration.

use async_trait::async_trait;
use control_domain::IntegrationError;
use control_persistence::route_projection::{self, CommittedRouteProjection};
use control_persistence::service_instances::ServiceEndpoint;
use control_persistence::worker_application::{
    ModuleEnableAdmission, ModuleEnablePin, WorkerApplicationPersistenceError, WorkerService,
    complete_module_enable, complete_module_restriction, enqueue_paperless_member_reconciliations,
    finalize_provisioning, load_module_restriction, load_paperless_enable_snapshot,
    reactivate_shipping_carrier, record_enabling_paperless_service, record_provisioned_database,
    required_service, upsert_driver_service, verify_paperless_restriction,
};
use control_persistence::{LeasedOperation, PersistenceError, Store, TenantStore, W3cTraceContext};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::routes::ConfirmedRouteApplication;

/// Closed external effect selected by the canonical module registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModuleEffect {
    /// Provision and publish the Paperless service.
    Paperless,
    /// Verify standard extraction readiness.
    Extraction,
    /// Verify multimodal extraction readiness.
    VisionExtraction,
    /// Enable or restrict the listed Odoo modules.
    Odoo(Vec<String>),
    /// No external service effect; control-plane gates are sufficient.
    ControlApi,
}

/// Closed tenant deployment-driver actions used by this workflow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantAction {
    /// Provision physical tenant services.
    Provision,
    /// Reconcile physical tenant services.
    Reconcile,
}

impl TenantAction {
    fn key(self) -> &'static str {
        match self {
            Self::Provision => "provision",
            Self::Reconcile => "reconcile",
        }
    }
}

/// Narrow external-effect ports for module and tenant convergence.
#[async_trait]
pub trait WorkerApplicationEffects: Sync {
    /// Verifies standard extraction readiness.
    async fn extraction_ready(&self) -> Result<(), IntegrationError>;
    /// Verifies multimodal extraction readiness.
    async fn vision_extraction_ready(&self) -> Result<(), IntegrationError>;
    /// Enables exact Odoo modules at the selected endpoint.
    async fn enable_odoo_modules(
        &self,
        operation: &LeasedOperation,
        workshop_id: Uuid,
        module_key: &str,
        modules: &[String],
        endpoint: &ServiceEndpoint,
    ) -> Result<(), IntegrationError>;
    /// Restricts exact Odoo modules and returns restriction evidence.
    async fn restrict_odoo_modules(
        &self,
        operation: &LeasedOperation,
        workshop_id: Uuid,
        module_key: &str,
        modules: &[String],
        reason: &str,
        endpoint: &ServiceEndpoint,
    ) -> Result<Value, IntegrationError>;
    /// Executes a tenant deployment-driver action.
    async fn tenant_driver(
        &self,
        operation: &LeasedOperation,
        workshop_id: Uuid,
        action: TenantAction,
        payload: &Value,
    ) -> Result<Value, IntegrationError>;
    /// Applies and confirms an exact committed route projection.
    async fn apply_route(
        &self,
        operation: &LeasedOperation,
        workshop_id: Uuid,
        key_prefix: &str,
        projection: &CommittedRouteProjection,
    ) -> Result<ConfirmedRouteApplication, IntegrationError>;
    /// Captures the current trace carrier for newly admitted durable work.
    fn trace_context(&self) -> W3cTraceContext;
}

#[derive(Deserialize)]
struct Registry {
    capabilities: Vec<RegistryCapability>,
}

#[derive(Deserialize)]
struct RegistryCapability {
    key: String,
    #[serde(default)]
    odoo_modules: Vec<String>,
    service: Option<String>,
}

fn module_effect(module_key: &str, resolved: &Value) -> Result<ModuleEffect, IntegrationError> {
    let registry: Registry =
        serde_json::from_slice(include_bytes!("../../../deploy/capability-registry.json"))
            .map_err(|_| IntegrationError::ContractDrift)?;
    let capability = registry
        .capabilities
        .into_iter()
        .find(|item| item.key == module_key)
        .ok_or(IntegrationError::ContractDrift)?;
    let resolved_modules = resolved
        .get("odoo_modules")
        .and_then(Value::as_array)
        .ok_or(IntegrationError::ContractDrift)?;
    if resolved_modules.len() != capability.odoo_modules.len()
        || resolved_modules
            .iter()
            .zip(&capability.odoo_modules)
            .any(|(actual, expected)| actual.as_str() != Some(expected))
        || resolved.get("service").and_then(Value::as_str) != capability.service.as_deref()
    {
        return Err(IntegrationError::ContractDrift);
    }
    if capability.service.as_deref() == Some("paperless") {
        Ok(ModuleEffect::Paperless)
    } else if matches!(
        module_key,
        "azure-invoice-extraction" | "azure-label-extraction"
    ) {
        Ok(ModuleEffect::Extraction)
    } else if module_key == "inventory-ai-fallback" {
        Ok(ModuleEffect::VisionExtraction)
    } else if capability.odoo_modules.is_empty() {
        Ok(ModuleEffect::ControlApi)
    } else {
        Ok(ModuleEffect::Odoo(capability.odoo_modules))
    }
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

fn commit(error: PersistenceError) -> IntegrationError {
    match error {
        PersistenceError::AmbiguousCommit => IntegrationError::UnknownOutcome,
        _ => IntegrationError::Unavailable,
    }
}

fn payload_str<'a>(operation: &'a LeasedOperation, key: &str) -> Result<&'a str, IntegrationError> {
    operation
        .payload
        .get(key)
        .and_then(Value::as_str)
        .ok_or(IntegrationError::ContractDrift)
}

fn restriction_reason(operation: &LeasedOperation) -> Result<&str, IntegrationError> {
    let reason = payload_str(operation, "reason")?;
    if !reason.is_empty() && reason.len() <= 64 {
        Ok(reason)
    } else {
        Err(IntegrationError::ContractDrift)
    }
}

/// Returns the closed privacy-safe class for a durable restriction reason.
#[must_use]
pub fn restriction_reason_class(reason: &str) -> &'static str {
    match reason {
        "release_drift" => "release_drift",
        "entitlement_inactive" => "entitlement_inactive",
        _ => "unknown",
    }
}

/// Executes one pinned module activation in its legacy effect order.
pub async fn enable_module<E: WorkerApplicationEffects>(
    store: &Store,
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
    tenant_domain: &str,
    effects: &E,
) -> Result<(), IntegrationError> {
    let workshop_id = operation
        .workshop_id
        .ok_or(IntegrationError::ContractDrift)?;
    let module_key = payload_str(operation, "module_key")?;
    let registry_version = operation
        .payload
        .get("registry_version")
        .and_then(Value::as_i64)
        .and_then(|value| i32::try_from(value).ok())
        .ok_or(IntegrationError::ContractDrift)?;
    let release_id = payload_str(operation, "application_release_id")?;
    let entitlement_version = operation
        .payload
        .get("entitlement_version")
        .and_then(Value::as_i64)
        .ok_or(IntegrationError::ContractDrift)?;
    let resolved = operation
        .payload
        .get("resolved_implementation")
        .ok_or(IntegrationError::ContractDrift)?;
    let effect = module_effect(module_key, resolved)?;
    let admission = control_persistence::worker_application::admit_module_enable(
        store,
        workshop_id,
        module_key,
        operation.id,
        ModuleEnablePin {
            registry_version,
            application_release_id: release_id,
            entitlement_version,
            resolved_implementation: resolved,
        },
    )
    .await
    .map_err(persistence)?;
    if admission == ModuleEnableAdmission::AlreadyEnabled {
        return Ok(());
    }
    match &effect {
        ModuleEffect::Paperless => {
            enable_paperless(tenant_store, operation, workshop_id, tenant_domain, effects).await?
        }
        ModuleEffect::Extraction => effects.extraction_ready().await?,
        ModuleEffect::VisionExtraction => effects.vision_extraction_ready().await?,
        ModuleEffect::Odoo(modules) => {
            let endpoint = required_service(store, workshop_id, WorkerService::Odoo)
                .await
                .map_err(persistence)?;
            effects
                .enable_odoo_modules(operation, workshop_id, module_key, modules, &endpoint)
                .await?;
        }
        ModuleEffect::ControlApi => {}
    }
    if let Some(provider) = module_key.strip_prefix("shipping-") {
        reactivate_shipping_carrier(store, workshop_id, provider)
            .await
            .map_err(persistence)?;
    }
    complete_module_enable(tenant_store, operation, workshop_id, module_key)
        .await
        .map_err(persistence)
}

async fn enable_paperless<E: WorkerApplicationEffects>(
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
    workshop_id: Uuid,
    tenant_domain: &str,
    effects: &E,
) -> Result<(), IntegrationError> {
    let snapshot = load_paperless_enable_snapshot(tenant_store, workshop_id)
        .await
        .map_err(persistence)?;
    let payload = json!({
        "database_id": snapshot.database_id,
        "database_ref": snapshot.database_reference,
        "public_hostname": snapshot.public_hostname,
        "paperless_hostname": format!("docs-{}.{}", snapshot.workshop_slug, tenant_domain),
        "paperless_enabled": true,
        "custom_hostnames": snapshot.custom_hostnames,
    });
    let response = effects
        .tenant_driver(operation, workshop_id, TenantAction::Reconcile, &payload)
        .await?;
    let paperless = response
        .get("paperless")
        .ok_or(IntegrationError::ContractDrift)?;
    let mut transaction = tenant_store
        .begin_repeatable_read(workshop_id)
        .await
        .map_err(|_| IntegrationError::Unavailable)?;
    route_projection::lock_authority(&mut transaction, operation).await?;
    record_enabling_paperless_service(&mut transaction, operation, paperless, &response)
        .await
        .map_err(persistence)?;
    let projection =
        route_projection::materialize(&mut transaction, operation, tenant_domain, false).await?;
    let committed = route_projection::commit_projection(transaction, projection)
        .await
        .map_err(commit)?;
    effects
        .apply_route(
            operation,
            workshop_id,
            &format!("module-enable:documents:{}", operation.id),
            &committed,
        )
        .await?;
    enqueue_paperless_member_reconciliations(
        tenant_store,
        operation,
        workshop_id,
        effects.trace_context(),
    )
    .await
    .map_err(persistence)?;
    Ok(())
}

/// Executes one pinned module restriction in its legacy effect order.
pub async fn restrict_module<E: WorkerApplicationEffects>(
    store: &Store,
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
    tenant_domain: &str,
    effects: &E,
) -> Result<(), IntegrationError> {
    let workshop_id = operation
        .workshop_id
        .ok_or(IntegrationError::ContractDrift)?;
    let module_key = payload_str(operation, "module_key")?;
    let reason = restriction_reason(operation)?;
    let resolved = operation
        .payload
        .get("resolved_implementation")
        .ok_or(IntegrationError::ContractDrift)?;
    let effect = module_effect(module_key, resolved)?;
    if load_module_restriction(store, operation, workshop_id, module_key, reason)
        .await
        .map_err(persistence)?
        .already_restricted
    {
        return Ok(());
    }
    let evidence = match &effect {
        ModuleEffect::Paperless => {
            let mut transaction = tenant_store
                .begin_repeatable_read(workshop_id)
                .await
                .map_err(|_| IntegrationError::Unavailable)?;
            route_projection::lock_authority(&mut transaction, operation).await?;
            verify_paperless_restriction(&mut transaction, operation, module_key, reason)
                .await
                .map_err(persistence)?;
            let projection =
                route_projection::materialize(&mut transaction, operation, tenant_domain, false)
                    .await?;
            let committed = route_projection::commit_projection(transaction, projection)
                .await
                .map_err(commit)?;
            let confirmed = effects
                .apply_route(
                    operation,
                    workshop_id,
                    &format!("module-restrict:{module_key}:{}", operation.id),
                    &committed,
                )
                .await?;
            json!({"adapter":"route_projection","write_blocked":true,
                "historical_read_retained":true,"route_evidence":confirmed.route_evidence()})
        }
        ModuleEffect::Odoo(modules) => {
            let endpoint = required_service(store, workshop_id, WorkerService::Odoo)
                .await
                .map_err(persistence)?;
            effects
                .restrict_odoo_modules(
                    operation,
                    workshop_id,
                    module_key,
                    modules,
                    reason,
                    &endpoint,
                )
                .await?
        }
        ModuleEffect::Extraction | ModuleEffect::VisionExtraction | ModuleEffect::ControlApi => {
            json!({"adapter":"control_api_gate","write_blocked":true,
                "historical_read_retained":true})
        }
    };
    if evidence.get("write_blocked").and_then(Value::as_bool) != Some(true)
        || evidence
            .get("historical_read_retained")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err(IntegrationError::ContractDrift);
    }
    complete_module_restriction(tenant_store, operation, workshop_id, module_key, &evidence)
        .await
        .map_err(persistence)
}

/// Converges provisioned or reconciled tenant services and their route projection.
pub async fn converge_tenant<E: WorkerApplicationEffects>(
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
    action: TenantAction,
    tenant_domain: &str,
    effects: &E,
) -> Result<Value, IntegrationError> {
    let workshop_id = operation
        .workshop_id
        .ok_or(IntegrationError::ContractDrift)?;
    let response = effects
        .tenant_driver(operation, workshop_id, action, &operation.payload)
        .await?;
    let mut transaction = tenant_store
        .begin_repeatable_read(workshop_id)
        .await
        .map_err(|_| IntegrationError::Unavailable)?;
    route_projection::lock_authority(&mut transaction, operation).await?;
    let mut odoo_service_id = None;
    for service in [WorkerService::Odoo, WorkerService::Paperless] {
        let key = match service {
            WorkerService::Odoo => "odoo",
            WorkerService::Paperless => "paperless",
        };
        if let Some(value) = response.get(key) {
            let service_id = upsert_driver_service(&mut transaction, service, value, &response)
                .await
                .map_err(persistence)?;
            if service == WorkerService::Odoo {
                odoo_service_id = Some(service_id);
            }
        }
    }
    if action == TenantAction::Provision {
        record_provisioned_database(
            &mut transaction,
            operation,
            payload_str(operation, "database_ref")?,
            payload_str(operation, "public_hostname")?,
            &response,
            odoo_service_id.ok_or(IntegrationError::ContractDrift)?,
        )
        .await
        .map_err(persistence)?;
    }
    let projection =
        route_projection::materialize(&mut transaction, operation, tenant_domain, false).await?;
    let committed: CommittedRouteProjection =
        route_projection::commit_projection(transaction, projection)
            .await
            .map_err(commit)?;
    effects
        .apply_route(
            operation,
            workshop_id,
            &format!("tenant-{}:{}", action.key(), operation.id),
            &committed,
        )
        .await?;
    if action == TenantAction::Provision {
        finalize_provisioning(
            tenant_store,
            operation,
            workshop_id,
            effects.trace_context(),
        )
        .await
        .map_err(persistence)?;
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_action_keys_preserve_driver_protocol() {
        assert_eq!(
            (TenantAction::Provision.key(), TenantAction::Reconcile.key()),
            ("provision", "reconcile")
        );
    }

    #[test]
    fn restriction_reason_logging_is_closed() {
        assert_eq!(restriction_reason_class("private-detail"), "unknown");
    }

    #[test]
    fn empty_restriction_reason_is_rejected_before_effects() {
        let operation = LeasedOperation {
            id: Uuid::new_v4(),
            kind: "module.restrict".into(),
            workshop_id: Some(Uuid::new_v4()),
            target_user_id: None,
            desired_epoch: None,
            payload: json!({"module_key":"documents","reason":"","resolved_implementation":{}}),
            attempt: 1,
            max_attempts: 3,
            leased_by: "worker".into(),
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        };
        assert_eq!(
            restriction_reason(&operation),
            Err(IntegrationError::ContractDrift)
        );
    }
}
