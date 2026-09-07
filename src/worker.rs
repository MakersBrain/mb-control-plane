#[cfg(test)]
use std::future::Future;
use std::time::Duration;

use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use uuid::Uuid;

#[cfg(test)]
use control_worker::operation_policy::{OperationDisposition, operation_disposition};

use crate::integrations::deployment_driver::{TenantDriverAction, driver_request};
use crate::integrations::extraction::ExtractionBrokerClient;
use crate::integrations::paperless::PaperlessClient;
use crate::worker_config::{DeploymentDriverConfig, WorkerConfig};
use crate::workers::OperationExecutionError;
use control_domain::IntegrationError;
#[cfg(test)]
use control_domain::OperationExecutionScope;
#[cfg(test)]
use control_domain::OperationKind;
#[cfg(test)]
use control_persistence::lock_current_operation_lease;
use control_persistence::{LeaseRenewal, LeasedOperation, OperationStoreError, Store, TenantStore};
use control_process_runtime::shutdown_signal;
#[cfg(test)]
use control_process_runtime::{ShutdownReason, ShutdownSignalError};
use control_worker::odoo::{
    EntitlementCommand, MembershipCommand, ModuleEnableCommand, ModuleRestrictCommand, OdooClient,
};

#[cfg(test)]
struct WorkerShutdown<E> {
    signal: Result<ShutdownReason, ShutdownSignalError>,
    unregistration: Result<(), E>,
}

#[cfg(test)]
async fn complete_worker_shutdown<U, F, E>(
    signal: Result<ShutdownReason, ShutdownSignalError>,
    unregister: U,
) -> WorkerShutdown<E>
where
    U: FnOnce() -> F,
    F: Future<Output = Result<(), E>>,
{
    let unregistration = unregister().await;
    WorkerShutdown {
        signal,
        unregistration,
    }
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
enum GuardedOperation<T> {
    Completed(T),
    LeaseLost,
}

/// Run one durable handler under structured lease ownership.
///
/// No heartbeat task outlives `work`: completion drops the timer, while a
/// definitive renewal failure drops (and therefore cancels) `work` before the
/// caller can run terminal compensation or finalization.
#[cfg(test)]
async fn guard_operation_lease<T, E, Work, Renew, RenewFuture>(
    work: Work,
    heartbeat_interval: Duration,
    mut renew: Renew,
) -> Result<GuardedOperation<T>, E>
where
    Work: Future<Output = T>,
    Renew: FnMut() -> RenewFuture,
    RenewFuture: Future<Output = Result<bool, E>>,
{
    tokio::pin!(work);
    loop {
        tokio::select! {
            biased;
            result = &mut work => return Ok(GuardedOperation::Completed(result)),
            _ = tokio::time::sleep(heartbeat_interval) => {
                if !renew().await? {
                    return Ok(GuardedOperation::LeaseLost);
                }
            }
        }
    }
}

#[cfg(test)]
enum ValidatedOperation {
    Workshop {
        kind: OperationKind,
        workshop_id: Uuid,
    },
    Fleet {
        kind: OperationKind,
    },
}

#[cfg(test)]
fn validate_operation(
    queue: &str,
    operation: &LeasedOperation,
) -> Result<ValidatedOperation, IntegrationError> {
    let kind = operation
        .kind
        .parse::<OperationKind>()
        .map_err(|_| IntegrationError::ContractDrift)?;
    match kind
        .execution_scope(queue, operation.workshop_id)
        .map_err(|_| IntegrationError::ContractDrift)?
    {
        OperationExecutionScope::Workshop(workshop_id) => {
            Ok(ValidatedOperation::Workshop { kind, workshop_id })
        }
        OperationExecutionScope::Fleet => Ok(ValidatedOperation::Fleet { kind }),
    }
}

struct RootWorkerRuntime {
    store: Store,
    tenant_store: TenantStore,
    config: WorkerConfig,
    secrets: control_worker::service_secret::WorkerSecretResolver,
}

#[async_trait::async_trait]
impl control_worker::legacy_application::LegacyWorkerEffects for RootWorkerRuntime {
    async fn reconcile_identity(
        &self,
        snapshot: &control_persistence::worker_application::MembershipSnapshot,
    ) -> Result<(), IntegrationError> {
        let rauthy = self
            .config
            .rauthy()
            .ok_or(IntegrationError::ContractDrift)?;
        rauthy
            .observe_user(&snapshot.subject, &snapshot.email)
            .await?;
        if !snapshot.active {
            rauthy.revoke_sessions(&snapshot.subject).await?;
        }
        Ok(())
    }

    async fn reconcile_odoo_membership(
        &self,
        workshop: Uuid,
        user: Uuid,
        epoch: i32,
        snapshot: &control_persistence::worker_application::MembershipSnapshot,
    ) -> Result<(), IntegrationError> {
        let endpoint = &snapshot.odoo_service;
        let client = OdooClient::new(
            &endpoint.base_url,
            &self.secrets.resolve(&endpoint.secret_reference)?,
            endpoint.database_reference.as_deref(),
            Duration::from_secs(20),
        )
        .map_err(|_| IntegrationError::ContractDrift)?;
        client
            .reconcile_membership(&MembershipCommand {
                operation_key: format!("membership:{workshop}:{user}:{epoch}"),
                workshop_id: workshop,
                user_id: user,
                subject: snapshot.subject.clone(),
                email: snapshot.email.clone(),
                name: snapshot
                    .display_name
                    .clone()
                    .unwrap_or_else(|| snapshot.email.clone()),
                role: snapshot.role.clone(),
                epoch,
                active: snapshot.active,
            })
            .await
            .map(|_| ())
    }

    async fn reconcile_paperless_membership(
        &self,
        snapshot: &control_persistence::worker_application::MembershipSnapshot,
    ) -> Result<(), IntegrationError> {
        let endpoint = snapshot
            .paperless_service
            .as_ref()
            .ok_or(IntegrationError::ContractDrift)?;
        let client = PaperlessClient::new(
            &endpoint.base_url,
            &self.secrets.resolve(&endpoint.secret_reference)?,
            Duration::from_secs(20),
        )
        .map_err(|_| IntegrationError::ContractDrift)?;
        let groups = client
            .ensure_groups(control_worker::legacy_application::paperless_groups(
                &snapshot.role,
            )?)
            .await?;
        client
            .reconcile_user(
                &snapshot.subject,
                &snapshot.email,
                snapshot.active,
                &groups,
                snapshot.role == "owner",
            )
            .await
            .map(|_| ())
    }

    async fn apply_entitlement(
        &self,
        workshop: Uuid,
        snapshot: &control_persistence::worker_application::EntitlementSnapshot,
    ) -> Result<(), IntegrationError> {
        let endpoint = &snapshot.odoo_service;
        let client = OdooClient::new(
            &endpoint.base_url,
            &self.secrets.resolve(&endpoint.secret_reference)?,
            endpoint.database_reference.as_deref(),
            Duration::from_secs(20),
        )
        .map_err(|_| IntegrationError::ContractDrift)?;
        client
            .apply_entitlement(&EntitlementCommand {
                operation_key: format!("entitlement:{workshop}:{}", snapshot.version),
                workshop_id: workshop,
                version: snapshot.version,
                plan: snapshot.plan.clone(),
                status: snapshot.status.clone(),
                limits: snapshot.limits.clone(),
                expires_at: snapshot.expires_at.map(|value| value.to_string()),
                signature: snapshot.signature.clone(),
            })
            .await
            .map(|_| ())
    }
}

#[async_trait::async_trait]
impl control_worker::legacy_modules::WorkerApplicationEffects for RootWorkerRuntime {
    async fn extraction_ready(&self) -> Result<(), IntegrationError> {
        extraction_broker(&self.config)?.ready().await
    }

    async fn vision_extraction_ready(&self) -> Result<(), IntegrationError> {
        extraction_broker(&self.config)?.vision_ready().await
    }

    async fn enable_odoo_modules(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        module_key: &str,
        modules: &[String],
        endpoint: &control_persistence::service_instances::ServiceEndpoint,
    ) -> Result<(), IntegrationError> {
        OdooClient::new(
            &endpoint.base_url,
            &self.secrets.resolve(&endpoint.secret_reference)?,
            endpoint.database_reference.as_deref(),
            Duration::from_secs(120),
        )
        .map_err(|_| IntegrationError::ContractDrift)?
        .enable_modules(&ModuleEnableCommand {
            operation_key: format!("module-enable:{workshop}:{module_key}:{}", operation.id),
            workshop_id: workshop,
            module_key: module_key.into(),
            modules: modules.to_vec(),
        })
        .await
        .map(|_| ())
    }

    async fn restrict_odoo_modules(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        module_key: &str,
        modules: &[String],
        reason: &str,
        endpoint: &control_persistence::service_instances::ServiceEndpoint,
    ) -> Result<Value, IntegrationError> {
        OdooClient::new(
            &endpoint.base_url,
            &self.secrets.resolve(&endpoint.secret_reference)?,
            endpoint.database_reference.as_deref(),
            Duration::from_secs(120),
        )
        .map_err(|_| IntegrationError::ContractDrift)?
        .restrict_modules(&ModuleRestrictCommand {
            operation_key: format!("module-restrict:{workshop}:{module_key}:{}", operation.id),
            workshop_id: workshop,
            module_key: module_key.into(),
            modules: modules.to_vec(),
            reason: reason.into(),
        })
        .await
    }

    async fn tenant_driver(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        action: control_worker::legacy_modules::TenantAction,
        payload: &Value,
    ) -> Result<Value, IntegrationError> {
        let action = match action {
            control_worker::legacy_modules::TenantAction::Provision => {
                TenantDriverAction::Provision
            }
            control_worker::legacy_modules::TenantAction::Reconcile => {
                TenantDriverAction::Reconcile
            }
        };
        driver_request(
            operation,
            workshop,
            action,
            payload,
            deployment_driver(&self.config)?,
        )
        .await
    }

    async fn apply_route(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        key_prefix: &str,
        projection: &control_persistence::route_projection::CommittedRouteProjection,
    ) -> Result<control_worker::routes::ConfirmedRouteApplication, IntegrationError> {
        control_worker::routes::apply_with_driver(
            operation,
            workshop,
            key_prefix,
            projection,
            deployment_driver(&self.config)?,
            &crate::telemetry::current_trace_context(),
        )
        .await
    }

    fn trace_context(&self) -> control_persistence::W3cTraceContext {
        crate::telemetry::current_trace_context()
    }
}

#[async_trait::async_trait]
impl control_worker::runner::WorkerRuntime for RootWorkerRuntime {
    async fn register(
        &self,
        worker_id: &str,
        queue: &str,
    ) -> Result<(), control_persistence::PersistenceError> {
        self.store
            .start_worker(worker_id, queue, self.config.release_id())
            .await
    }

    async fn heartbeat(
        &self,
        worker_id: &str,
        operation_id: Option<Uuid>,
    ) -> Result<bool, control_persistence::PersistenceError> {
        self.store.heartbeat_worker(worker_id, operation_id).await
    }

    async fn lease(
        &self,
        queue: &str,
        worker_id: &str,
    ) -> Result<Option<LeasedOperation>, control_persistence::PersistenceError> {
        self.store.lease(queue, worker_id).await
    }

    async fn renew(
        &self,
        operation: &LeasedOperation,
    ) -> Result<LeaseRenewal, OperationStoreError> {
        self.store
            .renew_lease(operation.id, &operation.leased_by, operation.attempt)
            .await
    }

    async fn finish(
        &self,
        operation: &LeasedOperation,
        outcome: control_persistence::OperationOutcome,
    ) -> Result<(), OperationStoreError> {
        self.store.finish(operation, outcome).await
    }

    async fn periodic(
        &self,
        queue: &str,
        worker_id: &str,
        due: control_worker::runner::PeriodicDue,
    ) -> Result<(), control_worker::runner::PeriodicError> {
        if queue == "tenant-reconciliation" {
            if let Some(admission) =
                control_persistence::worker_application::admit_capability_restriction(
                    &self.store,
                    crate::telemetry::current_trace_context(),
                )
                .await
                .map_err(|_| control_worker::runner::PeriodicError)?
            {
                tracing::info!(operation = %admission.operation_id, reason_class = control_worker::legacy_modules::restriction_reason_class(&admission.reason), "capability restriction admitted");
            }
            if due.domains {
                let admitted = self
                    .store
                    .periodic_admission()
                    .webshop_domains(crate::telemetry::current_trace_context())
                    .await
                    .map_err(|_| control_worker::runner::PeriodicError)?;
                tracing::info!(
                    admitted,
                    "admitted webshop domain reconciliation operations"
                );
            }
            if due.email_domains {
                let admitted = self
                    .store
                    .periodic_admission()
                    .webshop_email_domains(crate::telemetry::current_trace_context())
                    .await
                    .map_err(|_| control_worker::runner::PeriodicError)?;
                tracing::info!(
                    admitted,
                    "admitted webshop email domain reconciliation operations"
                );
            }
            if due.tenants {
                let admitted = self
                    .store
                    .periodic_admission()
                    .tenants(
                        tenant_domain(&self.config)
                            .map_err(|_| control_worker::runner::PeriodicError)?,
                        crate::telemetry::current_trace_context(),
                    )
                    .await
                    .map_err(|_| control_worker::runner::PeriodicError)?;
                tracing::info!(
                    admitted,
                    "admitted periodic tenant reconciliation operations"
                );
            }
        }
        if due.privacy_cleanup {
            let deleted = control_worker::privacy::cleanup_export_artifacts(
                &self.store,
                worker_id,
                self.config
                    .privacy_crypto()
                    .ok_or(control_worker::runner::PeriodicError)?,
            )
            .await
            .map_err(|_| control_worker::runner::PeriodicError)?;
            if deleted > 0 {
                tracing::info!(
                    deleted,
                    "purged expired or consumed privacy export artifacts"
                );
            }
        }
        Ok(())
    }

    fn attach_trace_parent(&self, span: &tracing::Span, operation: &LeasedOperation) -> bool {
        crate::telemetry::attach_durable_trace_parent(
            span,
            operation.trace_parent.as_deref(),
            operation.trace_state.as_deref(),
        )
        .is_ok()
    }

    async fn unregister(
        &self,
        worker_id: &str,
    ) -> Result<(), control_persistence::PersistenceError> {
        self.store.shutdown_worker(worker_id).await
    }
}

#[async_trait::async_trait]
impl control_worker::runner::TerminalHandlers for RootWorkerRuntime {
    async fn lifecycle_failed(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::workers::lifecycle::failed(&self.tenant_store, workshop, operation)
            .await
            .map_err(terminal_cleanup_error)
    }
    async fn release_failed(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::workers::release::failed(&self.store, operation).await
    }
    async fn onboarding_failed(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::onboarding::failed(&self.store, operation)
            .await
            .map_err(terminal_cleanup_error)
    }
    async fn domain_failed(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::domains::failed(&self.tenant_store, workshop, operation)
            .await
            .map_err(terminal_cleanup_error)
    }
    async fn email_domain_failed(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::email_domains::failed(&self.tenant_store, operation)
            .await
            .map_err(terminal_cleanup_error)
    }
    async fn module_failed(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
        module_key: &str,
    ) -> Result<(), OperationExecutionError> {
        control_persistence::worker_application::mark_module_activation_failed(
            &self.store,
            operation,
            workshop,
            module_key,
        )
        .await
        .map_err(worker_application_error)
    }
}

#[async_trait::async_trait]
impl control_worker::runner::OperationHandlers for RootWorkerRuntime {
    async fn membership(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::legacy_application::reconcile_membership(
            &self.tenant_store,
            workshop,
            operation,
            self,
        )
        .await
        .map_err(Into::into)
    }
    async fn entitlement(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        let _ = operation;
        control_worker::legacy_application::apply_entitlement(&self.tenant_store, workshop, self)
            .await
            .map_err(Into::into)
    }
    async fn invoice(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::workers::extraction::invoice(
            &self.store,
            operation,
            tenant_domain(&self.config)?,
            self.config
                .invoice_extraction()
                .ok_or(IntegrationError::ContractDrift)?,
            extraction_broker(&self.config)?,
        )
        .await
        .map_err(Into::into)
    }
    async fn inventory(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::workers::extraction::inventory_capture(
            &self.store,
            operation,
            self.config
                .inventory_extraction()
                .ok_or(IntegrationError::ContractDrift)?,
            extraction_broker(&self.config)?,
        )
        .await
    }
    async fn provision(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::legacy_modules::converge_tenant(
            &self.tenant_store,
            operation,
            control_worker::legacy_modules::TenantAction::Provision,
            tenant_domain(&self.config)?,
            self,
        )
        .await
        .map(|_| ())
        .map_err(Into::into)
    }
    async fn reconcile(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::legacy_modules::converge_tenant(
            &self.tenant_store,
            operation,
            control_worker::legacy_modules::TenantAction::Reconcile,
            tenant_domain(&self.config)?,
            self,
        )
        .await
        .map(|_| ())
        .map_err(Into::into)
    }
    async fn lifecycle(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::workers::lifecycle::run(
            &self.tenant_store,
            workshop,
            operation,
            deployment_driver(&self.config)?,
            self.config
                .privacy_crypto()
                .ok_or(IntegrationError::ContractDrift)?,
        )
        .await
        .map_err(Into::into)
    }
    async fn email(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::email_delivery::deliver_with_gateway(
            &self.tenant_store,
            workshop,
            operation,
            self.config
                .email_delivery()
                .ok_or(IntegrationError::ContractDrift)?,
            &crate::telemetry::current_trace_context(),
        )
        .await
        .map_err(Into::into)
    }
    async fn enable_module(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::legacy_modules::enable_module(
            &self.store,
            &self.tenant_store,
            operation,
            tenant_domain(&self.config)?,
            self,
        )
        .await
        .map_err(Into::into)
    }
    async fn restrict_module(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::legacy_modules::restrict_module(
            &self.store,
            &self.tenant_store,
            operation,
            tenant_domain(&self.config)?,
            self,
        )
        .await
        .map_err(Into::into)
    }
    async fn domain(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::domains::run_with_providers(
            &self.tenant_store,
            workshop,
            operation,
            tenant_domain(&self.config)?,
            deployment_driver(&self.config)?,
            self.config
                .custom_hostname_provider()
                .ok_or(IntegrationError::ContractDrift)?,
            &crate::telemetry::current_trace_context(),
        )
        .await
        .map_err(Into::into)
    }
    async fn email_domain(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::email_domains::run(
            &self.store,
            &self.tenant_store,
            operation,
            self.config
                .email_domain_provider()
                .ok_or(IntegrationError::ContractDrift)?,
            crate::telemetry::current_trace_context(),
        )
        .await
        .map_err(Into::into)
    }
    async fn onboarding(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::onboarding::run(&self.store, operation)
            .await
            .map_err(Into::into)
    }
    async fn release(&self, operation: &LeasedOperation) -> Result<(), OperationExecutionError> {
        crate::workers::release::adopt(
            &self.store,
            operation,
            deployment_driver(&self.config)?,
            self.config
                .release_provenance()
                .ok_or(IntegrationError::ContractDrift)?,
        )
        .await
    }
    async fn privacy_retention(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::privacy::retention(&self.store, operation)
            .await
            .map_err(Into::into)
    }
    async fn privacy_request(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::privacy::data_subject_request(
            &self.store,
            &self.tenant_store,
            operation,
            self.config
                .privacy_processor()
                .ok_or(IntegrationError::ContractDrift)?,
            self.config
                .privacy_crypto()
                .ok_or(IntegrationError::ContractDrift)?,
        )
        .await
        .map_err(Into::into)
    }
}

fn terminal_cleanup_error(error: IntegrationError) -> OperationExecutionError {
    if matches!(error, IntegrationError::ContractDrift) {
        IntegrationError::ContractDrift.into()
    } else {
        IntegrationError::UnknownOutcome.into()
    }
}

fn worker_application_error(
    error: control_persistence::worker_application::WorkerApplicationPersistenceError,
) -> OperationExecutionError {
    use control_persistence::worker_application::WorkerApplicationPersistenceError as Error;
    match error {
        Error::NotFound => IntegrationError::NotFound.into(),
        Error::ContractDrift => IntegrationError::ContractDrift.into(),
        Error::Rejected => IntegrationError::Rejected.into(),
        Error::UnknownOutcome => IntegrationError::UnknownOutcome.into(),
        Error::Persistence(_) => OperationExecutionError::Database,
    }
}

pub async fn run(store: Store, queue: &str, config: WorkerConfig) -> anyhow::Result<()> {
    let runtime = RootWorkerRuntime {
        tenant_store: store.worker_tenant_scope(),
        store,
        config,
        secrets: control_worker::service_secret::WorkerSecretResolver::new(),
    };
    control_worker::runner::run(&runtime, queue, async {
        shutdown_signal().await.map(|_| ()).map_err(|_| ())
    })
    .await
    .map_err(anyhow::Error::from)
}

fn tenant_domain(config: &WorkerConfig) -> Result<&str, IntegrationError> {
    config
        .tenant_domain()
        .ok_or(IntegrationError::ContractDrift)
}

fn deployment_driver(config: &WorkerConfig) -> Result<&DeploymentDriverConfig, IntegrationError> {
    config
        .deployment_driver()
        .ok_or(IntegrationError::ContractDrift)
}

fn extraction_broker(config: &WorkerConfig) -> Result<&ExtractionBrokerClient, IntegrationError> {
    config
        .extraction_broker()
        .ok_or(IntegrationError::ContractDrift)
}

#[cfg(test)]
fn operation_kind_class(kind: &str) -> &'static str {
    match kind {
        "tenant.provision" => "tenant.provision",
        "membership.reconcile" => "membership.reconcile",
        "entitlement.apply" => "entitlement.apply",
        "invoice.capture" => "invoice.capture",
        "inventory.capture.extract" => "inventory.capture.extract",
        "tenant.reconcile" => "tenant.reconcile",
        "tenant.lifecycle" => "tenant.lifecycle",
        "email.delivery" => "email.delivery",
        "module.enable" => "module.enable",
        "module.restrict" => "module.restrict",
        "odoo.release.adopt" => "odoo.release.adopt",
        "privacy.retention" => "privacy.retention",
        "privacy.data_subject_request" => "privacy.data_subject_request",
        "webshop-domain.reconcile" => "webshop-domain.reconcile",
        "webshop-email-domain.reconcile" => "webshop-email-domain.reconcile",
        "webshop-onboarding.reconcile" => "webshop-onboarding.reconcile",
        _ => "unknown",
    }
}

#[cfg(test)]
fn release_failure_is_terminal(error: IntegrationError, attempt: i32, max_attempts: i32) -> bool {
    !matches!(error, IntegrationError::UnknownOutcome)
        && (!error.retryable() || attempt >= max_attempts)
}

#[cfg(test)]
fn lifecycle_failure_is_terminal(error: IntegrationError, attempt: i32, max_attempts: i32) -> bool {
    !matches!(error, IntegrationError::UnknownOutcome)
        && (!error.retryable() || attempt >= max_attempts)
}

#[cfg(test)]
fn domain_failure_is_terminal(error: IntegrationError, attempt: i32, max_attempts: i32) -> bool {
    !matches!(error, IntegrationError::UnknownOutcome)
        && (!error.retryable() || attempt >= max_attempts)
}

#[cfg(test)]
fn log_operation_result(operation: &LeasedOperation, result: &Result<(), OperationExecutionError>) {
    match result {
        Ok(()) => {
            tracing::info!(
                operation=%operation.id,
                outcome="succeeded",
                "durable operation completed"
            );
        }
        Err(OperationExecutionError::Integration(error)) => {
            tracing::warn!(
                operation=%operation.id,
                outcome=if matches!(error, IntegrationError::UnknownOutcome) {
                    "unknown"
                } else if error.retryable() {
                    "retry"
                } else {
                    "failed"
                },
                failure_class=crate::error_reporting::safe_error_class(error),
                retryable=error.retryable(),
                attempt=operation.attempt,
                max_attempts=operation.max_attempts,
                "durable operation completed"
            );
        }
        Err(OperationExecutionError::CheckpointConflict) => {
            tracing::warn!(
                operation=%operation.id,
                outcome="failed",
                failure_class="checkpoint_conflict",
                retryable=false,
                attempt=operation.attempt,
                max_attempts=operation.max_attempts,
                "durable operation completed"
            );
        }
        Err(OperationExecutionError::Database | OperationExecutionError::LeaseLost) => {}
    }
}
#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use tracing::field::{Field, Visit};
    use tracing::{Event, Subscriber};
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt as _;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::integrations::deployment_driver::{
        classify_driver_response, driver_request_with_key,
    };
    use control_persistence::{CheckpointSaveError, OperationOutcome};

    use super::*;

    #[tokio::test]
    async fn signal_registration_failure_still_unregisters_worker() {
        let unregistered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = unregistered.clone();

        let outcome = complete_worker_shutdown(Err(ShutdownSignalError), move || async move {
            observed.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok::<_, ()>(())
        })
        .await;

        assert!(
            unregistered.load(std::sync::atomic::Ordering::SeqCst)
                && matches!(outcome.signal, Err(ShutdownSignalError))
                && outcome.unregistration.is_ok()
        );
    }

    #[test]
    fn exact_release_reconciliation_code_preserves_unknown_outcome() {
        let body = json!({"error_code":"release_reconciliation_inconclusive"});
        assert_eq!(
            classify_driver_response("release", reqwest::StatusCode::SERVICE_UNAVAILABLE, &body),
            IntegrationError::UnknownOutcome
        );
    }

    #[test]
    fn reconciliation_code_is_scoped_to_release_and_exact_status() {
        let body = json!({"error_code":"release_reconciliation_inconclusive"});
        assert_eq!(
            classify_driver_response("provision", reqwest::StatusCode::SERVICE_UNAVAILABLE, &body),
            IntegrationError::Unavailable
        );
        assert_eq!(
            classify_driver_response("release", reqwest::StatusCode::CONFLICT, &body),
            IntegrationError::Rejected
        );
        assert_eq!(
            classify_driver_response(
                "release",
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                &json!({"error_code":"release_reconciliation_inconclusive_v2"}),
            ),
            IntegrationError::Unavailable
        );
    }

    #[derive(Clone, Default)]
    struct RecordedEvents(Arc<Mutex<Vec<String>>>);

    struct EventVisitor<'a>(&'a mut String);

    impl Visit for EventVisitor<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, "{}={value:?};", field.name());
        }
    }

    impl<S: Subscriber> Layer<S> for RecordedEvents {
        fn on_event(&self, event: &Event<'_>, _context: tracing_subscriber::layer::Context<'_, S>) {
            let mut rendered = String::new();
            event.record(&mut EventVisitor(&mut rendered));
            self.0.lock().expect("recorded event lock").push(rendered);
        }
    }

    struct DropNotification(Option<tokio::sync::oneshot::Sender<()>>);

    impl Drop for DropNotification {
        fn drop(&mut self) {
            if let Some(sender) = self.0.take() {
                let _ = sender.send(());
            }
        }
    }

    #[tokio::test]
    async fn lease_loss_cancels_the_handler_before_terminal_work() {
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
        let terminal_work = Arc::new(AtomicUsize::new(0));
        let terminal_work_in_handler = terminal_work.clone();
        let handler = async move {
            let _drop_notification = DropNotification(Some(dropped_tx));
            pending::<()>().await;
            terminal_work_in_handler.fetch_add(1, Ordering::SeqCst);
        };

        let guarded = guard_operation_lease(handler, Duration::from_millis(1), || async {
            Ok::<bool, &'static str>(false)
        })
        .await
        .unwrap();

        assert_eq!(guarded, GuardedOperation::LeaseLost);
        dropped_rx.await.expect("handler future must be dropped");
        assert_eq!(terminal_work.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn handler_completion_cancels_the_structured_heartbeat() {
        let renewals = Arc::new(AtomicUsize::new(0));
        let renewals_for_heartbeat = renewals.clone();
        let guarded =
            guard_operation_lease(async { "completed" }, Duration::from_millis(1), move || {
                let renewals = renewals_for_heartbeat.clone();
                async move {
                    renewals.fetch_add(1, Ordering::SeqCst);
                    Ok::<bool, &'static str>(true)
                }
            })
            .await
            .unwrap();

        assert_eq!(guarded, GuardedOperation::Completed("completed"));
        tokio::time::sleep(Duration::from_millis(3)).await;
        assert_eq!(renewals.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn heartbeat_error_cancels_the_handler() {
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
        let handler = async move {
            let _drop_notification = DropNotification(Some(dropped_tx));
            pending::<()>().await
        };
        let error = guard_operation_lease(handler, Duration::from_millis(1), || async {
            Err::<bool, &'static str>("database_unavailable")
        })
        .await
        .unwrap_err();

        assert_eq!(error, "database_unavailable");
        dropped_rx.await.expect("handler future must be dropped");
    }

    #[test]
    fn every_persistence_error_preserves_its_dispatcher_class() {
        for error in [
            OperationStoreError::Database(control_persistence::PersistenceError::NotFound),
            OperationStoreError::LeaseLost,
        ] {
            let expected_database = matches!(&error, OperationStoreError::Database(_));
            assert!(match OperationExecutionError::from(error) {
                OperationExecutionError::Database => expected_database,
                OperationExecutionError::LeaseLost => !expected_database,
                OperationExecutionError::Integration(_)
                | OperationExecutionError::CheckpointConflict => false,
            });
        }

        assert!(matches!(
            operation_disposition(Err(OperationExecutionError::from(
                CheckpointSaveError::Database(control_persistence::PersistenceError::NotFound)
            ))),
            OperationDisposition::Database
        ));
        assert!(matches!(
            operation_disposition(Err(OperationExecutionError::from(
                CheckpointSaveError::LeaseLost
            ))),
            OperationDisposition::LeaseLost
        ));
        assert!(matches!(
            operation_disposition(Err(OperationExecutionError::from(
                CheckpointSaveError::Conflict
            ))),
            OperationDisposition::Finish(OperationOutcome::CheckpointConflict)
        ));
    }

    #[tokio::test]
    async fn non_release_driver_requests_carry_the_exact_worker_lease_tuple() {
        let server = MockServer::start().await;
        let workshop = Uuid::new_v4();
        let operation = LeasedOperation {
            id: Uuid::new_v4(),
            kind: "webshop-domain.reconcile".into(),
            workshop_id: Some(workshop),
            target_user_id: None,
            desired_epoch: None,
            payload: json!({}),
            attempt: 7,
            max_attempts: 12,
            leased_by: "tenant-reconciliation-worker-a".into(),
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        };
        let payload = json!({"route_projection":"test"});
        let idempotency_key = format!("worker-driver-lease:{}", operation.id);
        Mock::given(method("POST"))
            .and(path(format!("/v1/tenants/{workshop}/reconcile")))
            .and(header("authorization", "Bearer test-driver"))
            .and(header("idempotency-key", idempotency_key.as_str()))
            .and(header("x-control-operation-id", operation.id.to_string()))
            .and(header(
                "x-control-operation-attempt",
                operation.attempt.to_string(),
            ))
            .and(header(
                "x-control-operation-lease-owner",
                operation.leased_by.as_str(),
            ))
            .and(body_json(&payload))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"accepted":true})))
            .expect(1)
            .mount(&server)
            .await;

        let response = driver_request_with_key(
            &operation,
            workshop,
            TenantDriverAction::Reconcile,
            &idempotency_key,
            &payload,
            &DeploymentDriverConfig::for_test(&server.uri()),
        )
        .await
        .unwrap();
        assert_eq!(response, json!({"accepted":true}));
    }

    #[test]
    fn durable_outcome_logs_exclude_operation_payload_and_worker_metadata() {
        const TOKEN: &str = "Bearer worker-log-canary";
        const EMAIL: &str = "private-subject@example.test";
        const HOSTNAME: &str = "private-tenant.example.test";
        const PAYLOAD: &str = "private invoice payload";
        const SECRET_PATH: &str = "/run/secrets/private-worker-key";
        let operation_id = Uuid::new_v4();
        let operation = LeasedOperation {
            id: operation_id,
            kind: "tenant.reconcile".into(),
            workshop_id: Some(Uuid::new_v4()),
            target_user_id: Some(Uuid::new_v4()),
            desired_epoch: Some(7),
            payload: json!({
                "authorization": TOKEN,
                "email": EMAIL,
                "hostname": HOSTNAME,
                "document": PAYLOAD,
                "secret_path": SECRET_PATH,
            }),
            attempt: 2,
            max_attempts: 5,
            leased_by: EMAIL.into(),
            reconciling: false,
            trace_parent: None,
            trace_state: Some(TOKEN.into()),
        };
        let _subscriber_guard = crate::test_tracing::subscriber_guard();
        let recorded = RecordedEvents::default();
        let subscriber = tracing_subscriber::registry().with(recorded.clone());

        tracing::subscriber::with_default(subscriber, || {
            crate::test_tracing::refresh_interest_cache();
            log_operation_result(
                &operation,
                &Err(OperationExecutionError::Integration(
                    IntegrationError::Unauthorized,
                )),
            );
        });

        let rendered = recorded.0.lock().expect("recorded event lock").join("\n");
        assert!(rendered.contains(&operation_id.to_string()));
        assert!(rendered.contains("unauthorized"));
        assert!(rendered.contains("retryable=false"));
        for sensitive in [TOKEN, EMAIL, HOSTNAME, PAYLOAD, SECRET_PATH] {
            assert!(
                !rendered.contains(sensitive),
                "captured worker log leaked {sensitive}"
            );
        }
    }

    #[test]
    fn restriction_log_reason_is_closed() {
        assert_eq!(
            control_worker::legacy_modules::restriction_reason_class("release_drift"),
            "release_drift"
        );
        assert_eq!(
            control_worker::legacy_modules::restriction_reason_class(
                "subject@example.test Bearer secret"
            ),
            "unknown"
        );
        assert_eq!(operation_kind_class("tenant.reconcile"), "tenant.reconcile");
        assert_eq!(
            operation_kind_class("private-subject@example.test"),
            "unknown"
        );
    }

    #[test]
    fn unknown_release_outcomes_are_never_collapsed_into_terminal_failure() {
        assert!(!release_failure_is_terminal(
            IntegrationError::UnknownOutcome,
            3,
            3
        ));
        assert!(!release_failure_is_terminal(
            IntegrationError::Unavailable,
            2,
            3
        ));
        assert!(release_failure_is_terminal(
            IntegrationError::Unavailable,
            3,
            3
        ));
        assert!(release_failure_is_terminal(
            IntegrationError::Rejected,
            1,
            3
        ));
    }

    #[test]
    fn unknown_lifecycle_outcomes_never_trigger_destructive_cleanup() {
        assert!(!lifecycle_failure_is_terminal(
            IntegrationError::UnknownOutcome,
            3,
            3
        ));
        assert!(lifecycle_failure_is_terminal(
            IntegrationError::Rejected,
            1,
            3
        ));
    }

    #[test]
    fn unknown_domain_outcomes_are_never_collapsed_into_terminal_failure() {
        assert!(!domain_failure_is_terminal(
            IntegrationError::UnknownOutcome,
            12,
            12
        ));
        assert!(!domain_failure_is_terminal(
            IntegrationError::Unavailable,
            11,
            12
        ));
        assert!(domain_failure_is_terminal(
            IntegrationError::Unavailable,
            12,
            12
        ));
        assert!(domain_failure_is_terminal(
            IntegrationError::Rejected,
            1,
            12
        ));
    }

    #[test]
    fn leased_operations_are_validated_before_dispatch() {
        let workshop = Uuid::new_v4();
        let operation = |kind: &str, workshop_id| LeasedOperation {
            id: Uuid::new_v4(),
            kind: kind.to_owned(),
            workshop_id,
            target_user_id: None,
            desired_epoch: None,
            payload: json!({}),
            attempt: 1,
            max_attempts: 3,
            leased_by: "scope-test-worker".into(),
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        };

        let tenant = operation("membership.reconcile", Some(workshop));
        assert!(matches!(
            validate_operation("membership-provisioning", &tenant),
            Ok(ValidatedOperation::Workshop {
                kind: OperationKind::MembershipReconcile,
                workshop_id,
                ..
            }) if workshop_id == workshop
        ));
        assert!(validate_operation("privacy-operations", &tenant).is_err());
        assert!(
            validate_operation(
                "membership-provisioning",
                &operation("membership.reconcile", None)
            )
            .is_err()
        );
        assert!(
            validate_operation(
                "membership-provisioning",
                &operation("membership.reconcile", Some(Uuid::nil()))
            )
            .is_err()
        );
        assert!(
            validate_operation(
                "release-adoption",
                &operation("odoo.release.adopt", Some(workshop))
            )
            .is_err()
        );
        assert!(matches!(
            validate_operation("release-adoption", &operation("odoo.release.adopt", None)),
            Ok(ValidatedOperation::Fleet {
                kind: OperationKind::OdooReleaseAdopt,
                ..
            })
        ));
        assert!(
            validate_operation(
                "tenant-lifecycle",
                &operation("private.operation", Some(workshop))
            )
            .is_err()
        );
    }

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn an_expired_operation_lease_cannot_be_resurrected() {
        let url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for disposable PostgreSQL");
        let store = Store::connect(&url).await.expect("connect test PostgreSQL");
        crate::modules::migrate_embedded_registry(&store)
            .await
            .expect("migrate test PostgreSQL");
        let operation = Uuid::new_v4();
        let owner = format!("lease-expiry-test-{}", Uuid::new_v4());
        sqlx::query(
            "insert into control.operations(
                id,kind,queue,payload,correlation_id,idempotency_key,state,
                attempt,leased_by,lease_expires_at
             ) values($1,'privacy.retention','privacy-operations','{}',$2,$3,
                'in_flight',3,$4,now()-interval '1 second')",
        )
        .bind(operation)
        .bind(Uuid::new_v4())
        .bind(format!("expired-lease:{operation}"))
        .bind(&owner)
        .execute(store.pool())
        .await
        .unwrap();
        let before = sqlx::query_scalar::<_, time::OffsetDateTime>(
            "select lease_expires_at from control.operations where id=$1",
        )
        .bind(operation)
        .fetch_one(store.pool())
        .await
        .unwrap();
        let stale = LeasedOperation {
            id: operation,
            kind: "privacy.retention".into(),
            workshop_id: None,
            target_user_id: None,
            desired_epoch: None,
            payload: json!({}),
            attempt: 3,
            max_attempts: 5,
            leased_by: owner.clone(),
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        };

        assert_eq!(
            store.renew_lease(operation, &owner, 3).await.unwrap(),
            LeaseRenewal::Lost
        );
        assert!(matches!(
            store
                .save_operation_checkpoint(&stale, &json!({"phase":"stale"}))
                .await,
            Err(CheckpointSaveError::LeaseLost)
        ));
        assert!(matches!(
            store.finish(&stale, OperationOutcome::Succeeded).await,
            Err(OperationStoreError::LeaseLost)
        ));
        let after = sqlx::query_scalar::<_, time::OffsetDateTime>(
            "select lease_expires_at from control.operations where id=$1",
        )
        .bind(operation)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(after, before);
        let state = sqlx::query_as::<_, (String, Option<Value>)>(
            "select state,checkpoint from control.operations where id=$1",
        )
        .bind(operation)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(state, ("in_flight".into(), None));

        let new_owner = format!("lease-takeover-test-{}", Uuid::new_v4());
        sqlx::query(
            "update control.operations set attempt=4,leased_by=$2,
                lease_expires_at=now()+interval '60 seconds' where id=$1",
        )
        .bind(operation)
        .bind(&new_owner)
        .execute(store.pool())
        .await
        .unwrap();
        assert!(matches!(
            store.finish(&stale, OperationOutcome::Succeeded).await,
            Err(OperationStoreError::LeaseLost)
        ));
        let current = LeasedOperation {
            attempt: 4,
            leased_by: new_owner,
            reconciling: true,
            ..stale.clone()
        };
        let checkpoint = json!({"phase":"current"});
        store
            .save_operation_checkpoint(&current, &checkpoint)
            .await
            .unwrap();
        store
            .save_operation_checkpoint(&current, &checkpoint)
            .await
            .expect("an exact checkpoint replay must be idempotent");
        assert!(matches!(
            store
                .save_operation_checkpoint(&current, &json!({"phase":"different"}))
                .await,
            Err(CheckpointSaveError::Conflict)
        ));
        assert!(matches!(
            store
                .save_operation_checkpoint(&stale, &json!({"phase":"different"}))
                .await,
            Err(CheckpointSaveError::LeaseLost)
        ));
        store
            .finish(&current, OperationOutcome::Succeeded)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn concurrent_checkpoint_writers_are_idempotent_or_conflicting() {
        let url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for disposable PostgreSQL");
        let store = Store::connect(&url).await.expect("connect test PostgreSQL");
        crate::modules::migrate_embedded_registry(&store)
            .await
            .expect("migrate test PostgreSQL");
        let operation_id = Uuid::new_v4();
        let owner = format!("checkpoint-race-owner-{}", Uuid::new_v4());
        sqlx::query(
            "insert into control.operations(
                id,kind,queue,payload,correlation_id,idempotency_key,state,
                attempt,leased_by,lease_expires_at
             ) values($1,'inventory.capture.extract','inventory-capture','{}',$2,$3,
                'in_flight',1,$4,now()+interval '60 seconds')",
        )
        .bind(operation_id)
        .bind(Uuid::new_v4())
        .bind(format!("checkpoint-race:{operation_id}"))
        .bind(&owner)
        .execute(store.pool())
        .await
        .unwrap();
        let operation = LeasedOperation {
            id: operation_id,
            kind: "inventory.capture.extract".into(),
            workshop_id: None,
            target_user_id: None,
            desired_epoch: None,
            payload: json!({}),
            attempt: 1,
            max_attempts: 5,
            leased_by: owner,
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        };
        let first = json!({"callbacks":[{"operation_key":"first"}]});
        let second = json!({"callbacks":[{"operation_key":"second"}]});

        let (first_result, second_result) = tokio::join!(
            store.save_operation_checkpoint(&operation, &first),
            store.save_operation_checkpoint(&operation, &second),
        );
        assert!(matches!(
            (&first_result, &second_result),
            (Ok(()), Err(CheckpointSaveError::Conflict))
                | (Err(CheckpointSaveError::Conflict), Ok(()))
        ));
    }

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn terminal_cleanup_lock_serializes_expired_lease_takeover() {
        let url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for disposable PostgreSQL");
        let store = Store::connect(&url).await.expect("connect test PostgreSQL");
        crate::modules::migrate_embedded_registry(&store)
            .await
            .expect("migrate test PostgreSQL");
        let operation_id = Uuid::new_v4();
        let queue = format!("lease-cleanup-race-{operation_id}");
        let stale_owner = format!("lease-cleanup-owner-{}", Uuid::new_v4());
        sqlx::query(
            "insert into control.operations(
                id,kind,queue,payload,correlation_id,idempotency_key,state,
                attempt,leased_by,lease_expires_at
             ) values($1,'privacy.retention',$2,'{}',$3,$4,
                'in_flight',3,$5,clock_timestamp()+interval '250 milliseconds')",
        )
        .bind(operation_id)
        .bind(&queue)
        .bind(Uuid::new_v4())
        .bind(format!("cleanup-lock-race:{operation_id}"))
        .bind(&stale_owner)
        .execute(store.pool())
        .await
        .unwrap();
        let stale = LeasedOperation {
            id: operation_id,
            kind: "privacy.retention".into(),
            workshop_id: None,
            target_user_id: None,
            desired_epoch: None,
            payload: json!({}),
            attempt: 3,
            max_attempts: 5,
            leased_by: stale_owner,
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        };

        let mut cleanup = store.begin().await.unwrap();
        assert!(
            lock_current_operation_lease(&mut cleanup, &stale)
                .await
                .unwrap(),
            "terminal cleanup must acquire the original live authority"
        );
        tokio::time::sleep(Duration::from_millis(400)).await;

        let claimant_owner = format!("lease-cleanup-claimant-{}", Uuid::new_v4());
        assert!(
            tokio::time::timeout(Duration::from_secs(2), store.lease(&queue, &claimant_owner),)
                .await
                .expect("the claimant query must remain responsive")
                .unwrap()
                .is_none(),
            "skip-locked takeover must not claim a row held by terminal cleanup"
        );

        sqlx::query(
            "update control.operations set progress_phase='terminal_cleanup_recorded'
             where id=$1",
        )
        .bind(operation_id)
        .execute(&mut *cleanup)
        .await
        .unwrap();
        cleanup.commit().await.unwrap();

        let claimed =
            tokio::time::timeout(Duration::from_secs(2), store.lease(&queue, &claimant_owner))
                .await
                .expect("takeover must finish after cleanup commits")
                .unwrap()
                .expect("the expired operation must be reclaimed");
        assert_eq!(claimed.id, operation_id);
        assert_eq!(claimed.attempt, 4);
        assert!(claimed.reconciling);
        assert_eq!(claimed.leased_by, claimant_owner);
        let progress_phase = sqlx::query_scalar::<_, Option<String>>(
            "select progress_phase from control.operations where id=$1",
        )
        .bind(operation_id)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(progress_phase.as_deref(), Some("terminal_cleanup_recorded"));

        let mut stale_check = store.begin().await.unwrap();
        assert!(
            !lock_current_operation_lease(&mut stale_check, &stale)
                .await
                .unwrap(),
            "the original attempt must not regain authority after takeover"
        );
        stale_check.rollback().await.unwrap();
        store
            .finish(&claimed, OperationOutcome::Succeeded)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn terminal_disconnect_failure_is_admitted_again() {
        let url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for disposable PostgreSQL");
        let store = Store::connect(&url).await.expect("connect test PostgreSQL");
        crate::modules::migrate_embedded_registry(&store)
            .await
            .expect("migrate test PostgreSQL");
        let user = Uuid::new_v4();
        let workshop = Uuid::new_v4();
        let domain = Uuid::new_v4();
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(user)
            .bind(format!("{user}@example.test"))
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Disconnect retry fixture','Europe/Paris')")
            .bind(workshop)
            .bind(format!("disconnect-retry-{}", workshop.simple()))
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("insert into control.webshop_domains(id,workshop_id,hostname,verification_name,verification_value,routing_target,state,desired_state,last_error_class,redirect_target,created_by) values($1,$2,$3,$4,$5,'shops.makersbrain.com','action_required','disconnected','reconciliation_failed','platform.example.test',$6)")
            .bind(domain)
            .bind(workshop)
            .bind(format!("{}.example.test", domain.simple()))
            .bind(format!("_mb-challenge.{}.example.test", domain.simple()))
            .bind(format!("mb-verification={}", &domain.simple().to_string()[..32]))
            .bind(user)
            .execute(store.pool())
            .await
            .unwrap();

        assert_eq!(
            store
                .periodic_admission()
                .webshop_domains(crate::telemetry::current_trace_context())
                .await
                .unwrap(),
            1
        );
        let admitted = sqlx::query_as::<_, (String, String, Value)>(
            "select o.kind,o.state,o.payload from control.webshop_domains d
               join control.operations o on o.id=d.operation_id where d.id=$1",
        )
        .bind(domain)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(
            (admitted.0, admitted.1),
            ("webshop-domain.reconcile".into(), "pending".into())
        );
        assert_eq!(
            admitted
                .2
                .get("restore_platform_canonical")
                .and_then(Value::as_bool),
            Some(true)
        );
    }

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn terminal_email_domain_disconnect_is_admitted_again() {
        let url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for disposable PostgreSQL");
        let store = Store::connect(&url).await.expect("connect test PostgreSQL");
        crate::modules::migrate_embedded_registry(&store)
            .await
            .expect("migrate test PostgreSQL");
        let user = Uuid::new_v4();
        let workshop = Uuid::new_v4();
        let domain = Uuid::new_v4();
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(user)
            .bind(format!("{user}@example.test"))
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Email disconnect retry fixture','Europe/Paris')")
            .bind(workshop)
            .bind(format!("email-disconnect-retry-{}", workshop.simple()))
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("insert into control.webshop_email_domains(id,workshop_id,domain_name,state,desired_state,last_error_class,created_by) values($1,$2,$3,'action_required','disconnected','reconciliation_failed',$4)")
            .bind(domain)
            .bind(workshop)
            .bind(format!("{}.example.test", domain.simple()))
            .bind(user)
            .execute(store.pool())
            .await
            .unwrap();

        assert_eq!(
            store
                .periodic_admission()
                .webshop_email_domains(crate::telemetry::current_trace_context())
                .await
                .unwrap(),
            1
        );
        let admitted = sqlx::query_as::<_, (String, String)>(
            "select o.kind,o.state from control.webshop_email_domains d
               join control.operations o on o.id=d.operation_id where d.id=$1",
        )
        .bind(domain)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(
            admitted,
            ("webshop-email-domain.reconcile".into(), "pending".into())
        );
    }

    #[test]
    fn pdf_page_estimate_is_bounded_below() {
        assert_eq!(
            crate::workers::extraction::estimated_pages(b"not a pdf", "application/pdf"),
            1
        );
    }
    #[test]
    fn resolved_lot_crop_does_not_spend_a_multimodal_call() {
        assert!(!crate::workers::extraction::inventory_needs_vision(
            true, false, true
        ));
        assert!(crate::workers::extraction::inventory_needs_vision(
            true, false, false
        ));
        assert!(crate::workers::extraction::inventory_needs_vision(
            false, false, true
        ));
        assert!(!crate::workers::extraction::inventory_needs_vision(
            false, true, true
        ));
    }
}
