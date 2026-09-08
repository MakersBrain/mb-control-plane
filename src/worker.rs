use std::time::Duration;

use serde_json::Value;
use uuid::Uuid;

use control_domain::IntegrationError;
use control_extraction_client::ExtractionBrokerClient;
use control_odoo_client::{
    EntitlementCommand, MembershipCommand, ModuleEnableCommand, ModuleRestrictCommand, OdooClient,
};
use control_paperless_client::PaperlessClient;
use control_persistence::{LeaseRenewal, LeasedOperation, OperationStoreError, Store, TenantStore};
use control_process_runtime::shutdown_signal;
use control_worker::deployment_driver::{DriverOperationLease, TenantDriverAction, driver_request};
use control_worker::operation_policy::OperationExecutionError;
use control_worker::runtime_config::{DeploymentDriverConfig, WorkerRuntimeConfig};

/// Fully validated root composition for one worker process.
pub struct PreparedWorkerRuntime {
    config: WorkerRuntimeConfig,
    privacy_crypto: Option<control_privacy_crypto::PrivacyCrypto>,
}

/// Constructs every worker runtime capability before telemetry or database effects.
///
/// # Errors
///
/// Returns [`control_worker::config::WorkerConfigError::RuntimeAdapter`] when
/// a queue client or root-owned privacy cryptography capability is invalid.
pub fn prepare_runtime(
    inputs: control_worker::config::WorkerRuntimeInputs,
    release_id: String,
    trace_context: std::sync::Arc<dyn Fn() -> control_persistence::W3cTraceContext + Send + Sync>,
) -> Result<PreparedWorkerRuntime, control_worker::config::WorkerConfigError> {
    let (config, privacy_crypto_inputs) =
        WorkerRuntimeConfig::from_startup_inputs(inputs, release_id, trace_context)?;
    let privacy_crypto = prepare_privacy_crypto(privacy_crypto_inputs)?;
    Ok(PreparedWorkerRuntime {
        config,
        privacy_crypto,
    })
}

fn prepare_privacy_crypto(
    inputs: Option<control_privacy_crypto::PrivacyCryptoInputs>,
) -> Result<Option<control_privacy_crypto::PrivacyCrypto>, control_worker::config::WorkerConfigError>
{
    inputs
        .map(control_privacy_crypto::PrivacyCrypto::from_inputs)
        .transpose()
        .map_err(|_| control_worker::config::WorkerConfigError::RuntimeAdapter)
}

struct RootWorkerRuntime {
    store: Store,
    tenant_store: TenantStore,
    config: WorkerRuntimeConfig,
    privacy_crypto: Option<control_privacy_crypto::PrivacyCrypto>,
    secrets: control_worker::service_secret::WorkerSecretResolver,
}

#[async_trait::async_trait]
impl control_worker::legacy_application::LegacyWorkerEffects for RootWorkerRuntime {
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
            std::sync::Arc::new(crate::outbound_http::current_extraction_trace_context),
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
            DriverOperationLease::new(operation.id, operation.attempt, &operation.leased_by),
            workshop,
            action,
            payload,
            deployment_driver(&self.config)?,
            crate::integrations::deployment_driver::traced,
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
                self.privacy_crypto
                    .as_ref()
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
        control_worker::lifecycle::failed(&self.tenant_store, workshop, operation)
            .await
            .map_err(terminal_cleanup_error)
    }
    async fn release_failed(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::release::failed(&self.store, operation).await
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
        let trace = crate::telemetry::current_trace_context();
        control_worker::legacy_application::reconcile_membership(
            &self.tenant_store,
            workshop,
            operation,
            self.config
                .rauthy()
                .ok_or(IntegrationError::ContractDrift)?,
            &trace,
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
        control_worker::extraction::invoice(
            &self.store,
            operation,
            tenant_domain(&self.config)?,
            self.config
                .invoice_extraction()
                .ok_or(IntegrationError::ContractDrift)?,
            extraction_broker(&self.config)?,
            &self.secrets,
            std::sync::Arc::new(crate::outbound_http::current_extraction_trace_context),
        )
        .await
        .map_err(Into::into)
    }
    async fn inventory(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        control_worker::extraction::inventory_capture(
            &self.store,
            operation,
            self.config
                .inventory_extraction()
                .ok_or(IntegrationError::ContractDrift)?,
            extraction_broker(&self.config)?,
            &self.secrets,
            std::sync::Arc::new(crate::outbound_http::current_extraction_trace_context),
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
        control_worker::lifecycle::run_with_driver(
            &self.tenant_store,
            workshop,
            operation,
            deployment_driver(&self.config)?,
            crate::integrations::deployment_driver::traced,
            self.privacy_crypto
                .as_ref()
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
        control_worker::release::adopt(
            &self.store,
            operation,
            deployment_driver(&self.config)?,
            self.config
                .release_provenance()
                .ok_or(IntegrationError::ContractDrift)?,
            crate::integrations::deployment_driver::traced,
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
            self.privacy_crypto
                .as_ref()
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

pub async fn run(store: Store, queue: &str, prepared: PreparedWorkerRuntime) -> anyhow::Result<()> {
    let runtime = RootWorkerRuntime {
        tenant_store: store.worker_tenant_scope(),
        store,
        config: prepared.config,
        privacy_crypto: prepared.privacy_crypto,
        secrets: control_worker::service_secret::WorkerSecretResolver::new(),
    };
    control_worker::runner::run(&runtime, queue, async {
        shutdown_signal().await.map(|_| ()).map_err(|_| ())
    })
    .await
    .map_err(anyhow::Error::from)
}

fn tenant_domain(config: &WorkerRuntimeConfig) -> Result<&str, IntegrationError> {
    config
        .tenant_domain()
        .ok_or(IntegrationError::ContractDrift)
}

fn deployment_driver(
    config: &WorkerRuntimeConfig,
) -> Result<&DeploymentDriverConfig, IntegrationError> {
    config
        .deployment_driver()
        .ok_or(IntegrationError::ContractDrift)
}

fn extraction_broker(
    config: &WorkerRuntimeConfig,
) -> Result<&ExtractionBrokerClient, IntegrationError> {
    config
        .extraction_broker()
        .ok_or(IntegrationError::ContractDrift)
}

#[cfg(test)]
mod preparation_tests {
    use control_privacy_crypto::PrivacyCryptoInputs;
    use control_runtime_secrets::SecretString;
    use control_worker::config::WorkerConfigError;

    use super::prepare_privacy_crypto;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn malformed_privacy_key_is_a_bounded_runtime_adapter_failure() {
        let result = prepare_privacy_crypto(Some(PrivacyCryptoInputs {
            lookup_key_id: "lookup-v1".into(),
            lookup_key: SecretString::new("not-a-key".into()),
            export_key_id: None,
            export_key: None,
            export_root: None,
            retained_export_keys_file: None,
        }));

        assert!(matches!(result, Err(WorkerConfigError::RuntimeAdapter)));
    }

    #[test]
    fn inaccessible_export_root_and_key_ring_are_runtime_adapter_failures() {
        let root = std::env::temp_dir().join(format!("worker-crypto-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let blocking_file = root.join("not-a-directory");
        std::fs::write(&blocking_file, b"blocked").unwrap();
        let missing_ring = root.join("missing-key-ring.json");

        let inaccessible_root = crypto_inputs(Some(blocking_file), None);
        assert!(matches!(
            prepare_privacy_crypto(Some(inaccessible_root)),
            Err(WorkerConfigError::RuntimeAdapter)
        ));
        assert!(matches!(
            prepare_privacy_crypto(Some(crypto_inputs(Some(root.clone()), Some(missing_ring)))),
            Err(WorkerConfigError::RuntimeAdapter)
        ));

        std::fs::remove_file(root.join("not-a-directory")).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    fn crypto_inputs(
        export_root: Option<std::path::PathBuf>,
        retained_export_keys_file: Option<std::path::PathBuf>,
    ) -> PrivacyCryptoInputs {
        PrivacyCryptoInputs {
            lookup_key_id: "lookup-v1".into(),
            lookup_key: SecretString::new(KEY.into()),
            export_key_id: Some("export-v1".into()),
            export_key: Some(SecretString::new(KEY.into())),
            export_root,
            retained_export_keys_file,
        }
    }
}
