use std::time::Duration;

use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use uuid::Uuid;

use crate::integrations::deployment_driver::{TenantDriverAction, driver_request};
use crate::integrations::extraction::ExtractionBrokerClient;
use crate::integrations::paperless::PaperlessClient;
use crate::worker_config::{DeploymentDriverConfig, WorkerConfig};
use crate::workers::OperationExecutionError;
use control_domain::IntegrationError;
#[cfg(test)]
use control_persistence::lock_current_operation_lease;
use control_persistence::{LeaseRenewal, LeasedOperation, OperationStoreError, Store, TenantStore};
use control_process_runtime::shutdown_signal;
use control_worker::odoo::{
    EntitlementCommand, MembershipCommand, ModuleEnableCommand, ModuleRestrictCommand, OdooClient,
};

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
        control_worker::lifecycle::run_with_driver(
            &self.tenant_store,
            workshop,
            operation,
            deployment_driver(&self.config)?,
            crate::integrations::deployment_driver::traced,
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
mod tests {
    use crate::integrations::deployment_driver::classify_driver_response;
    use control_persistence::{CheckpointSaveError, OperationOutcome};

    use super::*;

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
            control_worker::extraction::estimated_pages(b"not a pdf", "application/pdf"),
            1
        );
    }
    #[test]
    fn resolved_lot_crop_does_not_spend_a_multimodal_call() {
        assert!(!control_worker::extraction::inventory_needs_vision(
            true, false, true
        ));
        assert!(control_worker::extraction::inventory_needs_vision(
            true, false, false
        ));
        assert!(control_worker::extraction::inventory_needs_vision(
            false, false, true
        ));
        assert!(!control_worker::extraction::inventory_needs_vision(
            false, true, true
        ));
    }
}
