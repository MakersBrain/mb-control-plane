use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use uuid::Uuid;

use crate::config::{WorkerConfigError, WorkerStartupInputs, prepare_privacy_crypto};
use crate::deployment_driver::{DriverOperationLease, TenantDriverAction, driver_request};
use crate::operation_policy::OperationExecutionError;
use crate::runtime_config::{DeploymentDriverConfig, WorkerRuntimeConfig};
use control_domain::IntegrationError;
use control_extraction_client::ExtractionBrokerClient;
use control_odoo_client::{
    EntitlementCommand, MembershipCommand, ModuleEnableCommand, ModuleRestrictCommand, OdooClient,
};
use control_paperless_client::PaperlessClient;
use control_persistence::{LeaseRenewal, LeasedOperation, OperationStoreError, Store, TenantStore};
use control_privacy_crypto::{ErasureSubjectDecryptor, PrivacyArtifacts};
use control_process_runtime::shutdown_signal;
use thiserror::Error;

/// Opens the worker's durable store from the startup-owned database URL.
///
/// The URL is consumed at this boundary and is never retained by the caller;
/// connection failures remain the package's bounded database adapter error.
pub async fn connect_store(database_url: Box<str>) -> Result<Store, WorkerConfigError> {
    Store::connect(&database_url)
        .await
        .map_err(|_| WorkerConfigError::DatabaseAdapter)
}

/// Builds the durable worker application from validated startup inputs.
///
/// Process binaries provide only tracing hooks and process-level telemetry;
/// configuration projection, privacy capability construction, and persistence
/// connection remain owned by this application package.
pub async fn from_startup_inputs(
    inputs: WorkerStartupInputs,
    trace: WorkerTraceHooks,
) -> Result<
    (
        WorkerRuntime<control_privacy_crypto::PrivacyCrypto>,
        Box<str>,
    ),
    WorkerConfigError,
> {
    let (database_url, release_id, runtime, queue) = inputs.into_parts();
    let trace_context = Arc::clone(&trace.current);
    let (config, privacy_inputs) = crate::runtime_config::WorkerRuntimeConfig::from_startup_inputs(
        runtime,
        release_id.into(),
        trace_context,
    )?;
    let privacy_crypto = prepare_privacy_crypto(privacy_inputs)?;
    let store = connect_store(database_url).await?;
    Ok((
        WorkerRuntime::new(store, config, privacy_crypto, trace),
        queue,
    ))
}

/// Bounded process-level worker startup or runtime failure.
///
/// The process binary uses this value only to select its exit status and
/// stable, non-sensitive diagnostic class.  Configuration and runtime
/// details never cross the package boundary.
#[derive(Debug, Error)]
pub enum WorkerProcessError {
    /// The worker queue argument was omitted.
    #[error("worker queue argument is missing")]
    QueueArgumentMissing,
    /// The worker queue is outside the closed dispatch set.
    #[error("worker queue argument is invalid")]
    QueueArgumentInvalid,
    /// The queue's process identity violates the startup contract.
    #[error("worker startup contract is invalid")]
    StartupContractInvalid {
        /// Service name selected from the validated queue.
        service_name: &'static str,
    },
    /// Startup configuration could not be resolved or validated.
    #[error("worker configuration is invalid")]
    Configuration {
        /// Service name selected from the validated queue.
        service_name: &'static str,
    },
    /// Worker telemetry could not be initialized.
    #[error("worker telemetry initialization failed")]
    Telemetry {
        /// Service name selected from the validated queue.
        service_name: &'static str,
    },
    /// The worker database adapter could not connect.
    #[error("worker database connection failed")]
    Database {
        /// Service name selected from the validated queue.
        service_name: &'static str,
    },
    /// The supervised worker stopped with a bounded runtime failure.
    #[error("worker runtime failed")]
    Runtime {
        /// Service name selected from the validated queue.
        service_name: &'static str,
        #[source]
        /// Underlying bounded runtime failure.
        error: crate::runner::WorkerRunError,
    },
}

impl WorkerProcessError {
    /// Returns the stable service name for process-boundary diagnostics.
    #[must_use]
    pub fn service_name(&self) -> &'static str {
        match self {
            Self::QueueArgumentMissing | Self::QueueArgumentInvalid => "mb-control-worker",
            Self::StartupContractInvalid { service_name }
            | Self::Configuration { service_name }
            | Self::Telemetry { service_name }
            | Self::Database { service_name }
            | Self::Runtime { service_name, .. } => service_name,
        }
    }

    /// Returns the stable diagnostic class for this failure.
    #[must_use]
    pub fn error_class(&self) -> &'static str {
        match self {
            Self::QueueArgumentMissing => "queue_argument_missing",
            Self::QueueArgumentInvalid => "queue_argument_invalid",
            Self::StartupContractInvalid { .. } => "startup_contract_invalid",
            Self::Configuration { .. } => "configuration_invalid",
            Self::Telemetry { .. } => "telemetry_initialization_failed",
            Self::Database { .. } => "database",
            Self::Runtime { error, .. } => match error {
                crate::runner::WorkerRunError::Persistence => "database",
                crate::runner::WorkerRunError::RegistrationLost => "worker_registration_lost",
                crate::runner::WorkerRunError::ShutdownSignal => "shutdown_signal_failed",
            },
        }
    }
}

/// Runs the complete worker application from its process argument.
///
/// Queue validation precedes all I/O.  Configuration is then resolved,
/// telemetry initialized, and the package-owned runtime constructed before
/// the supervised loop begins.  The telemetry guard is held for the entire
/// runtime by this function, while the process binary supplies only the
/// initializer and tracing capabilities.
pub async fn run_process<T, E, F>(
    queue: Option<String>,
    trace: WorkerTraceHooks,
    initialize_telemetry: F,
) -> Result<(), WorkerProcessError>
where
    F: FnOnce(&'static str) -> Result<T, E>,
{
    let Some(queue) = queue else {
        return Err(WorkerProcessError::QueueArgumentMissing);
    };
    let process = crate::config::process_for_queue(&queue)
        .map_err(|_| WorkerProcessError::QueueArgumentInvalid)?;
    if control_process_runtime::startup_config::validate_process(process.process_name).is_err() {
        return Err(WorkerProcessError::StartupContractInvalid {
            service_name: process.service_name,
        });
    }
    let startup_inputs = crate::config::WorkerStartupInputs::from_environment(&queue).map_err(
        |error| match error {
            crate::config::WorkerConfigError::DatabaseAdapter => WorkerProcessError::Database {
                service_name: process.service_name,
            },
            crate::config::WorkerConfigError::Telemetry => WorkerProcessError::Telemetry {
                service_name: process.service_name,
            },
            _ => WorkerProcessError::Configuration {
                service_name: process.service_name,
            },
        },
    )?;
    let _telemetry =
        initialize_telemetry(process.service_name).map_err(|_| WorkerProcessError::Telemetry {
            service_name: process.service_name,
        })?;
    let (runtime, validated_queue) =
        from_startup_inputs(startup_inputs, trace)
            .await
            .map_err(|error| match error {
                WorkerConfigError::DatabaseAdapter => WorkerProcessError::Database {
                    service_name: process.service_name,
                },
                WorkerConfigError::Telemetry => WorkerProcessError::Telemetry {
                    service_name: process.service_name,
                },
                _ => WorkerProcessError::Configuration {
                    service_name: process.service_name,
                },
            })?;
    run_and_report(&runtime, &validated_queue)
        .await
        .map_err(|error| WorkerProcessError::Runtime {
            service_name: process.service_name,
            error,
        })
}

/// Root-supplied tracing operations needed by the package runtime.
pub struct WorkerTraceHooks {
    current: Arc<dyn Fn() -> control_persistence::W3cTraceContext + Send + Sync>,
    attach_parent: fn(&tracing::Span, Option<&str>, Option<&str>) -> bool,
    decorate: fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
}

impl WorkerTraceHooks {
    /// Constructs the closed tracing hook bundle.
    #[must_use]
    pub fn new(
        current: Arc<dyn Fn() -> control_persistence::W3cTraceContext + Send + Sync>,
        attach_parent: fn(&tracing::Span, Option<&str>, Option<&str>) -> bool,
        decorate: fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    ) -> Self {
        Self {
            current,
            attach_parent,
            decorate,
        }
    }

    fn extraction_context(&self) -> control_extraction_client::TraceContextProvider {
        let current = Arc::clone(&self.current);
        Arc::new(move || {
            let trace = current();
            let parent = trace.trace_parent.as_deref()?;
            control_extraction_client::TraceContext::try_new(parent, trace.trace_state.as_deref())
                .ok()
        })
    }
}

/// Concrete package-owned durable worker runtime.
pub struct WorkerRuntime<P> {
    store: Store,
    tenant_store: TenantStore,
    config: WorkerRuntimeConfig,
    privacy_crypto: Option<P>,
    secrets: crate::service_secret::WorkerSecretResolver,
    trace: WorkerTraceHooks,
}

#[async_trait::async_trait]
impl<P> crate::membership::MembershipEffects for WorkerRuntime<P>
where
    P: PrivacyArtifacts + ErasureSubjectDecryptor,
{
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
            self.trace.extraction_context(),
        )
        .map_err(|_| IntegrationError::ContractDrift)?;
        let groups = client
            .ensure_groups(crate::membership::paperless_groups(&snapshot.role)?)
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
impl<P> crate::module_convergence::ModuleConvergenceEffects for WorkerRuntime<P>
where
    P: PrivacyArtifacts + ErasureSubjectDecryptor,
{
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
        action: crate::module_convergence::TenantAction,
        payload: &Value,
    ) -> Result<Value, IntegrationError> {
        let action = match action {
            crate::module_convergence::TenantAction::Provision => TenantDriverAction::Provision,
            crate::module_convergence::TenantAction::Reconcile => TenantDriverAction::Reconcile,
        };
        driver_request(
            DriverOperationLease::new(operation.id, operation.attempt, &operation.leased_by),
            workshop,
            action,
            payload,
            deployment_driver(&self.config)?,
            self.trace.decorate,
        )
        .await
    }

    async fn apply_route(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        key_prefix: &str,
        projection: &control_persistence::route_projection::CommittedRouteProjection,
    ) -> Result<crate::routes::ConfirmedRouteApplication, IntegrationError> {
        crate::routes::apply_with_driver(
            operation,
            workshop,
            key_prefix,
            projection,
            deployment_driver(&self.config)?,
            &(self.trace.current)(),
        )
        .await
    }

    fn trace_context(&self) -> control_persistence::W3cTraceContext {
        (self.trace.current)()
    }
}

#[async_trait::async_trait]
impl<P> crate::runner::WorkerRuntime for WorkerRuntime<P>
where
    P: PrivacyArtifacts + ErasureSubjectDecryptor,
{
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
        due: crate::runner::PeriodicDue,
    ) -> Result<(), crate::runner::PeriodicError> {
        if queue == "release-adoption" {
            control_persistence::worker_release::schedule_candidate_preflights(
                &self.store,
                (self.trace.current)(),
            )
            .await
            .map_err(|_| crate::runner::PeriodicError)?;
        }
        if queue == "tenant-reconciliation" {
            if let Some(admission) =
                control_persistence::worker_application::admit_capability_restriction(
                    &self.store,
                    (self.trace.current)(),
                )
                .await
                .map_err(|_| crate::runner::PeriodicError)?
            {
                tracing::info!(operation = %admission.operation_id, reason_class = crate::module_convergence::restriction_reason_class(&admission.reason), "capability restriction admitted");
            }
            if due.domains {
                let admitted = self
                    .store
                    .periodic_admission()
                    .webshop_domains((self.trace.current)())
                    .await
                    .map_err(|_| crate::runner::PeriodicError)?;
                tracing::info!(
                    admitted,
                    "admitted webshop domain reconciliation operations"
                );
            }
            if due.email_domains {
                let admitted = self
                    .store
                    .periodic_admission()
                    .webshop_email_domains((self.trace.current)())
                    .await
                    .map_err(|_| crate::runner::PeriodicError)?;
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
                        tenant_domain(&self.config).map_err(|_| crate::runner::PeriodicError)?,
                        (self.trace.current)(),
                    )
                    .await
                    .map_err(|_| crate::runner::PeriodicError)?;
                tracing::info!(
                    admitted,
                    "admitted periodic tenant reconciliation operations"
                );
            }
        }
        if due.privacy_cleanup {
            let deleted = crate::privacy::cleanup_export_artifacts(
                &self.store,
                worker_id,
                self.privacy_crypto
                    .as_ref()
                    .ok_or(crate::runner::PeriodicError)?,
            )
            .await
            .map_err(|_| crate::runner::PeriodicError)?;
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
        (self.trace.attach_parent)(
            span,
            operation.trace_parent.as_deref(),
            operation.trace_state.as_deref(),
        )
    }

    async fn unregister(
        &self,
        worker_id: &str,
    ) -> Result<(), control_persistence::PersistenceError> {
        self.store.shutdown_worker(worker_id).await
    }
}

#[async_trait::async_trait]
impl<P> crate::runner::TerminalHandlers for WorkerRuntime<P>
where
    P: PrivacyArtifacts + ErasureSubjectDecryptor,
{
    async fn lifecycle_failed(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::lifecycle::failed(&self.tenant_store, workshop, operation)
            .await
            .map_err(terminal_cleanup_error)
    }
    async fn release_failed(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::release::failed(&self.store, operation).await
    }
    async fn onboarding_failed(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::onboarding::failed(&self.store, operation)
            .await
            .map_err(terminal_cleanup_error)
    }
    async fn domain_failed(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::domains::failed(&self.tenant_store, workshop, operation)
            .await
            .map_err(terminal_cleanup_error)
    }
    async fn email_domain_failed(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::email_domains::failed(&self.tenant_store, operation)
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
impl<P> crate::runner::OperationHandlers for WorkerRuntime<P>
where
    P: PrivacyArtifacts + ErasureSubjectDecryptor,
{
    async fn membership(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        let trace = (self.trace.current)();
        crate::membership::reconcile_membership(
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
        crate::membership::apply_entitlement(&self.tenant_store, workshop, self)
            .await
            .map_err(Into::into)
    }
    async fn invoice(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::extraction::invoice(
            &self.store,
            operation,
            tenant_domain(&self.config)?,
            self.config
                .invoice_extraction()
                .ok_or(IntegrationError::ContractDrift)?,
            extraction_broker(&self.config)?,
            &self.secrets,
            self.trace.extraction_context(),
        )
        .await
        .map_err(Into::into)
    }
    async fn inventory(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::extraction::inventory_capture(
            &self.store,
            operation,
            self.config
                .inventory_extraction()
                .ok_or(IntegrationError::ContractDrift)?,
            extraction_broker(&self.config)?,
            &self.secrets,
            self.trace.extraction_context(),
        )
        .await
    }
    async fn provision(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::module_convergence::converge_tenant(
            &self.tenant_store,
            operation,
            crate::module_convergence::TenantAction::Provision,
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
        crate::module_convergence::converge_tenant(
            &self.tenant_store,
            operation,
            crate::module_convergence::TenantAction::Reconcile,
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
        crate::lifecycle::run_with_driver(
            &self.tenant_store,
            workshop,
            operation,
            deployment_driver(&self.config)?,
            self.trace.decorate,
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
        crate::email_delivery::deliver_with_gateway(
            &self.tenant_store,
            workshop,
            operation,
            self.config
                .email_delivery()
                .ok_or(IntegrationError::ContractDrift)?,
            &(self.trace.current)(),
        )
        .await
        .map_err(Into::into)
    }
    async fn enable_module(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::module_convergence::enable_module(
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
        crate::module_convergence::restrict_module(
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
        crate::domains::run_with_providers(
            &self.tenant_store,
            workshop,
            operation,
            tenant_domain(&self.config)?,
            deployment_driver(&self.config)?,
            self.config
                .custom_hostname_provider()
                .ok_or(IntegrationError::ContractDrift)?,
            &(self.trace.current)(),
        )
        .await
        .map_err(Into::into)
    }
    async fn email_domain(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::email_domains::run(
            &self.store,
            &self.tenant_store,
            operation,
            self.config
                .email_domain_provider()
                .ok_or(IntegrationError::ContractDrift)?,
            (self.trace.current)(),
        )
        .await
        .map_err(Into::into)
    }
    async fn onboarding(
        &self,
        _: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::onboarding::run(&self.store, operation)
            .await
            .map_err(Into::into)
    }
    async fn release(&self, operation: &LeasedOperation) -> Result<(), OperationExecutionError> {
        crate::release::adopt(
            &self.store,
            operation,
            deployment_driver(&self.config)?,
            self.config
                .release_provenance()
                .ok_or(IntegrationError::ContractDrift)?,
            self.trace.decorate,
        )
        .await
    }
    async fn privacy_retention(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::privacy::retention(&self.store, operation)
            .await
            .map_err(Into::into)
    }
    async fn privacy_request(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError> {
        crate::privacy::data_subject_request(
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

impl<P> WorkerRuntime<P> {
    /// Constructs the concrete runtime from startup-validated capabilities.
    #[must_use]
    pub fn new(
        store: Store,
        config: WorkerRuntimeConfig,
        privacy_crypto: Option<P>,
        trace: WorkerTraceHooks,
    ) -> Self {
        Self {
            tenant_store: store.worker_tenant_scope(),
            store,
            config,
            privacy_crypto,
            secrets: crate::service_secret::WorkerSecretResolver::new(),
            trace,
        }
    }
}

/// Runs one concrete worker until shutdown or a bounded runtime failure.
pub async fn run<P>(
    runtime: &WorkerRuntime<P>,
    queue: &str,
) -> Result<(), crate::runner::WorkerRunError>
where
    P: PrivacyArtifacts + ErasureSubjectDecryptor,
{
    crate::runner::run(runtime, queue, async {
        shutdown_signal().await.map(|_| ()).map_err(|_| ())
    })
    .await
}

/// Runs one worker and emits only the bounded failure class at the process
/// boundary.
///
/// The executable still decides its exit code, but the application package
/// owns the runtime failure policy and never needs an `anyhow` error chain to
/// report a worker failure.
pub async fn run_and_report<P>(
    runtime: &WorkerRuntime<P>,
    queue: &str,
) -> Result<(), crate::runner::WorkerRunError>
where
    P: PrivacyArtifacts + ErasureSubjectDecryptor,
{
    let result = run(runtime, queue).await;
    if let Err(error) = &result {
        let error_class = match error {
            crate::runner::WorkerRunError::Persistence => "database",
            crate::runner::WorkerRunError::RegistrationLost => "worker_registration_lost",
            crate::runner::WorkerRunError::ShutdownSignal => "shutdown_signal_failed",
        };
        tracing::error!(error_class, "worker stopped unexpectedly");
    }
    result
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
mod process_tests {
    use super::WorkerProcessError;
    use crate::runner::WorkerRunError;

    #[test]
    fn process_boundary_errors_keep_service_and_class_stable() {
        let cases = [
            (
                WorkerProcessError::QueueArgumentMissing,
                "mb-control-worker",
                "queue_argument_missing",
            ),
            (
                WorkerProcessError::Configuration {
                    service_name: "mb-worker-invoice",
                },
                "mb-worker-invoice",
                "configuration_invalid",
            ),
            (
                WorkerProcessError::Runtime {
                    service_name: "mb-worker-release",
                    error: WorkerRunError::RegistrationLost,
                },
                "mb-worker-release",
                "worker_registration_lost",
            ),
        ];
        for (error, service, class) in cases {
            assert_eq!(error.service_name(), service);
            assert_eq!(error.error_class(), class);
        }
    }
}
