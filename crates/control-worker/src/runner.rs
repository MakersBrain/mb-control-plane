//! Supervised durable-operation worker runtime.

use std::future::Future;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use control_domain::{IntegrationError, OperationExecutionScope, OperationKind};
use control_persistence::{
    LeaseRenewal, LeasedOperation, OperationOutcome, OperationStoreError, PersistenceError,
};
use tracing::Instrument as _;
use uuid::Uuid;

use crate::operation_policy::{
    OperationDisposition, OperationExecutionError, operation_disposition,
};

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const OPERATION_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);
const OPERATION_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);
const TENANT_RECONCILIATION_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const DOMAIN_RECONCILIATION_INTERVAL: Duration = Duration::from_secs(5 * 60);
const PRIVACY_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

/// Scope proven from the persisted operation kind, queue, and workshop binding.
pub enum ValidatedOperation<'a> {
    /// A workshop-scoped operation.
    Workshop {
        /// Parsed operation kind.
        kind: OperationKind,
        /// Required workshop identifier.
        workshop_id: Uuid,
        /// Exact leased operation.
        operation: &'a LeasedOperation,
    },
    /// A fleet-scoped operation.
    Fleet {
        /// Parsed operation kind.
        kind: OperationKind,
        /// Exact leased operation.
        operation: &'a LeasedOperation,
    },
}

/// Narrow application and persistence capabilities required by the worker loop.
#[async_trait]
pub trait WorkerRuntime: OperationHandlers + TerminalHandlers + Sync {
    /// Registers a live worker before any polling begins.
    async fn register(&self, worker_id: &str, queue: &str) -> Result<(), PersistenceError>;
    /// Refreshes the worker registration and optional active operation.
    async fn heartbeat(
        &self,
        worker_id: &str,
        operation_id: Option<Uuid>,
    ) -> Result<bool, PersistenceError>;
    /// Leases the next operation for this queue.
    async fn lease(
        &self,
        queue: &str,
        worker_id: &str,
    ) -> Result<Option<LeasedOperation>, PersistenceError>;
    /// Renews the exact operation attempt lease.
    async fn renew(&self, operation: &LeasedOperation)
    -> Result<LeaseRenewal, OperationStoreError>;
    /// Finalizes the exact leased operation.
    async fn finish(
        &self,
        operation: &LeasedOperation,
        outcome: OperationOutcome,
    ) -> Result<(), OperationStoreError>;
    /// Runs due queue-specific admissions and bounded cleanup.
    async fn periodic(
        &self,
        queue: &str,
        worker_id: &str,
        due: PeriodicDue,
    ) -> Result<(), PeriodicError>;
    /// Attaches a validated durable trace parent to the operation span.
    fn attach_trace_parent(&self, span: &tracing::Span, operation: &LeasedOperation) -> bool;
    /// Unregisters a worker after cancellation or fatal failure.
    async fn unregister(&self, worker_id: &str) -> Result<(), PersistenceError>;
}

/// Terminal bookkeeping effects selected by the package-owned policy.
#[async_trait]
pub trait TerminalHandlers: Sync {
    /// Records terminal lifecycle failure.
    async fn lifecycle_failed(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Records terminal release failure.
    async fn release_failed(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Records terminal onboarding failure.
    async fn onboarding_failed(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Records terminal domain failure.
    async fn domain_failed(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Records terminal email-domain failure.
    async fn email_domain_failed(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Records terminal module activation failure.
    async fn module_failed(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
        module_key: &str,
    ) -> Result<(), OperationExecutionError>;
}

async fn terminal_cleanup<R: TerminalHandlers>(
    runtime: &R,
    validated: &ValidatedOperation<'_>,
    result: &Result<(), OperationExecutionError>,
) -> Result<(), OperationExecutionError> {
    let (kind, operation) = match validated {
        ValidatedOperation::Workshop {
            kind, operation, ..
        }
        | ValidatedOperation::Fleet { kind, operation } => (*kind, *operation),
    };
    let Some(error) = result
        .as_ref()
        .err()
        .and_then(OperationExecutionError::integration)
    else {
        return Ok(());
    };
    let terminal = !matches!(error, IntegrationError::UnknownOutcome)
        && (!error.retryable() || operation.attempt >= operation.max_attempts);
    match (kind, validated) {
        (OperationKind::TenantLifecycle, ValidatedOperation::Workshop { workshop_id, .. })
            if terminal =>
        {
            runtime.lifecycle_failed(*workshop_id, operation).await
        }
        (OperationKind::OdooReleaseAdopt, ValidatedOperation::Fleet { .. }) if terminal => {
            runtime.release_failed(operation).await
        }
        (OperationKind::WebshopOnboardingReconcile, _)
            if !error.retryable() || operation.attempt >= operation.max_attempts =>
        {
            runtime.onboarding_failed(operation).await
        }
        (
            OperationKind::WebshopDomainReconcile,
            ValidatedOperation::Workshop { workshop_id, .. },
        ) if terminal => runtime.domain_failed(*workshop_id, operation).await,
        (OperationKind::WebshopEmailDomainReconcile, _)
            if !error.retryable() || operation.attempt >= operation.max_attempts =>
        {
            runtime.email_domain_failed(operation).await
        }
        (OperationKind::ModuleEnable, ValidatedOperation::Workshop { workshop_id, .. })
            if !error.retryable() || operation.attempt >= operation.max_attempts =>
        {
            let module_key = operation
                .payload
                .get("module_key")
                .and_then(serde_json::Value::as_str)
                .ok_or(OperationExecutionError::Integration(
                    IntegrationError::ContractDrift,
                ))?;
            runtime
                .module_failed(*workshop_id, operation, module_key)
                .await
        }
        _ => Ok(()),
    }
}

/// Closed set of durable-operation application handlers.
#[async_trait]
pub trait OperationHandlers: Sync {
    /// Reconciles one membership.
    async fn membership(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Applies one entitlement.
    async fn entitlement(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Captures one invoice.
    async fn invoice(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Extracts one inventory capture.
    async fn inventory(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Provisions one tenant.
    async fn provision(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Reconciles one tenant.
    async fn reconcile(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Runs one tenant lifecycle command.
    async fn lifecycle(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Delivers one durable email.
    async fn email(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Enables one module.
    async fn enable_module(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Restricts one module.
    async fn restrict_module(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Reconciles one webshop domain.
    async fn domain(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Reconciles one webshop email domain.
    async fn email_domain(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Reconciles webshop onboarding.
    async fn onboarding(
        &self,
        workshop: Uuid,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Adopts one fleet release.
    async fn release(&self, operation: &LeasedOperation) -> Result<(), OperationExecutionError>;
    /// Applies fleet privacy retention.
    async fn privacy_retention(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
    /// Applies one privacy data-subject request.
    async fn privacy_request(
        &self,
        operation: &LeasedOperation,
    ) -> Result<(), OperationExecutionError>;
}

async fn dispatch<R: OperationHandlers>(
    runtime: &R,
    validated: &ValidatedOperation<'_>,
) -> Result<(), OperationExecutionError> {
    match validated {
        ValidatedOperation::Workshop {
            kind,
            workshop_id,
            operation,
        } => match kind {
            OperationKind::MembershipReconcile => runtime.membership(*workshop_id, operation).await,
            OperationKind::EntitlementApply => runtime.entitlement(*workshop_id, operation).await,
            OperationKind::InvoiceCapture => runtime.invoice(*workshop_id, operation).await,
            OperationKind::InventoryCaptureExtract => {
                runtime.inventory(*workshop_id, operation).await
            }
            OperationKind::TenantProvision => runtime.provision(*workshop_id, operation).await,
            OperationKind::TenantReconcile => runtime.reconcile(*workshop_id, operation).await,
            OperationKind::TenantLifecycle => runtime.lifecycle(*workshop_id, operation).await,
            OperationKind::EmailDelivery => runtime.email(*workshop_id, operation).await,
            OperationKind::ModuleEnable => runtime.enable_module(*workshop_id, operation).await,
            OperationKind::ModuleRestrict => runtime.restrict_module(*workshop_id, operation).await,
            OperationKind::WebshopDomainReconcile => runtime.domain(*workshop_id, operation).await,
            OperationKind::WebshopEmailDomainReconcile => {
                runtime.email_domain(*workshop_id, operation).await
            }
            OperationKind::WebshopOnboardingReconcile => {
                runtime.onboarding(*workshop_id, operation).await
            }
            OperationKind::OdooReleaseAdopt
            | OperationKind::PrivacyRetention
            | OperationKind::PrivacyDataSubjectRequest => {
                Err(IntegrationError::ContractDrift.into())
            }
        },
        ValidatedOperation::Fleet { kind, operation } => match kind {
            OperationKind::OdooReleaseAdopt => runtime.release(operation).await,
            OperationKind::PrivacyRetention => runtime.privacy_retention(operation).await,
            OperationKind::PrivacyDataSubjectRequest => runtime.privacy_request(operation).await,
            OperationKind::TenantProvision
            | OperationKind::MembershipReconcile
            | OperationKind::EntitlementApply
            | OperationKind::InvoiceCapture
            | OperationKind::InventoryCaptureExtract
            | OperationKind::TenantReconcile
            | OperationKind::TenantLifecycle
            | OperationKind::EmailDelivery
            | OperationKind::ModuleEnable
            | OperationKind::ModuleRestrict
            | OperationKind::WebshopDomainReconcile
            | OperationKind::WebshopEmailDomainReconcile
            | OperationKind::WebshopOnboardingReconcile => {
                Err(IntegrationError::ContractDrift.into())
            }
        },
    }
}

/// Periodic jobs due at the current polling boundary.
#[derive(Clone, Copy, Default)]
pub struct PeriodicDue {
    /// Tenant reconciliation admission is due.
    pub tenants: bool,
    /// Webshop-domain admission is due.
    pub domains: bool,
    /// Webshop-email-domain admission is due.
    pub email_domains: bool,
    /// Expired privacy artifact cleanup is due.
    pub privacy_cleanup: bool,
}

/// A privacy-safe periodic-maintenance failure.
#[derive(Debug, thiserror::Error)]
#[error("worker periodic maintenance failed")]
pub struct PeriodicError;

/// Stable, non-sensitive worker runtime failures.
#[derive(Debug, thiserror::Error)]
pub enum WorkerRunError {
    /// Registration or polling persistence failed.
    #[error("worker persistence is unavailable")]
    Persistence,
    /// A registered worker disappeared unexpectedly.
    #[error("worker registration disappeared")]
    RegistrationLost,
    /// Shutdown signal registration or delivery failed.
    #[error("worker shutdown signal failed")]
    ShutdownSignal,
}

#[derive(Debug, PartialEq, Eq)]
enum GuardedOperation<T> {
    Completed(T),
    LeaseLost,
}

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

fn validate_operation<'a>(
    queue: &str,
    operation: &'a LeasedOperation,
) -> Result<ValidatedOperation<'a>, IntegrationError> {
    let kind = operation
        .kind
        .parse::<OperationKind>()
        .map_err(|_| IntegrationError::ContractDrift)?;
    match kind
        .execution_scope(queue, operation.workshop_id)
        .map_err(|_| IntegrationError::ContractDrift)?
    {
        OperationExecutionScope::Workshop(workshop_id) => Ok(ValidatedOperation::Workshop {
            kind,
            workshop_id,
            operation,
        }),
        OperationExecutionScope::Fleet => Ok(ValidatedOperation::Fleet { kind, operation }),
    }
}

fn due(now: Instant, deadline: &mut Instant, interval: Duration) -> bool {
    if now < *deadline {
        return false;
    }
    *deadline = now + interval;
    true
}

/// Runs a registered queue worker until supervised shutdown.
///
/// The shutdown future is polled by this scope; no heartbeat or handler task is
/// spawned, so cancellation always drops the in-flight future before returning.
pub async fn run<R, S>(runtime: &R, queue: &str, shutdown: S) -> Result<(), WorkerRunError>
where
    R: WorkerRuntime,
    S: Future<Output = Result<(), ()>>,
{
    run_with_timing(
        runtime,
        queue,
        shutdown,
        Timing {
            poll: POLL_INTERVAL,
            heartbeat: OPERATION_HEARTBEAT_INTERVAL,
            heartbeat_timeout: OPERATION_HEARTBEAT_TIMEOUT,
        },
    )
    .await
}

#[derive(Clone, Copy)]
struct Timing {
    poll: Duration,
    heartbeat: Duration,
    heartbeat_timeout: Duration,
}

async fn run_with_timing<R, S>(
    runtime: &R,
    queue: &str,
    shutdown: S,
    timing: Timing,
) -> Result<(), WorkerRunError>
where
    R: WorkerRuntime,
    S: Future<Output = Result<(), ()>>,
{
    let worker_id = format!("{queue}-{}", Uuid::new_v4());
    runtime
        .register(&worker_id, queue)
        .await
        .map_err(|_| WorkerRunError::Persistence)?;
    tracing::info!(queue, worker = %worker_id, "worker started");

    let result = run_registered(runtime, queue, &worker_id, shutdown, timing).await;
    let unregistration = runtime.unregister(&worker_id).await;
    match result {
        Err(error) => Err(error),
        Ok(()) => unregistration.map_err(|_| WorkerRunError::Persistence),
    }
}

async fn run_registered<R, S>(
    runtime: &R,
    queue: &str,
    worker_id: &str,
    shutdown: S,
    timing: Timing,
) -> Result<(), WorkerRunError>
where
    R: WorkerRuntime,
    S: Future<Output = Result<(), ()>>,
{
    let now = Instant::now();
    let mut next_privacy_cleanup = now;
    let mut next_tenants = now;
    let mut next_domains = now;
    let mut next_email_domains = now;
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = tokio::time::sleep(timing.poll) => {
                if !runtime.heartbeat(worker_id, None).await.map_err(|_| WorkerRunError::Persistence)? {
                    return Err(WorkerRunError::RegistrationLost);
                }
                let now = Instant::now();
                let periodic = PeriodicDue {
                    tenants: queue == "tenant-reconciliation" && due(now, &mut next_tenants, TENANT_RECONCILIATION_INTERVAL),
                    domains: queue == "tenant-reconciliation" && due(now, &mut next_domains, DOMAIN_RECONCILIATION_INTERVAL),
                    email_domains: queue == "tenant-reconciliation" && due(now, &mut next_email_domains, DOMAIN_RECONCILIATION_INTERVAL),
                    privacy_cleanup: queue == "privacy-operations" && due(now, &mut next_privacy_cleanup, PRIVACY_CLEANUP_INTERVAL),
                };
                runtime.periodic(queue, worker_id, periodic).await.map_err(|_| WorkerRunError::Persistence)?;

                let Some(operation) = runtime.lease(queue, worker_id).await.map_err(|_| WorkerRunError::Persistence)? else {
                    continue;
                };
                if !runtime.heartbeat(worker_id, Some(operation.id)).await.map_err(|_| WorkerRunError::Persistence)? {
                    return Err(WorkerRunError::RegistrationLost);
                }
                let span = tracing::info_span!(
                    "durable_operation",
                    operation_id = %operation.id,
                    operation_kind = operation_kind_class(&operation.kind),
                    attempt = operation.attempt,
                    reconciling = operation.reconciling,
                );
                if !runtime.attach_trace_parent(&span, &operation) {
                    tracing::warn!(error_class = "trace_parent_rejected", "durable operation trace context was not attached");
                }
                let validated = validate_operation(queue, &operation);
                let work = async {
                    let mut result = match &validated {
                        Ok(validated) => dispatch(runtime, validated).await,
                        Err(error) => Err((*error).into()),
                    };
                    if let Ok(validated) = &validated
                        && let Err(cleanup) = terminal_cleanup(runtime, validated, &result).await
                    {
                        result = Err(cleanup);
                    }
                    result
                };
                let guarded_work = guard_operation_lease(
                    work.instrument(span),
                    timing.heartbeat,
                    || async {
                        tokio::time::timeout(timing.heartbeat_timeout, async {
                            match runtime.renew(&operation).await {
                                Ok(LeaseRenewal::Renewed) => {}
                                Ok(LeaseRenewal::Lost) | Err(OperationStoreError::LeaseLost) => return Ok(false),
                                Err(OperationStoreError::Database(_)) => return Err(()),
                            }
                            runtime.heartbeat(worker_id, Some(operation.id)).await.map_err(|_| ())
                        }).await.map_err(|_| ())?
                    },
                );
                tokio::pin!(guarded_work);
                let guarded = tokio::select! {
                    biased;
                    signal = &mut shutdown => {
                        return signal.map_err(|()| WorkerRunError::ShutdownSignal);
                    }
                    result = &mut guarded_work => result,
                };
                let disposition = match guarded {
                    Ok(GuardedOperation::Completed(result)) => {
                        log_operation_result(&operation, &result);
                        operation_disposition(result)
                    }
                    Ok(GuardedOperation::LeaseLost) => OperationDisposition::LeaseLost,
                    Err(()) => OperationDisposition::Database,
                };
                match disposition {
                    OperationDisposition::LeaseLost => {
                        tracing::warn!(operation = %operation.id, operation_kind = operation_kind_class(&operation.kind), attempt = operation.attempt, outcome = "lease_lost", "durable operation cancelled after lease loss");
                        if !runtime.heartbeat(worker_id, None).await.map_err(|_| WorkerRunError::Persistence)? {
                            return Err(WorkerRunError::RegistrationLost);
                        }
                    }
                    OperationDisposition::Database => {
                        tracing::warn!(operation = %operation.id, operation_kind = operation_kind_class(&operation.kind), attempt = operation.attempt, outcome = "database_unavailable", "durable operation cancelled after database failure");
                        return Err(WorkerRunError::Persistence);
                    }
                    OperationDisposition::Finish(outcome) => match runtime.finish(&operation, outcome).await {
                        Ok(()) => {}
                        Err(OperationStoreError::LeaseLost) => {
                            tracing::warn!(operation = %operation.id, operation_kind = operation_kind_class(&operation.kind), attempt = operation.attempt, outcome = "lease_lost", "durable operation finalization skipped after lease loss");
                            if !runtime.heartbeat(worker_id, None).await.map_err(|_| WorkerRunError::Persistence)? {
                                return Err(WorkerRunError::RegistrationLost);
                            }
                            continue;
                        }
                        Err(OperationStoreError::Database(_)) => {
                            return Err(WorkerRunError::Persistence);
                        }
                    },
                }
                runtime.heartbeat(worker_id, None).await.map_err(|_| WorkerRunError::Persistence)?;
            }
            signal = &mut shutdown => {
                if signal.is_err() {
                    return Err(WorkerRunError::ShutdownSignal);
                }
                return Ok(());
            }
        }
    }
}

fn log_operation_result(operation: &LeasedOperation, result: &Result<(), OperationExecutionError>) {
    match result {
        Ok(()) => {
            tracing::info!(operation = %operation.id, outcome = "succeeded", "durable operation completed")
        }
        Err(OperationExecutionError::Integration(error)) => tracing::warn!(
            operation = %operation.id,
            outcome = if matches!(error, IntegrationError::UnknownOutcome) { "unknown" } else if error.retryable() { "retry" } else { "failed" },
            failure_class = error.failure_class(),
            retryable = error.retryable(),
            attempt = operation.attempt,
            max_attempts = operation.max_attempts,
            "durable operation completed"
        ),
        Err(OperationExecutionError::CheckpointConflict) => tracing::warn!(
            operation = %operation.id,
            outcome = "failed",
            failure_class = "checkpoint_conflict",
            retryable = false,
            attempt = operation.attempt,
            max_attempts = operation.max_attempts,
            "durable operation completed"
        ),
        Err(OperationExecutionError::Database | OperationExecutionError::LeaseLost) => {}
    }
}

fn operation_kind_class(value: &str) -> &'static str {
    value
        .parse::<OperationKind>()
        .map_or("unknown", |kind| kind.as_str())
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use serde_json::json;
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    use super::*;

    macro_rules! test_handlers {
        ($runtime:ty, $hang:expr) => {
            #[async_trait]
            impl OperationHandlers for $runtime {
                async fn membership(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
                async fn entitlement(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
                async fn invoice(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
                async fn inventory(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
                async fn provision(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
                async fn reconcile(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
                async fn lifecycle(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
                async fn email(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    self.events.lock().expect("event lock").push("execute");
                    if $hang { pending().await } else { Ok(()) }
                }
                async fn enable_module(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
                async fn restrict_module(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
                async fn domain(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
                async fn email_domain(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
                async fn onboarding(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
                async fn release(
                    &self,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
                async fn privacy_retention(
                    &self,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
                async fn privacy_request(
                    &self,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    Ok(())
                }
            }
        };
    }

    macro_rules! test_terminal_handlers {
        ($runtime:ty) => {
            #[async_trait]
            impl TerminalHandlers for $runtime {
                async fn lifecycle_failed(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    self.events.lock().expect("event lock").push("cleanup");
                    Ok(())
                }
                async fn release_failed(
                    &self,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    self.events.lock().expect("event lock").push("cleanup");
                    Ok(())
                }
                async fn onboarding_failed(
                    &self,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    self.events.lock().expect("event lock").push("cleanup");
                    Ok(())
                }
                async fn domain_failed(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    self.events.lock().expect("event lock").push("cleanup");
                    Ok(())
                }
                async fn email_domain_failed(
                    &self,
                    _: &LeasedOperation,
                ) -> Result<(), OperationExecutionError> {
                    self.events.lock().expect("event lock").push("cleanup");
                    Ok(())
                }
                async fn module_failed(
                    &self,
                    _: Uuid,
                    _: &LeasedOperation,
                    _: &str,
                ) -> Result<(), OperationExecutionError> {
                    self.events.lock().expect("event lock").push("cleanup");
                    Ok(())
                }
            }
        };
    }

    struct RecordingRuntime {
        events: Mutex<Vec<&'static str>>,
        register_fails: bool,
        heartbeat_fails: bool,
    }

    impl RecordingRuntime {
        fn events(&self) -> Vec<&'static str> {
            self.events.lock().expect("event lock").clone()
        }
    }

    #[async_trait]
    impl WorkerRuntime for RecordingRuntime {
        async fn register(&self, _: &str, _: &str) -> Result<(), PersistenceError> {
            self.events.lock().expect("event lock").push("register");
            if self.register_fails {
                Err(PersistenceError::Unavailable)
            } else {
                Ok(())
            }
        }

        async fn heartbeat(&self, _: &str, _: Option<Uuid>) -> Result<bool, PersistenceError> {
            self.events.lock().expect("event lock").push("heartbeat");
            if self.heartbeat_fails {
                Err(PersistenceError::Unavailable)
            } else {
                Ok(true)
            }
        }

        async fn lease(
            &self,
            _: &str,
            _: &str,
        ) -> Result<Option<LeasedOperation>, PersistenceError> {
            self.events.lock().expect("event lock").push("lease");
            Ok(None)
        }

        async fn renew(&self, _: &LeasedOperation) -> Result<LeaseRenewal, OperationStoreError> {
            self.events.lock().expect("event lock").push("renew");
            Ok(LeaseRenewal::Renewed)
        }

        async fn finish(
            &self,
            _: &LeasedOperation,
            _: OperationOutcome,
        ) -> Result<(), OperationStoreError> {
            self.events.lock().expect("event lock").push("finish");
            Ok(())
        }

        async fn periodic(&self, _: &str, _: &str, _: PeriodicDue) -> Result<(), PeriodicError> {
            self.events.lock().expect("event lock").push("periodic");
            Ok(())
        }

        fn attach_trace_parent(&self, _: &tracing::Span, _: &LeasedOperation) -> bool {
            true
        }

        async fn unregister(&self, _: &str) -> Result<(), PersistenceError> {
            self.events.lock().expect("event lock").push("unregister");
            Ok(())
        }
    }

    test_handlers!(RecordingRuntime, false);
    test_terminal_handlers!(RecordingRuntime);

    fn runtime(register_fails: bool, heartbeat_fails: bool) -> RecordingRuntime {
        RecordingRuntime {
            events: Mutex::new(Vec::new()),
            register_fails,
            heartbeat_fails,
        }
    }

    fn test_timing() -> Timing {
        Timing {
            poll: Duration::from_millis(1),
            heartbeat: Duration::from_millis(1),
            heartbeat_timeout: Duration::from_millis(10),
        }
    }

    fn operation(
        kind: OperationKind,
        workshop_id: Option<Uuid>,
        attempt: i32,
        max_attempts: i32,
    ) -> LeasedOperation {
        LeasedOperation {
            id: Uuid::new_v4(),
            kind: kind.as_str().into(),
            workshop_id,
            target_user_id: None,
            desired_epoch: None,
            payload: json!({}),
            attempt,
            max_attempts,
            leased_by: "worker".into(),
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        }
    }

    struct LeaseLossRuntime {
        events: Mutex<Vec<&'static str>>,
        leased: AtomicBool,
        heartbeats: AtomicUsize,
        renew_lost: bool,
    }

    #[async_trait]
    impl WorkerRuntime for LeaseLossRuntime {
        async fn register(&self, _: &str, _: &str) -> Result<(), PersistenceError> {
            self.events.lock().expect("event lock").push("register");
            Ok(())
        }

        async fn heartbeat(&self, _: &str, _: Option<Uuid>) -> Result<bool, PersistenceError> {
            self.events.lock().expect("event lock").push("heartbeat");
            Ok(self.heartbeats.fetch_add(1, Ordering::SeqCst) < 2)
        }

        async fn lease(
            &self,
            _: &str,
            _: &str,
        ) -> Result<Option<LeasedOperation>, PersistenceError> {
            self.events.lock().expect("event lock").push("lease");
            if self.leased.swap(true, Ordering::SeqCst) {
                return Ok(None);
            }
            Ok(Some(LeasedOperation {
                id: Uuid::new_v4(),
                kind: OperationKind::EmailDelivery.as_str().into(),
                workshop_id: Some(Uuid::new_v4()),
                target_user_id: None,
                desired_epoch: None,
                payload: json!({}),
                attempt: 2,
                max_attempts: 5,
                leased_by: "worker".into(),
                reconciling: false,
                trace_parent: None,
                trace_state: None,
            }))
        }

        async fn renew(&self, _: &LeasedOperation) -> Result<LeaseRenewal, OperationStoreError> {
            self.events.lock().expect("event lock").push("renew");
            Ok(if self.renew_lost {
                LeaseRenewal::Lost
            } else {
                LeaseRenewal::Renewed
            })
        }

        async fn finish(
            &self,
            _: &LeasedOperation,
            _: OperationOutcome,
        ) -> Result<(), OperationStoreError> {
            self.events.lock().expect("event lock").push("finish");
            Ok(())
        }

        async fn periodic(&self, _: &str, _: &str, _: PeriodicDue) -> Result<(), PeriodicError> {
            self.events.lock().expect("event lock").push("periodic");
            Ok(())
        }

        fn attach_trace_parent(&self, _: &tracing::Span, _: &LeasedOperation) -> bool {
            true
        }

        async fn unregister(&self, _: &str) -> Result<(), PersistenceError> {
            self.events.lock().expect("event lock").push("unregister");
            Ok(())
        }
    }

    test_handlers!(LeaseLossRuntime, true);
    test_terminal_handlers!(LeaseLossRuntime);

    #[tokio::test]
    async fn clean_and_failed_shutdown_both_unregister() {
        for (signal, expected) in [
            (Ok(()), Ok(())),
            (Err(()), Err(WorkerRunError::ShutdownSignal)),
        ] {
            let runtime = runtime(false, false);
            let result = run_with_timing(
                &runtime,
                "email-delivery",
                async move { signal },
                test_timing(),
            )
            .await;
            assert_eq!(result.is_ok(), expected.is_ok());
            assert_eq!(runtime.events(), vec!["register", "unregister"]);
        }
    }

    #[tokio::test]
    async fn registration_failure_never_unregisters_an_unregistered_worker() {
        let runtime = runtime(true, false);
        assert!(matches!(
            run_with_timing(
                &runtime,
                "email-delivery",
                pending::<Result<(), ()>>(),
                test_timing(),
            )
            .await,
            Err(WorkerRunError::Persistence)
        ));
        assert_eq!(runtime.events(), vec!["register"]);
    }

    #[tokio::test]
    async fn post_registration_database_failure_always_unregisters() {
        let runtime = runtime(false, true);
        assert!(matches!(
            run_with_timing(
                &runtime,
                "email-delivery",
                pending::<Result<(), ()>>(),
                test_timing(),
            )
            .await,
            Err(WorkerRunError::Persistence)
        ));
        assert_eq!(
            runtime.events(),
            vec!["register", "heartbeat", "unregister"]
        );
    }

    #[tokio::test]
    async fn lease_loss_cancels_handler_and_never_cleans_up_or_finishes() {
        let runtime = LeaseLossRuntime {
            events: Mutex::new(Vec::new()),
            leased: AtomicBool::new(false),
            heartbeats: AtomicUsize::new(0),
            renew_lost: true,
        };
        assert!(matches!(
            run_with_timing(
                &runtime,
                "email-delivery",
                pending::<Result<(), ()>>(),
                test_timing(),
            )
            .await,
            Err(WorkerRunError::RegistrationLost)
        ));
        let events = runtime.events.lock().expect("event lock").clone();
        assert!(events.contains(&"execute") && events.contains(&"renew"));
        assert!(!events.contains(&"cleanup") && !events.contains(&"finish"));
        assert_eq!(events.last(), Some(&"unregister"));
    }

    #[tokio::test]
    async fn shutdown_cancels_hanging_renewable_handler_then_unregisters_without_terminal_writes() {
        let runtime = LeaseLossRuntime {
            events: Mutex::new(Vec::new()),
            leased: AtomicBool::new(false),
            heartbeats: AtomicUsize::new(0),
            renew_lost: false,
        };
        let shutdown = async {
            loop {
                if runtime
                    .events
                    .lock()
                    .expect("event lock")
                    .contains(&"execute")
                {
                    return Ok(());
                }
                tokio::task::yield_now().await;
            }
        };
        assert!(
            run_with_timing(&runtime, "email-delivery", shutdown, test_timing())
                .await
                .is_ok()
        );
        let events = runtime.events.lock().expect("event lock").clone();
        assert!(events.contains(&"execute"));
        assert!(!events.contains(&"cleanup") && !events.contains(&"finish"));
        assert_eq!(events.last(), Some(&"unregister"));
    }

    #[tokio::test]
    async fn completed_handler_stops_lease_renewal() {
        let renewals = AtomicUsize::new(0);
        let guarded =
            guard_operation_lease(async { "completed" }, Duration::from_millis(1), || async {
                renewals.fetch_add(1, Ordering::SeqCst);
                Ok::<bool, &'static str>(true)
            })
            .await
            .expect("lease guard");

        assert_eq!(guarded, GuardedOperation::Completed("completed"));
        tokio::time::sleep(Duration::from_millis(3)).await;
        assert_eq!(renewals.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn renewal_error_cancels_the_handler() {
        struct DropNotification(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for DropNotification {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }

        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
        let handler = async move {
            let _drop_notification = DropNotification(Some(dropped_tx));
            pending::<()>().await
        };
        let error = guard_operation_lease(handler, Duration::from_millis(1), || async {
            Err::<bool, &'static str>("database_unavailable")
        })
        .await
        .expect_err("renewal error");

        assert_eq!(error, "database_unavailable");
        dropped_rx.await.expect("handler future must be dropped");
    }

    #[tokio::test]
    async fn terminal_cleanup_boundaries_are_exact_across_owned_kinds() {
        for (kind, queue, workshop_id) in [
            (
                OperationKind::TenantLifecycle,
                "tenant-lifecycle",
                Some(Uuid::new_v4()),
            ),
            (OperationKind::OdooReleaseAdopt, "release-adoption", None),
            (
                OperationKind::WebshopDomainReconcile,
                "tenant-reconciliation",
                Some(Uuid::new_v4()),
            ),
        ] {
            for (error, attempt, expected_cleanup) in [
                (IntegrationError::UnknownOutcome, 3, false),
                (IntegrationError::Unavailable, 2, false),
                (IntegrationError::Unavailable, 3, true),
                (IntegrationError::Rejected, 1, true),
            ] {
                let runtime = runtime(false, false);
                let operation = operation(kind, workshop_id, attempt, 3);
                let validated = validate_operation(queue, &operation).expect("valid scope");
                terminal_cleanup(
                    &runtime,
                    &validated,
                    &Err(OperationExecutionError::Integration(error)),
                )
                .await
                .expect("terminal cleanup");
                assert_eq!(runtime.events().contains(&"cleanup"), expected_cleanup);
            }
        }
    }

    #[test]
    fn validation_covers_the_complete_workshop_and_fleet_scope_matrix() {
        let workshop = Uuid::new_v4();
        let tenant = operation(OperationKind::MembershipReconcile, Some(workshop), 1, 5);
        assert!(matches!(
            validate_operation("membership-provisioning", &tenant),
            Ok(ValidatedOperation::Workshop {
                kind: OperationKind::MembershipReconcile,
                workshop_id,
                ..
            }) if workshop_id == workshop
        ));
        assert!(validate_operation("privacy-operations", &tenant).is_err());

        let missing = operation(OperationKind::MembershipReconcile, None, 1, 5);
        assert!(validate_operation("membership-provisioning", &missing).is_err());
        let nil = operation(OperationKind::MembershipReconcile, Some(Uuid::nil()), 1, 5);
        assert!(validate_operation("membership-provisioning", &nil).is_err());

        let release_with_workshop =
            operation(OperationKind::OdooReleaseAdopt, Some(workshop), 1, 5);
        assert!(validate_operation("release-adoption", &release_with_workshop).is_err());
        let release = operation(OperationKind::OdooReleaseAdopt, None, 1, 5);
        assert!(matches!(
            validate_operation("release-adoption", &release),
            Ok(ValidatedOperation::Fleet {
                kind: OperationKind::OdooReleaseAdopt,
                ..
            })
        ));

        let mut unknown = operation(OperationKind::TenantLifecycle, Some(workshop), 1, 5);
        unknown.kind = "private.operation".into();
        assert!(validate_operation("tenant-lifecycle", &unknown).is_err());
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<String>>);

    struct FieldCapture<'a>(&'a Arc<Mutex<String>>);

    impl Visit for FieldCapture<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let mut capture = self.0.lock().expect("capture lock");
            let _ = write!(capture, "{}={value:?};", field.name());
        }
    }

    impl Subscriber for Captured {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, attributes: &Attributes<'_>) -> Id {
            attributes.record(&mut FieldCapture(&self.0));
            Id::from_u64(1)
        }

        fn record(&self, _: &Id, values: &Record<'_>) {
            values.record(&mut FieldCapture(&self.0));
        }

        fn record_follows_from(&self, _: &Id, _: &Id) {}

        fn event(&self, event: &Event<'_>) {
            event.record(&mut FieldCapture(&self.0));
        }

        fn enter(&self, _: &Id) {}

        fn exit(&self, _: &Id) {}
    }

    #[test]
    fn operation_kind_and_outcome_logs_are_closed_and_payload_free() {
        const TOKEN: &str = "Bearer worker-log-canary";
        const EMAIL: &str = "private-subject@example.test";
        const HOSTNAME: &str = "private-tenant.example.test";
        const PAYLOAD: &str = "private invoice payload";
        const SECRET_PATH: &str = "/run/secrets/private-worker-key";
        let mut operation = operation(OperationKind::TenantReconcile, Some(Uuid::new_v4()), 2, 5);
        operation.payload = json!({
            "authorization":TOKEN,
            "email":EMAIL,
            "hostname":HOSTNAME,
            "document":PAYLOAD,
            "secret_path":SECRET_PATH,
        });
        operation.leased_by = EMAIL.into();
        operation.trace_state = Some(TOKEN.into());
        let capture = Captured::default();

        tracing::subscriber::with_default(capture.clone(), || {
            log_operation_result(
                &operation,
                &Err(OperationExecutionError::Integration(
                    IntegrationError::Unauthorized,
                )),
            );
        });

        let rendered = capture.0.lock().expect("capture lock").clone();
        assert!(rendered.contains(&operation.id.to_string()));
        assert!(rendered.contains("unauthorized"));
        assert!(rendered.contains("retryable=false"));
        for sensitive in [TOKEN, EMAIL, HOSTNAME, PAYLOAD, SECRET_PATH] {
            assert!(
                !rendered.contains(sensitive),
                "captured log leaked {sensitive}"
            );
        }
        assert_eq!(operation_kind_class("tenant.reconcile"), "tenant.reconcile");
        assert_eq!(operation_kind_class(EMAIL), "unknown");
    }
}
