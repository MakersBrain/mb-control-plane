use std::process::ExitCode;

use control_runtime_secrets::SecretString;
use control_worker::config::{
    WorkerApplication, WorkerApplicationFactory, WorkerConfigError, WorkerRuntimeInputs,
    WorkerStartupInputs,
};

struct RootApplicationFactory {
    service_name: &'static str,
}

async fn construct_after_preparation<
    Runtime,
    Telemetry,
    Store,
    Prepare,
    Initialize,
    Connect,
    Future,
>(
    prepare: Prepare,
    initialize_telemetry: Initialize,
    connect_database: Connect,
) -> Result<(Store, Runtime, Telemetry), WorkerConfigError>
where
    Prepare: FnOnce() -> Result<Runtime, WorkerConfigError>,
    Initialize: FnOnce() -> Result<Telemetry, WorkerConfigError>,
    Connect: FnOnce() -> Future,
    Future: std::future::Future<Output = Result<Store, WorkerConfigError>>,
{
    let runtime = prepare()?;
    let telemetry = initialize_telemetry()?;
    let store = connect_database().await?;
    Ok((store, runtime, telemetry))
}

#[async_trait::async_trait]
impl WorkerApplicationFactory for RootApplicationFactory {
    type Store = control_persistence::Store;
    type Runtime = (
        mb_control_plane::worker::PreparedWorkerRuntime,
        mb_control_plane::telemetry::TelemetryGuard,
    );

    async fn construct(
        self,
        database_url: SecretString,
        release_id: String,
        runtime: WorkerRuntimeInputs,
    ) -> Result<(Self::Store, Self::Runtime), WorkerConfigError> {
        let database_url = database_url.expose_for_construction();
        let (store, prepared, telemetry) = construct_after_preparation(
            || {
                mb_control_plane::worker::prepare_runtime(
                    runtime,
                    release_id,
                    std::sync::Arc::new(mb_control_plane::telemetry::current_trace_context),
                )
            },
            || {
                mb_control_plane::telemetry::init(self.service_name)
                    .map_err(|_| WorkerConfigError::Telemetry)
            },
            || async {
                control_persistence::Store::connect(&database_url)
                    .await
                    .map_err(|_| WorkerConfigError::DatabaseAdapter)
            },
        )
        .await?;
        Ok((store, (prepared, telemetry)))
    }
}

fn startup_failure(service: &'static str, error_class: &'static str) -> ExitCode {
    eprintln!(
        "{{\"level\":\"ERROR\",\"service\":\"{service}\",\"error_class\":\"{error_class}\",\"message\":\"process startup failed\"}}"
    );
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    let Some(queue) = std::env::args().nth(1) else {
        return startup_failure("mb-control-worker", "queue_argument_missing");
    };
    let (service_name, process) = match queue.as_str() {
        "tenant-provisioning" => ("mb-worker-provisioning", "provisioning_worker"),
        "membership-provisioning" => ("mb-worker-membership", "membership_worker"),
        "invoice-capture" => ("mb-worker-invoice", "invoice_worker"),
        "inventory-capture" => ("mb-worker-inventory", "inventory_worker"),
        "email-delivery" => ("mb-worker-email", "email_worker"),
        "tenant-reconciliation" => ("mb-worker-reconciliation", "reconciliation_worker"),
        "tenant-lifecycle" => ("mb-worker-lifecycle", "lifecycle_worker"),
        "release-adoption" => ("mb-worker-release", "release_worker"),
        "privacy-operations" => ("mb-worker-privacy", "privacy_worker"),
        _ => return startup_failure("mb-control-worker", "queue_argument_invalid"),
    };
    if mb_control_plane::startup_config::validate_process(process).is_err() {
        return startup_failure(service_name, "startup_contract_invalid");
    }
    let startup_inputs = match WorkerStartupInputs::from_environment(&queue) {
        Ok(inputs) => inputs,
        Err(_) => return startup_failure(service_name, "configuration_invalid"),
    };
    let application = match WorkerApplication::from_startup_inputs(
        startup_inputs,
        RootApplicationFactory { service_name },
    )
    .await
    {
        Ok(application) => application,
        Err(WorkerConfigError::RuntimeAdapter) => {
            return startup_failure(service_name, "configuration_invalid");
        }
        Err(WorkerConfigError::Telemetry) => {
            return startup_failure(service_name, "telemetry_initialization_failed");
        }
        Err(error) => {
            tracing::error!(
                error_class = mb_control_plane::error_reporting::safe_error_class(&error),
                "worker database connection failed"
            );
            return ExitCode::FAILURE;
        }
    };
    let (store, (prepared, _telemetry), validated_queue) = application.into_parts();
    if let Err(error) = mb_control_plane::worker::run(store, &validated_queue, prepared).await {
        let (error_classes, error_chain_truncated) =
            mb_control_plane::error_reporting::safe_anyhow_chain(&error);
        tracing::error!(
            ?error_classes,
            error_chain_truncated,
            "worker stopped unexpectedly"
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn invalid_runtime_prevents_telemetry_and_database_effects() {
        let telemetry_calls = AtomicUsize::new(0);
        let database_calls = AtomicUsize::new(0);
        let result = construct_after_preparation(
            || Err::<(), _>(WorkerConfigError::RuntimeAdapter),
            || {
                telemetry_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            || async {
                database_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .await;

        assert!(matches!(result, Err(WorkerConfigError::RuntimeAdapter)));
        assert_eq!(telemetry_calls.load(Ordering::SeqCst), 0);
        assert_eq!(database_calls.load(Ordering::SeqCst), 0);
    }
}
