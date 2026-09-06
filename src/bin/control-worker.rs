use std::process::ExitCode;

use control_runtime_secrets::SecretString;
use control_worker::config::{
    WorkerApplication, WorkerApplicationFactory, WorkerConfigError, WorkerRuntimeInputs,
    WorkerStartupInputs,
};
use mb_control_plane::worker_config::WorkerConfig;

struct RootApplicationFactory {
    service_name: &'static str,
}

#[async_trait::async_trait]
impl WorkerApplicationFactory for RootApplicationFactory {
    type Store = mb_control_plane::persistence::Store;
    type Runtime = (WorkerConfig, mb_control_plane::telemetry::TelemetryGuard);

    async fn construct(
        self,
        database_url: SecretString,
        release_id: String,
        runtime: WorkerRuntimeInputs,
    ) -> Result<(Self::Store, Self::Runtime), WorkerConfigError> {
        let config = WorkerConfig::from_startup_inputs(runtime, release_id)
            .map_err(|_| WorkerConfigError::RuntimeAdapter)?;
        let telemetry = mb_control_plane::telemetry::init(self.service_name)
            .map_err(|_| WorkerConfigError::Telemetry)?;
        let store =
            mb_control_plane::persistence::Store::connect(&database_url.expose_for_construction())
                .await
                .map_err(|_| WorkerConfigError::DatabaseAdapter)?;
        Ok((store, (config, telemetry)))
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
    let (store, (config, _telemetry), validated_queue) = application.into_parts();
    if let Err(error) = mb_control_plane::worker::run(store, &validated_queue, config).await {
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
