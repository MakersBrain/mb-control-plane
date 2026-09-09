use std::process::ExitCode;

use control_process_runtime::shutdown_signal;
use control_worker::backup_scheduler::{BackupScheduler, BackupSchedulerConfig};

fn startup_failure(error_class: &'static str) -> ExitCode {
    eprintln!(
        "{{\"level\":\"ERROR\",\"service\":\"mb-backup-scheduler\",\"error_class\":\"{error_class}\",\"message\":\"process startup failed\"}}"
    );
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    if control_process_runtime::startup_config::validate_process("backup_scheduler").is_err() {
        return startup_failure("startup_contract_invalid");
    }
    let config = match BackupSchedulerConfig::from_environment() {
        Ok(config) => config,
        Err(_) => return startup_failure("configuration_invalid"),
    };
    let _telemetry = match mb_control_plane::telemetry::init("mb-backup-scheduler") {
        Ok(telemetry) => telemetry,
        Err(_) => return startup_failure("telemetry_initialization_failed"),
    };
    tracing::info!(
        release_id = config.release_id(),
        "backup scheduler starting"
    );
    let enabled = config.enabled();
    let interval = config.interval();
    let scheduler =
        match BackupScheduler::connect(config, mb_control_plane::telemetry::current_trace_context)
            .await
        {
            Ok(scheduler) => scheduler,
            Err(_) => {
                tracing::error!(
                    error_class = "backup_scheduler_adapter_failed",
                    "backup scheduler initialization failed"
                );
                return ExitCode::FAILURE;
            }
        };
    if control_worker::backup_scheduler::run(&scheduler, enabled, interval, async {
        shutdown_signal().await.map(|_| ()).map_err(|_| ())
    })
    .await
    .is_err()
    {
        tracing::error!(
            error_class = "shutdown_signal_failed",
            "backup scheduler shutdown failed"
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
