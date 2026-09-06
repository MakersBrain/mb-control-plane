use std::process::ExitCode;

use mb_control_plane::backup_scheduler::BackupScheduler;
use mb_control_plane::backup_scheduler_config::BackupSchedulerConfig;

fn startup_failure(error_class: &'static str) -> ExitCode {
    eprintln!(
        "{{\"level\":\"ERROR\",\"service\":\"mb-backup-scheduler\",\"error_class\":\"{error_class}\",\"message\":\"process startup failed\"}}"
    );
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    if mb_control_plane::startup_config::validate_process("backup_scheduler").is_err() {
        return startup_failure("startup_contract_invalid");
    }
    let config = match BackupSchedulerConfig::from_env() {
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
    let scheduler = match BackupScheduler::connect(&config).await {
        Ok(scheduler) => scheduler,
        Err(error) => {
            let (error_classes, error_chain_truncated) =
                mb_control_plane::error_reporting::safe_anyhow_chain(&error);
            tracing::error!(
                ?error_classes,
                error_chain_truncated,
                "backup scheduler initialization failed"
            );
            return ExitCode::FAILURE;
        }
    };
    if control_worker::backup_scheduler::run(
        &scheduler,
        config.enabled(),
        config.interval(),
        async {
            mb_control_plane::shutdown_signal()
                .await
                .map(|_| ())
                .map_err(|_| ())
        },
    )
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
