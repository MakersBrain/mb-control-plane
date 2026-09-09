use std::process::ExitCode;

use control_driver::application::{
    DriverLifecycle, DriverListen, DriverListener, DriverServerApplication, DriverServerError,
    serve_driver,
};
use control_driver::config::DriverStartupConfig;
use mb_control_plane::docker_driver::build_application;

fn startup_failure(error_class: &'static str) -> ExitCode {
    eprintln!(
        "{{\"level\":\"ERROR\",\"service\":\"mb-container-driver\",\"error_class\":\"{error_class}\",\"message\":\"process startup failed\"}}"
    );
    ExitCode::FAILURE
}

async fn serve_application(
    listener: DriverListener,
    application: DriverServerApplication<DriverLifecycle>,
) -> ExitCode {
    let (router, lifecycle) = application.into_parts();
    match serve_driver(listener, router, lifecycle).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(DriverServerError::Http(_)) => {
            tracing::error!(
                error_class = "server_failed",
                "container driver stopped unexpectedly"
            );
            ExitCode::FAILURE
        }
        Err(DriverServerError::Drain(_)) => {
            tracing::error!(
                error_class = "driver_task_drain_failed",
                "container driver task drain failed"
            );
            ExitCode::FAILURE
        }
        Err(DriverServerError::Shutdown) => {
            tracing::error!(
                error_class = "shutdown_signal_failed",
                "container driver shutdown failed"
            );
            ExitCode::FAILURE
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    if control_process_runtime::startup_config::validate_process("docker_driver").is_err() {
        return startup_failure("startup_contract_invalid");
    }
    let config = match DriverStartupConfig::from_environment() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("container driver configuration invalid: {error}");
            return startup_failure("configuration_invalid");
        }
    };
    let _telemetry = match mb_control_plane::telemetry::init("mb-container-driver") {
        Ok(telemetry) => telemetry,
        Err(_) => return startup_failure("telemetry_initialization_failed"),
    };
    let listen = config.listen.clone();
    let application = match build_application(config).await {
        Ok(application) => application,
        Err(error) => {
            let (error_classes, error_chain_truncated) =
                mb_control_plane::error_reporting::safe_anyhow_chain(&error);
            tracing::error!(
                ?error_classes,
                error_chain_truncated,
                "container driver state initialization failed"
            );
            return ExitCode::FAILURE;
        }
    };
    let listener = match listen.clone().bind().await {
        Ok(listener) => listener,
        Err(error) => {
            let (error_classes, error_chain_truncated) =
                mb_control_plane::error_reporting::safe_anyhow_chain(&error.into());
            tracing::error!(
                ?error_classes,
                error_chain_truncated,
                "container driver listener bind failed"
            );
            return ExitCode::FAILURE;
        }
    };
    match listen {
        DriverListen::Tcp(address) => {
            tracing::info!(%address, "container deployment driver listening")
        }
        DriverListen::SystemdUnix(_) => {
            tracing::info!(
                listen_transport = "systemd_unix",
                "native deployment driver listening"
            )
        }
    }
    serve_application(listener, application).await
}
