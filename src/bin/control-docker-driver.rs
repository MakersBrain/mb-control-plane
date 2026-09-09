use std::process::ExitCode;

use control_driver::application::{DriverListen, DriverListener, DriverServerError, serve_driver};
use control_driver::config::DriverStartupConfig;
use mb_control_plane::docker_driver::build_application;

fn startup_failure(error_class: &'static str) -> ExitCode {
    eprintln!(
        "{{\"level\":\"ERROR\",\"service\":\"mb-docker-driver\",\"error_class\":\"{error_class}\",\"message\":\"process startup failed\"}}"
    );
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    if control_process_runtime::startup_config::validate_process("docker_driver").is_err() {
        return startup_failure("startup_contract_invalid");
    }
    let config = match DriverStartupConfig::from_environment() {
        Ok(config) => config,
        Err(_) => return startup_failure("configuration_invalid"),
    };
    let _telemetry = match mb_control_plane::telemetry::init("mb-docker-driver") {
        Ok(telemetry) => telemetry,
        Err(_) => return startup_failure("telemetry_initialization_failed"),
    };
    let address = match config.listen.clone() {
        DriverListen::Tcp(address) => address,
        DriverListen::SystemdUnix(_) => {
            tracing::error!(
                error_class = "listen_transport_invalid",
                "Docker driver startup failed"
            );
            return ExitCode::FAILURE;
        }
    };
    let listener = match config.listen.clone().bind().await {
        Ok(DriverListener::Tcp(listener)) => DriverListener::Tcp(listener),
        Ok(DriverListener::Unix(_)) => {
            tracing::error!(
                error_class = "listen_transport_invalid",
                "Docker driver listener bind returned a Unix listener"
            );
            return ExitCode::FAILURE;
        }
        Err(error) => {
            tracing::error!(
                error_class = mb_control_plane::error_reporting::safe_error_class(&error),
                "Docker driver listener bind failed"
            );
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(%address, "Docker deployment driver listening");
    let application = match build_application(config).await {
        Ok(application) => application,
        Err(error) => {
            let (error_classes, error_chain_truncated) =
                mb_control_plane::error_reporting::safe_anyhow_chain(&error);
            tracing::error!(
                ?error_classes,
                error_chain_truncated,
                "Docker driver state initialization failed"
            );
            return ExitCode::FAILURE;
        }
    };
    let (router, lifecycle) = application.into_parts();
    match serve_driver(listener, router, lifecycle).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(DriverServerError::Http(_)) => {
            tracing::error!(
                error_class = "server_failed",
                "Docker driver stopped unexpectedly"
            );
            ExitCode::FAILURE
        }
        Err(DriverServerError::Drain(_)) => {
            tracing::error!(
                error_class = "driver_task_drain_failed",
                "Docker driver task drain failed"
            );
            ExitCode::FAILURE
        }
        Err(DriverServerError::Shutdown) => {
            tracing::error!(
                error_class = "shutdown_signal_failed",
                "Docker driver shutdown failed"
            );
            ExitCode::FAILURE
        }
    }
}
