use std::process::ExitCode;

use control_driver::application::serve_driver;
use control_driver::config::DriverStartupConfig;
use control_driver::server::build_application;

fn startup_failure(error_class: &'static str) -> ExitCode {
    eprintln!(
        "{{\"level\":\"ERROR\",\"service\":\"mb-control-driver\",\"error_class\":\"{error_class}\",\"message\":\"process startup failed\"}}"
    );
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    if control_domain::process_runtime::startup_config::validate_process("docker_driver").is_err() {
        return startup_failure("startup_contract_invalid");
    }
    let config = match DriverStartupConfig::from_environment() {
        Ok(config) => config,
        Err(_) => return startup_failure("configuration_invalid"),
    };
    let _telemetry = match mb_control_plane::telemetry::init("mb-control-driver") {
        Ok(telemetry) => telemetry,
        Err(_) => return startup_failure("telemetry_initialization_failed"),
    };
    let address = config.listen.0;
    let listener = match config.listen.clone().bind().await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(
                error_class = mb_control_plane::error_reporting::safe_error_class(&error),
                "driver listener bind failed"
            );
            return ExitCode::FAILURE;
        }
    };
    let router = match build_application(config).await {
        Ok(router) => router,
        Err(error) => {
            tracing::error!(
                error_class = error.safe_class(),
                "driver state initialization failed"
            );
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(%address, "deployment driver listening");
    match serve_driver(listener, router).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            tracing::error!(error_class = "server_failed", "driver stopped unexpectedly");
            ExitCode::FAILURE
        }
    }
}
