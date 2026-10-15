//! Development-only deployment and mail boundary.
use std::process::ExitCode;
use std::sync::Arc;

use mb_control_plane::fixture::{FixtureConfig, router};

fn startup_failure(error_class: &'static str) -> ExitCode {
    eprintln!(
        "{{\"level\":\"ERROR\",\"service\":\"mb-control-fixture\",\"error_class\":\"{error_class}\",\"message\":\"process startup failed\"}}"
    );
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    let config = match FixtureConfig::from_env() {
        Ok(config) => Arc::new(config),
        Err(_) => return startup_failure("configuration_invalid"),
    };
    let _telemetry = match mb_control_plane::telemetry::init("mb-control-fixture") {
        Ok(telemetry) => telemetry,
        Err(_) => return startup_failure("telemetry_initialization_failed"),
    };
    let listener = match tokio::net::TcpListener::bind("0.0.0.0:8080").await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(
                error_class = mb_control_plane::error_reporting::safe_error_class(&error),
                "fixture listener bind failed"
            );
            return ExitCode::FAILURE;
        }
    };
    if axum::serve(listener, router(config)).await.is_err() {
        tracing::error!(
            error_class = "server_failed",
            "fixture stopped unexpectedly"
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
