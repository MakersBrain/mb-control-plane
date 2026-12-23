use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use control_domain::process_runtime::{shutdown_signal, supervise_shutdown};
use control_worker::capture::broker::{
    BrokerConfig, BrokerState, app_shared, shutdown_invoice_jobs,
};

fn startup_failure(error_class: &'static str) -> ExitCode {
    // The telemetry subscriber is unavailable during early validation. Keep
    // the fallback structured and bounded, and never format the source error.
    eprintln!(
        "{{\"level\":\"ERROR\",\"service\":\"mb-document-extraction-broker\",\"error_class\":\"{error_class}\",\"message\":\"process startup failed\"}}"
    );
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    if control_domain::process_runtime::startup_config::validate_process(
        "document_extraction_broker",
    )
    .is_err()
    {
        return startup_failure("startup_contract_invalid");
    }
    let config = match BrokerConfig::from_env() {
        Ok(config) => config,
        Err(_) => return startup_failure("configuration_invalid"),
    };
    let _telemetry = match mb_control_plane::telemetry::init("mb-document-extraction-broker") {
        Ok(telemetry) => telemetry,
        Err(_) => return startup_failure("telemetry_initialization_failed"),
    };
    let listener = match tokio::net::TcpListener::bind(config.listen).await {
        Ok(listener) => listener,
        Err(_) => {
            tracing::error!(
                error_class = "listener_bind_failed",
                "document extraction broker startup failed"
            );
            return ExitCode::FAILURE;
        }
    };
    let state = Arc::new(BrokerState::from(config));
    let shutdown_state = Arc::clone(&state);
    let (cancel, cancelled) = tokio::sync::oneshot::channel();
    let server = axum::serve(listener, app_shared(state)).with_graceful_shutdown(async move {
        let _ = cancelled.await;
        shutdown_invoice_jobs(&shutdown_state, Duration::from_secs(30)).await;
    });
    let outcome = supervise_shutdown(shutdown_signal(), async move { server.await }, move || {
        let _ = cancel.send(());
    })
    .await;
    if outcome.service.is_err() {
        tracing::error!(
            error_class = "server_failed",
            "document extraction broker stopped unexpectedly"
        );
        return ExitCode::FAILURE;
    }
    if outcome.signal_failed() {
        tracing::error!(
            error_class = "shutdown_signal_failed",
            "document extraction broker shutdown failed"
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
