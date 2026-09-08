use std::process::ExitCode;

use control_driver::application::{DriverListen, DriverListener};
use control_process_runtime::{shutdown_signal, supervise_shutdown};
use mb_control_plane::docker_driver::{DockerDriverConfig, build_application};

fn startup_failure(error_class: &'static str) -> ExitCode {
    eprintln!(
        "{{\"level\":\"ERROR\",\"service\":\"mb-container-driver\",\"error_class\":\"{error_class}\",\"message\":\"process startup failed\"}}"
    );
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    if mb_control_plane::startup_config::validate_process("docker_driver").is_err() {
        return startup_failure("startup_contract_invalid");
    }
    let config = match DockerDriverConfig::from_env() {
        Ok(config) => config,
        Err(_) => return startup_failure("configuration_invalid"),
    };
    let _telemetry = match mb_control_plane::telemetry::init("mb-container-driver") {
        Ok(telemetry) => telemetry,
        Err(_) => return startup_failure("telemetry_initialization_failed"),
    };
    match config.listen.clone() {
        DriverListen::Tcp(address) => {
            let listener = match DriverListen::Tcp(address).bind().await {
                Ok(DriverListener::Tcp(listener)) => listener,
                Ok(DriverListener::Unix(_)) => {
                    unreachable!("TCP listen mode returned Unix listener")
                }
                Err(error) => {
                    tracing::error!(
                        error_class = mb_control_plane::error_reporting::safe_error_class(&error),
                        "container driver listener bind failed"
                    );
                    return ExitCode::FAILURE;
                }
            };
            tracing::info!(%address, "container deployment driver listening");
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
            let (router, lifecycle) = application.into_parts();
            let (cancel, cancelled) = tokio::sync::oneshot::channel();
            let signal_lifecycle = lifecycle.clone();
            let server = axum::serve(listener, router).with_graceful_shutdown(async move {
                let _ = cancelled.await;
            });
            let outcome =
                supervise_shutdown(shutdown_signal(), async move { server.await }, move || {
                    signal_lifecycle.begin_draining();
                    let _ = cancel.send(());
                })
                .await;
            let signal_failed = outcome.signal_failed();
            let server_result = outcome.service;
            lifecycle.begin_draining();
            let lifecycle_result = lifecycle.shutdown().await;
            if server_result.is_err() {
                tracing::error!(
                    error_class = "server_failed",
                    "container driver stopped unexpectedly"
                );
            }
            if lifecycle_result.is_err() {
                tracing::error!(
                    error_class = "driver_task_drain_failed",
                    "container driver task drain failed"
                );
            }
            if signal_failed {
                tracing::error!(
                    error_class = "shutdown_signal_failed",
                    "container driver shutdown failed"
                );
            }
            if server_result.is_err() || lifecycle_result.is_err() || signal_failed {
                return ExitCode::FAILURE;
            }
        }
        DriverListen::SystemdUnix(path) => {
            let listener = match DriverListen::SystemdUnix(path).bind().await {
                Ok(DriverListener::Unix(listener)) => listener,
                Ok(DriverListener::Tcp(_)) => {
                    unreachable!("systemd listen mode returned TCP listener")
                }
                Err(error) => {
                    let (error_classes, error_chain_truncated) =
                        mb_control_plane::error_reporting::safe_anyhow_chain(&error.into());
                    tracing::error!(
                        ?error_classes,
                        error_chain_truncated,
                        "container driver socket activation failed"
                    );
                    return ExitCode::FAILURE;
                }
            };
            tracing::info!(
                listen_transport = "systemd_unix",
                "native deployment driver listening"
            );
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
            let (router, lifecycle) = application.into_parts();
            let (cancel, cancelled) = tokio::sync::oneshot::channel();
            let signal_lifecycle = lifecycle.clone();
            let server = axum::serve(listener, router).with_graceful_shutdown(async move {
                let _ = cancelled.await;
            });
            let outcome =
                supervise_shutdown(shutdown_signal(), async move { server.await }, move || {
                    signal_lifecycle.begin_draining();
                    let _ = cancel.send(());
                })
                .await;
            let signal_failed = outcome.signal_failed();
            let server_result = outcome.service;
            lifecycle.begin_draining();
            let lifecycle_result = lifecycle.shutdown().await;
            if server_result.is_err() {
                tracing::error!(
                    error_class = "server_failed",
                    "container driver stopped unexpectedly"
                );
            }
            if lifecycle_result.is_err() {
                tracing::error!(
                    error_class = "driver_task_drain_failed",
                    "container driver task drain failed"
                );
            }
            if signal_failed {
                tracing::error!(
                    error_class = "shutdown_signal_failed",
                    "container driver shutdown failed"
                );
            }
            if server_result.is_err() || lifecycle_result.is_err() || signal_failed {
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}
