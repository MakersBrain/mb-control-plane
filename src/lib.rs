pub mod api;
pub mod api_error;
pub mod auth;
pub mod backup_scheduler;
pub mod backup_scheduler_config;
pub mod command;
pub mod config;
pub mod deployment_driver_transport;
pub mod docker_driver;
pub mod document;
pub mod domain;
pub mod error_reporting;
pub mod extraction_broker;
pub mod extraction_contract;
pub mod integrations;
pub mod inventory_label;
pub mod invitation;
pub mod invoice;
pub mod invoice_cli;
pub mod invoice_input;
pub mod invoice_pdf;
pub mod mail_gateway;
pub mod modules;
pub mod openapi;
pub(crate) mod operation;
pub(crate) mod outbound_http;
pub mod persistence;
pub(crate) mod privacy_crypto;
pub mod release;
pub mod runtime_secret;
pub mod startup_config;
pub mod telemetry;
pub mod worker;
pub mod worker_config;
pub(crate) mod workers;

pub use api::app;
pub use config::Config;

#[cfg(test)]
pub(crate) mod test_tracing {
    use std::sync::{Condvar, Mutex, OnceLock};

    static SUBSCRIBER_STATE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
    static GLOBAL_SUBSCRIBER: OnceLock<()> = OnceLock::new();

    /// Serializes tests that replace the process-wide tracing dispatch interest.
    pub(crate) struct SubscriberGuard;

    /// Acquires exclusive tracing-subscriber test ownership for this process.
    pub(crate) fn subscriber_guard() -> SubscriberGuard {
        GLOBAL_SUBSCRIBER.get_or_init(|| {
            tracing::subscriber::set_global_default(tracing_subscriber::registry())
                .expect("test tracing global subscriber must be installed exactly once");
            tracing::callsite::rebuild_interest_cache();
        });
        let (state, available) = &SUBSCRIBER_STATE;
        let mut occupied = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while *occupied {
            occupied = available
                .wait(occupied)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        *occupied = true;
        SubscriberGuard
    }

    /// Re-evaluates callsites after the serialized subscriber becomes active.
    pub(crate) fn refresh_interest_cache() {
        tracing::callsite::rebuild_interest_cache();
    }

    impl Drop for SubscriberGuard {
        fn drop(&mut self) {
            let (state, available) = &SUBSCRIBER_STATE;
            let mut occupied = state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *occupied = false;
            available.notify_one();
        }
    }
}

/// The operating-system event that requested an orderly process shutdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownReason {
    Interrupt,
    Terminate,
}

/// A bounded failure to install or receive an operating-system shutdown signal.
#[derive(Debug, thiserror::Error)]
#[error("shutdown signal registration failed")]
pub struct ShutdownSignalError;

/// Result of supervising a service with a fallible shutdown signal.
pub struct SupervisedShutdown<T> {
    pub service: T,
    pub signal: Option<Result<ShutdownReason, ShutdownSignalError>>,
}

impl<T> SupervisedShutdown<T> {
    /// Whether shutdown was requested but the operating-system signal could
    /// not be installed or received.
    pub fn signal_failed(&self) -> bool {
        self.signal.as_ref().is_some_and(Result::is_err)
    }
}

pub fn validate_privacy_export_configuration() -> anyhow::Result<()> {
    privacy_crypto::validate_export_configuration()
        .map_err(|_| anyhow::anyhow!("privacy export encryption is not configured"))
}

pub async fn shutdown_signal() -> Result<ShutdownReason, ShutdownSignalError> {
    let interrupt = async {
        tokio::signal::ctrl_c()
            .await
            .map(|()| ShutdownReason::Interrupt)
            .map_err(|_| ShutdownSignalError)
    };
    #[cfg(unix)]
    let terminate = {
        let mut signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|_| ShutdownSignalError)?;
        async move {
            signal
                .recv()
                .await
                .map(|()| ShutdownReason::Terminate)
                .ok_or(ShutdownSignalError)
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<Result<ShutdownReason, ShutdownSignalError>>();

    let reason = tokio::select! {
        result = interrupt => result?,
        result = terminate => result?,
    };
    match reason {
        ShutdownReason::Interrupt => tracing::info!("interrupt received"),
        ShutdownReason::Terminate => tracing::info!("termination requested"),
    }
    Ok(reason)
}

/// Poll a service and a fallible shutdown signal together.
///
/// When the signal resolves first, `begin_drain` is invoked even when signal
/// registration failed, and the service is then awaited to completion. This
/// keeps the signal result observable without passing it to an output-`()`
/// graceful-shutdown API.
pub async fn supervise_shutdown<S, F, T, D>(
    signal: S,
    service: F,
    begin_drain: D,
) -> SupervisedShutdown<T>
where
    S: std::future::Future<Output = Result<ShutdownReason, ShutdownSignalError>>,
    F: std::future::Future<Output = T>,
    D: FnOnce(),
{
    tokio::pin!(signal);
    tokio::pin!(service);
    tokio::select! {
        service = &mut service => SupervisedShutdown { service, signal: None },
        signal = &mut signal => {
            begin_drain();
            let service = service.await;
            SupervisedShutdown { service, signal: Some(signal) }
        }
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;

    #[tokio::test]
    async fn signal_failure_starts_drain_and_remains_observable() {
        let (drain_tx, drain_rx) = tokio::sync::oneshot::channel();
        let outcome = supervise_shutdown(
            std::future::ready(Err(ShutdownSignalError)),
            async move {
                let _ = drain_rx.await;
                "drained"
            },
            move || {
                let _ = drain_tx.send(());
            },
        )
        .await;

        assert_eq!(
            (outcome.service, outcome.signal_failed()),
            ("drained", true)
        );
    }

    #[tokio::test]
    async fn signal_failure_drains_service_before_owned_cleanup() {
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (drain_tx, drain_rx) = tokio::sync::oneshot::channel();
        let service_events = events.clone();
        let drain_events = events.clone();
        let cleanup_events = events.clone();

        let outcome = supervise_shutdown(
            std::future::ready(Err(ShutdownSignalError)),
            async move {
                let _ = drain_rx.await;
                service_events.lock().unwrap().push("service_drained");
                Ok::<_, ()>(())
            },
            move || {
                drain_events.lock().unwrap().push("drain_started");
                let _ = drain_tx.send(());
            },
        )
        .await;
        let cleanup = async move {
            cleanup_events.lock().unwrap().push("cleanup_finished");
            Ok::<_, ()>(())
        }
        .await;

        assert_eq!(
            (
                events.lock().unwrap().clone(),
                outcome.service,
                cleanup,
                outcome.signal.is_some_and(|result| result.is_err()),
            ),
            (
                vec!["drain_started", "service_drained", "cleanup_finished"],
                Ok(()),
                Ok(()),
                true,
            )
        );
    }
}
