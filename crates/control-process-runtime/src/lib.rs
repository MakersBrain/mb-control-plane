//! Dependency-light process shutdown and service-drain supervision.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// Startup configuration for the one-shot schema migration process.
pub mod migration_config;
/// Startup environment contract validation shared by process binaries.
pub mod startup_config;

/// The operating-system event that requested an orderly process shutdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownReason {
    /// The process received an interrupt request.
    Interrupt,
    /// The process received a termination request.
    Terminate,
}

/// A bounded failure to install or receive an operating-system shutdown signal.
#[derive(Debug, thiserror::Error)]
#[error("shutdown signal registration failed")]
pub struct ShutdownSignalError;

/// Result of supervising a service with a fallible shutdown signal.
pub struct SupervisedShutdown<T> {
    /// The service result after normal completion or an orderly drain.
    pub service: T,
    /// The signal result when signal completion initiated the drain.
    pub signal: Option<Result<ShutdownReason, ShutdownSignalError>>,
}

impl<T> SupervisedShutdown<T> {
    /// Whether shutdown was requested but the operating-system signal could
    /// not be installed or received.
    #[must_use]
    pub fn signal_failed(&self) -> bool {
        self.signal.as_ref().is_some_and(Result::is_err)
    }
}

/// Waits for an interrupt or termination request and logs its bounded kind.
///
/// # Errors
///
/// Returns [`ShutdownSignalError`] when a signal listener cannot be installed
/// or terminates without receiving a signal.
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

/// Polls a service and a fallible shutdown signal together.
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
mod tests {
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
