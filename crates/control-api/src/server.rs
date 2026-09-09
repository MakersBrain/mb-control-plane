//! HTTP server lifecycle for the control API application.

use axum::Router;
use thiserror::Error;
use tokio::net::TcpListener;

/// Failure while serving the control API or supervising its shutdown.
#[derive(Debug, Error)]
pub enum ServerError {
    /// The HTTP server terminated with an I/O error.
    #[error("HTTP server failed")]
    Http(#[source] std::io::Error),
    /// The operating-system shutdown signal could not be received.
    #[error("shutdown signal failed")]
    Shutdown,
}

/// Runs an API router until it terminates or receives an OS shutdown signal.
///
/// The listener and router are supplied by process composition; this function
/// owns only the API server lifecycle and graceful-drain policy. A normal
/// server completion returns `Ok(())`; service or shutdown failures are
/// returned as bounded, typed errors.
pub async fn serve(listener: TcpListener, router: Router) -> Result<(), ServerError> {
    let (cancel, cancelled) = tokio::sync::oneshot::channel();
    let server = axum::serve(listener, router).with_graceful_shutdown(async move {
        let _ = cancelled.await;
    });
    let outcome = control_process_runtime::supervise_shutdown(
        control_process_runtime::shutdown_signal(),
        async move { server.await },
        move || {
            let _ = cancel.send(());
        },
    )
    .await;
    if let Err(error) = outcome.service {
        return Err(ServerError::Http(error));
    }
    if outcome.signal_failed() {
        return Err(ServerError::Shutdown);
    }
    Ok(())
}
