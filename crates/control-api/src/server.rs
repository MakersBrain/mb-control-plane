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

/// Runs one API router until it terminates or receives an OS shutdown signal.
///
/// A normal server completion returns `Ok(())`; service or shutdown failures
/// are returned as bounded, typed errors.
pub async fn serve(listener: TcpListener, router: Router) -> Result<(), ServerError> {
    serve_all(vec![(listener, router)]).await
}

/// Runs several routers, each on its own listener, until one terminates or
/// the process receives a shutdown signal; then every server drains.
///
/// The control API uses this to serve the mail gateway, when configured, on
/// its own port in the same process.
pub async fn serve_all(servers: Vec<(TcpListener, Router)>) -> Result<(), ServerError> {
    use std::future::IntoFuture as _;
    let (cancel, cancelled) = tokio::sync::watch::channel(false);
    let servers =
        futures_util::future::try_join_all(servers.into_iter().map(|(listener, router)| {
            let mut cancelled = cancelled.clone();
            axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = cancelled.wait_for(|cancel| *cancel).await;
                })
                .into_future()
        }));
    let outcome = control_domain::process_runtime::supervise_shutdown(
        control_domain::process_runtime::shutdown_signal(),
        servers,
        move || {
            let _ = cancel.send(true);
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
