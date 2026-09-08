use std::process::ExitCode;

use control_api::authentication::Authenticator;
use control_api::invitation::InvitationVerifier;
use control_persistence::{Store, TenantStore};
use control_process_runtime::{shutdown_signal, supervise_shutdown};
use mb_control_plane::api::AppState;
use mb_control_plane::{Config, app};

fn startup_failure(error_class: &'static str) -> ExitCode {
    eprintln!(
        "{{\"level\":\"ERROR\",\"service\":\"mb-control-api\",\"error_class\":\"{error_class}\",\"message\":\"process startup failed\"}}"
    );
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    if mb_control_plane::startup_config::validate_process("api").is_err() {
        return startup_failure("startup_contract_invalid");
    }
    let bootstrap = match Config::from_env() {
        Ok(config) => config.into_api_bootstrap_parts(),
        Err(_) => return startup_failure("configuration_invalid"),
    };
    if control_privacy_crypto::validate_export_configuration().is_err() {
        return startup_failure("privacy_export_configuration_invalid");
    }
    let _telemetry = match mb_control_plane::telemetry::init("mb-control-api") {
        Ok(telemetry) => telemetry,
        Err(_) => return startup_failure("telemetry_initialization_failed"),
    };
    let database_url = bootstrap.database_url.expose_for_construction();
    let store = match Store::connect(&database_url).await {
        Ok(store) => store,
        Err(error) => {
            let error = anyhow::Error::new(error);
            let (error_classes, error_chain_truncated) =
                mb_control_plane::error_reporting::safe_anyhow_chain(&error);
            tracing::error!(
                ?error_classes,
                error_chain_truncated,
                "control API database connection failed"
            );
            return ExitCode::FAILURE;
        }
    };
    drop(database_url);
    let tenant_database_url = bootstrap.tenant_database_url.expose_for_construction();
    let tenant_store = match TenantStore::connect(&tenant_database_url).await {
        Ok(store) => store,
        Err(error) => {
            let error = anyhow::Error::new(error);
            let (error_classes, error_chain_truncated) =
                mb_control_plane::error_reporting::safe_anyhow_chain(&error);
            tracing::error!(
                ?error_classes,
                error_chain_truncated,
                database_scope = "workshop",
                "control API database connection failed"
            );
            return ExitCode::FAILURE;
        }
    };
    drop(tenant_database_url);
    let auth = match Authenticator::new(
        bootstrap.state.oidc_issuer.clone(),
        bootstrap.state.oidc_audience.clone(),
        bootstrap.state.oidc_discovery_url.clone(),
    ) {
        Ok(auth) => std::sync::Arc::new(auth),
        Err(_) => {
            tracing::error!(
                error_class = "oidc_client_invalid",
                "control API startup failed"
            );
            return ExitCode::FAILURE;
        }
    };
    if let Err(error) = auth.warm().await {
        let error = anyhow::Error::new(error);
        let (error_classes, error_chain_truncated) =
            mb_control_plane::error_reporting::safe_anyhow_chain(&error);
        tracing::error!(
            ?error_classes,
            error_chain_truncated,
            "OIDC discovery warmup failed"
        );
        return ExitCode::FAILURE;
    }
    let invitation_verifier = match InvitationVerifier::from_json_file(
        &bootstrap.state.invitation_verification_keys_file,
    ) {
        Ok(verifier) => std::sync::Arc::new(verifier),
        Err(_) => {
            tracing::error!(
                error_class = "invitation_verification_keys_invalid",
                "control API startup failed"
            );
            return ExitCode::FAILURE;
        }
    };
    let listener = match tokio::net::TcpListener::bind(bootstrap.listen).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(
                error_class = mb_control_plane::error_reporting::safe_error_class(&error),
                "control API listener bind failed"
            );
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(address = %bootstrap.listen, "control API listening");
    let state = match AppState::new(
        store,
        tenant_store,
        bootstrap.state,
        auth,
        invitation_verifier,
    ) {
        Ok(state) => state,
        Err(error) => {
            let (error_classes, error_chain_truncated) =
                mb_control_plane::error_reporting::safe_anyhow_chain(&error);
            tracing::error!(
                ?error_classes,
                error_chain_truncated,
                "control API state initialization failed"
            );
            return ExitCode::FAILURE;
        }
    };
    let (cancel, cancelled) = tokio::sync::oneshot::channel();
    let server = axum::serve(listener, app(state)).with_graceful_shutdown(async move {
        let _ = cancelled.await;
    });
    let outcome = supervise_shutdown(shutdown_signal(), async move { server.await }, move || {
        let _ = cancel.send(());
    })
    .await;
    if outcome.service.is_err() {
        tracing::error!(
            error_class = "server_failed",
            "control API stopped unexpectedly"
        );
        return ExitCode::FAILURE;
    }
    if outcome.signal_failed() {
        tracing::error!(
            error_class = "shutdown_signal_failed",
            "control API shutdown failed"
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
