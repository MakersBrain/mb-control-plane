use std::process::ExitCode;

use control_api::authentication::Authenticator;
use control_api::config::ApiProcessConfig;
use control_api::invitation::InvitationVerifier;
use control_persistence::{Store, TenantStore};
use mb_control_plane::api::AppState;

fn startup_failure(error_class: &'static str) -> ExitCode {
    eprintln!(
        "{{\"level\":\"ERROR\",\"service\":\"mb-control-api\",\"error_class\":\"{error_class}\",\"message\":\"process startup failed\"}}"
    );
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    if control_domain::process_runtime::startup_config::validate_process("api").is_err() {
        return startup_failure("startup_contract_invalid");
    }
    let bootstrap = match ApiProcessConfig::from_environment() {
        Ok(bootstrap) => bootstrap,
        Err(_) => return startup_failure("configuration_invalid"),
    };
    if control_persistence::privacy_crypto::validate_export_configuration().is_err() {
        return startup_failure("privacy_export_configuration_invalid");
    }
    // The transactional mail gateway runs in this process when configured.
    let mail_gateway = match control_domain::runtime_secrets::configuration("MAIL_GATEWAY_LISTEN") {
        Ok(Some(listen)) if !listen.trim().is_empty() => {
            if control_domain::process_runtime::startup_config::validate_process("mail_gateway")
                .is_err()
            {
                return startup_failure("mail_gateway_startup_contract_invalid");
            }
            match control_api::mail_gateway::MailGatewayState::from_env() {
                Ok(state) => Some(state),
                Err(_) => return startup_failure("mail_gateway_configuration_invalid"),
            }
        }
        Ok(_) => None,
        Err(_) => return startup_failure("configuration_invalid"),
    };
    let _telemetry = match mb_control_plane::telemetry::init("mb-control-api") {
        Ok(telemetry) => telemetry,
        Err(_) => return startup_failure("telemetry_initialization_failed"),
    };
    let database_url = bootstrap.database_url.into_string();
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
    let tenant_database_url = bootstrap.tenant_database_url.into_string();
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
        Ok(auth) => std::sync::Arc::new(auth.require_mfa(bootstrap.state.require_mfa)),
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
    let mut servers = vec![(listener, mb_control_plane::api::app(state))];
    if let Some(mail_gateway) = mail_gateway {
        let listen = mail_gateway.listen;
        match tokio::net::TcpListener::bind(listen).await {
            Ok(listener) => {
                tracing::info!(address = %listen, "mail gateway listening");
                servers.push((listener, control_api::mail_gateway::app(mail_gateway)));
            }
            Err(error) => {
                tracing::error!(
                    error_class = mb_control_plane::error_reporting::safe_error_class(&error),
                    "mail gateway listener bind failed"
                );
                return ExitCode::FAILURE;
            }
        }
    }
    match control_api::server::serve_all(servers).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(control_api::server::ServerError::Http(_)) => {
            tracing::error!(
                error_class = "server_failed",
                "control API stopped unexpectedly"
            );
            ExitCode::FAILURE
        }
        Err(control_api::server::ServerError::Shutdown) => {
            tracing::error!(
                error_class = "shutdown_signal_failed",
                "control API shutdown failed"
            );
            ExitCode::FAILURE
        }
    }
}
