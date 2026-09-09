//! Compatibility adapter for package-owned SMTP application workflows.

use std::time::Duration;

use super::*;
use crate::api::routes::WorkshopScope;
use axum::extract::Extension;
use control_api::smtp::{
    ConfigurePreparation, ConfigureSmtpCommand, ResetPreparation, ResetSmtpCommand, SmtpError,
    SmtpReply, SmtpScope, SmtpState,
};
use control_persistence::api_smtp::PreparedSmtpCommand;
use control_persistence::service_instances::ServiceEndpoint;

pub(crate) use control_api::smtp::{WebshopSmtpBody, WebshopSmtpResponse};

fn application_scope(scope: &WorkshopScope) -> SmtpScope {
    SmtpScope {
        workshop_id: scope.workshop_id,
        principal_id: scope.principal_id,
        role: scope.role,
        authority_epoch: scope.authority_epoch,
        permission: scope.permission,
    }
}

fn application_error(error: SmtpError) -> ApiError {
    match error {
        SmtpError::Forbidden | SmtpError::StaleAuthority => ApiError::Forbidden,
        SmtpError::NotFound => ApiError::NotFound,
        SmtpError::WebshopDisabled => ApiError::Conflict("The webshop module is not enabled"),
        SmtpError::ServiceUnavailable => {
            ApiError::Conflict("Odoo SMTP configuration is unavailable")
        }
        SmtpError::Validation(message) => ApiError::Validation(message),
        SmtpError::Command(error) => command_error(error),
        SmtpError::Persistence(error) => error.into(),
        SmtpError::Prepared(error) => ApiError::Internal(error.into()),
        error @ (SmtpError::Serialization(_)
        | SmtpError::ContractDrift
        | SmtpError::UnknownOutcome) => ApiError::Internal(error.into()),
    }
}

fn provider_error(error: control_domain::IntegrationError, message: &'static str) -> ApiError {
    if error == control_domain::IntegrationError::UnknownOutcome {
        application_error(SmtpError::UnknownOutcome)
    } else {
        ApiError::Conflict(message)
    }
}

fn odoo(
    endpoint: ServiceEndpoint,
    timeout: Duration,
) -> ApiResult<control_odoo_client::OdooClient> {
    let token = control_runtime_secrets::SecretReferenceResolver
        .resolve(&endpoint.secret_reference)
        .map_err(|_| ApiError::Conflict("Odoo SMTP configuration is unavailable"))?;
    control_odoo_client::OdooClient::new(
        &endpoint.base_url,
        &token,
        endpoint.database_reference.as_deref(),
        timeout,
    )
    .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))
}

fn response(status: control_odoo_client::WebshopSmtpStatus) -> WebshopSmtpResponse {
    WebshopSmtpResponse {
        transport: status.transport,
        configured: status.configured,
        host: status.host,
        port: status.port,
        encryption: status.encryption,
        username: status.username,
        from_email: status.from_email,
        password_configured: status.password_configured,
    }
}

#[async_trait::async_trait]
trait SmtpProvider: Sync {
    async fn configure(
        &self,
        endpoint: ServiceEndpoint,
        command: ConfigureSmtpCommand,
    ) -> ApiResult<WebshopSmtpResponse>;

    async fn reset(
        &self,
        endpoint: ServiceEndpoint,
        command: ResetSmtpCommand,
    ) -> ApiResult<WebshopSmtpResponse>;
}

struct OdooSmtpProvider(Duration);

#[async_trait::async_trait]
impl SmtpProvider for OdooSmtpProvider {
    async fn configure(
        &self,
        endpoint: ServiceEndpoint,
        command: ConfigureSmtpCommand,
    ) -> ApiResult<WebshopSmtpResponse> {
        odoo(endpoint, self.0)?
            .configure_webshop_smtp(&control_odoo_client::WebshopSmtpConfigureCommand {
                operation_key: command.operation_key,
                workshop_id: command.workshop_id,
                host: command.host,
                port: command.port,
                encryption: command.encryption,
                username: command.username,
                password: command.password,
                from_email: command.from_email,
            })
            .await
            .map(response)
            .map_err(|error| provider_error(error, "The SMTP connection test failed"))
    }

    async fn reset(
        &self,
        endpoint: ServiceEndpoint,
        command: ResetSmtpCommand,
    ) -> ApiResult<WebshopSmtpResponse> {
        odoo(endpoint, self.0)?
            .reset_webshop_smtp(&control_odoo_client::WebshopSmtpResetCommand {
                operation_key: command.operation_key,
                workshop_id: command.workshop_id,
            })
            .await
            .map(response)
            .map_err(|error| provider_error(error, "Odoo SMTP configuration is unavailable"))
    }
}

enum AdapterPreparation<P, C> {
    Replay(SmtpReply),
    New(P, ServiceEndpoint, C),
    Reconcile(P, ServiceEndpoint, C),
}

impl From<ConfigurePreparation> for AdapterPreparation<PreparedSmtpCommand, ConfigureSmtpCommand> {
    fn from(value: ConfigurePreparation) -> Self {
        match value {
            ConfigurePreparation::Replay(reply) => Self::Replay(reply),
            ConfigurePreparation::New {
                prepared,
                endpoint,
                command,
            } => Self::New(prepared, endpoint, command),
            ConfigurePreparation::Reconcile {
                prepared,
                endpoint,
                command,
            } => Self::Reconcile(prepared, endpoint, command),
        }
    }
}

impl From<ResetPreparation> for AdapterPreparation<PreparedSmtpCommand, ResetSmtpCommand> {
    fn from(value: ResetPreparation) -> Self {
        match value {
            ResetPreparation::Replay(reply) => Self::Replay(reply),
            ResetPreparation::New {
                prepared,
                endpoint,
                command,
            } => Self::New(prepared, endpoint, command),
            ResetPreparation::Reconcile {
                prepared,
                endpoint,
                command,
            } => Self::Reconcile(prepared, endpoint, command),
        }
    }
}

#[async_trait::async_trait]
trait SmtpCompletion<P>: Sync {
    async fn complete(
        &self,
        prepared: P,
        body: WebshopSmtpResponse,
    ) -> Result<SmtpReply, SmtpError>;
}

struct ApplicationCompletion<'a> {
    state: &'a SmtpState,
    scope: SmtpScope,
}

#[async_trait::async_trait]
impl SmtpCompletion<PreparedSmtpCommand> for ApplicationCompletion<'_> {
    async fn complete(
        &self,
        prepared: PreparedSmtpCommand,
        body: WebshopSmtpResponse,
    ) -> Result<SmtpReply, SmtpError> {
        control_api::smtp::complete_mutation(self.state, self.scope, prepared, body).await
    }
}

async fn execute_configure<P: Send>(
    preparation: AdapterPreparation<P, ConfigureSmtpCommand>,
    provider: &impl SmtpProvider,
    completion: &impl SmtpCompletion<P>,
) -> ApiResult<(StatusCode, HeaderMap, Json<WebshopSmtpResponse>)> {
    let (prepared, endpoint, command) = match preparation {
        AdapterPreparation::Replay(reply) => return Ok(no_store(reply)),
        AdapterPreparation::New(prepared, endpoint, command)
        | AdapterPreparation::Reconcile(prepared, endpoint, command) => {
            (prepared, endpoint, command)
        }
    };
    let body = provider.configure(endpoint, command).await?;
    completion
        .complete(prepared, body)
        .await
        .map(no_store)
        .map_err(application_error)
}

async fn execute_reset<P: Send>(
    preparation: AdapterPreparation<P, ResetSmtpCommand>,
    provider: &impl SmtpProvider,
    completion: &impl SmtpCompletion<P>,
) -> ApiResult<(StatusCode, HeaderMap, Json<WebshopSmtpResponse>)> {
    let (prepared, endpoint, command) = match preparation {
        AdapterPreparation::Replay(reply) => return Ok(no_store(reply)),
        AdapterPreparation::New(prepared, endpoint, command)
        | AdapterPreparation::Reconcile(prepared, endpoint, command) => {
            (prepared, endpoint, command)
        }
    };
    let body = provider.reset(endpoint, command).await?;
    completion
        .complete(prepared, body)
        .await
        .map(no_store)
        .map_err(application_error)
}

fn no_store(reply: SmtpReply) -> (StatusCode, HeaderMap, Json<WebshopSmtpResponse>) {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (reply.status, headers, Json(reply.body))
}

pub(super) async fn get(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
) -> ApiResult<(HeaderMap, Json<WebshopSmtpResponse>)> {
    let application = SmtpState::new(state.tenant_store.clone());
    let endpoint = control_api::smtp::prepare_status(&application, application_scope(&scope))
        .await
        .map_err(application_error)?;
    let status = odoo(endpoint, state.request_timeout)?
        .webshop_smtp_status(&control_odoo_client::WebshopSmtpStatusCommand {
            workshop_id: scope.workshop_id,
        })
        .await
        .map(response)
        .map_err(|_| ApiError::Conflict("Odoo SMTP configuration is unavailable"))?;
    let (_, headers, body) = no_store(SmtpReply {
        status: StatusCode::OK,
        body: status,
    });
    Ok((headers, body))
}

pub(super) async fn configure(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Json(body): Json<WebshopSmtpBody>,
) -> ApiResult<(StatusCode, HeaderMap, Json<WebshopSmtpResponse>)> {
    let key = control_api::command::validate_idempotency_key(&headers)?;
    let application = SmtpState::new(state.tenant_store.clone());
    let preparation =
        control_api::smtp::prepare_configure(&application, application_scope(&scope), key, body)
            .await
            .map_err(application_error)?;
    execute_configure(
        preparation.into(),
        &OdooSmtpProvider(state.request_timeout),
        &ApplicationCompletion {
            state: &application,
            scope: application_scope(&scope),
        },
    )
    .await
}

pub(super) async fn reset(
    State(state): State<Arc<AppState>>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
) -> ApiResult<(StatusCode, HeaderMap, Json<WebshopSmtpResponse>)> {
    let key = control_api::command::validate_idempotency_key(&headers)?;
    let application = SmtpState::new(state.tenant_store.clone());
    let preparation =
        control_api::smtp::prepare_reset(&application, application_scope(&scope), key)
            .await
            .map_err(application_error)?;
    execute_reset(
        preparation.into(),
        &OdooSmtpProvider(state.request_timeout),
        &ApplicationCompletion {
            state: &application,
            scope: application_scope(&scope),
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::body::to_bytes;

    use super::*;

    struct MockProvider {
        configure_calls: AtomicUsize,
        reset_calls: AtomicUsize,
        unknown: bool,
    }

    #[async_trait::async_trait]
    impl SmtpProvider for MockProvider {
        async fn configure(
            &self,
            _: ServiceEndpoint,
            _: ConfigureSmtpCommand,
        ) -> ApiResult<WebshopSmtpResponse> {
            self.configure_calls.fetch_add(1, Ordering::SeqCst);
            self.result("The SMTP connection test failed")
        }

        async fn reset(
            &self,
            _: ServiceEndpoint,
            _: ResetSmtpCommand,
        ) -> ApiResult<WebshopSmtpResponse> {
            self.reset_calls.fetch_add(1, Ordering::SeqCst);
            self.result("Odoo SMTP configuration is unavailable")
        }
    }

    impl MockProvider {
        fn result(&self, message: &'static str) -> ApiResult<WebshopSmtpResponse> {
            if self.unknown {
                Err(provider_error(
                    control_domain::IntegrationError::UnknownOutcome,
                    message,
                ))
            } else {
                Ok(reply().body)
            }
        }
    }

    struct MockCompletion {
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl SmtpCompletion<()> for MockCompletion {
        async fn complete(&self, _: (), body: WebshopSmtpResponse) -> Result<SmtpReply, SmtpError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(SmtpReply {
                status: StatusCode::CREATED,
                body,
            })
        }
    }

    fn reply() -> SmtpReply {
        SmtpReply {
            status: StatusCode::OK,
            body: WebshopSmtpResponse {
                transport: "smtp".into(),
                configured: true,
                host: Some("smtp.example.fr".into()),
                port: Some(587),
                encryption: Some("starttls".into()),
                username: Some("orders@example.fr".into()),
                from_email: Some("orders@example.fr".into()),
                password_configured: true,
            },
        }
    }

    fn endpoint() -> ServiceEndpoint {
        ServiceEndpoint {
            base_url: "https://odoo.example.test".into(),
            secret_reference: "fixture/odoo".into(),
            database_reference: None,
        }
    }

    fn configure_command() -> ConfigureSmtpCommand {
        ConfigureSmtpCommand {
            operation_key: "webshop-smtp:key".into(),
            workshop_id: Uuid::new_v4(),
            host: "smtp.example.fr".into(),
            port: 587,
            encryption: "starttls".into(),
            username: "orders@example.fr".into(),
            password: "secret".into(),
            from_email: "orders@example.fr".into(),
        }
    }

    fn reset_command() -> ResetSmtpCommand {
        ResetSmtpCommand {
            operation_key: "webshop-smtp-reset:key".into(),
            workshop_id: Uuid::new_v4(),
        }
    }

    #[tokio::test]
    async fn execution_helpers_enforce_replay_and_new_reconcile_effect_counts() {
        let provider = MockProvider {
            configure_calls: AtomicUsize::new(0),
            reset_calls: AtomicUsize::new(0),
            unknown: false,
        };
        let completion = MockCompletion {
            calls: AtomicUsize::new(0),
        };
        let (configure_status, _, _) =
            execute_configure(AdapterPreparation::Replay(reply()), &provider, &completion)
                .await
                .unwrap();
        let (reset_status, _, _) =
            execute_reset(AdapterPreparation::Replay(reply()), &provider, &completion)
                .await
                .unwrap();
        assert_eq!(provider.configure_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.reset_calls.load(Ordering::SeqCst), 0);
        assert_eq!(completion.calls.load(Ordering::SeqCst), 0);
        assert_eq!(configure_status, StatusCode::OK);
        assert_eq!(reset_status, StatusCode::OK);

        for preparation in [
            AdapterPreparation::New((), endpoint(), configure_command()),
            AdapterPreparation::Reconcile((), endpoint(), configure_command()),
        ] {
            let (status, headers, Json(body)) =
                execute_configure(preparation, &provider, &completion)
                    .await
                    .unwrap();
            assert_eq!(status, StatusCode::CREATED);
            assert_eq!(
                serde_json::to_value(body).unwrap(),
                serde_json::to_value(&reply().body).unwrap()
            );
            assert_eq!(
                headers.get(header::CACHE_CONTROL),
                Some(&HeaderValue::from_static("no-store"))
            );
        }
        for preparation in [
            AdapterPreparation::New((), endpoint(), reset_command()),
            AdapterPreparation::Reconcile((), endpoint(), reset_command()),
        ] {
            let (status, headers, Json(body)) = execute_reset(preparation, &provider, &completion)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::CREATED);
            assert_eq!(
                serde_json::to_value(body).unwrap(),
                serde_json::to_value(&reply().body).unwrap()
            );
            assert_eq!(
                headers.get(header::CACHE_CONTROL),
                Some(&HeaderValue::from_static("no-store"))
            );
        }
        assert_eq!(provider.configure_calls.load(Ordering::SeqCst), 2);
        assert_eq!(provider.reset_calls.load(Ordering::SeqCst), 2);
        assert_eq!(completion.calls.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn execution_helpers_preserve_unknown_outcome_as_internal_no_store() {
        let provider = MockProvider {
            configure_calls: AtomicUsize::new(0),
            reset_calls: AtomicUsize::new(0),
            unknown: true,
        };
        let completion = MockCompletion {
            calls: AtomicUsize::new(0),
        };
        let errors = [
            execute_configure(
                AdapterPreparation::New((), endpoint(), configure_command()),
                &provider,
                &completion,
            )
            .await
            .unwrap_err(),
            execute_reset(
                AdapterPreparation::Reconcile((), endpoint(), reset_command()),
                &provider,
                &completion,
            )
            .await
            .unwrap_err(),
        ];
        for error in errors {
            let response = error.into_response();
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(
                response.headers().get(header::CACHE_CONTROL),
                Some(&HeaderValue::from_static("no-store"))
            );
            let body = to_bytes(response.into_body(), 1024).await.unwrap();
            assert_eq!(body.as_ref(), br#"{"error":"internal"}"#);
        }
        assert_eq!(completion.calls.load(Ordering::SeqCst), 0);
    }
}
