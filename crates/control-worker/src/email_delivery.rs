//! Durable email-delivery application workflow.

use std::future::Future;
use std::time::Duration;

use control_domain::IntegrationError;
use control_persistence::email_delivery::{self, DeliveryCandidate};
use control_persistence::{LeasedOperation, PersistenceError, TenantStore, W3cTraceContext};
use futures_util::StreamExt as _;
use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;

use crate::config::EmailDeliveryInputs;
use crate::invitation_signing::{InvitationSigner, InvitationSigningError};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAXIMUM_RESPONSE: usize = 4096;

/// Privacy-safe failure while constructing the mail-delivery capability.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum EmailDeliveryConfigError {
    /// The bearer token cannot be represented safely as an HTTP header.
    #[error("mail delivery authorization is invalid")]
    Authorization,
    /// The private invitation key ring is malformed or incomplete.
    #[error("mail delivery invitation signing configuration is invalid")]
    Signing,
    /// The bounded HTTP transport could not be constructed.
    #[error("mail delivery transport is unavailable")]
    Transport,
}

/// Immutable mail gateway settings and process-scoped transport.
///
/// This type deliberately has no `Debug` implementation because it owns a
/// sensitive authorization header and a private signing-key location.
pub struct EmailDeliveryConfig {
    webhook_url: url::Url,
    authorization: reqwest::header::HeaderValue,
    client: reqwest::Client,
    invitation_accept_url: url::Url,
    invitation_signing_key_id: String,
    invitation_signing_keys_file: std::path::PathBuf,
}

impl EmailDeliveryConfig {
    /// Consumes validated startup inputs into the live mail capability.
    ///
    /// The key ring is read before the transport is returned so a worker
    /// cannot lease an operation with unusable signing configuration.
    ///
    /// # Errors
    ///
    /// Returns a closed [`EmailDeliveryConfigError`] identifying only the
    /// failed configuration class, never a token, path, or key value.
    pub fn from_inputs(inputs: EmailDeliveryInputs) -> Result<Self, EmailDeliveryConfigError> {
        let token = inputs.token.expose_for_construction();
        if token.trim().is_empty() {
            return Err(EmailDeliveryConfigError::Authorization);
        }
        let mut authorization = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| EmailDeliveryConfigError::Authorization)?;
        authorization.set_sensitive(true);
        drop(token);
        InvitationSigner::from_json_file(
            inputs.invitation_signing_key_id.clone(),
            &inputs.invitation_signing_keys_file,
        )
        .map_err(|_| EmailDeliveryConfigError::Signing)?;
        let client = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("mb-control-worker/email")
            .no_proxy()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| EmailDeliveryConfigError::Transport)?;
        Ok(Self {
            webhook_url: inputs.webhook_url,
            authorization,
            client,
            invitation_accept_url: inputs.invitation_accept_url,
            invitation_signing_key_id: inputs.invitation_signing_key_id,
            invitation_signing_keys_file: inputs.invitation_signing_keys_file,
        })
    }

    /// Reloads the key ring from its startup-validated absolute path.
    ///
    /// Reloading at delivery preserves atomic online key rotation and lets a
    /// queued invitation select its generation-pinned retained key.
    ///
    /// # Errors
    ///
    /// Returns a privacy-safe signing error if the ring changed to an invalid
    /// shape or no longer contains the configured current key.
    fn load_invitation_signer(&self) -> Result<InvitationSigner, InvitationSigningError> {
        InvitationSigner::from_json_file(
            self.invitation_signing_key_id.clone(),
            &self.invitation_signing_keys_file,
        )
    }
}

enum DeliverySubmission {
    /// The provider accepted the message and returned durable identifiers.
    Accepted {
        /// Provider message identifier.
        message_id: Uuid,
        /// Provider sender-domain identifier.
        domain_id: Uuid,
    },
    /// Connection failed before the provider could accept the request.
    ConnectFailed,
    /// Delivery may have occurred but no definitive response was observed.
    UnknownOutcome,
    /// The provider definitively rejected the request.
    Rejected(IntegrationError),
}

struct MailGateway<'a> {
    config: &'a EmailDeliveryConfig,
    trace: &'a W3cTraceContext,
}

impl MailGateway<'_> {
    fn prepare(
        &self,
        workshop_id: Uuid,
        candidate: DeliveryCandidate,
    ) -> Result<reqwest::RequestBuilder, IntegrationError> {
        let DeliveryCandidate {
            id,
            kind,
            recipient,
            template,
            mut payload,
            invitation_id,
            token_generation,
            capability_issued_at,
            capability_expires_at,
            signing_key_id,
            sender_email,
            sender_domain_id,
            invitation_role,
            invitation_locale,
        } = candidate;
        let (sender_name, reply_to, attachments) = if kind == "invitation" {
            payload = json!({
                "invitation_id": invitation_id.ok_or(IntegrationError::ContractDrift)?,
                "workshop_id": workshop_id,
                "role": invitation_role.ok_or(IntegrationError::ContractDrift)?,
                "locale": invitation_locale.ok_or(IntegrationError::ContractDrift)?,
            });
            let mut invitation_origin = self.config.invitation_accept_url.clone();
            let signer = self
                .config
                .load_invitation_signer()
                .map_err(|_| IntegrationError::ContractDrift)?;
            let token = signer
                .sign_with_key_id(
                    &signing_key_id.ok_or(IntegrationError::ContractDrift)?,
                    invitation_id.ok_or(IntegrationError::ContractDrift)?,
                    token_generation.ok_or(IntegrationError::ContractDrift)?,
                    capability_issued_at.ok_or(IntegrationError::ContractDrift)?,
                    capability_expires_at.ok_or(IntegrationError::ContractDrift)?,
                )
                .map_err(|_| IntegrationError::ContractDrift)?;
            invitation_origin.set_fragment(Some(&format!("token={token}")));
            payload
                .as_object_mut()
                .ok_or(IntegrationError::ContractDrift)?
                .insert(
                    "accept_url".into(),
                    Value::String(invitation_origin.to_string()),
                );
            (None, None, json!([]))
        } else if kind == "odoo_transactional" {
            let object = payload.as_object().ok_or(IntegrationError::ContractDrift)?;
            let content = object
                .get("content")
                .cloned()
                .ok_or(IntegrationError::ContractDrift)?;
            let sender_name = object
                .get("sender_name")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let reply_to = object
                .get("reply_to")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let attachments = object
                .get("attachments")
                .cloned()
                .ok_or(IntegrationError::ContractDrift)?;
            payload = content;
            (sender_name, reply_to, attachments)
        } else {
            return Err(IntegrationError::ContractDrift);
        };
        Ok(crate::outbound_http::inject_reported_trace_context(
            self.config
                .client
                .post(self.config.webhook_url.clone())
                .header(
                    reqwest::header::AUTHORIZATION,
                    self.config.authorization.clone(),
                )
                .json(&json!({
                    "delivery_id":id,"to":recipient,"template":template,"data":payload,
                    "sender_name":sender_name,"reply_to":reply_to,"attachments":attachments,
                    "sender_email":sender_email,"sender_domain_id":sender_domain_id
                })),
            self.trace,
        ))
    }

    async fn submit(&self, request: reqwest::RequestBuilder) -> DeliverySubmission {
        let response = match request.send().await {
            Ok(response) => response,
            Err(error) if error.is_connect() => return DeliverySubmission::ConnectFailed,
            Err(_) => return DeliverySubmission::UnknownOutcome,
        };
        let status = response.status();
        if status == reqwest::StatusCode::GATEWAY_TIMEOUT {
            return DeliverySubmission::UnknownOutcome;
        }
        if !status.is_success() {
            return DeliverySubmission::Rejected(classify_status(status));
        }
        let Ok(body) = bounded_body(response).await else {
            return DeliverySubmission::UnknownOutcome;
        };
        let Ok(response) = serde_json::from_slice::<Value>(&body) else {
            return DeliverySubmission::UnknownOutcome;
        };
        let Some(message_id) = response
            .get("provider_message_id")
            .and_then(Value::as_str)
            .and_then(|value| Uuid::parse_str(value).ok())
        else {
            return DeliverySubmission::UnknownOutcome;
        };
        let Some(domain_id) = response
            .get("provider_domain_id")
            .and_then(Value::as_str)
            .and_then(|value| Uuid::parse_str(value).ok())
        else {
            return DeliverySubmission::UnknownOutcome;
        };
        DeliverySubmission::Accepted {
            message_id,
            domain_id,
        }
    }
}

fn classify_status(status: reqwest::StatusCode) -> IntegrationError {
    match status.as_u16() {
        400 | 409 | 422 => IntegrationError::Rejected,
        401 | 403 => IntegrationError::Unauthorized,
        404 => IntegrationError::NotFound,
        413 => IntegrationError::TooLarge,
        429 => IntegrationError::RateLimited {
            retry_after_seconds: None,
        },
        500..=599 => IntegrationError::Unavailable,
        _ => IntegrationError::ContractDrift,
    }
}

async fn bounded_body(response: reqwest::Response) -> Result<Vec<u8>, IntegrationError> {
    let announced = response.content_length();
    if announced.is_some_and(|size| size > MAXIMUM_RESPONSE as u64) {
        return Err(IntegrationError::TooLarge);
    }
    let capacity = announced
        .and_then(|size| usize::try_from(size).ok())
        .unwrap_or(0)
        .min(MAXIMUM_RESPONSE);
    let mut body = Vec::with_capacity(capacity);
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| IntegrationError::Unavailable)?;
        let next = body
            .len()
            .checked_add(chunk.len())
            .ok_or(IntegrationError::TooLarge)?;
        if next > MAXIMUM_RESPONSE {
            return Err(IntegrationError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Delivers one tenant-owned outbox item through the live mail gateway.
pub async fn deliver_with_gateway(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    config: &EmailDeliveryConfig,
    trace: &W3cTraceContext,
) -> Result<(), IntegrationError> {
    deliver(
        tenant_store,
        workshop_id,
        operation,
        &MailGateway { config, trace },
    )
    .await
}

async fn deliver(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    port: &MailGateway<'_>,
) -> Result<(), IntegrationError> {
    let outbox_id = crate::payload_uuid(&operation.payload, "outbox_id")?;
    let owned = email_delivery::owned_outbox(tenant_store, workshop_id, outbox_id)
        .await
        .map_err(map_persistence_error)?
        .ok_or(IntegrationError::NotFound)?;
    if operation.reconciling {
        return if matches!(owned.state.as_str(), "sent" | "dead_letter") {
            Ok(())
        } else {
            Err(IntegrationError::UnknownOutcome)
        };
    }
    let Some(candidate) = email_delivery::load_candidate(tenant_store, workshop_id, outbox_id)
        .await
        .map_err(map_persistence_error)?
    else {
        email_delivery::dead_letter_invalid_invitation(tenant_store, workshop_id, outbox_id)
            .await
            .map_err(map_persistence_error)?;
        return Ok(());
    };
    let expected_domain_id = candidate.sender_domain_id;
    // All local rendering and key access completes before the durable claim.
    // A removed retained key therefore leaves the row selectable rather than
    // marooning it in `sending` without any possible provider effect.
    let request = port.prepare(workshop_id, candidate)?;
    if !email_delivery::claim(tenant_store, workshop_id, outbox_id)
        .await
        .map_err(map_persistence_error)?
    {
        return Ok(());
    }
    match port.submit(request).await {
        DeliverySubmission::Accepted {
            message_id,
            domain_id,
        } => {
            finalize_accepted_delivery(
                expected_domain_id,
                domain_id,
                email_delivery::record_sent(
                    tenant_store,
                    workshop_id,
                    outbox_id,
                    message_id,
                    domain_id,
                ),
            )
            .await
        }
        DeliverySubmission::ConnectFailed => {
            email_delivery::defer(tenant_store, workshop_id, outbox_id)
                .await
                .map_err(map_persistence_error)?;
            Err(IntegrationError::Unavailable)
        }
        DeliverySubmission::UnknownOutcome => Err(IntegrationError::UnknownOutcome),
        DeliverySubmission::Rejected(error) => {
            email_delivery::record_provider_failure(
                tenant_store,
                workshop_id,
                outbox_id,
                error.retryable(),
            )
            .await
            .map_err(map_persistence_error)?;
            Err(error)
        }
    }
}

async fn finalize_accepted_delivery(
    expected_domain_id: Option<Uuid>,
    observed_domain_id: Uuid,
    persistence: impl Future<Output = Result<bool, PersistenceError>>,
) -> Result<(), IntegrationError> {
    if expected_domain_id.is_some_and(|expected| expected != observed_domain_id) {
        return Err(IntegrationError::UnknownOutcome);
    }
    match persistence.await {
        Ok(true) => Ok(()),
        Ok(false) | Err(_) => Err(IntegrationError::UnknownOutcome),
    }
}

fn map_persistence_error(error: PersistenceError) -> IntegrationError {
    match error {
        PersistenceError::AmbiguousCommit => IntegrationError::UnknownOutcome,
        PersistenceError::Unavailable
        | PersistenceError::Constraint
        | PersistenceError::Authorization
        | PersistenceError::Serialization
        | PersistenceError::NotFound => IntegrationError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn gateway(server: &MockServer) -> EmailDeliveryConfig {
        gateway_for_url(url::Url::parse(&format!("{}/v1/mail", server.uri())).unwrap())
    }

    fn gateway_for_url(webhook_url: url::Url) -> EmailDeliveryConfig {
        let mut authorization = reqwest::header::HeaderValue::from_static("Bearer mail-secret");
        authorization.set_sensitive(true);
        EmailDeliveryConfig {
            webhook_url,
            authorization,
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            invitation_accept_url: url::Url::parse(
                "https://control.example.test/invitations/accept",
            )
            .unwrap(),
            invitation_signing_key_id: "test-1".into(),
            invitation_signing_keys_file: "/not-used-for-transactional-mail".into(),
        }
    }

    async fn submit_candidate(
        gateway: &MailGateway<'_>,
        workshop_id: Uuid,
        candidate: DeliveryCandidate,
    ) -> DeliverySubmission {
        let request = gateway.prepare(workshop_id, candidate).unwrap();
        gateway.submit(request).await
    }

    fn encoded_private_key() -> String {
        std::str::from_utf8(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-fixtures/invitation-private.pem"
        )))
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with("---"))
        .collect()
    }

    fn signing_key_file(keys: serde_json::Value) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "control-worker-email-signing-{}.json",
            Uuid::new_v4()
        ));
        std::fs::write(&path, json!({"keys": keys}).to_string()).unwrap();
        path
    }

    fn transactional_candidate(delivery_id: Uuid, domain_id: Uuid) -> DeliveryCandidate {
        DeliveryCandidate {
            id: delivery_id,
            kind: "odoo_transactional".into(),
            recipient: "customer@example.test".into(),
            template: "order-confirmed".into(),
            payload: json!({
                "content":{"order":"SO-42"},
                "sender_name":"Atelier Luna",
                "reply_to":"support@example.test",
                "attachments":[]
            }),
            invitation_id: None,
            token_generation: None,
            capability_issued_at: None,
            capability_expires_at: None,
            signing_key_id: None,
            sender_email: Some("shop@example.test".into()),
            sender_domain_id: Some(domain_id),
            invitation_role: None,
            invitation_locale: None,
        }
    }

    #[test]
    fn ambiguous_delivery_commit_requires_reconciliation() {
        assert_eq!(
            map_persistence_error(PersistenceError::AmbiguousCommit),
            IntegrationError::UnknownOutcome
        );
    }

    #[tokio::test]
    async fn accepted_domain_mismatch_requires_reconciliation_without_persistence() {
        let expected = Uuid::new_v4();
        let observed = Uuid::new_v4();
        assert_eq!(
            finalize_accepted_delivery(Some(expected), observed, async {
                panic!("domain mismatch must not attempt a terminal write")
            })
            .await,
            Err(IntegrationError::UnknownOutcome)
        );
    }

    #[tokio::test]
    async fn every_post_acceptance_persistence_failure_requires_reconciliation() {
        let domain = Uuid::new_v4();
        assert_eq!(
            finalize_accepted_delivery(Some(domain), domain, async { Ok(false) }).await,
            Err(IntegrationError::UnknownOutcome)
        );
        for error in [
            PersistenceError::AmbiguousCommit,
            PersistenceError::Unavailable,
            PersistenceError::Constraint,
            PersistenceError::Authorization,
            PersistenceError::Serialization,
            PersistenceError::NotFound,
        ] {
            assert_eq!(
                finalize_accepted_delivery(Some(domain), domain, async move { Err(error) }).await,
                Err(IntegrationError::UnknownOutcome)
            );
        }
        assert_eq!(
            finalize_accepted_delivery(Some(domain), domain, async { Ok(true) }).await,
            Ok(())
        );
    }

    #[tokio::test]
    async fn live_gateway_preserves_exact_idempotency_payload_auth_and_trace() {
        let server = MockServer::start().await;
        let delivery_id = Uuid::new_v4();
        let domain_id = Uuid::new_v4();
        let message_id = Uuid::new_v4();
        Mock::given(method("POST"))
            .and(path("/v1/mail"))
            .and(header("authorization", "Bearer mail-secret"))
            .and(header(
                "traceparent",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-03",
            ))
            .and(body_json(json!({
                "delivery_id":delivery_id,"to":"customer@example.test",
                "template":"order-confirmed","data":{"order":"SO-42"},
                "sender_name":"Atelier Luna","reply_to":"support@example.test",
                "attachments":[],"sender_email":"shop@example.test",
                "sender_domain_id":domain_id
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "provider_message_id":message_id,"provider_domain_id":domain_id
            })))
            .expect(1)
            .mount(&server)
            .await;
        let config = gateway(&server);
        let gateway = MailGateway {
            config: &config,
            trace: &W3cTraceContext {
                trace_parent: Some(
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-03".into(),
                ),
                trace_state: None,
            },
        };
        let submission = submit_candidate(
            &gateway,
            Uuid::new_v4(),
            transactional_candidate(delivery_id, domain_id),
        )
        .await;
        assert!(matches!(
            submission,
            DeliverySubmission::Accepted {
                message_id: observed_message,
                domain_id: observed_domain,
            } if observed_message == message_id && observed_domain == domain_id
        ));
    }

    #[tokio::test]
    async fn gateway_timeout_remains_an_unknown_delivery_outcome() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/mail"))
            .respond_with(ResponseTemplate::new(504))
            .expect(1)
            .mount(&server)
            .await;
        let config = gateway(&server);
        let gateway = MailGateway {
            config: &config,
            trace: &W3cTraceContext::default(),
        };
        let submission = submit_candidate(
            &gateway,
            Uuid::new_v4(),
            transactional_candidate(Uuid::new_v4(), Uuid::new_v4()),
        )
        .await;
        assert!(matches!(submission, DeliverySubmission::UnknownOutcome));
    }

    #[test]
    fn configuration_owns_exact_sensitive_transport_and_reloadable_key_ring() {
        let encoded = encoded_private_key();
        base64::engine::general_purpose::STANDARD
            .decode(&encoded)
            .expect("fixture is base64 DER");
        let path = signing_key_file(json!({"current-1": encoded}));
        let config = EmailDeliveryConfig::from_inputs(EmailDeliveryInputs {
            webhook_url: url::Url::parse("http://mail:8080/v1/mail").unwrap(),
            token: "private-token".into(),
            invitation_accept_url: url::Url::parse(
                "https://control.example.test/invitations/accept",
            )
            .unwrap(),
            invitation_signing_key_id: "current-1".into(),
            invitation_signing_keys_file: path.clone(),
        })
        .unwrap();
        assert_eq!(config.webhook_url.as_str(), "http://mail:8080/v1/mail");
        assert!(config.authorization.is_sensitive());
        assert_eq!(
            config.invitation_accept_url.as_str(),
            "https://control.example.test/invitations/accept"
        );
        let client = &config.client;
        assert!(std::ptr::eq(client, &config.client));

        let encoded = encoded_private_key();
        std::fs::write(
            &path,
            json!({"keys":{"retained-0":encoded,"current-1":encoded_private_key()}}).to_string(),
        )
        .unwrap();
        let issued = time::OffsetDateTime::now_utc();
        config
            .load_invitation_signer()
            .unwrap()
            .sign_with_key_id(
                "retained-0",
                Uuid::new_v4(),
                1,
                issued,
                issued + time::Duration::hours(1),
            )
            .unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn every_ambiguous_success_body_requires_reconciliation() {
        for body in [
            "not-json".to_owned(),
            json!({"provider_domain_id":Uuid::new_v4()}).to_string(),
            json!({"provider_message_id":Uuid::new_v4()}).to_string(),
            json!({"provider_message_id":"invalid","provider_domain_id":Uuid::new_v4()})
                .to_string(),
            json!({"provider_message_id":Uuid::new_v4(),"provider_domain_id":"invalid"})
                .to_string(),
            format!("{{\"padding\":\"{}\"}}", "x".repeat(MAXIMUM_RESPONSE)),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v1/mail"))
                .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
                .expect(1)
                .mount(&server)
                .await;
            let config = gateway(&server);
            let gateway = MailGateway {
                config: &config,
                trace: &W3cTraceContext::default(),
            };
            let submission = submit_candidate(
                &gateway,
                Uuid::new_v4(),
                transactional_candidate(Uuid::new_v4(), Uuid::new_v4()),
            )
            .await;
            assert!(matches!(submission, DeliverySubmission::UnknownOutcome));
        }
    }

    #[tokio::test]
    async fn truncated_success_body_requires_reconciliation() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let _ = socket.read(&mut request).await.unwrap();
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{",
                )
                .await
                .unwrap();
        });
        let config =
            gateway_for_url(url::Url::parse(&format!("http://{address}/v1/mail")).unwrap());
        let gateway = MailGateway {
            config: &config,
            trace: &W3cTraceContext::default(),
        };
        let submission = submit_candidate(
            &gateway,
            Uuid::new_v4(),
            transactional_candidate(Uuid::new_v4(), Uuid::new_v4()),
        )
        .await;
        assert!(matches!(submission, DeliverySubmission::UnknownOutcome));
    }

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn removed_retained_key_fails_before_claim_and_leaves_delivery_selectable() {
        let database_url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for disposable PostgreSQL");
        let store = control_persistence::Store::connect(&database_url)
            .await
            .unwrap();
        let mut migrator = sqlx::migrate!("../../migrations");
        migrator.dangerous_set_table_name("public._sqlx_migrations");
        migrator.run(store.pool()).await.unwrap();

        let encoded = encoded_private_key();
        let key_file = signing_key_file(json!({
            "current-1": encoded,
            "retained-0": encoded_private_key(),
        }));
        let config = EmailDeliveryConfig::from_inputs(EmailDeliveryInputs {
            webhook_url: url::Url::parse("http://127.0.0.1:9/v1/mail").unwrap(),
            token: "private-token".into(),
            invitation_accept_url: url::Url::parse(
                "https://control.example.test/invitations/accept",
            )
            .unwrap(),
            invitation_signing_key_id: "current-1".into(),
            invitation_signing_keys_file: key_file.clone(),
        })
        .unwrap();
        std::fs::write(
            &key_file,
            json!({"keys":{"current-1":encoded_private_key()}}).to_string(),
        )
        .unwrap();

        let user = Uuid::new_v4();
        let workshop = Uuid::new_v4();
        let invitation = Uuid::new_v4();
        let outbox = Uuid::new_v4();
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(user)
            .bind(format!("{user}@example.test"))
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Removed retained key fixture','Europe/Paris')")
            .bind(workshop)
            .bind(format!("removed-key-{}", workshop.simple()))
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("insert into control.invitations(id,workshop_id,email,role,locale,invited_by,idempotency_key,expires_at) values($1,$2,'invitee@example.test','artisan','en',$3,$4,now()+interval '1 day')")
            .bind(invitation)
            .bind(workshop)
            .bind(user)
            .bind(format!("removed-key:{invitation}"))
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("insert into control.outbox(id,kind,recipient,template,payload,invitation_id,token_generation,capability_issued_at,capability_expires_at,signing_key_id,workshop_id) values($1,'invitation','invitee@example.test','workshop-invitation',$2,$3,1,now(),now()+interval '1 day','retained-0',$4)")
            .bind(outbox)
            .bind(json!({"invitation_id":invitation,"locale":"en"}))
            .bind(invitation)
            .bind(workshop)
            .execute(store.pool())
            .await
            .unwrap();
        let operation = LeasedOperation {
            id: Uuid::new_v4(),
            kind: "email-delivery".into(),
            workshop_id: Some(workshop),
            target_user_id: None,
            desired_epoch: None,
            payload: json!({"outbox_id":outbox}),
            attempt: 1,
            max_attempts: 5,
            leased_by: "email-test".into(),
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        };
        assert_eq!(
            deliver_with_gateway(
                &store.worker_tenant_scope(),
                workshop,
                &operation,
                &config,
                &W3cTraceContext::default(),
            )
            .await,
            Err(IntegrationError::ContractDrift)
        );
        let state = sqlx::query_as::<_, (String, i32)>(
            "select state,attempts from control.outbox where id=$1",
        )
        .bind(outbox)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(state, ("queued".into(), 0));
        std::fs::remove_file(key_file).unwrap();
    }
}
