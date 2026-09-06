use control_persistence::email_delivery::DeliveryCandidate;
use control_worker::email_delivery::{DeliverySubmission, EmailDeliveryPort};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::outbound_http::TraceRequestBuilderExt as _;
use crate::worker_config::EmailDeliveryConfig;
use control_domain::IntegrationError;
use control_persistence::{LeasedOperation, TenantStore};

struct MailGateway<'a>(&'a EmailDeliveryConfig);

impl EmailDeliveryPort for MailGateway<'_> {
    async fn submit(
        &self,
        workshop_id: Uuid,
        candidate: DeliveryCandidate,
    ) -> Result<DeliverySubmission, IntegrationError> {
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
            let mut invitation_origin = self.0.invitation_accept_url().clone();
            let signer = self
                .0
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
        let response = match self
            .0
            .client()
            .post(self.0.webhook_url().clone())
            .header(
                reqwest::header::AUTHORIZATION,
                self.0.authorization().clone(),
            )
            .json(&json!({
                "delivery_id":id,"to":recipient,"template":template,"data":payload,
                "sender_name":sender_name,"reply_to":reply_to,"attachments":attachments,
                "sender_email":sender_email,"sender_domain_id":sender_domain_id
            }))
            .with_current_trace_context()
            .send()
            .await
        {
            Ok(response) => response,
            Err(error) if error.is_connect() => return Ok(DeliverySubmission::ConnectFailed),
            Err(_) => return Ok(DeliverySubmission::UnknownOutcome),
        };
        let status = response.status();
        if status == reqwest::StatusCode::GATEWAY_TIMEOUT {
            return Ok(DeliverySubmission::UnknownOutcome);
        }
        if !status.is_success() {
            return Ok(DeliverySubmission::Rejected(
                crate::integrations::classify_status(status),
            ));
        }
        let body = crate::integrations::bounded_body(response, 4096).await?;
        let response: Value =
            serde_json::from_slice(&body).map_err(|_| IntegrationError::ContractDrift)?;
        let message_id = response
            .get("provider_message_id")
            .and_then(Value::as_str)
            .and_then(|value| Uuid::parse_str(value).ok())
            .ok_or(IntegrationError::ContractDrift)?;
        let domain_id = response
            .get("provider_domain_id")
            .and_then(Value::as_str)
            .and_then(|value| Uuid::parse_str(value).ok())
            .ok_or(IntegrationError::ContractDrift)?;
        Ok(DeliverySubmission::Accepted {
            message_id,
            domain_id,
        })
    }
}

pub(crate) async fn deliver(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    config: &EmailDeliveryConfig,
) -> Result<(), IntegrationError> {
    control_worker::email_delivery::deliver(
        tenant_store,
        workshop_id,
        operation,
        &MailGateway(config),
    )
    .await
}
