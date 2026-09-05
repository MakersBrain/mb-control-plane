//! Webshop email-domain reconciliation application workflow.

use std::future::Future;

use control_domain::IntegrationError;
use control_persistence::email_domains::{self, EmailDomainObservationUpdate};
use control_persistence::{LeasedOperation, PersistenceError, Store, TenantStore, W3cTraceContext};
use serde_json::Value;
use uuid::Uuid;

/// Provider-neutral email-domain observation.
pub struct EmailDomainObservation {
    /// Provider domain identifier.
    pub id: Uuid,
    /// Observed domain name.
    pub name: String,
    /// Provider state.
    pub status: String,
    /// Required DNS records.
    pub records: Value,
    /// DNS verification results.
    pub verification: Value,
}

/// Narrow outbound provider capability for email-domain lifecycle operations.
pub trait EmailDomainProvider: Sync {
    /// Creates a provider domain.
    fn create(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<EmailDomainObservation, IntegrationError>> + Send;
    /// Requests a fresh provider verification.
    fn check(&self, id: Uuid) -> impl Future<Output = Result<(), IntegrationError>> + Send;
    /// Loads the latest provider observation.
    fn observe(
        &self,
        id: Uuid,
    ) -> impl Future<Output = Result<EmailDomainObservation, IntegrationError>> + Send;
    /// Revokes a provider domain.
    fn revoke(&self, id: Uuid) -> impl Future<Output = Result<(), IntegrationError>> + Send;
    /// Deletes an existing provider webhook.
    fn delete_webhook(&self, id: Uuid)
    -> impl Future<Output = Result<(), IntegrationError>> + Send;
    /// Ensures the provider event webhook exists.
    fn ensure_webhook(
        &self,
        domain: Uuid,
        name: &str,
    ) -> impl Future<Output = Result<Uuid, IntegrationError>> + Send;
}

fn record_status<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_object)
        .and_then(|value| value.get("status"))
        .and_then(Value::as_str)
}

fn dns_ready(observation: &EmailDomainObservation) -> bool {
    ["spf_record", "dkim_record", "dmarc_record"]
        .iter()
        .all(|key| record_status(&observation.verification, key) == Some("valid"))
}

/// Reconciles one operation-owned email domain.
pub async fn run(
    store: &Store,
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
    provider: &impl EmailDomainProvider,
    trace: W3cTraceContext,
) -> Result<(), IntegrationError> {
    let workshop_id = operation
        .workshop_id
        .ok_or(IntegrationError::ContractDrift)?;
    let domain_id = crate::payload_uuid(&operation.payload, "email_domain_id")?;
    let work = email_domains::load(tenant_store, workshop_id, domain_id, operation.id)
        .await
        .map_err(map_persistence_error)?
        .ok_or(IntegrationError::NotFound)?;
    if work.desired_state == "disconnected" {
        if let Some(webhook) = work.webhook_ref {
            provider.delete_webhook(webhook).await?;
        }
        if let Some(reference) = work.provider_ref {
            provider.revoke(reference).await?;
        }
        email_domains::record_disconnected(tenant_store, workshop_id, domain_id, operation.id)
            .await
            .map_err(map_persistence_error)?;
        return Ok(());
    }
    let observation = match work.provider_ref {
        Some(reference) => {
            provider.check(reference).await?;
            provider.observe(reference).await?
        }
        None => provider.create(&work.domain_name).await?,
    };
    if observation.name != work.domain_name {
        return Err(IntegrationError::ContractDrift);
    }
    let ready = observation.status == "checked" && dns_ready(&observation);
    let next = if ready {
        "testing"
    } else if matches!(
        observation.status.as_str(),
        "invalid" | "locked" | "revoked"
    ) {
        "action_required"
    } else {
        "dns_pending"
    };
    email_domains::record_observation(
        tenant_store,
        workshop_id,
        EmailDomainObservationUpdate {
            domain_id,
            operation_id: operation.id,
            provider_ref: observation.id,
            provider_status: &observation.status,
            dns_records: &observation.records,
            verification: &observation.verification,
            next_state: next,
        },
    )
    .await
    .map_err(map_persistence_error)?;
    if !ready {
        return Ok(());
    }
    let webhook = provider
        .ensure_webhook(observation.id, &format!("mb-{domain_id}"))
        .await?;
    email_domains::record_webhook(tenant_store, workshop_id, domain_id, operation.id, webhook)
        .await
        .map_err(map_persistence_error)?;
    if work.test_delivered_at.is_some() {
        email_domains::activate_if_test_delivered(
            tenant_store,
            workshop_id,
            domain_id,
            operation.id,
        )
        .await
        .map_err(map_persistence_error)?;
    } else if work.test_outbox_id.is_none() {
        email_domains::create_test_delivery(
            store,
            tenant_store,
            workshop_id,
            domain_id,
            operation.id,
            work.created_by,
            trace,
        )
        .await
        .map_err(map_persistence_error)?;
    }
    Ok(())
}

/// Records the terminal state for a failed reconciliation.
pub async fn failed(
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    let domain_id = crate::payload_uuid(&operation.payload, "email_domain_id")?;
    if !email_domains::record_failure(tenant_store, operation, domain_id)
        .await
        .map_err(map_persistence_error)?
    {
        return Err(IntegrationError::ContractDrift);
    }
    Ok(())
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
    use serde_json::json;

    #[test]
    fn required_dns_records_gate_activation() {
        let observation = EmailDomainObservation {
            id: Uuid::nil(),
            name: "a.fr".into(),
            status: "checked".into(),
            records: json!({}),
            verification: json!({"spf_record":{"status":"valid"},"dkim_record":{"status":"valid"},"dmarc_record":{"status":"valid"}}),
        };
        assert!(dns_ready(&observation));
    }

    #[test]
    fn ambiguous_commit_requires_reconciliation() {
        assert_eq!(
            map_persistence_error(PersistenceError::AmbiguousCommit),
            IntegrationError::UnknownOutcome
        );
    }
}
