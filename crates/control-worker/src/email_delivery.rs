//! Durable email-delivery application workflow.

use std::future::Future;

use control_domain::IntegrationError;
use control_persistence::email_delivery::{self, DeliveryCandidate};
use control_persistence::{LeasedOperation, PersistenceError, TenantStore};
use uuid::Uuid;

/// Provider result for one claimed delivery.
pub enum DeliverySubmission {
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

/// Narrow outbound capability for submitting a prepared durable delivery.
pub trait EmailDeliveryPort: Sync {
    /// Submits a claimed candidate exactly once for this attempt.
    fn submit<'a>(
        &'a self,
        workshop_id: Uuid,
        candidate: DeliveryCandidate,
    ) -> impl Future<Output = Result<DeliverySubmission, IntegrationError>> + Send + 'a;
}

/// Delivers one tenant-owned outbox item.
pub async fn deliver(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    port: &impl EmailDeliveryPort,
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
    if !email_delivery::claim(tenant_store, workshop_id, outbox_id)
        .await
        .map_err(map_persistence_error)?
    {
        return Ok(());
    }
    match port.submit(workshop_id, candidate).await? {
        DeliverySubmission::Accepted {
            message_id,
            domain_id,
        } => {
            if expected_domain_id.is_some_and(|expected| expected != domain_id) {
                return Err(IntegrationError::ContractDrift);
            }
            if !email_delivery::record_sent(
                tenant_store,
                workshop_id,
                outbox_id,
                message_id,
                domain_id,
            )
            .await
            .map_err(map_persistence_error)?
            {
                return Err(IntegrationError::UnknownOutcome);
            }
            Ok(())
        }
        DeliverySubmission::ConnectFailed => {
            email_delivery::defer(tenant_store, workshop_id, outbox_id)
                .await
                .map_err(map_persistence_error)?;
            Err(IntegrationError::Unavailable)
        }
        DeliverySubmission::UnknownOutcome => Err(IntegrationError::UnknownOutcome),
        DeliverySubmission::Rejected(error) => {
            // This transition is diagnostic cleanup after a definitive provider
            // response. The original provider classification remains authoritative.
            let _ = email_delivery::record_provider_failure(
                tenant_store,
                workshop_id,
                outbox_id,
                error.retryable(),
            )
            .await;
            Err(error)
        }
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

    #[test]
    fn ambiguous_delivery_commit_requires_reconciliation() {
        assert_eq!(
            map_persistence_error(PersistenceError::AmbiguousCommit),
            IntegrationError::UnknownOutcome
        );
    }
}
