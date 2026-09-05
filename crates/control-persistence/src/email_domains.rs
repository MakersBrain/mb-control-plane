//! Durable webshop email-domain reconciliation transitions.

use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    LeasedOperation, NewOperation, OperationKind, PersistenceError, Store, TenantStore,
    W3cTraceContext, lock_current_operation_lease,
};

/// Durable inputs for one email-domain reconciliation.
pub struct EmailDomainWork {
    /// Requested domain name.
    pub domain_name: String,
    /// Desired durable state.
    pub desired_state: String,
    /// Provider domain identifier.
    pub provider_ref: Option<Uuid>,
    /// Provider webhook identifier.
    pub webhook_ref: Option<Uuid>,
    /// Test-delivery outbox identifier.
    pub test_outbox_id: Option<Uuid>,
    /// Time at which the test delivery was observed.
    pub test_delivered_at: Option<OffsetDateTime>,
    /// User receiving the test delivery.
    pub created_by: Uuid,
}

/// Values persisted from one provider email-domain observation.
pub struct EmailDomainObservationUpdate<'a> {
    /// Durable email-domain identifier.
    pub domain_id: Uuid,
    /// Owning operation identifier.
    pub operation_id: Uuid,
    /// Provider domain identifier.
    pub provider_ref: Uuid,
    /// Provider status spelling.
    pub provider_status: &'a str,
    /// Provider DNS records.
    pub dns_records: &'a Value,
    /// Provider verification details.
    pub verification: &'a Value,
    /// Derived durable next state.
    pub next_state: &'a str,
}

/// Loads one operation-owned email-domain row.
pub async fn load(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    domain_id: Uuid,
    operation_id: Uuid,
) -> Result<Option<EmailDomainWork>, PersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    let row=sqlx::query_as::<_,(String,String,Option<Uuid>,Option<Uuid>,Option<Uuid>,Option<OffsetDateTime>,Uuid)>(
        "select domain_name,desired_state,provider_ref,webhook_ref,test_outbox_id,test_delivered_at,created_by from control.webshop_email_domains where id=$1 and workshop_id=$2 and operation_id=$3")
        .bind(domain_id).bind(workshop_id).bind(operation_id).fetch_optional(&mut *transaction).await.map_err(PersistenceError::from)?;
    transaction.commit().await?;
    Ok(row.map(|row| EmailDomainWork {
        domain_name: row.0,
        desired_state: row.1,
        provider_ref: row.2,
        webhook_ref: row.3,
        test_outbox_id: row.4,
        test_delivered_at: row.5,
        created_by: row.6,
    }))
}

/// Records the latest provider observation and returns its next state.
pub async fn record_observation(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    update: EmailDomainObservationUpdate<'_>,
) -> Result<(), PersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    sqlx::query("update control.webshop_email_domains set provider_ref=$3,provider_status=$4,dns_records=$5,verification=$6,state=$7,last_health_checked_at=now(),last_error_class=case when $7='action_required' then 'provider_domain_invalid' else null end,updated_at=now(),version=version+1 where id=$1 and workshop_id=$8 and operation_id=$2 and desired_state='active'")
        .bind(update.domain_id).bind(update.operation_id).bind(update.provider_ref).bind(update.provider_status).bind(update.dns_records).bind(update.verification).bind(update.next_state).bind(workshop_id)
        .execute(&mut *transaction).await.map_err(PersistenceError::from)?;
    transaction.commit().await
}

/// Finalizes provider disconnection.
pub async fn record_disconnected(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    domain_id: Uuid,
    operation_id: Uuid,
) -> Result<(), PersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    sqlx::query("update control.webshop_email_domains set state='disconnected',provider_status='revoked',disconnected_at=now(),last_error_class=null,updated_at=now(),version=version+1 where id=$1 and workshop_id=$3 and operation_id=$2")
        .bind(domain_id).bind(operation_id).bind(workshop_id).execute(&mut *transaction).await.map_err(PersistenceError::from)?;
    transaction.commit().await
}

/// Records the provider webhook identifier.
pub async fn record_webhook(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    domain_id: Uuid,
    operation_id: Uuid,
    webhook_ref: Uuid,
) -> Result<(), PersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    sqlx::query("update control.webshop_email_domains set webhook_ref=$2 where id=$1 and workshop_id=$4 and operation_id=$3")
        .bind(domain_id).bind(webhook_ref).bind(operation_id).bind(workshop_id).execute(&mut *transaction).await.map_err(PersistenceError::from)?;
    transaction.commit().await
}

/// Activates a domain whose test delivery is already observed.
pub async fn activate_if_test_delivered(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    domain_id: Uuid,
    operation_id: Uuid,
) -> Result<(), PersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    sqlx::query("update control.webshop_email_domains set state='active',last_error_class=null,updated_at=now(),version=version+1 where id=$1 and workshop_id=$3 and operation_id=$2 and test_delivered_at is not null")
        .bind(domain_id).bind(operation_id).bind(workshop_id).execute(&mut *transaction).await.map_err(PersistenceError::from)?;
    transaction.commit().await
}

/// Creates the domain test delivery unless its recipient is suppressed.
pub async fn create_test_delivery(
    store: &Store,
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    domain_id: Uuid,
    operation_id: Uuid,
    created_by: Uuid,
    trace: W3cTraceContext,
) -> Result<(), PersistenceError> {
    let recipient = sqlx::query_scalar::<_, String>("select email from control.users where id=$1")
        .bind(created_by)
        .fetch_one(store.pool())
        .await
        .map_err(PersistenceError::from)?;
    let mut suppression = tenant_store.begin(workshop_id).await?;
    let suppressed=sqlx::query_scalar::<_,bool>("select exists(select 1 from control.email_suppressions where workshop_id=$1 and recipient=$2)").bind(workshop_id).bind(&recipient).fetch_one(&mut *suppression).await.map_err(PersistenceError::from)?;
    if suppressed {
        sqlx::query("update control.webshop_email_domains set state='action_required',last_error_class='test_recipient_suppressed',updated_at=now(),version=version+1 where id=$1 and workshop_id=$3 and operation_id=$2").bind(domain_id).bind(operation_id).bind(workshop_id).execute(&mut *suppression).await.map_err(PersistenceError::from)?;
        suppression.commit().await?;
        return Ok(());
    }
    suppression.commit().await?;
    let outbox_id = Uuid::new_v4();
    let mut transaction = tenant_store.begin(workshop_id).await?;
    sqlx::query("insert into control.outbox(id,kind,recipient,template,payload,workshop_id,source_key) values($1,'odoo_transactional',$2,'odoo-rendered-v1',$3,$4,$5)")
        .bind(outbox_id).bind(recipient).bind(json!({"sender_name":"MakersBrain domain test","reply_to":Value::Null,"attachments":[],"content":{"subject":"Your branded sender is ready","text":"This delivery verifies your branded sender domain.","html":"<p>This delivery verifies your branded sender domain.</p>"}}))
        .bind(workshop_id).bind(format!("email-domain-test:{domain_id}"))
        .execute(&mut *transaction).await.map_err(PersistenceError::from)?;
    let operation_payload = json!({"outbox_id":outbox_id});
    let idempotency_key = format!("email-domain-test:{domain_id}");
    Store::enqueue(
        &mut transaction,
        NewOperation {
            kind: OperationKind::EmailDelivery,
            workshop_id: Some(workshop_id),
            target_user_id: None,
            desired_epoch: None,
            payload: &operation_payload,
            requested_by: None,
            correlation_id: Uuid::new_v4(),
            idempotency_key: &idempotency_key,
        },
        trace,
    )
    .await?;
    sqlx::query("update control.webshop_email_domains set test_outbox_id=$2,updated_at=now(),version=version+1 where id=$1 and operation_id=$3 and workshop_id=$4")
        .bind(domain_id).bind(outbox_id).bind(operation_id).bind(workshop_id).execute(&mut *transaction).await.map_err(PersistenceError::from)?;
    transaction.commit().await
}

/// Records a terminal reconciliation failure while the exact lease is held.
pub async fn record_failure(
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
    domain_id: Uuid,
) -> Result<bool, PersistenceError> {
    let Some(workshop_id) = operation.workshop_id else {
        return Ok(false);
    };
    let mut transaction = tenant_store.begin(workshop_id).await?;
    if !lock_current_operation_lease(transaction.as_transaction(), operation).await? {
        return Err(PersistenceError::AmbiguousCommit);
    }
    let changed=sqlx::query("update control.webshop_email_domains set state='action_required',last_error_class='reconciliation_failed',last_health_checked_at=now(),updated_at=now(),version=version+1 where id=$1 and workshop_id=$2 and operation_id=$3 and state<>'disconnected'")
        .bind(domain_id).bind(workshop_id).bind(operation.id).execute(&mut *transaction).await.map_err(PersistenceError::from)?.rows_affected();
    transaction.commit().await?;
    Ok(changed <= 1)
}
