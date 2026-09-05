//! Durable email-delivery selection and state transitions.

use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{PersistenceError, TenantStore};

/// Minimal ownership evidence used before reconciliation decisions.
pub struct OwnedOutbox {
    /// Durable message kind.
    pub kind: String,
    /// Current durable delivery state.
    pub state: String,
}

/// One delivery candidate loaded from the durable outbox.
pub struct DeliveryCandidate {
    /// Durable outbox identifier.
    pub id: Uuid,
    /// Durable message kind.
    pub kind: String,
    /// Recipient address.
    pub recipient: String,
    /// Stable template identifier.
    pub template: String,
    /// Template payload.
    pub payload: Value,
    /// Invitation identifier, when applicable.
    pub invitation_id: Option<Uuid>,
    /// Invitation token generation, when applicable.
    pub token_generation: Option<i32>,
    /// Invitation capability issue time, when applicable.
    pub capability_issued_at: Option<OffsetDateTime>,
    /// Invitation capability expiry, when applicable.
    pub capability_expires_at: Option<OffsetDateTime>,
    /// Invitation signing-key identifier, when applicable.
    pub signing_key_id: Option<String>,
    /// Verified branded sender address, when available.
    pub sender_email: Option<String>,
    /// Verified branded sender-domain identifier, when available.
    pub sender_domain_id: Option<Uuid>,
    /// Invitation role, when applicable.
    pub invitation_role: Option<String>,
    /// Invitation locale, when applicable.
    pub invitation_locale: Option<String>,
}

/// Loads tenant ownership and current state for an outbox item.
pub async fn owned_outbox(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    outbox_id: Uuid,
) -> Result<Option<OwnedOutbox>, PersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    let row = sqlx::query_as::<_, (String, String)>(
        "select o.kind,o.state
           from control.outbox o
           left join control.invitations i on i.id=o.invitation_id
          where o.id=$1 and o.workshop_id=$2
            and (o.kind<>'invitation' or i.workshop_id=$2)",
    )
    .bind(outbox_id)
    .bind(workshop_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    transaction.commit().await?;
    Ok(row.map(|(kind, state)| OwnedOutbox { kind, state }))
}

/// Loads a currently selectable email-delivery candidate.
pub async fn load_candidate(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    outbox_id: Uuid,
) -> Result<Option<DeliveryCandidate>, PersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    let row = sqlx::query_as::<
        _,
        (
            String,
            String,
            String,
            Value,
            Option<Uuid>,
            Option<i32>,
            Option<OffsetDateTime>,
            Option<OffsetDateTime>,
            Option<String>,
            Option<String>,
            Option<Uuid>,
            Option<String>,
            Option<String>,
        ),
    >(
        "select o.kind,o.recipient,o.template,o.payload,o.invitation_id,
           o.token_generation,o.capability_issued_at,o.capability_expires_at,o.signing_key_id,
           case when ed.provider_status='checked' then ed.sender_local_part||'@'||ed.domain_name end,
           case when ed.provider_status='checked' then ed.provider_ref end,
           invitation.role,invitation.locale
         from control.outbox o
         left join control.invitations invitation on invitation.id=o.invitation_id
         left join lateral (select d.* from control.webshop_email_domains d
             where d.workshop_id=o.workshop_id and d.desired_state='active'
               and (d.state='active' or d.test_outbox_id=o.id)
             order by (d.test_outbox_id=o.id) desc,d.updated_at desc limit 1) ed on true
         where o.id=$1 and (
             (o.kind='odoo_transactional' and o.workshop_id=$2)
             or (o.kind='invitation' and o.workshop_id=$2 and invitation.workshop_id=$2)
         ) and o.state in('queued','deferred')
           and (o.kind<>'invitation' or exists (
             select 1 from control.invitations i
             where o.invitation_id=i.id and o.token_generation=i.token_generation
               and i.accepted_at is null and i.revoked_at is null and i.expires_at>now()
           ))",
    )
    .bind(outbox_id)
    .bind(workshop_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    transaction.commit().await?;
    Ok(row.map(|row| DeliveryCandidate {
        id: outbox_id,
        kind: row.0,
        recipient: row.1,
        template: row.2,
        payload: row.3,
        invitation_id: row.4,
        token_generation: row.5,
        capability_issued_at: row.6,
        capability_expires_at: row.7,
        signing_key_id: row.8,
        sender_email: row.9,
        sender_domain_id: row.10,
        invitation_role: row.11,
        invitation_locale: row.12,
    }))
}

/// Dead-letters a now-invalid invitation delivery.
pub async fn dead_letter_invalid_invitation(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    outbox_id: Uuid,
) -> Result<(), PersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    sqlx::query("update control.outbox o set state='dead_letter' where o.id=$1 and o.kind='invitation' and o.workshop_id=$2 and o.state in ('queued','deferred') and exists(select 1 from control.invitations i where i.id=o.invitation_id and i.workshop_id=$2)")
        .bind(outbox_id)
        .bind(workshop_id)
        .execute(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
    transaction.commit().await
}

/// Claims a selectable outbox item for delivery.
pub async fn claim(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    outbox_id: Uuid,
) -> Result<bool, PersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    let changed = sqlx::query(
        "update control.outbox o set state='sending',attempts=attempts+1
         where o.id=$1 and o.state in('queued','deferred') and o.workshop_id=$2
           and (o.kind<>'invitation' or exists (select 1 from control.invitations owner where owner.id=o.invitation_id and owner.workshop_id=$2))
           and (o.kind<>'invitation' or exists (select 1 from control.invitations i where o.invitation_id=i.id and o.token_generation=i.token_generation and i.accepted_at is null and i.revoked_at is null and i.expires_at>now()))",
    )
    .bind(outbox_id)
    .bind(workshop_id)
    .execute(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?
    .rows_affected();
    transaction.commit().await?;
    Ok(changed == 1)
}

/// Returns a claimed item to the bounded retry set.
pub async fn defer(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    outbox_id: Uuid,
) -> Result<(), PersistenceError> {
    transition(tenant_store, workshop_id, outbox_id, true, true).await
}

/// Records a provider rejection according to its retry policy.
pub async fn record_provider_failure(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    outbox_id: Uuid,
    retryable: bool,
) -> Result<(), PersistenceError> {
    transition(tenant_store, workshop_id, outbox_id, retryable, false).await
}

async fn transition(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    outbox_id: Uuid,
    retryable: bool,
    require_sending: bool,
) -> Result<(), PersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    let state = if retryable { "deferred" } else { "dead_letter" };
    sqlx::query("update control.outbox o set state=$3,next_attempt_at=case when $3='deferred' then now()+interval '1 minute' else null end where o.id=$1 and o.workshop_id=$2 and (not $4 or o.state='sending') and (o.kind<>'invitation' or exists(select 1 from control.invitations i where i.id=o.invitation_id and i.workshop_id=$2))")
        .bind(outbox_id)
        .bind(workshop_id)
        .bind(state)
        .bind(require_sending)
        .execute(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
    transaction.commit().await
}

/// Records provider acceptance for an exactly claimed outbox item.
pub async fn record_sent(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    outbox_id: Uuid,
    provider_message_id: Uuid,
    provider_domain_id: Uuid,
) -> Result<bool, PersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    let changed = sqlx::query("update control.outbox o set state='sent',sent_at=now(),delivery_state='submitted',provider_message_id=$2,provider_domain_id=$3 where o.id=$1 and o.state='sending' and o.workshop_id=$4 and (o.kind<>'invitation' or exists(select 1 from control.invitations i where i.id=o.invitation_id and i.workshop_id=$4))")
        .bind(outbox_id).bind(provider_message_id).bind(provider_domain_id).bind(workshop_id)
        .execute(&mut *transaction).await.map_err(PersistenceError::from)?.rows_affected();
    transaction.commit().await?;
    Ok(changed == 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use serde_json::json;

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn cross_workshop_outbox_is_rejected_by_the_persistence_capability() {
        let url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for disposable PostgreSQL");
        let store = Store::connect(&url).await.unwrap();
        let mut migrator = sqlx::migrate!("../../migrations");
        migrator.dangerous_set_table_name("public._sqlx_migrations");
        migrator.run(store.pool()).await.unwrap();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        for (workshop, label) in [(first, "first"), (second, "second")] {
            sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,$3,'Europe/Paris')")
                .bind(workshop)
                .bind(format!("email-scope-{}", workshop.simple()))
                .bind(label)
                .execute(store.pool())
                .await
                .unwrap();
        }
        let outbox = Uuid::new_v4();
        sqlx::query("insert into control.outbox(id,kind,recipient,template,payload,workshop_id,source_key) values($1,'odoo_transactional','customer@example.test','odoo-rendered-v1',$2,$3,$4)")
            .bind(outbox)
            .bind(json!({"sender_name":Value::Null,"reply_to":Value::Null,"attachments":[],"content":{"subject":"scope test","text":"scope test","html":"<p>scope test</p>"}}))
            .bind(second)
            .bind(format!("scope-test:{outbox}"))
            .execute(store.pool())
            .await
            .unwrap();

        let tenant_store = store.worker_tenant_scope();
        assert!(
            owned_outbox(&tenant_store, first, outbox)
                .await
                .unwrap()
                .is_none()
        );
        let unchanged = sqlx::query_as::<_, (String, i32)>(
            "select state,attempts from control.outbox where id=$1",
        )
        .bind(outbox)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(unchanged, ("queued".into(), 0));
        let owned = owned_outbox(&tenant_store, second, outbox)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(owned.kind, "odoo_transactional");
        assert_eq!(owned.state, "queued");
    }
}
