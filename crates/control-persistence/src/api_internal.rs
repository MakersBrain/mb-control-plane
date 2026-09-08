//! Named persistence capabilities for internal HTTP workflows.

use control_domain::OperationKind;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{NewOperation, PersistenceError, Store, TenantStore, W3cTraceContext};

/// Exact durable credential-reference lookup for a tenant bridge.
#[derive(Clone)]
pub struct TenantBridgeCredentialStore {
    store: Store,
}

impl TenantBridgeCredentialStore {
    /// Constructs the tenant-bridge credential capability.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Reads the unique Odoo service credential reference for one workshop.
    pub async fn reference(&self, workshop_id: Uuid) -> Result<Option<String>, PersistenceError> {
        sqlx::query_scalar(
            "select secret_ref from control.service_instances
             where workshop_id=$1 and service='odoo'",
        )
        .bind(workshop_id)
        .fetch_optional(self.store.pool())
        .await
        .map_err(Into::into)
    }
}

/// Failure while finalizing an exact product-lookup lease.
#[derive(Debug, thiserror::Error)]
pub enum ProductLookupFinalizeError {
    /// The fill lease is no longer owned by this request.
    #[error("product lookup lease was lost")]
    LeaseLost,
    /// Transaction commit may have succeeded.
    #[error("product lookup completion outcome is unknown")]
    UnknownOutcome,
    /// PostgreSQL failed before commit.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Persistence owned by the internal API application.
#[derive(Clone)]
pub struct InternalPersistence {
    store: Store,
    tenant_store: TenantStore,
}

impl InternalPersistence {
    /// Constructs the capability from its unscoped and tenant-scoped stores.
    #[must_use]
    pub fn new(store: Store, tenant_store: TenantStore) -> Self {
        Self {
            store,
            tenant_store,
        }
    }

    /// Records one authenticated mail-delivery event.
    pub async fn record_mail_event(
        &self,
        event: &MailEvent<'_>,
    ) -> Result<String, PersistenceError> {
        sqlx::query_scalar(
            "select control.record_transactional_outbox_delivery_event($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(event.event_id)
        .bind(event.delivery_id)
        .bind(event.email_id)
        .bind(event.sns_message_id)
        .bind(event.domain_id)
        .bind(event.event_type)
        .bind(event.occurred_at)
        .fetch_one(self.store.pool())
        .await
        .map_err(Into::into)
    }

    /// Atomically creates or replays a tenant transactional-mail request.
    pub async fn enqueue_transactional_mail(
        &self,
        workshop_id: Uuid,
        source_key: &str,
        recipient: &str,
        payload: &Value,
        trace: W3cTraceContext,
    ) -> Result<TransactionalMailAdmission, PersistenceError> {
        let enabled = sqlx::query_scalar::<_, bool>("select exists(select 1 from control.workshop_modules where workshop_id=$1 and module_key='webshop' and state='enabled')")
            .bind(workshop_id).fetch_one(self.store.pool()).await?;
        if !enabled {
            return Ok(TransactionalMailAdmission::ModuleDisabled);
        }
        let mut tx = self.tenant_store.begin(workshop_id).await?;
        let suppressed = sqlx::query_scalar::<_, bool>("select exists(select 1 from control.email_suppressions where workshop_id=$1 and recipient=$2)")
            .bind(workshop_id).bind(recipient).fetch_one(&mut *tx).await?;
        if suppressed {
            return Ok(TransactionalMailAdmission::Suppressed);
        }
        let proposed = Uuid::new_v4();
        let inserted = sqlx::query_scalar::<_, Uuid>("insert into control.outbox(id,kind,recipient,template,payload,workshop_id,source_key) values($1,'odoo_transactional',$2,'odoo-rendered-v1',$3,$4,$5) on conflict(workshop_id,source_key) where source_key is not null do nothing returning id")
            .bind(proposed).bind(recipient).bind(payload).bind(workshop_id).bind(source_key)
            .fetch_optional(&mut *tx).await?;
        let outbox_id = if let Some(id) = inserted {
            id
        } else {
            let existing = sqlx::query_as::<_, (Uuid, String, Value)>("select id,recipient,payload from control.outbox where workshop_id=$1 and source_key=$2 for update")
                .bind(workshop_id).bind(source_key).fetch_one(&mut *tx).await?;
            if existing.1 != recipient || existing.2 != *payload {
                return Ok(TransactionalMailAdmission::Conflict);
            }
            existing.0
        };
        let operation_id = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: OperationKind::EmailDelivery,
                workshop_id: Some(workshop_id),
                target_user_id: None,
                desired_epoch: None,
                payload: &json!({"outbox_id":outbox_id}),
                requested_by: None,
                correlation_id: Uuid::new_v4(),
                idempotency_key: &format!("odoo-mail:{workshop_id}:{source_key}"),
            },
            trace,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(TransactionalMailAdmission::Accepted {
            outbox_id,
            operation_id,
        })
    }

    /// Enqueues invoice capture only when its module is enabled.
    pub async fn enqueue_paperless(
        &self,
        workshop_id: Uuid,
        document_id: i64,
        key: &str,
        trace: W3cTraceContext,
    ) -> Result<Option<Uuid>, PersistenceError> {
        let enabled = sqlx::query_scalar::<_, bool>("select exists(select 1 from control.workshop_modules where workshop_id=$1 and module_key='invoice-capture' and state='enabled')")
            .bind(workshop_id).fetch_one(self.store.pool()).await?;
        if !enabled {
            return Ok(None);
        }
        let mut tx = self.store.begin().await?;
        let operation = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: OperationKind::InvoiceCapture,
                workshop_id: Some(workshop_id),
                target_user_id: None,
                desired_epoch: None,
                payload: &json!({"document_id":document_id}),
                requested_by: None,
                correlation_id: Uuid::new_v4(),
                idempotency_key: key,
            },
            trace,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(Some(operation))
    }

    /// Returns whether inventory capture is enabled for a workshop.
    pub async fn inventory_capture_enabled(
        &self,
        workshop_id: Uuid,
    ) -> Result<bool, PersistenceError> {
        sqlx::query_scalar("select exists(select 1 from control.workshop_modules where workshop_id=$1 and module_key='inventory-capture' and state='enabled')")
            .bind(workshop_id).fetch_one(self.store.pool()).await.map_err(Into::into)
    }

    /// Enqueues a validated inventory-capture request.
    pub async fn enqueue_inventory_capture(
        &self,
        workshop_id: Uuid,
        payload: &Value,
        key: &str,
        trace: W3cTraceContext,
    ) -> Result<Uuid, PersistenceError> {
        let mut tx = self.store.begin().await?;
        let operation = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: OperationKind::InventoryCaptureExtract,
                workshop_id: Some(workshop_id),
                target_user_id: None,
                desired_epoch: None,
                payload,
                requested_by: None,
                correlation_id: Uuid::new_v4(),
                idempotency_key: key,
            },
            trace,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(operation)
    }

    /// Returns the current cache or acquires the exact fill lease.
    pub async fn prepare_product_lookup(
        &self,
        workshop_id: Uuid,
        provider: &str,
        schema_version: i32,
        gtin14: &str,
    ) -> Result<ProductLookupPreparation, PersistenceError> {
        let enabled = sqlx::query_scalar::<_, bool>("select exists(select 1 from control.workshop_modules where workshop_id=$1 and module_key='inventory-capture' and state='enabled')")
            .bind(workshop_id).fetch_one(self.store.pool()).await?;
        if !enabled {
            return Ok(ProductLookupPreparation::ModuleDisabled);
        }
        sqlx::query("delete from control.product_lookup_cache where ctid in (select ctid from control.product_lookup_cache where expires_at < now() - interval '7 days' limit 100)")
            .execute(self.store.pool()).await?;
        if let Some(value) = self
            .cached_product(provider, schema_version, gtin14)
            .await?
        {
            return Ok(ProductLookupPreparation::Hit(value));
        }
        let lease_owner = Uuid::new_v4();
        let mut tx = self.store.begin().await?;
        let acquired = sqlx::query_scalar::<_, Uuid>("insert into control.product_lookup_fills(provider,schema_version,gtin14,state,leased_by,lease_expires_at) values($1,$2,$3,'filling',$4,now()+interval '20 seconds') on conflict(provider,schema_version,gtin14) do update set state='filling',leased_by=excluded.leased_by,lease_expires_at=excluded.lease_expires_at,last_error_class=null,updated_at=now() where control.product_lookup_fills.state<>'filling' or control.product_lookup_fills.lease_expires_at<=now() returning leased_by")
            .bind(provider).bind(schema_version).bind(gtin14).bind(lease_owner).fetch_optional(&mut *tx).await?
            .is_some_and(|owner| owner == lease_owner);
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        if acquired {
            Ok(ProductLookupPreparation::Execute(ProductLookupLease {
                provider: provider.to_owned(),
                schema_version,
                gtin14: gtin14.to_owned(),
                lease_owner,
            }))
        } else if let Some(value) = self
            .cached_product(provider, schema_version, gtin14)
            .await?
        {
            Ok(ProductLookupPreparation::CoalescedHit(value))
        } else {
            Ok(ProductLookupPreparation::Filling)
        }
    }

    async fn cached_product(
        &self,
        provider: &str,
        schema_version: i32,
        gtin14: &str,
    ) -> Result<Option<Value>, PersistenceError> {
        sqlx::query_scalar("select candidates from control.product_lookup_cache where provider=$1 and schema_version=$2 and gtin14=$3 and expires_at>now()")
            .bind(provider).bind(schema_version).bind(gtin14).fetch_optional(self.store.pool()).await.map_err(Into::into)
    }

    /// Records a bounded provider failure for the exact fill lease.
    pub async fn fail_product_lookup(
        &self,
        lease: ProductLookupLease,
        class: &'static str,
    ) -> Result<(), ProductLookupFinalizeError> {
        let changed = sqlx::query("update control.product_lookup_fills set state='failed',leased_by=null,lease_expires_at=null,last_error_class=$5,updated_at=now() where provider=$1 and schema_version=$2 and gtin14=$3 and leased_by=$4")
            .bind(&lease.provider).bind(lease.schema_version).bind(&lease.gtin14).bind(lease.lease_owner).bind(class)
            .execute(self.store.pool()).await.map_err(PersistenceError::from)?.rows_affected();
        if changed == 1 {
            Ok(())
        } else {
            Err(ProductLookupFinalizeError::LeaseLost)
        }
    }

    /// Saves a validated provider response and releases the exact fill lease.
    pub async fn complete_product_lookup(
        &self,
        lease: ProductLookupLease,
        candidates: &Value,
        positive: bool,
    ) -> Result<(), ProductLookupFinalizeError> {
        let mut tx = self.store.begin().await?;
        let changed = sqlx::query("update control.product_lookup_fills set state='idle',leased_by=null,lease_expires_at=null,last_error_class=null,updated_at=now() where provider=$1 and schema_version=$2 and gtin14=$3 and leased_by=$4")
            .bind(&lease.provider).bind(lease.schema_version).bind(&lease.gtin14).bind(lease.lease_owner)
            .execute(&mut *tx).await.map_err(PersistenceError::from)?.rows_affected();
        if changed != 1 {
            return Err(ProductLookupFinalizeError::LeaseLost);
        }
        let outcome = if positive { "positive" } else { "negative" };
        let ttl = if positive {
            30 * 24 * 60 * 60_i64
        } else {
            24 * 60 * 60_i64
        };
        sqlx::query("insert into control.product_lookup_cache(provider,schema_version,gtin14,outcome,candidates,retrieved_at,expires_at) values($1,$2,$3,$4,$5,now(),now()+($6::bigint * interval '1 second')) on conflict(provider,schema_version,gtin14) do update set outcome=excluded.outcome,candidates=excluded.candidates,retrieved_at=excluded.retrieved_at,expires_at=excluded.expires_at")
            .bind(&lease.provider).bind(lease.schema_version).bind(&lease.gtin14).bind(outcome).bind(candidates).bind(ttl).execute(&mut *tx).await.map_err(PersistenceError::from)?;
        tx.commit()
            .await
            .map_err(|_| ProductLookupFinalizeError::UnknownOutcome)
    }

    /// Snapshots one tenant and enqueues its reconciliation atomically with audit.
    pub async fn enqueue_reconciliation(
        &self,
        workshop_id: Uuid,
        tenant_domain: &str,
        requested_by: Option<Uuid>,
        key: &str,
        trace: W3cTraceContext,
    ) -> Result<Uuid, ReconciliationError> {
        let mut snapshot = self.tenant_store.begin(workshop_id).await?;
        let tenant = sqlx::query_as::<_, (Uuid, String, String, String)>("select d.id,w.slug,d.database_ref,d.public_hostname from control.workshops w join control.odoo_databases d on d.workshop_id=w.id where w.id=$1 and w.status<>'deleted' and d.kind='primary' and d.deleted_at is null and d.public_hostname is not null")
            .bind(workshop_id).fetch_optional(&mut *snapshot).await.map_err(PersistenceError::from)?.ok_or(ReconciliationError::NotFound)?;
        let paperless_enabled = sqlx::query_scalar::<_, bool>("select exists(select 1 from control.workshop_modules where workshop_id=$1 and module_key='documents' and state='enabled')")
            .bind(workshop_id).fetch_one(&mut *snapshot).await.map_err(PersistenceError::from)?;
        let custom_hostnames =
            crate::route_projection::routable_custom_hostnames(&mut snapshot).await?;
        snapshot
            .commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        let payload = json!({"database_id":tenant.0,"database_ref":tenant.2,"public_hostname":tenant.3,
            "paperless_hostname":format!("docs-{}.{}", tenant.1, tenant_domain),"paperless_enabled":paperless_enabled,"custom_hostnames":custom_hostnames});
        let mut tx = self.store.begin().await?;
        let correlation = Uuid::new_v4();
        let operation = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: OperationKind::TenantReconcile,
                workshop_id: Some(workshop_id),
                target_user_id: None,
                desired_epoch: None,
                payload: &payload,
                requested_by,
                correlation_id: correlation,
                idempotency_key: key,
            },
            trace,
        )
        .await?;
        sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome) values($1,(select audit_subject_id from control.users where id=$2),$3,'tenant.reconcile','workshop',$4,$5,'accepted')")
            .bind(Uuid::new_v4()).bind(requested_by).bind(workshop_id).bind(workshop_id.to_string()).bind(correlation).execute(&mut *tx).await.map_err(PersistenceError::from)?;
        tx.commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(operation)
    }

    /// Advances the observed entitlement epoch for a closed service name.
    pub async fn acknowledge_entitlement(
        &self,
        workshop_id: Uuid,
        service: &str,
        version: i32,
    ) -> Result<(), PersistenceError> {
        sqlx::query("update control.service_instances set applied_epoch=greatest(applied_epoch,$3::integer),last_observed_at=now() where workshop_id=$1 and service=$2")
            .bind(workshop_id).bind(service).bind(version).execute(self.store.pool()).await?;
        Ok(())
    }
}

/// Validated delivery-event persistence input.
pub struct MailEvent<'a> {
    /// Stable provider event identity.
    pub event_id: Uuid,
    /// Delivery attempt identity.
    pub delivery_id: Uuid,
    /// Outbox email identity.
    pub email_id: Uuid,
    /// SNS transport identity.
    pub sns_message_id: Uuid,
    /// Sending-domain identity.
    pub domain_id: Uuid,
    /// Closed event type.
    pub event_type: &'a str,
    /// Provider event timestamp.
    pub occurred_at: OffsetDateTime,
}

/// Transactional-mail durable outcome.
pub enum TransactionalMailAdmission {
    /// Webshop is disabled.
    ModuleDisabled,
    /// Recipient is suppressed.
    Suppressed,
    /// The source key carries different content.
    Conflict,
    /// Durable outbox and operation identities.
    Accepted {
        /// Outbox identity.
        outbox_id: Uuid,
        /// Delivery operation identity.
        operation_id: Uuid,
    },
}

/// Result of cache lookup and lease acquisition.
pub enum ProductLookupPreparation {
    /// Inventory capture is disabled.
    ModuleDisabled,
    /// Fresh cache hit.
    Hit(Value),
    /// Cache appeared while another fill held the lease.
    CoalescedHit(Value),
    /// Another request still owns the fill lease.
    Filling,
    /// Caller may execute the provider effect.
    Execute(ProductLookupLease),
}

/// Opaque authority over one exact product fill lease.
pub struct ProductLookupLease {
    provider: String,
    schema_version: i32,
    gtin14: String,
    lease_owner: Uuid,
}

/// Reconciliation persistence failure.
#[derive(Debug, thiserror::Error)]
pub enum ReconciliationError {
    /// No routable primary tenant exists.
    #[error("tenant was not found")]
    NotFound,
    /// PostgreSQL rejected the request.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}
