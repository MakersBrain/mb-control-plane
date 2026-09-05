//! Durable admission and throttling capabilities for extraction workers.

use std::time::Duration;

use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;

use crate::{CheckpointSaveError, LeasedOperation, PersistenceError, Store};

/// Closed usage dimensions reserved by extraction operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtractionUsage {
    /// Azure invoice pages.
    AzureInvoicePages,
    /// Azure inventory-label images.
    AzureInventoryImages,
    /// Multimodal inventory fallback images.
    InventoryAiImages,
}

/// Closed workshop modules consulted by extraction operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtractionModule {
    /// Azure invoice extraction.
    AzureInvoice,
    /// Azure inventory-label extraction.
    AzureInventoryLabel,
    /// Optional multimodal inventory fallback.
    InventoryAiFallback,
}

/// Closed durable branch decisions for inventory extraction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InventoryAdmission {
    /// Whether Azure label extraction was admitted for this operation.
    AzureLabel,
    /// Whether the optional multimodal fallback was admitted.
    AiFallback,
}

impl InventoryAdmission {
    const fn as_str(self) -> &'static str {
        match self {
            Self::AzureLabel => "azure_label",
            Self::AiFallback => "ai_fallback",
        }
    }
}

impl ExtractionModule {
    const fn as_str(self) -> &'static str {
        match self {
            Self::AzureInvoice => "azure-invoice-extraction",
            Self::AzureInventoryLabel => "azure-label-extraction",
            Self::InventoryAiFallback => "inventory-ai-fallback",
        }
    }
}

impl ExtractionUsage {
    const fn as_str(self) -> &'static str {
        match self {
            Self::AzureInvoicePages => "azure_invoice_pages",
            Self::AzureInventoryImages => "azure_inventory_images",
            Self::InventoryAiImages => "inventory_ai_images",
        }
    }
}

/// Bounded failure from an extraction persistence workflow.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ExtractionPersistenceError {
    /// The requested reservation would exceed its monthly tenant limit.
    #[error("extraction usage limit exceeded")]
    LimitExceeded,
    /// An operation retried the same usage dimension with different inputs.
    #[error("extraction usage reservation conflicts with its durable identity")]
    ReservationMismatch,
    /// PostgreSQL could not complete the workflow.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Reports whether the workshop's primary Odoo database is ready.
pub async fn primary_database_ready(
    store: &Store,
    workshop: Uuid,
) -> Result<bool, PersistenceError> {
    sqlx::query_scalar(
        "select exists(select 1 from control.odoo_databases
          where workshop_id=$1 and kind='primary' and state='ready' and deleted_at is null)",
    )
    .bind(workshop)
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)
}

/// Loads the workshop slug used to construct a public document link.
pub async fn workshop_slug(store: &Store, workshop: Uuid) -> Result<String, PersistenceError> {
    sqlx::query_scalar("select slug from control.workshops where id=$1")
        .bind(workshop)
        .fetch_optional(store.pool())
        .await
        .map_err(PersistenceError::from)?
        .ok_or(PersistenceError::NotFound)
}

/// Reports whether one closed workshop capability is enabled.
pub async fn module_enabled(
    store: &Store,
    workshop: Uuid,
    module: ExtractionModule,
) -> Result<bool, PersistenceError> {
    sqlx::query_scalar(
        "select exists(select 1 from control.workshop_modules
          where workshop_id=$1 and module_key=$2 and state='enabled')",
    )
    .bind(workshop)
    .bind(module.as_str())
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)
}

/// Atomically reserves idempotent monthly extraction usage.
///
/// A repeated `(operation, usage)` reservation is a successful no-op. A new
/// reservation and its counter increment commit together or are both absent.
pub async fn reserve_usage(
    store: &Store,
    operation: Uuid,
    workshop: Uuid,
    usage: ExtractionUsage,
    quantity: i64,
    limit: i64,
) -> Result<(), ExtractionPersistenceError> {
    let metric = usage.as_str();
    let mut transaction = store.begin().await?;
    let reserved = sqlx::query_scalar::<_, i64>(
        "insert into control.usage_reservations(operation_id,workshop_id,metric,quantity)
         values($1,$2,$3,$4)
         on conflict(operation_id,metric) do nothing returning quantity",
    )
    .bind(operation)
    .bind(workshop)
    .bind(metric)
    .bind(quantity)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    if reserved.is_none() {
        let existing = sqlx::query_as::<_, (Uuid, i64)>(
            "select workshop_id,quantity from control.usage_reservations
              where operation_id=$1 and metric=$2",
        )
        .bind(operation)
        .bind(metric)
        .fetch_one(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
        transaction
            .rollback()
            .await
            .map_err(PersistenceError::from)?;
        return if existing == (workshop, quantity) {
            Ok(())
        } else {
            Err(ExtractionPersistenceError::ReservationMismatch)
        };
    }
    let admitted = sqlx::query_scalar::<_, i64>(
        "insert into control.usage_counters(workshop_id,period,metric,quantity)
         select $1,date_trunc('month',current_date)::date,$2,$3 where $3<=$4
         on conflict(workshop_id,period,metric) do update set
           quantity=control.usage_counters.quantity+excluded.quantity,updated_at=now()
         where control.usage_counters.quantity+excluded.quantity<=$4 returning quantity",
    )
    .bind(workshop)
    .bind(metric)
    .bind(quantity)
    .bind(limit)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    if admitted.is_none() {
        transaction
            .rollback()
            .await
            .map_err(PersistenceError::from)?;
        return Err(ExtractionPersistenceError::LimitExceeded);
    }
    transaction
        .commit()
        .await
        .map_err(PersistenceError::ambiguous_commit)?;
    Ok(())
}

/// Claims the next provider submission slot and returns the required delay.
pub async fn claim_azure_submission_slot(
    store: &Store,
    minimum_interval: Duration,
) -> Result<Duration, PersistenceError> {
    let interval_seconds = minimum_interval.as_secs_f64();
    let delay_seconds = sqlx::query_scalar::<_, f64>(
        "insert into control.provider_rate_limits(provider,next_allowed_at)
         values('azure_document_analyze',now()+make_interval(secs=>$1))
         on conflict(provider) do update set
           next_allowed_at=greatest(control.provider_rate_limits.next_allowed_at,now())+make_interval(secs=>$1),
           updated_at=now()
         returning greatest(0,extract(epoch from
           (next_allowed_at-make_interval(secs=>$1)-now())))::float8",
    )
    .bind(interval_seconds)
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    Ok(Duration::from_secs_f64(delay_seconds.max(0.0)))
}

/// Loads the extraction journal while the exact operation lease remains live.
pub async fn inventory_checkpoint(
    store: &Store,
    operation: &LeasedOperation,
) -> Result<Option<Value>, CheckpointSaveError> {
    sqlx::query_scalar(
        "select checkpoint from control.operations
          where id=$1 and state='in_flight' and leased_by=$2 and attempt=$3
            and lease_expires_at>now()",
    )
    .bind(operation.id)
    .bind(&operation.leased_by)
    .bind(operation.attempt)
    .fetch_optional(store.pool())
    .await
    .map_err(|error| CheckpointSaveError::Database(error.into()))?
    .ok_or(CheckpointSaveError::LeaseLost)
}

/// Persists or replays one immutable inventory admission decision.
///
/// The first live lease holder records `observed`. Later attempts receive that
/// stored decision even if module configuration changed in the meantime.
pub async fn resolve_inventory_admission(
    store: &Store,
    operation: &LeasedOperation,
    admission: InventoryAdmission,
    observed: bool,
) -> Result<bool, CheckpointSaveError> {
    let mut transaction = store
        .pool()
        .begin()
        .await
        .map_err(|error| CheckpointSaveError::Database(error.into()))?;
    let existing = sqlx::query_scalar::<_, Option<Value>>(
        "select checkpoint from control.operations
          where id=$1 and state='in_flight' and leased_by=$2 and attempt=$3
            and lease_expires_at>now() for update",
    )
    .bind(operation.id)
    .bind(&operation.leased_by)
    .bind(operation.attempt)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| CheckpointSaveError::Database(error.into()))?
    .ok_or(CheckpointSaveError::LeaseLost)?;
    let mut checkpoint = existing.unwrap_or_else(|| json!({"inventory_results":{}}));
    let object = checkpoint
        .as_object_mut()
        .ok_or(CheckpointSaveError::Conflict)?;
    if object.contains_key("callbacks") {
        return Err(CheckpointSaveError::Conflict);
    }
    let decisions = object
        .entry("inventory_admissions")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or(CheckpointSaveError::Conflict)?;
    if let Some(saved) = decisions.get(admission.as_str()) {
        return saved.as_bool().ok_or(CheckpointSaveError::Conflict);
    }
    decisions.insert(admission.as_str().to_owned(), Value::Bool(observed));
    let changed = sqlx::query(
        "update control.operations set checkpoint=$4
          where id=$1 and state='in_flight' and leased_by=$2 and attempt=$3
            and lease_expires_at>now()",
    )
    .bind(operation.id)
    .bind(&operation.leased_by)
    .bind(operation.attempt)
    .bind(&checkpoint)
    .execute(&mut *transaction)
    .await
    .map_err(|error| CheckpointSaveError::Database(error.into()))?
    .rows_affected();
    if changed != 1 {
        return Err(CheckpointSaveError::LeaseLost);
    }
    transaction.commit().await.map_err(|error| {
        CheckpointSaveError::Database(PersistenceError::ambiguous_commit(error))
    })?;
    Ok(observed)
}

/// Durably records one immutable inventory-provider result under the live lease.
///
/// Repeating the same key and value is idempotent. Reusing a key with different
/// content is a checkpoint conflict. This monotonic journal makes each provider
/// result durable before the handler starts the next external effect.
pub async fn record_inventory_result(
    store: &Store,
    operation: &LeasedOperation,
    result_key: &str,
    result: &Value,
) -> Result<(), CheckpointSaveError> {
    if result_key.is_empty() || result_key.len() > 64 {
        return Err(CheckpointSaveError::Conflict);
    }
    let mut transaction = store
        .pool()
        .begin()
        .await
        .map_err(|error| CheckpointSaveError::Database(error.into()))?;
    let existing = sqlx::query_scalar::<_, Option<Value>>(
        "select checkpoint from control.operations
          where id=$1 and state='in_flight' and leased_by=$2 and attempt=$3
            and lease_expires_at>now() for update",
    )
    .bind(operation.id)
    .bind(&operation.leased_by)
    .bind(operation.attempt)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| CheckpointSaveError::Database(error.into()))?
    .ok_or(CheckpointSaveError::LeaseLost)?;
    let mut checkpoint = existing.unwrap_or_else(|| json!({"inventory_results":{}}));
    let object = checkpoint
        .as_object_mut()
        .ok_or(CheckpointSaveError::Conflict)?;
    if object.contains_key("callbacks") {
        return Err(CheckpointSaveError::Conflict);
    }
    let results = object
        .entry("inventory_results")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or(CheckpointSaveError::Conflict)?;
    match results.get(result_key) {
        Some(existing) if existing == result => {}
        Some(_) => return Err(CheckpointSaveError::Conflict),
        None => {
            results.insert(result_key.to_owned(), result.clone());
            let changed = sqlx::query(
                "update control.operations set checkpoint=$4
                  where id=$1 and state='in_flight' and leased_by=$2 and attempt=$3
                    and lease_expires_at>now()",
            )
            .bind(operation.id)
            .bind(&operation.leased_by)
            .bind(operation.attempt)
            .bind(&checkpoint)
            .execute(&mut *transaction)
            .await
            .map_err(|error| CheckpointSaveError::Database(error.into()))?
            .rows_affected();
            if changed != 1 {
                return Err(CheckpointSaveError::LeaseLost);
            }
        }
    }
    transaction
        .commit()
        .await
        .map_err(|error| CheckpointSaveError::Database(PersistenceError::ambiguous_commit(error)))
}

/// Seals a monotonic inventory-result journal with its immutable callbacks.
pub async fn finalize_inventory_checkpoint(
    store: &Store,
    operation: &LeasedOperation,
    callbacks: &Value,
) -> Result<Value, CheckpointSaveError> {
    if !callbacks
        .as_array()
        .is_some_and(|items| !items.is_empty() && items.len() <= 2)
    {
        return Err(CheckpointSaveError::Conflict);
    }
    let mut transaction = store
        .pool()
        .begin()
        .await
        .map_err(|error| CheckpointSaveError::Database(error.into()))?;
    let existing = sqlx::query_scalar::<_, Option<Value>>(
        "select checkpoint from control.operations
          where id=$1 and state='in_flight' and leased_by=$2 and attempt=$3
            and lease_expires_at>now() for update",
    )
    .bind(operation.id)
    .bind(&operation.leased_by)
    .bind(operation.attempt)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| CheckpointSaveError::Database(error.into()))?
    .ok_or(CheckpointSaveError::LeaseLost)?;
    let mut checkpoint = existing.unwrap_or_else(|| json!({}));
    let object = checkpoint
        .as_object_mut()
        .ok_or(CheckpointSaveError::Conflict)?;
    match object.get("callbacks") {
        Some(existing) if existing == callbacks => {}
        Some(_) => return Err(CheckpointSaveError::Conflict),
        None => {
            object.insert("callbacks".into(), callbacks.clone());
            let changed = sqlx::query(
                "update control.operations set checkpoint=$4
                  where id=$1 and state='in_flight' and leased_by=$2 and attempt=$3
                    and lease_expires_at>now()",
            )
            .bind(operation.id)
            .bind(&operation.leased_by)
            .bind(operation.attempt)
            .bind(&checkpoint)
            .execute(&mut *transaction)
            .await
            .map_err(|error| CheckpointSaveError::Database(error.into()))?
            .rows_affected();
            if changed != 1 {
                return Err(CheckpointSaveError::LeaseLost);
            }
        }
    }
    transaction.commit().await.map_err(|error| {
        CheckpointSaveError::Database(PersistenceError::ambiguous_commit(error))
    })?;
    Ok(checkpoint)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn extraction_usage_is_a_closed_database_vocabulary() {
        assert_eq!(
            [
                ExtractionUsage::AzureInvoicePages.as_str(),
                ExtractionUsage::AzureInventoryImages.as_str(),
                ExtractionUsage::InventoryAiImages.as_str(),
            ],
            [
                "azure_invoice_pages",
                "azure_inventory_images",
                "inventory_ai_images",
            ]
        );
        assert_eq!(
            [
                ExtractionModule::AzureInvoice.as_str(),
                ExtractionModule::AzureInventoryLabel.as_str(),
                ExtractionModule::InventoryAiFallback.as_str(),
            ],
            [
                "azure-invoice-extraction",
                "azure-label-extraction",
                "inventory-ai-fallback",
            ]
        );
    }

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn usage_reservation_replays_once_and_rolls_back_an_over_limit_attempt() {
        let database_url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for disposable PostgreSQL");
        let store = Store::connect(&database_url).await.unwrap();
        let mut migrator = sqlx::migrate!("../../migrations");
        migrator.dangerous_set_table_name("public._sqlx_migrations");
        migrator.run(store.pool()).await.unwrap();

        let actor = Uuid::new_v4();
        let workshop = Uuid::new_v4();
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(actor)
            .bind(format!("worker-extraction-{actor}@example.test"))
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query(
            "insert into control.workshops(id,slug,display_name,time_zone)
             values($1,$2,'Extraction usage','Europe/Paris')",
        )
        .bind(workshop)
        .bind(format!("worker-extraction-{}", workshop.simple()))
        .execute(store.pool())
        .await
        .unwrap();

        let insert_operation = |operation: Uuid| {
            sqlx::query(
                "insert into control.operations(
                   id,kind,queue,workshop_id,payload,requested_by,correlation_id,idempotency_key
                 ) values($1,'inventory.capture.extract','inventory-capture',$2,$3,$4,$5,$6)",
            )
            .bind(operation)
            .bind(workshop)
            .bind(json!({"capture_id":Uuid::new_v4()}))
            .bind(actor)
            .bind(Uuid::new_v4())
            .bind(format!("worker-extraction-usage:{operation}"))
        };
        let admitted = Uuid::new_v4();
        insert_operation(admitted)
            .execute(store.pool())
            .await
            .unwrap();
        reserve_usage(
            &store,
            admitted,
            workshop,
            ExtractionUsage::AzureInventoryImages,
            3,
            5,
        )
        .await
        .unwrap();
        assert_eq!(
            reserve_usage(
                &store,
                admitted,
                workshop,
                ExtractionUsage::AzureInventoryImages,
                4,
                5,
            )
            .await,
            Err(ExtractionPersistenceError::ReservationMismatch)
        );
        reserve_usage(
            &store,
            admitted,
            workshop,
            ExtractionUsage::AzureInventoryImages,
            3,
            5,
        )
        .await
        .unwrap();

        let rejected = Uuid::new_v4();
        insert_operation(rejected)
            .execute(store.pool())
            .await
            .unwrap();
        assert_eq!(
            reserve_usage(
                &store,
                rejected,
                workshop,
                ExtractionUsage::AzureInventoryImages,
                3,
                5,
            )
            .await,
            Err(ExtractionPersistenceError::LimitExceeded)
        );

        let counter: i64 = sqlx::query_scalar(
            "select quantity from control.usage_counters
              where workshop_id=$1 and metric='azure_inventory_images'",
        )
        .bind(workshop)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(
            counter, 3,
            "replay or rejection changed the admitted counter"
        );
        let reservations: i64 = sqlx::query_scalar(
            "select count(*) from control.usage_reservations
              where workshop_id=$1 and metric='azure_inventory_images'",
        )
        .bind(workshop)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(
            reservations, 1,
            "over-limit reservation was not rolled back"
        );

        let concurrent_a = Uuid::new_v4();
        let concurrent_b = Uuid::new_v4();
        for operation in [concurrent_a, concurrent_b] {
            insert_operation(operation)
                .execute(store.pool())
                .await
                .unwrap();
        }
        let (first, second) = tokio::join!(
            reserve_usage(
                &store,
                concurrent_a,
                workshop,
                ExtractionUsage::InventoryAiImages,
                3,
                5,
            ),
            reserve_usage(
                &store,
                concurrent_b,
                workshop,
                ExtractionUsage::InventoryAiImages,
                3,
                5,
            )
        );
        assert!(matches!(
            (&first, &second),
            (Ok(()), Err(ExtractionPersistenceError::LimitExceeded))
                | (Err(ExtractionPersistenceError::LimitExceeded), Ok(()))
        ));
        let concurrent_quantity: i64 = sqlx::query_scalar(
            "select quantity from control.usage_counters
              where workshop_id=$1 and metric='inventory_ai_images'",
        )
        .bind(workshop)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(concurrent_quantity, 3);

        sqlx::query(
            "delete from control.provider_rate_limits where provider='azure_document_analyze'",
        )
        .execute(store.pool())
        .await
        .unwrap();
        let interval = Duration::from_secs(1);
        let (first_slot, second_slot) = tokio::join!(
            claim_azure_submission_slot(&store, interval),
            claim_azure_submission_slot(&store, interval)
        );
        let mut delays = [first_slot.unwrap(), second_slot.unwrap()];
        delays.sort_unstable();
        assert!(delays[0] < Duration::from_millis(250));
        assert!(delays[1] > Duration::from_millis(700));
    }

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn inventory_journal_is_immutable_and_fenced_by_the_exact_live_lease() {
        let database_url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for disposable PostgreSQL");
        let store = Store::connect(&database_url).await.unwrap();
        let mut migrator = sqlx::migrate!("../../migrations");
        migrator.dangerous_set_table_name("public._sqlx_migrations");
        migrator.run(store.pool()).await.unwrap();

        let actor = Uuid::new_v4();
        let workshop = Uuid::new_v4();
        let operation_id = Uuid::new_v4();
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(actor)
            .bind(format!("worker-extraction-journal-{actor}@example.test"))
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query(
            "insert into control.workshops(id,slug,display_name,time_zone)
             values($1,$2,'Extraction journal','Europe/Paris')",
        )
        .bind(workshop)
        .bind(format!("worker-extraction-journal-{}", workshop.simple()))
        .execute(store.pool())
        .await
        .unwrap();
        sqlx::query(
            "insert into control.operations(
               id,kind,queue,workshop_id,payload,requested_by,correlation_id,idempotency_key,
               state,attempt,leased_by,lease_expires_at
             ) values($1,'inventory.capture.extract','inventory-capture',$2,$3,$4,$5,$6,
               'in_flight',1,'journal-worker',now()+interval '60 seconds')",
        )
        .bind(operation_id)
        .bind(workshop)
        .bind(json!({"capture_id":Uuid::new_v4(),"assets":[]}))
        .bind(actor)
        .bind(Uuid::new_v4())
        .bind(format!("worker-extraction-journal:{operation_id}"))
        .execute(store.pool())
        .await
        .unwrap();
        let operation = LeasedOperation {
            id: operation_id,
            kind: "inventory.capture.extract".into(),
            workshop_id: Some(workshop),
            target_user_id: None,
            desired_epoch: None,
            payload: json!({"capture_id":Uuid::new_v4(),"assets":[]}),
            attempt: 1,
            max_attempts: 3,
            leased_by: "journal-worker".into(),
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        };

        assert!(
            resolve_inventory_admission(&store, &operation, InventoryAdmission::AzureLabel, true,)
                .await
                .unwrap()
        );
        assert!(
            resolve_inventory_admission(&store, &operation, InventoryAdmission::AzureLabel, false,)
                .await
                .unwrap(),
            "a configuration flip must replay the durable admission"
        );
        let normalized = json!({"ocr_tokens":[],"codes":[],"candidates":[]});
        record_inventory_result(&store, &operation, "asset-1", &normalized)
            .await
            .unwrap();
        record_inventory_result(&store, &operation, "asset-1", &normalized)
            .await
            .unwrap();
        assert!(matches!(
            record_inventory_result(&store, &operation, "asset-1", &json!({"changed":true})).await,
            Err(CheckpointSaveError::Conflict)
        ));

        let mut wrong_owner = operation.clone();
        wrong_owner.leased_by = "other-worker".into();
        assert!(matches!(
            inventory_checkpoint(&store, &wrong_owner).await,
            Err(CheckpointSaveError::LeaseLost)
        ));
        assert!(matches!(
            record_inventory_result(&store, &wrong_owner, "asset-2", &normalized).await,
            Err(CheckpointSaveError::LeaseLost)
        ));
        let mut wrong_attempt = operation.clone();
        wrong_attempt.attempt += 1;
        assert!(matches!(
            record_inventory_result(&store, &wrong_attempt, "asset-2", &normalized).await,
            Err(CheckpointSaveError::LeaseLost)
        ));
        assert!(matches!(
            finalize_inventory_checkpoint(&store, &wrong_owner, &json!([{"kind":"ocr"}])).await,
            Err(CheckpointSaveError::LeaseLost)
        ));

        sqlx::query(
            "update control.operations set lease_expires_at=now()-interval '1 second' where id=$1",
        )
        .bind(operation_id)
        .execute(store.pool())
        .await
        .unwrap();
        assert!(matches!(
            record_inventory_result(&store, &operation, "asset-2", &normalized).await,
            Err(CheckpointSaveError::LeaseLost)
        ));
        assert!(matches!(
            finalize_inventory_checkpoint(&store, &operation, &json!([{"kind":"ocr"}])).await,
            Err(CheckpointSaveError::LeaseLost)
        ));

        sqlx::query("update control.operations set lease_expires_at=now()+interval '60 seconds' where id=$1")
            .bind(operation_id)
            .execute(store.pool())
            .await
            .unwrap();
        let callbacks = json!([{"kind":"ocr","state":"succeeded"}]);
        let sealed = finalize_inventory_checkpoint(&store, &operation, &callbacks)
            .await
            .unwrap();
        assert_eq!(sealed["callbacks"], callbacks);
        assert_eq!(
            finalize_inventory_checkpoint(&store, &operation, &callbacks)
                .await
                .unwrap(),
            sealed,
            "finalization replay must be idempotent"
        );
        assert!(matches!(
            finalize_inventory_checkpoint(
                &store,
                &operation,
                &json!([{"kind":"ocr","state":"failed"}]),
            )
            .await,
            Err(CheckpointSaveError::Conflict)
        ));
    }
}
