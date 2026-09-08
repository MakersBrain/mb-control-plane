use std::time::Duration;

use control_persistence::{
    CheckpointSaveError, LeaseRenewal, LeasedOperation, OperationOutcome, OperationStoreError,
    Store, W3cTraceContext, lock_current_operation_lease,
};
use serde_json::{Value, json};
use uuid::Uuid;

async fn store() -> Store {
    let url = std::env::var("CONTROL_TEST_DATABASE_URL")
        .expect("CONTROL_TEST_DATABASE_URL for disposable migrated PostgreSQL");
    Store::connect(&url).await.expect("connect test PostgreSQL")
}

#[tokio::test]
#[ignore = "requires a disposable migrated CONTROL_TEST_DATABASE_URL"]
async fn an_expired_operation_lease_cannot_be_resurrected() {
    let store = store().await;
    let operation = Uuid::new_v4();
    let owner = format!("lease-expiry-test-{}", Uuid::new_v4());
    sqlx::query(
        "insert into control.operations(
            id,kind,queue,payload,correlation_id,idempotency_key,state,
            attempt,leased_by,lease_expires_at
         ) values($1,'privacy.retention','privacy-operations','{}',$2,$3,
            'in_flight',3,$4,now()-interval '1 second')",
    )
    .bind(operation)
    .bind(Uuid::new_v4())
    .bind(format!("expired-lease:{operation}"))
    .bind(&owner)
    .execute(store.pool())
    .await
    .unwrap();
    let before = sqlx::query_scalar::<_, time::OffsetDateTime>(
        "select lease_expires_at from control.operations where id=$1",
    )
    .bind(operation)
    .fetch_one(store.pool())
    .await
    .unwrap();
    let stale = LeasedOperation {
        id: operation,
        kind: "privacy.retention".into(),
        workshop_id: None,
        target_user_id: None,
        desired_epoch: None,
        payload: json!({}),
        attempt: 3,
        max_attempts: 5,
        leased_by: owner.clone(),
        reconciling: false,
        trace_parent: None,
        trace_state: None,
    };

    assert_eq!(
        store.renew_lease(operation, &owner, 3).await.unwrap(),
        LeaseRenewal::Lost
    );
    assert!(matches!(
        store
            .save_operation_checkpoint(&stale, &json!({"phase":"stale"}))
            .await,
        Err(CheckpointSaveError::LeaseLost)
    ));
    assert!(matches!(
        store.finish(&stale, OperationOutcome::Succeeded).await,
        Err(OperationStoreError::LeaseLost)
    ));
    let after = sqlx::query_scalar::<_, time::OffsetDateTime>(
        "select lease_expires_at from control.operations where id=$1",
    )
    .bind(operation)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(after, before);
    let state = sqlx::query_as::<_, (String, Option<Value>)>(
        "select state,checkpoint from control.operations where id=$1",
    )
    .bind(operation)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(state, ("in_flight".into(), None));

    let new_owner = format!("lease-takeover-test-{}", Uuid::new_v4());
    sqlx::query(
        "update control.operations set attempt=4,leased_by=$2,
            lease_expires_at=now()+interval '60 seconds' where id=$1",
    )
    .bind(operation)
    .bind(&new_owner)
    .execute(store.pool())
    .await
    .unwrap();
    assert!(matches!(
        store.finish(&stale, OperationOutcome::Succeeded).await,
        Err(OperationStoreError::LeaseLost)
    ));
    let current = LeasedOperation {
        attempt: 4,
        leased_by: new_owner,
        reconciling: true,
        ..stale.clone()
    };
    let checkpoint = json!({"phase":"current"});
    store
        .save_operation_checkpoint(&current, &checkpoint)
        .await
        .unwrap();
    store
        .save_operation_checkpoint(&current, &checkpoint)
        .await
        .expect("an exact checkpoint replay must be idempotent");
    assert!(matches!(
        store
            .save_operation_checkpoint(&current, &json!({"phase":"different"}))
            .await,
        Err(CheckpointSaveError::Conflict)
    ));
    assert!(matches!(
        store
            .save_operation_checkpoint(&stale, &json!({"phase":"different"}))
            .await,
        Err(CheckpointSaveError::LeaseLost)
    ));
    store
        .finish(&current, OperationOutcome::Succeeded)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires a disposable migrated CONTROL_TEST_DATABASE_URL"]
async fn concurrent_checkpoint_writers_are_idempotent_or_conflicting() {
    let store = store().await;
    let operation_id = Uuid::new_v4();
    let owner = format!("checkpoint-race-owner-{}", Uuid::new_v4());
    sqlx::query(
        "insert into control.operations(
            id,kind,queue,payload,correlation_id,idempotency_key,state,
            attempt,leased_by,lease_expires_at
         ) values($1,'inventory.capture.extract','inventory-capture','{}',$2,$3,
            'in_flight',1,$4,now()+interval '60 seconds')",
    )
    .bind(operation_id)
    .bind(Uuid::new_v4())
    .bind(format!("checkpoint-race:{operation_id}"))
    .bind(&owner)
    .execute(store.pool())
    .await
    .unwrap();
    let operation = LeasedOperation {
        id: operation_id,
        kind: "inventory.capture.extract".into(),
        workshop_id: None,
        target_user_id: None,
        desired_epoch: None,
        payload: json!({}),
        attempt: 1,
        max_attempts: 5,
        leased_by: owner,
        reconciling: false,
        trace_parent: None,
        trace_state: None,
    };
    let first = json!({"callbacks":[{"operation_key":"first"}]});
    let second = json!({"callbacks":[{"operation_key":"second"}]});

    let (first_result, second_result) = tokio::join!(
        store.save_operation_checkpoint(&operation, &first),
        store.save_operation_checkpoint(&operation, &second),
    );
    assert!(matches!(
        (&first_result, &second_result),
        (Ok(()), Err(CheckpointSaveError::Conflict)) | (Err(CheckpointSaveError::Conflict), Ok(()))
    ));
}

#[tokio::test]
#[ignore = "requires a disposable migrated CONTROL_TEST_DATABASE_URL"]
async fn terminal_cleanup_lock_serializes_expired_lease_takeover() {
    let store = store().await;
    let operation_id = Uuid::new_v4();
    let queue = format!("lease-cleanup-race-{operation_id}");
    let stale_owner = format!("lease-cleanup-owner-{}", Uuid::new_v4());
    sqlx::query(
        "insert into control.operations(
            id,kind,queue,payload,correlation_id,idempotency_key,state,
            attempt,leased_by,lease_expires_at
         ) values($1,'privacy.retention',$2,'{}',$3,$4,
            'in_flight',3,$5,clock_timestamp()+interval '250 milliseconds')",
    )
    .bind(operation_id)
    .bind(&queue)
    .bind(Uuid::new_v4())
    .bind(format!("cleanup-lock-race:{operation_id}"))
    .bind(&stale_owner)
    .execute(store.pool())
    .await
    .unwrap();
    let stale = LeasedOperation {
        id: operation_id,
        kind: "privacy.retention".into(),
        workshop_id: None,
        target_user_id: None,
        desired_epoch: None,
        payload: json!({}),
        attempt: 3,
        max_attempts: 5,
        leased_by: stale_owner,
        reconciling: false,
        trace_parent: None,
        trace_state: None,
    };

    let mut cleanup = store.begin().await.unwrap();
    assert!(
        lock_current_operation_lease(&mut cleanup, &stale)
            .await
            .unwrap(),
        "terminal cleanup must acquire the original live authority"
    );
    tokio::time::sleep(Duration::from_millis(400)).await;

    let claimant_owner = format!("lease-cleanup-claimant-{}", Uuid::new_v4());
    assert!(
        tokio::time::timeout(Duration::from_secs(2), store.lease(&queue, &claimant_owner),)
            .await
            .expect("the claimant query must remain responsive")
            .unwrap()
            .is_none(),
        "skip-locked takeover must not claim a row held by terminal cleanup"
    );

    sqlx::query(
        "update control.operations set progress_phase='terminal_cleanup_recorded'
         where id=$1",
    )
    .bind(operation_id)
    .execute(&mut *cleanup)
    .await
    .unwrap();
    cleanup.commit().await.unwrap();

    let claimed =
        tokio::time::timeout(Duration::from_secs(2), store.lease(&queue, &claimant_owner))
            .await
            .expect("takeover must finish after cleanup commits")
            .unwrap()
            .expect("the expired operation must be reclaimed");
    assert_eq!(claimed.id, operation_id);
    assert_eq!(claimed.attempt, 4);
    assert!(claimed.reconciling);
    assert_eq!(claimed.leased_by, claimant_owner);
    let progress_phase = sqlx::query_scalar::<_, Option<String>>(
        "select progress_phase from control.operations where id=$1",
    )
    .bind(operation_id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(progress_phase.as_deref(), Some("terminal_cleanup_recorded"));

    let mut stale_check = store.begin().await.unwrap();
    assert!(
        !lock_current_operation_lease(&mut stale_check, &stale)
            .await
            .unwrap(),
        "the original attempt must not regain authority after takeover"
    );
    stale_check.rollback().await.unwrap();
    store
        .finish(&claimed, OperationOutcome::Succeeded)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires a disposable migrated CONTROL_TEST_DATABASE_URL"]
async fn terminal_disconnect_failure_is_admitted_again() {
    let store = store().await;
    let user = Uuid::new_v4();
    let workshop = Uuid::new_v4();
    let domain = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(user)
        .bind(format!("{user}@example.test"))
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Disconnect retry fixture','Europe/Paris')")
        .bind(workshop)
        .bind(format!("disconnect-retry-{}", workshop.simple()))
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.webshop_domains(id,workshop_id,hostname,verification_name,verification_value,routing_target,state,desired_state,last_error_class,redirect_target,created_by) values($1,$2,$3,$4,$5,'shops.makersbrain.com','action_required','disconnected','reconciliation_failed','platform.example.test',$6)")
        .bind(domain)
        .bind(workshop)
        .bind(format!("{}.example.test", domain.simple()))
        .bind(format!("_mb-challenge.{}.example.test", domain.simple()))
        .bind(format!("mb-verification={}", &domain.simple().to_string()[..32]))
        .bind(user)
        .execute(store.pool())
        .await
        .unwrap();

    assert_eq!(
        store
            .periodic_admission()
            .webshop_domains(W3cTraceContext::default())
            .await
            .unwrap(),
        1
    );
    let admitted = sqlx::query_as::<_, (String, String, Value)>(
        "select o.kind,o.state,o.payload from control.webshop_domains d
           join control.operations o on o.id=d.operation_id where d.id=$1",
    )
    .bind(domain)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(
        (admitted.0, admitted.1),
        ("webshop-domain.reconcile".into(), "pending".into())
    );
    assert_eq!(
        admitted
            .2
            .get("restore_platform_canonical")
            .and_then(Value::as_bool),
        Some(true)
    );
}

#[tokio::test]
#[ignore = "requires a disposable migrated CONTROL_TEST_DATABASE_URL"]
async fn terminal_email_domain_disconnect_is_admitted_again() {
    let store = store().await;
    let user = Uuid::new_v4();
    let workshop = Uuid::new_v4();
    let domain = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(user)
        .bind(format!("{user}@example.test"))
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Email disconnect retry fixture','Europe/Paris')")
        .bind(workshop)
        .bind(format!("email-disconnect-retry-{}", workshop.simple()))
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.webshop_email_domains(id,workshop_id,domain_name,state,desired_state,last_error_class,created_by) values($1,$2,$3,'action_required','disconnected','reconciliation_failed',$4)")
        .bind(domain)
        .bind(workshop)
        .bind(format!("{}.example.test", domain.simple()))
        .bind(user)
        .execute(store.pool())
        .await
        .unwrap();

    assert_eq!(
        store
            .periodic_admission()
            .webshop_email_domains(W3cTraceContext::default())
            .await
            .unwrap(),
        1
    );
    let admitted = sqlx::query_as::<_, (String, String)>(
        "select o.kind,o.state from control.webshop_email_domains d
           join control.operations o on o.id=d.operation_id where d.id=$1",
    )
    .bind(domain)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(
        admitted,
        ("webshop-email-domain.reconcile".into(), "pending".into())
    );
}
