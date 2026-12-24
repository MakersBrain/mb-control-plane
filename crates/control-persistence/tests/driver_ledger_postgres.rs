//! What the deployment driver writes, as its own `control_driver` role: every
//! action in its operation ledger, and the progress of a leased operation.

use control_persistence::Store;
use control_persistence::driver_postgres::{
    FLEET_ACTION, LEDGER_ACTIONS, admit_driver_operation, finish_driver_operation,
    record_operation_progress, retry_driver_operation,
};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[path = "support/disposable_database.rs"]
mod disposable_database;
use disposable_database::{Fixture, fixture};

async fn insert_workshop(fixture: &Fixture) -> Uuid {
    let workshop = Uuid::new_v4();
    sqlx::query(
        "insert into control.workshops(id,slug,display_name,time_zone)
         values($1,$2,'Driver fixture','Europe/Paris')",
    )
    .bind(workshop)
    .bind(format!("driver-{}", workshop.simple()))
    .execute(fixture.store.pool())
    .await
    .expect("insert workshop");
    workshop
}

async fn connect_as_driver(fixture: &Fixture) -> PgPool {
    PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("set role control_driver")
                    .execute(connection)
                    .await
                    .map(|_| ())
            })
        })
        .connect_with((*fixture.store.pool().connect_options()).clone())
        .await
        .expect("connect as control_driver")
}

/// Runs each action through a failed attempt, a retry and a success, as the
/// `control_driver` role, so its grants are covered as well as the checks.
#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_ADMIN_URL"]
async fn every_driver_action_is_admitted_retried_and_finished() {
    let fixture = fixture("driver_ledger").await;
    let workshop = insert_workshop(&fixture).await;
    let driver = connect_as_driver(&fixture).await;
    let digest = "0".repeat(64);
    let response = serde_json::json!({"outcome": "applied"});
    let mut refused = Vec::new();
    for &action in LEDGER_ACTIONS {
        let scope = (action != FLEET_ACTION).then_some(workshop);
        let key = format!("test:{action}");
        let attempts = async {
            let earlier = admit_driver_operation(&driver, scope, action, &key, &digest).await?;
            assert!(earlier.is_none(), "{action} is new");
            let failure = Some("runtime_failed");
            assert!(
                finish_driver_operation(&driver, scope, action, &key, "failed", None, failure)
                    .await?
            );
            retry_driver_operation(&driver, scope, action, &key).await?;
            assert!(
                finish_driver_operation(
                    &driver,
                    scope,
                    action,
                    &key,
                    "succeeded",
                    Some(&response),
                    None
                )
                .await?
            );
            admit_driver_operation(&driver, scope, action, &key, &digest).await
        }
        .await;
        match attempts {
            Ok(replay) => {
                let replay = replay.expect("a finished action is replayed");
                assert_eq!(replay.state, "succeeded", "{action}");
                assert_eq!(replay.response.as_ref(), Some(&response), "{action}");
            }
            Err(_) => refused.push(action),
        }
    }
    driver.close().await;
    fixture.cleanup().await;
    assert!(refused.is_empty(), "the ledger refused {refused:?}");
}

/// Only the attempt holding the operation may move its progress, and only for
/// its own workshop.
#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_ADMIN_URL"]
async fn progress_is_recorded_for_the_leased_attempt_only() {
    let fixture = fixture("driver_progress").await;
    let workshop = insert_workshop(&fixture).await;
    let other = insert_workshop(&fixture).await;
    let operation = Uuid::new_v4();
    sqlx::query(
        "insert into control.operations(id,workshop_id,kind,queue,state,attempt,
                                        idempotency_key,correlation_id,payload,
                                        leased_by,lease_expires_at)
         values($1,$2,'tenant.provision','tenant-lifecycle','in_flight',2,'progress',$1,'{}',
                'worker-1',now()+interval '5 minutes')",
    )
    .bind(operation)
    .bind(workshop)
    .execute(fixture.store.pool())
    .await
    .expect("insert operation");
    let driver = connect_as_driver(&fixture).await;
    let store = Store::from_existing_pool(driver.clone()).worker_tenant_scope();
    let mut recorded = Vec::new();
    for (scope, attempt, percent) in [(workshop, 2, 40), (workshop, 1, 70), (other, 2, 80)] {
        let message = "Setting up Odoo: module 37 of 92";
        recorded.push(
            record_operation_progress(
                &store, scope, operation, attempt, percent, "modules", message,
            )
            .await,
        );
    }
    let progress: (i16, Option<String>, Option<String>, bool) = sqlx::query_as(
        "select progress_percent,progress_phase,progress_message,progress_updated_at is not null
         from control.operations where id=$1",
    )
    .bind(operation)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read progress");
    driver.close().await;
    fixture.cleanup().await;
    assert_eq!(recorded, [Ok(true), Ok(false), Ok(false)]);
    assert_eq!(
        progress,
        (
            40,
            Some("modules".into()),
            Some("Setting up Odoo: module 37 of 92".into()),
            true
        )
    );
}
