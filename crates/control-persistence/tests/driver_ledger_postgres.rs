//! The driver's operation ledger must accept every action the driver records.

use control_persistence::driver_postgres::{
    FLEET_ACTION, LEDGER_ACTIONS, admit_driver_operation, finish_driver_operation,
    retry_driver_operation,
};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[path = "support/disposable_database.rs"]
mod disposable_database;
use disposable_database::fixture;

/// Runs each action through a failed attempt, a retry and a success, as the
/// `control_driver` role, so its grants are covered as well as the checks.
#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_ADMIN_URL"]
async fn every_driver_action_is_admitted_retried_and_finished() {
    let fixture = fixture("driver_ledger").await;
    let workshop = Uuid::new_v4();
    sqlx::query(
        "insert into control.workshops(id,slug,display_name,time_zone)
         values($1,$2,'Driver ledger fixture','Europe/Paris')",
    )
    .bind(workshop)
    .bind(format!("ledger-{}", workshop.simple()))
    .execute(fixture.store.pool())
    .await
    .expect("insert workshop");
    let driver = PgPoolOptions::new()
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
        .expect("connect as control_driver");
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
