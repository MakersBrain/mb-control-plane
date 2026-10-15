//! Startup publication workflows added for the driver's persistence cutover.
//!
//! The guard tests need no database. The PostgreSQL cases use a disposable
//! migrated database per test (see `support/disposable_database.rs`).

use control_persistence::Store;
use control_persistence::driver_route_set_startup_publication::{
    StartupPublicationError, StartupPublicationLease, abandon, abort_prepublication,
    discover_abandoned, startup_protocol_ready,
};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[path = "support/disposable_database.rs"]
mod disposable_database;
use disposable_database::fixture;

fn lease() -> StartupPublicationLease {
    StartupPublicationLease {
        publication_id: Uuid::new_v4(),
        effect_run_id: Uuid::new_v4(),
        boot_id: Uuid::new_v4(),
        instance_owner: Uuid::new_v4(),
        execution_token: Uuid::new_v4(),
        global_lease_token: Uuid::new_v4(),
        route_lease_token: Uuid::new_v4(),
        global_fence_token: 1,
        snapshot_count: 0,
        ttl_seconds: 60,
    }
}

fn unreachable_store() -> Store {
    Store::from_existing_pool(
        PgPoolOptions::new()
            .connect_lazy("postgres://nobody:none@127.0.0.1:1/none")
            .expect("lazy pool"),
    )
}

#[tokio::test]
async fn discovery_and_abandon_reject_invalid_requests_before_any_query() {
    let store = unreachable_store();
    for limit in [0, -1, 101] {
        assert_eq!(
            discover_abandoned(&store, limit).await.unwrap_err(),
            StartupPublicationError::InvalidRequest
        );
    }
    assert_eq!(
        abandon(&store, Uuid::nil()).await.unwrap_err(),
        StartupPublicationError::InvalidRequest
    );
}

#[tokio::test]
async fn abort_rejects_an_invalid_lease_before_any_query() {
    let store = unreachable_store();
    let mut invalid = lease();
    invalid.global_fence_token = 0;
    assert_eq!(
        abort_prepublication(&store, &invalid, &json!({}))
            .await
            .unwrap_err(),
        StartupPublicationError::InvalidRequest
    );
    let mut invalid = lease();
    invalid.ttl_seconds = 59;
    assert_eq!(
        abort_prepublication(&store, &invalid, &json!({}))
            .await
            .unwrap_err(),
        StartupPublicationError::InvalidRequest
    );
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn startup_readiness_is_active_on_a_migrated_database() {
    let fixture = fixture("driver_startup_publication").await;
    assert!(
        startup_protocol_ready(&fixture.store).await.unwrap(),
        "migration 0057 activates the protocol for every migrated database"
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn abandoned_discovery_is_empty_and_unknown_publications_are_not_found() {
    let fixture = fixture("driver_startup_publication").await;
    assert!(
        discover_abandoned(&fixture.store, 100)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        abandon(&fixture.store, Uuid::new_v4()).await.unwrap(),
        "not_found"
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn prepublication_abort_without_matching_authority_changes_nothing() {
    let fixture = fixture("driver_startup_publication").await;
    let aborted = abort_prepublication(
        &fixture.store,
        &lease(),
        &json!({"selector":"generations/boot-live","candidate_absent":true}),
    )
    .await
    .unwrap();
    assert!(!aborted, "an unknown publication has no authority to abort");
    fixture.cleanup().await;
}
