//! Startup publication workflows added for the driver's persistence cutover.
//!
//! The guard tests need no database. The PostgreSQL cases create a disposable
//! migrated database per test through `CONTROL_TEST_ADMIN_URL`.

use control_persistence::Store;
use control_persistence::driver_route_set_startup_publication::{
    StartupPublicationError, StartupPublicationLease, abandon, abort_prepublication,
    discover_abandoned, startup_protocol_ready,
};
use serde_json::json;
use sqlx::AssertSqlSafe;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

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

struct Fixture {
    store: Store,
    admin: sqlx::PgPool,
    database_name: String,
}

impl Fixture {
    async fn cleanup(self) {
        drop(self.store);
        sqlx::query(
            "select pg_terminate_backend(pid) from pg_stat_activity
             where datname=$1 and pid<>pg_backend_pid()",
        )
        .bind(&self.database_name)
        .execute(&self.admin)
        .await
        .expect("terminate startup publication test clients");
        sqlx::query(AssertSqlSafe(format!(
            "drop database \"{}\"",
            self.database_name
        )))
        .execute(&self.admin)
        .await
        .expect("drop startup publication test database");
    }
}

async fn fixture() -> Fixture {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL")
        .expect("disposable PostgreSQL admin URL for startup publication test");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect PostgreSQL administrator");
    sqlx::query(
        "do $$ begin
           if not exists(select 1 from pg_roles where rolname='control_driver_ledger') then
             create role control_driver_ledger nologin nosuperuser nobypassrls;
           end if;
           if not exists(select 1 from pg_roles where rolname='odoo') then
             create role odoo nologin;
           end if;
           if not exists(select 1 from pg_roles where rolname='postgres') then
             create role postgres nologin superuser;
           end if;
         end $$",
    )
    .execute(&admin)
    .await
    .expect("create startup publication parent roles");
    let database_name = format!("driver_startup_publication_{}", Uuid::new_v4().simple());
    sqlx::query(AssertSqlSafe(format!(
        "create database \"{database_name}\""
    )))
    .execute(&admin)
    .await
    .expect("create startup publication test database");
    let slash = admin_url.rfind('/').expect("admin URL database path");
    let database_url = format!("{}{database_name}", &admin_url[..=slash]);
    let store = Store::connect(&database_url)
        .await
        .expect("connect startup publication test database");
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
        .run(store.pool())
        .await
        .expect("migrate startup publication test database");
    Fixture {
        store,
        admin,
        database_name,
    }
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn startup_readiness_is_active_on_a_migrated_database() {
    let fixture = fixture().await;
    assert!(
        startup_protocol_ready(&fixture.store).await.unwrap(),
        "migration 0057 activates the protocol for every migrated database"
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn abandoned_discovery_is_empty_and_unknown_publications_are_not_found() {
    let fixture = fixture().await;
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
    let fixture = fixture().await;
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
