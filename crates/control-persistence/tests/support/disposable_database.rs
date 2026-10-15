//! A migrated, per-test PostgreSQL database created through `CONTROL_TEST_ADMIN_URL`.
//!
//! Include with `#[path = "support/disposable_database.rs"] mod disposable_database;`.

use control_persistence::Store;
use sqlx::AssertSqlSafe;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

pub struct Fixture {
    pub store: Store,
    pub admin: sqlx::PgPool,
    database_name: String,
}

impl Fixture {
    pub async fn cleanup(self) {
        drop(self.store);
        sqlx::query(
            "select pg_terminate_backend(pid) from pg_stat_activity
             where datname=$1 and pid<>pg_backend_pid()",
        )
        .bind(&self.database_name)
        .execute(&self.admin)
        .await
        .expect("terminate disposable database clients");
        sqlx::query(AssertSqlSafe(format!(
            "drop database \"{}\"",
            self.database_name
        )))
        .execute(&self.admin)
        .await
        .expect("drop disposable database");
    }
}

/// Creates and migrates `<prefix>_<uuid>`, installing the parent roles the
/// migrations and driver workflows expect when they are absent.
pub async fn fixture(prefix: &str) -> Fixture {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL")
        .expect("disposable PostgreSQL admin URL for a persistence test");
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
    .expect("create parent roles");
    let database_name = format!("{prefix}_{}", Uuid::new_v4().simple());
    sqlx::query(AssertSqlSafe(format!(
        "create database \"{database_name}\""
    )))
    .execute(&admin)
    .await
    .expect("create disposable database");
    let slash = admin_url.rfind('/').expect("admin URL database path");
    let database_url = format!("{}{database_name}", &admin_url[..=slash]);
    let store = Store::connect(&database_url)
        .await
        .expect("connect disposable database");
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
        .run(store.pool())
        .await
        .expect("migrate disposable database");
    Fixture {
        store,
        admin,
        database_name,
    }
}
