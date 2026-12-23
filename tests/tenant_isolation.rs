//! Tenant isolation in the database.
//!
//! The schema has four roles. `control` owns it, `control_app` serves the
//! platform API and every worker, `control_tenant_api` serves workshop-scoped
//! requests and `control_driver` serves the deployment driver. Row-level
//! security limits the tenant API and the driver to the workshop named by the
//! transaction-local `control.workshop_id` setting.

use control_persistence::Store;
use sqlx::Acquire as _;
use sqlx::AssertSqlSafe;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

const RUNTIME_ROLES: &[&str] = &["control_app", "control_tenant_api", "control_driver"];

/// Tables whose rows belong to one workshop and are protected by RLS.
const PROTECTED_TABLES: &[&str] = &[
    "email_delivery_events",
    "email_suppressions",
    "invitations",
    "memberships",
    "outbox",
    "ownership_transfers",
    "webshop_domain_provider_deletion_attempts",
    "webshop_domains",
    "webshop_email_domains",
    "workshop_recovery_components",
    "workshop_recovery_points",
    "workshop_recovery_rehearsals",
];

fn database_url(admin_url: &str, database: &str) -> String {
    let mut url = url::Url::parse(admin_url).expect("CONTROL_TEST_ADMIN_URL must be a URL");
    url.set_path(database);
    url.to_string()
}

async fn create_runtime_roles(admin: &sqlx::PgPool) {
    for role in RUNTIME_ROLES {
        sqlx::query(AssertSqlSafe(format!(
            "do $roles$ begin
               if not exists(select 1 from pg_roles where rolname='{role}') then
                 create role {role} nologin nosuperuser nocreatedb nocreaterole noreplication nobypassrls;
               end if;
             end $roles$"
        )))
        .execute(admin)
        .await
        .expect("create runtime role");
    }
}

async fn as_role(
    pool: &sqlx::PgPool,
    role: &str,
    workshop: Option<Uuid>,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    assert!(RUNTIME_ROLES.contains(&role), "role must be curated");
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(AssertSqlSafe(format!("set local role {role}")))
        .execute(&mut *tx)
        .await
        .unwrap();
    // The migration owner's session may have row_security off; a runtime login
    // starts with it on.
    sqlx::query("set local row_security=on")
        .execute(&mut *tx)
        .await
        .unwrap();
    if let Some(workshop) = workshop {
        sqlx::query("select set_config('control.workshop_id',$1,true)")
            .bind(workshop.to_string())
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx
}

async fn visible(
    pool: &sqlx::PgPool,
    role: &str,
    workshop: Option<Uuid>,
    sql: &'static str,
    target: Uuid,
) -> bool {
    let mut tx = as_role(pool, role, workshop).await;
    let seen = sqlx::query_scalar::<_, bool>(sql)
        .bind(target)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    seen
}

async fn seed_workshop(store: &Store, label: &str) -> (Uuid, Uuid) {
    let workshop = Uuid::new_v4();
    let owner = Uuid::new_v4();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,$3,'Europe/Paris')")
        .bind(workshop)
        .bind(format!("isolation-{}", workshop.simple()))
        .bind(label)
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(owner)
        .bind(format!("{}@example.test", owner.simple()))
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.memberships(workshop_id,user_id,role) values($1,$2,'owner')")
        .bind(workshop)
        .bind(owner)
        .execute(store.pool())
        .await
        .unwrap();
    insert_invitation(store.pool(), workshop, owner)
        .await
        .expect("seed invitation");
    (workshop, owner)
}

async fn insert_invitation<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    workshop: Uuid,
    invited_by: Uuid,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    sqlx::query(
        "insert into control.invitations(id,workshop_id,email,role,invited_by,idempotency_key,expires_at,token_hash)
         values($1,$2,$1::text||'@example.test','viewer',$3,$4,now()+interval '1 day',$5)",
    )
    .bind(Uuid::new_v4())
    .bind(workshop)
    .bind(invited_by)
    .bind(Uuid::new_v4().to_string())
    .bind([Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat())
    .execute(executor)
    .await
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn tenant_roles_see_only_the_current_workshop() {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").expect("CONTROL_TEST_ADMIN_URL");
    let database = format!("control_isolation_{}", Uuid::new_v4().simple());
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .unwrap();
    create_runtime_roles(&admin).await;
    sqlx::query(AssertSqlSafe(format!("create database \"{database}\"")))
        .execute(&admin)
        .await
        .unwrap();
    let store = Store::connect(&database_url(&admin_url, &database))
        .await
        .unwrap();
    control_persistence::migrate_embedded_registry(&store)
        .await
        .unwrap();
    let pool = store.pool();

    // Every protected table has RLS on, and every non-app policy is bound to
    // the current workshop.
    let protected = sqlx::query_scalar::<_, String>(
        "select c.relname::text from pg_class c join pg_namespace n on n.oid=c.relnamespace
          where n.nspname='control' and c.relrowsecurity order by c.relname",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(protected, PROTECTED_TABLES);
    let unscoped = sqlx::query_scalar::<_, String>(
        "select policyname::text from pg_policies
          where schemaname='control' and not ('control_app' = any(roles))
            and coalesce(qual,'')||coalesce(with_check,'') not like '%current_workshop_id()%'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert!(
        unscoped.is_empty(),
        "policies without a workshop scope: {unscoped:?}"
    );

    // No control function is executable by PUBLIC.
    let public_functions = sqlx::query_scalar::<_, String>(
        "select p.oid::regprocedure::text from pg_proc p
           join pg_namespace n on n.oid=p.pronamespace
          where n.nspname='control'
            and exists(select 1 from aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                        where a.grantee=0 and a.privilege_type='EXECUTE')",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert!(public_functions.is_empty(), "{public_functions:?}");

    let (first, first_owner) = seed_workshop(&store, "first").await;
    let (second, second_owner) = seed_workshop(&store, "second").await;
    let membership = "select exists(select 1 from control.memberships where user_id=$1)";
    let invitation = "select exists(select 1 from control.invitations where workshop_id=$1)";

    for role in ["control_tenant_api", "control_driver"] {
        assert!(
            visible(pool, role, Some(first), membership, first_owner).await,
            "{role}"
        );
        assert!(
            !visible(pool, role, Some(first), membership, second_owner).await,
            "{role}"
        );
        assert!(
            !visible(pool, role, None, membership, first_owner).await,
            "{role} without scope"
        );
    }
    assert!(visible(pool, "control_tenant_api", Some(first), invitation, first).await);
    assert!(!visible(pool, "control_tenant_api", Some(first), invitation, second).await);
    // The platform role reads across workshops without a scope.
    assert!(visible(pool, "control_app", None, membership, first_owner).await);
    assert!(visible(pool, "control_app", None, membership, second_owner).await);

    // The tenant API cannot change another workshop's rows or write into it.
    let mut tx = as_role(pool, "control_tenant_api", Some(first)).await;
    let changed = sqlx::query("update control.memberships set role=role where workshop_id=$1")
        .bind(second)
        .execute(&mut *tx)
        .await
        .unwrap()
        .rows_affected();
    assert_eq!(changed, 0);
    tx.rollback().await.unwrap();
    let mut tx = as_role(pool, "control_tenant_api", Some(first)).await;
    insert_invitation(&mut *tx, first, first_owner)
        .await
        .expect("the tenant API writes into its own workshop");
    let forged = insert_invitation(&mut *tx, second, first_owner)
        .await
        .expect_err("the tenant API wrote into another workshop");
    assert!(
        forged.to_string().contains("row-level security"),
        "unexpected refusal: {forged}"
    );
    tx.rollback().await.unwrap();

    assert_transaction_local_context_does_not_leak(pool, first).await;

    store.pool().close().await;
    sqlx::query(AssertSqlSafe(format!(
        "drop database if exists \"{database}\" with (force)"
    )))
    .execute(&admin)
    .await
    .unwrap();
}

async fn assert_transaction_local_context_does_not_leak(pool: &sqlx::PgPool, workshop: Uuid) {
    // One physical connection, so this proves transaction cleanup rather than
    // observing another member of the pool.
    let mut connection = pool.acquire().await.unwrap();
    for commit in [true, false] {
        let mut tx = connection.begin().await.unwrap();
        sqlx::query("select set_config('control.workshop_id',$1,true)")
            .bind(workshop.to_string())
            .execute(&mut *tx)
            .await
            .unwrap();
        if commit {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        let cleared: bool = sqlx::query_scalar(
            "select nullif(current_setting('control.workshop_id',true),'') is null",
        )
        .fetch_one(&mut *connection)
        .await
        .unwrap();
        assert!(cleared, "workshop context leaked after commit={commit}");
    }
}
