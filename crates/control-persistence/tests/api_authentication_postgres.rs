use control_persistence::api_authentication::CurrentIdentityStore;
use control_persistence::{PersistenceError, Store};
use sqlx::AssertSqlSafe;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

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
        .expect("terminate current-identity test clients");
        sqlx::query(AssertSqlSafe(format!(
            "drop database \"{}\"",
            self.database_name
        )))
        .execute(&self.admin)
        .await
        .expect("drop current-identity test database");
    }
}

async fn fixture() -> Fixture {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL")
        .expect("disposable PostgreSQL admin URL for current-identity test");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect PostgreSQL administrator");
    let database_name = format!("api_authentication_{}", Uuid::new_v4().simple());
    sqlx::query(AssertSqlSafe(format!(
        "create database \"{database_name}\""
    )))
    .execute(&admin)
    .await
    .expect("create current-identity test database");
    let slash = admin_url.rfind('/').expect("admin URL database path");
    let database_url = format!("{}{database_name}", &admin_url[..=slash]);
    let store = Store::connect(&database_url)
        .await
        .expect("connect current-identity test database");
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
        .run(store.pool())
        .await
        .expect("migrate current-identity test database");
    Fixture {
        store,
        admin,
        database_name,
    }
}

async fn insert_user(store: &Store, user_id: Uuid, label: &str) {
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(user_id)
        .bind(format!("{label}-{user_id}@example.test"))
        .execute(store.pool())
        .await
        .expect("insert current-identity user");
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn current_identity_bootstrap_is_atomic_one_way_and_exact() {
    let fixture = fixture().await;
    let identity = CurrentIdentityStore::new(fixture.store.clone());

    let ineligible = Uuid::new_v4();
    insert_user(&fixture.store, ineligible, "ineligible").await;
    assert!(
        identity
            .platform_roles(ineligible, false)
            .await
            .expect("project ineligible identity")
            .is_empty()
    );
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "select initial_admin_bootstrapped from control.platform_authority_state
              where singleton",
        )
        .fetch_one(fixture.store.pool())
        .await
        .expect("read untouched bootstrap singleton")
    );

    let projected = Uuid::new_v4();
    let fixture_admin = Uuid::new_v4();
    insert_user(&fixture.store, projected, "projected").await;
    insert_user(&fixture.store, fixture_admin, "fixture-admin").await;
    let mut projection_tx = fixture
        .store
        .begin()
        .await
        .expect("begin exact-role projection fixture");
    sqlx::query(
        "insert into control.platform_role_assignments(
           id,user_id,role,granted_by,grant_reason_code)
         values($1,$2,'technical_admin',$2,'test_fixture')",
    )
    .bind(Uuid::new_v4())
    .bind(fixture_admin)
    .execute(&mut *projection_tx)
    .await
    .expect("insert temporary technical administrator");
    for (role, revoked) in [
        ("release_operator", false),
        ("privacy_reviewer", false),
        ("security_responder", true),
    ] {
        sqlx::query(
            "insert into control.platform_role_assignments(
               id,user_id,role,granted_by,grant_reason_code,revoked_at,revoked_by,
               revoke_reason_code)
             values($1,$2,$3,$2,'test',case when $4 then now() end,
                    case when $4 then $2 end,case when $4 then 'test' end)",
        )
        .bind(Uuid::new_v4())
        .bind(projected)
        .bind(role)
        .bind(revoked)
        .execute(&mut *projection_tx)
        .await
        .expect("insert projected platform role");
    }
    projection_tx
        .commit()
        .await
        .expect("commit exact-role projection fixture");
    assert_eq!(
        identity
            .platform_roles(projected, true)
            .await
            .expect("project exact current roles"),
        vec!["privacy_reviewer", "release_operator"]
    );
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "select initial_admin_bootstrapped from control.platform_authority_state
              where singleton",
        )
        .fetch_one(fixture.store.pool())
        .await
        .expect("existing roles must not consume bootstrap")
    );
    sqlx::query("delete from control.platform_role_assignments where user_id=$1")
        .bind(fixture_admin)
        .execute(fixture.store.pool())
        .await
        .expect("restore pristine bootstrap fixture");

    let rollback_user = Uuid::new_v4();
    insert_user(&fixture.store, rollback_user, "rollback").await;
    sqlx::query(
        "alter table control.audit_events add constraint test_reject_identity_bootstrap
           check(action<>'platform.authority.bootstrap')",
    )
    .execute(fixture.store.pool())
    .await
    .expect("install bootstrap audit failure");
    assert_eq!(
        identity.platform_roles(rollback_user, true).await,
        Err(PersistenceError::Constraint)
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "select count(*) from control.platform_role_assignments
              where user_id=$1 and role='technical_admin'",
        )
        .bind(rollback_user)
        .fetch_one(fixture.store.pool())
        .await
        .expect("count rolled-back assignment"),
        0
    );
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "select initial_admin_bootstrapped from control.platform_authority_state
              where singleton",
        )
        .fetch_one(fixture.store.pool())
        .await
        .expect("bootstrap singleton rolled back")
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "select count(*) from control.audit_events
              where action='platform.authority.bootstrap'",
        )
        .fetch_one(fixture.store.pool())
        .await
        .expect("count rolled-back bootstrap audits"),
        0
    );
    sqlx::query("alter table control.audit_events drop constraint test_reject_identity_bootstrap")
        .execute(fixture.store.pool())
        .await
        .expect("remove bootstrap audit failure");

    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    insert_user(&fixture.store, first, "first-eligible").await;
    insert_user(&fixture.store, second, "second-eligible").await;
    let mut singleton_lock = fixture
        .store
        .begin()
        .await
        .expect("begin bootstrap serialization blocker");
    sqlx::query("select singleton from control.platform_authority_state for update")
        .execute(&mut *singleton_lock)
        .await
        .expect("lock bootstrap singleton before concurrent admission");
    let first_identity = identity.clone();
    let second_identity = identity.clone();
    let mut first_task =
        tokio::spawn(async move { first_identity.platform_roles(first, true).await });
    let mut second_task =
        tokio::spawn(async move { second_identity.platform_roles(second, true).await });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(!first_task.is_finished());
    assert!(!second_task.is_finished());
    singleton_lock
        .rollback()
        .await
        .expect("release bootstrap serialization blocker");
    let first_roles = tokio::time::timeout(std::time::Duration::from_secs(5), &mut first_task)
        .await
        .expect("first bootstrap admission must finish")
        .expect("join first bootstrap admission")
        .expect("first concurrent bootstrap result");
    let second_roles = tokio::time::timeout(std::time::Duration::from_secs(5), &mut second_task)
        .await
        .expect("second bootstrap admission must finish")
        .expect("join second bootstrap admission")
        .expect("second concurrent bootstrap result");
    assert_eq!(
        usize::from(first_roles == ["technical_admin"])
            + usize::from(second_roles == ["technical_admin"]),
        1,
        "exactly one eligible identity must consume the singleton bootstrap"
    );
    let winner = if first_roles.is_empty() {
        second
    } else {
        first
    };
    let loser = if winner == first { second } else { first };

    let singleton = sqlx::query_as::<_, (bool, Option<time::OffsetDateTime>)>(
        "select initial_admin_bootstrapped,bootstrapped_at
           from control.platform_authority_state where singleton",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("read consumed bootstrap singleton");
    assert!(singleton.0);
    assert!(singleton.1.is_some());
    let assignment = sqlx::query_as::<_, (Uuid, String, Uuid, String)>(
        "select user_id,role,granted_by,grant_reason_code
           from control.platform_role_assignments where role='technical_admin'",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("read singleton bootstrap assignment");
    assert_eq!(
        assignment,
        (
            winner,
            "technical_admin".into(),
            winner,
            "initial_project_owner".into()
        )
    );
    let audit = sqlx::query_as::<_, (Uuid, String, String, Uuid, String, Uuid)>(
        "select audit.actor_audit_subject_id,audit.target_type,audit.target_id,
                audit.correlation_id,audit.outcome,users.audit_subject_id
           from control.audit_events audit
           join control.users users on users.id=$1
          where audit.action='platform.authority.bootstrap'",
    )
    .bind(winner)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read singleton bootstrap audit");
    assert_eq!(audit.0, audit.5);
    assert_eq!(audit.1, "user");
    assert_eq!(audit.2, winner.to_string());
    assert_ne!(audit.3, Uuid::nil());
    assert_eq!(audit.4, "accepted");

    assert_eq!(
        identity
            .platform_roles(winner, true)
            .await
            .expect("replay bootstrap winner"),
        vec!["technical_admin"]
    );
    assert!(
        identity
            .platform_roles(loser, true)
            .await
            .expect("replay bootstrap loser")
            .is_empty()
    );
    let effects = sqlx::query_as::<_, (i64, i64)>(
        "select
           (select count(*) from control.platform_role_assignments
             where role='technical_admin'),
           (select count(*) from control.audit_events
             where action='platform.authority.bootstrap')",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("count replay-stable bootstrap effects");
    assert_eq!(effects, (1, 1));

    drop(identity);
    fixture.cleanup().await;
}
