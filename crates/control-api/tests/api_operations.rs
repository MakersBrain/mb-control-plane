use control_api::authentication::Principal;
use control_api::operations::{OperationError, OperationState, operation};
use control_persistence::Store;
use control_persistence::api_authentication::CurrentIdentityStore;
use control_persistence::api_operations::OperationPersistence;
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
        .expect("terminate operation test database clients");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "drop database \"{}\"",
            self.database_name
        )))
        .execute(&self.admin)
        .await
        .expect("drop operation test database");
    }
}

async fn fixture() -> Fixture {
    let admin_url =
        std::env::var("CONTROL_TEST_ADMIN_URL").expect("disposable PostgreSQL admin URL");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect admin database");
    let database_name = format!("api_operations_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "create database \"{database_name}\""
    )))
    .execute(&admin)
    .await
    .expect("create operation test database");
    let slash = admin_url.rfind('/').expect("admin URL database path");
    let database_url = format!("{}{database_name}", &admin_url[..=slash]);
    let store = Store::connect(&database_url)
        .await
        .expect("connect operation test database");
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
        .run(store.pool())
        .await
        .expect("migrate operation test database");
    Fixture {
        store,
        admin,
        database_name,
    }
}

async fn user(store: &Store, label: &str) -> Principal {
    let user_id = Uuid::new_v4();
    let email = format!("{label}-{user_id}@example.test");
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(user_id)
        .bind(&email)
        .execute(store.pool())
        .await
        .expect("insert operation test user");
    Principal {
        user_id,
        issuer: "https://identity.example.test".into(),
        subject: format!("subject-{user_id}"),
        email,
        recent_strong_authentication: false,
    }
}

fn state(store: &Store) -> OperationState {
    OperationState::new(
        OperationPersistence::new(store.clone()),
        CurrentIdentityStore::new(store.clone()),
    )
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn operation_detail_preserves_visibility_precedence_and_exact_projection() {
    let fixture = fixture().await;
    let member = user(&fixture.store, "member").await;
    let outsider = user(&fixture.store, "outsider").await;
    let operator = user(&fixture.store, "operator").await;
    let technical_admin = user(&fixture.store, "technical-admin").await;
    let requester = user(&fixture.store, "requester").await;
    let bootstrap_candidate = user(&fixture.store, "bootstrap-candidate").await;
    let workshop_id = Uuid::new_v4();
    let outsider_workshop_id = Uuid::new_v4();
    sqlx::query(
        "insert into control.workshops(id,slug,display_name,time_zone)
         values($1,$2,'Operation tenant','Europe/Paris')",
    )
    .bind(workshop_id)
    .bind(format!("operation-{}", workshop_id.simple()))
    .execute(fixture.store.pool())
    .await
    .expect("insert operation workshop");
    sqlx::query(
        "insert into control.workshops(id,slug,display_name,time_zone)
         values($1,$2,'Outsider operation tenant','Europe/Paris')",
    )
    .bind(outsider_workshop_id)
    .bind(format!(
        "operation-outsider-{}",
        outsider_workshop_id.simple()
    ))
    .execute(fixture.store.pool())
    .await
    .expect("insert outsider workshop");
    sqlx::query(
        "insert into control.memberships(workshop_id,user_id,role,status)
         values($1,$2,'owner','active')",
    )
    .bind(workshop_id)
    .bind(requester.user_id)
    .execute(fixture.store.pool())
    .await
    .expect("insert operation owner");
    sqlx::query(
        "insert into control.memberships(workshop_id,user_id,role,status)
         values($1,$2,'viewer','active')",
    )
    .bind(workshop_id)
    .bind(member.user_id)
    .execute(fixture.store.pool())
    .await
    .expect("insert operation viewer");
    sqlx::query(
        "insert into control.memberships(workshop_id,user_id,role,status)
         values($1,$2,'owner','active')",
    )
    .bind(outsider_workshop_id)
    .bind(outsider.user_id)
    .execute(fixture.store.pool())
    .await
    .expect("insert cross-tenant outsider membership");
    sqlx::query(
        "insert into control.platform_role_assignments(
           id,user_id,role,granted_by,grant_reason_code)
         values($1,$2,'technical_admin',$2,'test')",
    )
    .bind(Uuid::new_v4())
    .bind(technical_admin.user_id)
    .execute(fixture.store.pool())
    .await
    .expect("insert retained technical administrator");
    sqlx::query(
        "insert into control.platform_role_assignments(
           id,user_id,role,granted_by,grant_reason_code)
         values($1,$2,'privacy_reviewer',$2,'test')",
    )
    .bind(Uuid::new_v4())
    .bind(operator.user_id)
    .execute(fixture.store.pool())
    .await
    .expect("insert operation platform role");

    let workshop_operation = Uuid::new_v4();
    sqlx::query(
        "insert into control.operations(
           id,kind,queue,workshop_id,payload,requested_by,correlation_id,idempotency_key,
           state,attempt,max_attempts,failure_class,created_at,finished_at,
           progress_percent,progress_phase,progress_message,progress_updated_at)
         values($1,'tenant.lifecycle','tenant-lifecycle',$2,'{}',$3,$4,'workshop-detail',
           'succeeded',2,9,'bounded_failure','2026-01-02T03:04:05Z',
           '2026-01-02T04:05:06Z',73,'restore','bounded progress','2026-01-02T03:34:05Z')",
    )
    .bind(workshop_operation)
    .bind(workshop_id)
    .bind(member.user_id)
    .bind(Uuid::new_v4())
    .execute(fixture.store.pool())
    .await
    .expect("insert workshop operation");
    let platform_operation = Uuid::new_v4();
    sqlx::query(
        "insert into control.operations(
           id,kind,queue,payload,requested_by,correlation_id,idempotency_key)
         values($1,'privacy.retention','privacy-operations','{}',$2,$3,'platform-detail')",
    )
    .bind(platform_operation)
    .bind(requester.user_id)
    .bind(Uuid::new_v4())
    .execute(fixture.store.pool())
    .await
    .expect("insert platform operation");

    let unknown_state = state(&fixture.store);
    assert!(matches!(
        operation(&unknown_state, &bootstrap_candidate, Uuid::new_v4(), true).await,
        Err(OperationError::NotFound)
    ));
    let bootstrapped: bool = sqlx::query_scalar(
        "select initial_admin_bootstrapped from control.platform_authority_state where singleton",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("read bootstrap state");
    assert!(!bootstrapped);

    let application = state(&fixture.store);
    let detail = operation(&application, &member, workshop_operation, false)
        .await
        .expect("member reads workshop operation");
    assert_eq!(detail.id, workshop_operation);
    assert_eq!(detail.kind, "tenant.lifecycle");
    assert_eq!(detail.state, "succeeded");
    assert_eq!(detail.workshop_id, Some(workshop_id));
    assert_eq!((detail.attempt, detail.max_attempts), (2, 9));
    assert_eq!(detail.failure_class.as_deref(), Some("bounded_failure"));
    assert_eq!(detail.created_at, "2026-01-02T03:04:05Z");
    assert_eq!(detail.finished_at.as_deref(), Some("2026-01-02T04:05:06Z"));
    assert_eq!(detail.progress_percent, 73);
    assert_eq!(detail.progress_phase.as_deref(), Some("restore"));
    assert_eq!(detail.progress_message.as_deref(), Some("bounded progress"));
    assert_eq!(
        detail.progress_updated_at.as_deref(),
        Some("2026-01-02T03:34:05Z")
    );
    assert!(matches!(
        operation(&application, &outsider, workshop_operation, false).await,
        Err(OperationError::NotFound)
    ));
    operation(&application, &operator, workshop_operation, false)
        .await
        .expect("platform role reads workshop operation");
    assert!(matches!(
        operation(&application, &operator, platform_operation, false).await,
        Err(OperationError::NotFound)
    ));

    sqlx::query(
        "update control.platform_role_assignments set revoked_at=now(),revoked_by=$1,
           revoke_reason_code='test',version=version+1 where user_id=$1",
    )
    .bind(operator.user_id)
    .execute(fixture.store.pool())
    .await
    .expect("revoke operation platform role");
    assert!(matches!(
        OperationPersistence::new(fixture.store.clone())
            .operation(workshop_operation, operator.user_id, true)
            .await,
        Err(control_persistence::api_operations::OperationWorkflowError::NotFound)
    ));
    assert!(matches!(
        operation(&application, &operator, workshop_operation, false).await,
        Err(OperationError::NotFound)
    ));
    sqlx::query(
        "update control.memberships set status='revoked',revoked_at=now(),
           authority_epoch=authority_epoch+1
         where workshop_id=$1 and user_id=$2",
    )
    .bind(workshop_id)
    .bind(member.user_id)
    .execute(fixture.store.pool())
    .await
    .expect("deactivate operation membership");
    assert!(matches!(
        operation(&application, &member, workshop_operation, false).await,
        Err(OperationError::NotFound)
    ));

    operation(&application, &requester, platform_operation, false)
        .await
        .expect("requester reads platform operation");
    assert!(matches!(
        operation(&application, &outsider, platform_operation, false).await,
        Err(OperationError::NotFound)
    ));
    let missing_requester = Uuid::new_v4();
    sqlx::query(
        "insert into control.operations(
           id,kind,queue,payload,correlation_id,idempotency_key)
         values($1,'privacy.retention','privacy-operations','{}',$2,'missing-requester')",
    )
    .bind(missing_requester)
    .bind(Uuid::new_v4())
    .execute(fixture.store.pool())
    .await
    .expect("insert platform operation without requester");
    assert!(matches!(
        operation(&application, &requester, missing_requester, false).await,
        Err(OperationError::ContractDrift)
    ));
    fixture.cleanup().await;
}
