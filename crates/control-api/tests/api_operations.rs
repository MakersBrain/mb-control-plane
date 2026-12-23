use control_api::authentication::Principal;
use control_api::operations::{OperationError, OperationState, operation, retry_operation};
use control_persistence::Store;
use control_persistence::api_authentication::CurrentIdentityStore;
use control_persistence::api_operations::{
    OperationPersistence, OperationRetryPermission, OperationWorkflowError, RetryOperationCommand,
};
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
        std::collections::HashSet::new(),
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

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn operation_retry_is_authorized_replayable_and_atomic() {
    let fixture = fixture().await;
    let owner = user(&fixture.store, "retry-owner").await;
    let manager = user(&fixture.store, "retry-manager").await;
    let viewer = user(&fixture.store, "retry-viewer").await;
    let outsider = user(&fixture.store, "retry-outsider").await;
    let operator = user(&fixture.store, "retry-operator").await;
    let technical_admin = user(&fixture.store, "retry-technical-admin").await;
    let revoked_owner = user(&fixture.store, "retry-revoked-owner").await;
    let workshop_id = Uuid::new_v4();
    sqlx::query(
        "insert into control.workshops(id,slug,display_name,time_zone)
         values($1,$2,'Retry operation tenant','Europe/Paris')",
    )
    .bind(workshop_id)
    .bind(format!("retry-operation-{}", workshop_id.simple()))
    .execute(fixture.store.pool())
    .await
    .expect("insert retry workshop");
    for (principal, role) in [
        (&owner, "owner"),
        (&manager, "studio_manager"),
        (&viewer, "viewer"),
        (&revoked_owner, "owner"),
    ] {
        sqlx::query(
            "insert into control.memberships(workshop_id,user_id,role,status)
             values($1,$2,$3,'active')",
        )
        .bind(workshop_id)
        .bind(principal.user_id)
        .bind(role)
        .execute(fixture.store.pool())
        .await
        .expect("insert retry membership");
    }
    sqlx::query(
        "insert into control.platform_role_assignments(
           id,user_id,role,granted_by,grant_reason_code)
         values($1,$2,'technical_admin',$2,'test')",
    )
    .bind(Uuid::new_v4())
    .bind(technical_admin.user_id)
    .execute(fixture.store.pool())
    .await
    .expect("insert retained retry technical administrator");
    sqlx::query(
        "insert into control.platform_role_assignments(
           id,user_id,role,granted_by,grant_reason_code)
         values($1,$2,'privacy_reviewer',$2,'test')",
    )
    .bind(Uuid::new_v4())
    .bind(operator.user_id)
    .execute(fixture.store.pool())
    .await
    .expect("insert retry platform role");

    let lifecycle = Uuid::new_v4();
    let module = Uuid::new_v4();
    let running = Uuid::new_v4();
    let platform = Uuid::new_v4();
    let revoked_membership_operation = Uuid::new_v4();
    let revoked_operator_operation = Uuid::new_v4();
    let late_failure_operation = Uuid::new_v4();
    for (id, kind, workshop, state, key) in [
        (
            lifecycle,
            "tenant.lifecycle",
            Some(workshop_id),
            "dead_letter",
            "retry-life",
        ),
        (
            module,
            "module.enable",
            Some(workshop_id),
            "dead_letter",
            "retry-module",
        ),
        (
            running,
            "module.enable",
            Some(workshop_id),
            "pending",
            "retry-running",
        ),
        (
            platform,
            "privacy.retention",
            None,
            "dead_letter",
            "retry-platform",
        ),
        (
            revoked_membership_operation,
            "tenant.lifecycle",
            Some(workshop_id),
            "dead_letter",
            "retry-revoked-member",
        ),
        (
            revoked_operator_operation,
            "privacy.retention",
            None,
            "dead_letter",
            "retry-revoked-operator",
        ),
        (
            late_failure_operation,
            "module.enable",
            Some(workshop_id),
            "dead_letter",
            "retry-late-failure",
        ),
    ] {
        sqlx::query(
            "insert into control.operations(
               id,kind,queue,workshop_id,payload,requested_by,correlation_id,idempotency_key,
               state,attempt,max_attempts,failure_class,finished_at)
             values($1,$2,'privacy-operations',$3,'{}',$4,$5,$6,$7,4,9,'retryable','2026-01-02T04:05:06Z')",
        )
        .bind(id)
        .bind(kind)
        .bind(workshop)
        .bind(owner.user_id)
        .bind(Uuid::new_v4())
        .bind(key)
        .bind(state)
        .execute(fixture.store.pool())
        .await
        .expect("insert retry operation");
    }

    let application = state(&fixture.store);
    assert!(matches!(
        retry_operation(
            &application,
            &viewer,
            module,
            false,
            "viewer-denied",
            Uuid::new_v4()
        )
        .await,
        Err(OperationError::Forbidden)
    ));
    assert!(matches!(
        retry_operation(
            &application,
            &outsider,
            module,
            false,
            "outsider-hidden",
            Uuid::new_v4()
        )
        .await,
        Err(OperationError::NotFound)
    ));
    assert!(matches!(
        retry_operation(
            &application,
            &manager,
            lifecycle,
            false,
            "manager-life",
            Uuid::new_v4()
        )
        .await,
        Err(OperationError::Forbidden)
    ));

    sqlx::query(
        "update control.memberships set status='revoked',revoked_at=now(),
           authority_epoch=authority_epoch+1 where workshop_id=$1 and user_id=$2",
    )
    .bind(workshop_id)
    .bind(revoked_owner.user_id)
    .execute(fixture.store.pool())
    .await
    .expect("revoke observed retry membership");
    assert!(matches!(
        OperationPersistence::new(fixture.store.clone())
            .retry_operation(RetryOperationCommand {
                operation_id: revoked_membership_operation,
                observed_kind: "tenant.lifecycle",
                observed_workshop_id: Some(workshop_id),
                principal_id: revoked_owner.user_id,
                operator_observed: false,
                permission: OperationRetryPermission::ManageDatabase,
                idempotency_key: "stale-member-authority",
                correlation_id: Uuid::new_v4(),
            })
            .await,
        Err(OperationWorkflowError::NotFound)
    ));

    let module_result = retry_operation(
        &application,
        &manager,
        module,
        false,
        "manager-module",
        Uuid::new_v4(),
    )
    .await
    .expect("manager retries module operation");
    assert_eq!(module_result.status, 202);
    assert_eq!(
        module_result.body,
        serde_json::json!({"id":module,"state":"pending"})
    );

    let correlation = Uuid::new_v4();
    let first = retry_operation(
        &application,
        &owner,
        lifecycle,
        false,
        "owner-lifecycle",
        correlation,
    )
    .await
    .expect("owner retries lifecycle operation");
    let replay = retry_operation(
        &application,
        &owner,
        lifecycle,
        false,
        "owner-lifecycle",
        Uuid::new_v4(),
    )
    .await
    .expect("replay lifecycle retry");
    assert_eq!(first.body, replay.body);
    type RetryEvidence = (
        String,
        i32,
        Option<String>,
        Option<time::OffsetDateTime>,
        bool,
        String,
        i32,
        serde_json::Value,
        Option<String>,
        i64,
    );
    let durable: RetryEvidence = sqlx::query_as(
        "select operation.state,operation.attempt,operation.failure_class,operation.finished_at,
                operation.next_attempt_at<=now(),
                command.scope,command.response_status,command.response_body,command.result_ref,
                (select count(*) from control.audit_events audit
                  where audit.action='operation.retry' and audit.target_id=$1
                    and audit.correlation_id=$2 and audit.workshop_id=$3
                    and audit.detail->>'command_id'=command.id::text)
           from control.operations operation
           join control.commands command on command.operation_id=operation.id
          where operation.id=$4 and command.idempotency_key='owner-lifecycle'",
    )
    .bind(lifecycle.to_string())
    .bind(correlation)
    .bind(workshop_id)
    .bind(lifecycle)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read exact retry evidence");
    assert_eq!(durable.0, "pending");
    assert_eq!(durable.1, 0);
    assert_eq!(durable.2, None);
    assert_eq!(durable.3, None);
    assert!(durable.4);
    assert_eq!(durable.5, format!("workshop:{workshop_id}:operations"));
    assert_eq!(durable.6, 202);
    assert_eq!(durable.7, first.body);
    assert_eq!(durable.8, None);
    assert_eq!(durable.9, 1);

    let platform_result = retry_operation(
        &application,
        &operator,
        platform,
        false,
        "operator-platform",
        Uuid::new_v4(),
    )
    .await
    .expect("operator retries platform operation");
    assert_eq!(platform_result.body["id"], platform.to_string());
    sqlx::query(
        "update control.platform_role_assignments set revoked_at=now(),revoked_by=$1,
           revoke_reason_code='test',version=version+1 where user_id=$1",
    )
    .bind(operator.user_id)
    .execute(fixture.store.pool())
    .await
    .expect("revoke observed retry platform role");
    assert!(matches!(
        OperationPersistence::new(fixture.store.clone())
            .retry_operation(RetryOperationCommand {
                operation_id: revoked_operator_operation,
                observed_kind: "privacy.retention",
                observed_workshop_id: None,
                principal_id: operator.user_id,
                operator_observed: true,
                permission: OperationRetryPermission::ManageMembers,
                idempotency_key: "stale-platform-authority",
                correlation_id: Uuid::new_v4(),
            })
            .await,
        Err(OperationWorkflowError::NotFound)
    ));
    assert!(matches!(
        retry_operation(
            &application,
            &owner,
            running,
            false,
            "wrong-state",
            Uuid::new_v4()
        )
        .await,
        Err(OperationError::Conflict)
    ));
    let rolled_back_command: i64 = sqlx::query_scalar(
        "select count(*) from control.commands where idempotency_key='wrong-state'",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("count rolled-back wrong-state command");
    assert_eq!(rolled_back_command, 0);

    sqlx::query(
        "create function public.reject_scoped_operation_retry_audit() returns trigger
         language plpgsql as $$ begin
           if new.action='operation.retry' and new.target_id=TG_ARGV[0] then
             raise exception 'scoped retry audit failure';
           end if;
           return new;
         end $$",
    )
    .execute(fixture.store.pool())
    .await
    .expect("create scoped retry failure function");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "create trigger reject_scoped_operation_retry_audit before insert on control.audit_events
         for each row execute function public.reject_scoped_operation_retry_audit('{}')",
        late_failure_operation
    )))
    .execute(fixture.store.pool())
    .await
    .expect("create scoped retry failure trigger");
    assert!(matches!(
        retry_operation(
            &application,
            &owner,
            late_failure_operation,
            false,
            "late-audit-failure",
            Uuid::new_v4(),
        )
        .await,
        Err(OperationError::Persistence(_))
    ));
    let late_rollback: (String, i32, i64) = sqlx::query_as(
        "select state,attempt,
                (select count(*) from control.commands where idempotency_key='late-audit-failure')
           from control.operations where id=$1",
    )
    .bind(late_failure_operation)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read late retry rollback");
    assert_eq!(late_rollback, ("dead_letter".into(), 4, 0));

    fixture.cleanup().await;
}
