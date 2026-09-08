use control_api::email_domains::{
    EmailDomainCreateBody, EmailDomainsError, EmailDomainsScope, EmailDomainsState, check, create,
    disconnect, list,
};
use control_domain::{WorkshopPermission, WorkshopRole};
use control_persistence::{PersistenceError, Store, W3cTraceContext};
use sqlx::AssertSqlSafe;
use uuid::Uuid;

async fn fixture() -> (Store, EmailDomainsState, EmailDomainsScope, i32) {
    let database_url =
        std::env::var("CONTROL_TEST_DATABASE_URL").expect("disposable PostgreSQL URL");
    let store = Store::connect(&database_url).await.unwrap();
    let mut migrator = sqlx::migrate!("./migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator.run(store.pool()).await.unwrap();

    let mut registry = store.begin().await.unwrap();
    sqlx::query("select pg_advisory_xact_lock(7182391)")
        .execute(&mut *registry)
        .await
        .unwrap();
    let registry_version: i32 = sqlx::query_scalar(
        "insert into control.capability_registry_versions(version,source_digest)
         values((select coalesce(max(version),0)+1 from control.capability_registry_versions),$1)
         returning version",
    )
    .bind(format!("sha256:{}", "a".repeat(64)))
    .fetch_one(&mut *registry)
    .await
    .unwrap();
    sqlx::query(
        "insert into control.capability_registry_entries(
           registry_version,capability_key,odoo_modules,minimum_release,enforcement_adapter
         ) values($1,'webshop',array['website_sale'],'test','odoo_modules')",
    )
    .bind(registry_version)
    .execute(&mut *registry)
    .await
    .unwrap();
    registry.commit().await.unwrap();

    let actor = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(actor)
        .bind(format!("api-email-domain-{actor}@example.test"))
        .execute(store.pool())
        .await
        .unwrap();
    let workshop = Uuid::new_v4();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Email domain API','Europe/Paris')")
        .bind(workshop)
        .bind(format!("email-domain-api-{}", workshop.simple()))
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.memberships(workshop_id,user_id,role) values($1,$2,'owner')")
        .bind(workshop)
        .bind(actor)
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.workshop_modules(workshop_id,module_key,state,requested_by,enabled_at,registry_version) values($1,'webshop','enabled',$2,now(),$3)")
        .bind(workshop)
        .bind(actor)
        .bind(registry_version)
        .execute(store.pool())
        .await
        .unwrap();
    let scope = EmailDomainsScope {
        workshop_id: workshop,
        principal_id: actor,
        role: WorkshopRole::Owner,
        authority_epoch: 1,
        permission: WorkshopPermission::ManageModules,
    };
    let state = EmailDomainsState::new(store.worker_tenant_scope(), "platform.invalid".into());
    (store, state, scope, registry_version)
}

fn body(domain: &str) -> EmailDomainCreateBody {
    EmailDomainCreateBody {
        domain_name: domain.into(),
        sender_local_part: "bonjour".into(),
    }
}

async fn restriction_operation(store: &Store, scope: EmailDomainsScope) -> Uuid {
    let operation_id = Uuid::new_v4();
    sqlx::query(
        "insert into control.operations(
           id,kind,queue,workshop_id,payload,requested_by,correlation_id,idempotency_key
         ) values($1,'module.restrict','tenant-reconciliation',$2,$3,$4,$5,$6)",
    )
    .bind(operation_id)
    .bind(scope.workshop_id)
    .bind(serde_json::json!({"module_key":"webshop"}))
    .bind(scope.principal_id)
    .bind(Uuid::new_v4())
    .bind(format!("email-domain-restrict-{operation_id}"))
    .execute(store.pool())
    .await
    .unwrap();
    operation_id
}

async fn reconciliation_operation_count(store: &Store, scope: EmailDomainsScope) -> i64 {
    sqlx::query_scalar(
        "select count(*) from control.operations
          where workshop_id=$1 and requested_by=$2
            and kind='webshop-email-domain.reconcile'",
    )
    .bind(scope.workshop_id)
    .bind(scope.principal_id)
    .fetch_one(store.pool())
    .await
    .unwrap()
}

async fn command_and_audit_counts(store: &Store, scope: EmailDomainsScope) -> (i64, i64) {
    sqlx::query_as(
        "select
           (select count(*) from control.commands where actor_user_id=$1),
           (select count(*) from control.audit_events
             where workshop_id=$2 and action like 'webshop-email-domain.%')",
    )
    .bind(scope.principal_id)
    .bind(scope.workshop_id)
    .fetch_one(store.pool())
    .await
    .unwrap()
}

async fn assert_operation_trace(store: &Store, operation_id: Uuid, expected: &W3cTraceContext) {
    let actual: (Option<String>, Option<String>) =
        sqlx::query_as("select trace_parent,trace_state from control.operations where id=$1")
            .bind(operation_id)
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(
        actual,
        (expected.trace_parent.clone(), expected.trace_state.clone())
    );
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn every_email_domain_mutation_persists_exact_trace_context() {
    let (store, state, scope, _) = fixture().await;
    let contexts = [
        W3cTraceContext {
            trace_parent: Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into()),
            trace_state: Some("vendor=create".into()),
        },
        W3cTraceContext {
            trace_parent: Some("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".into()),
            trace_state: Some("vendor=check".into()),
        },
        W3cTraceContext {
            trace_parent: Some("00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01".into()),
            trace_state: Some("vendor=disconnect".into()),
        },
    ];
    let created = create(
        &state,
        scope,
        &format!("trace-create-{}", Uuid::new_v4()),
        body(&format!("trace-{}.customer.fr", Uuid::new_v4().simple())),
        contexts[0].clone(),
    )
    .await
    .unwrap();
    let domain_id = created.body["id"].as_str().unwrap().parse().unwrap();
    let create_operation = created.body["operation_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let checked = check(
        &state,
        scope,
        domain_id,
        &format!("trace-check-{}", Uuid::new_v4()),
        contexts[1].clone(),
    )
    .await
    .unwrap();
    let check_operation = checked.body["operation_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let disconnected = disconnect(
        &state,
        scope,
        domain_id,
        &format!("trace-disconnect-{}", Uuid::new_v4()),
        contexts[2].clone(),
    )
    .await
    .unwrap();
    let disconnect_operation = disconnected.body["operation_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    for (operation_id, context) in [
        (create_operation, &contexts[0]),
        (check_operation, &contexts[1]),
        (disconnect_operation, &contexts[2]),
    ] {
        assert_operation_trace(&store, operation_id, context).await;
    }
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn public_email_domain_mutations_replay_after_disable_without_new_effects() {
    let (store, state, scope, _) = fixture().await;
    let create_key = format!("email-domain-create-{}", Uuid::new_v4());
    let domain = format!("mail-{}.customer.fr", Uuid::new_v4().simple());
    let created = create(
        &state,
        scope,
        &create_key,
        body(&domain),
        W3cTraceContext::default(),
    )
    .await
    .unwrap();
    let domain_id = created.body["id"].as_str().unwrap().parse().unwrap();
    let check_key = format!("email-domain-check-{}", Uuid::new_v4());
    let checked = check(
        &state,
        scope,
        domain_id,
        &check_key,
        W3cTraceContext::default(),
    )
    .await
    .unwrap();
    let disconnect_key = format!("email-domain-disconnect-{}", Uuid::new_v4());
    let disconnected = disconnect(
        &state,
        scope,
        domain_id,
        &disconnect_key,
        W3cTraceContext::default(),
    )
    .await
    .unwrap();
    let state_after: (String, String) =
        sqlx::query_as("select state,desired_state from control.webshop_email_domains where id=$1")
            .bind(domain_id)
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(state_after, ("disconnecting".into(), "disconnected".into()));
    let operation_count_before_replay = reconciliation_operation_count(&store, scope).await;
    let command_and_audit_counts_before_replay = command_and_audit_counts(&store, scope).await;

    let restriction = restriction_operation(&store, scope).await;
    sqlx::query("update control.workshop_modules set state='restricting',operation_id=$2,version=version+1 where workshop_id=$1 and module_key='webshop'")
        .bind(scope.workshop_id)
        .bind(restriction)
        .execute(store.pool())
        .await
        .unwrap();
    let replayed = create(
        &state,
        scope,
        &create_key,
        body(&domain),
        W3cTraceContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(replayed.status, created.status);
    assert_eq!(replayed.body, created.body);
    let replayed_check = check(
        &state,
        scope,
        domain_id,
        &check_key,
        W3cTraceContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(replayed_check.status, checked.status);
    assert_eq!(replayed_check.body, checked.body);
    let replayed_disconnect = disconnect(
        &state,
        scope,
        domain_id,
        &disconnect_key,
        W3cTraceContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(replayed_disconnect.status, disconnected.status);
    assert_eq!(replayed_disconnect.body, disconnected.body);
    assert_eq!(
        reconciliation_operation_count(&store, scope).await,
        operation_count_before_replay
    );
    assert_eq!(
        command_and_audit_counts(&store, scope).await,
        command_and_audit_counts_before_replay
    );

    sqlx::query(
        "update control.commands set response_body=jsonb_set(response_body,'{id}',to_jsonb($3::text))
          where actor_user_id=$1 and idempotency_key=$2",
    )
    .bind(scope.principal_id)
    .bind(&create_key)
    .bind(Uuid::new_v4())
    .execute(store.pool())
    .await
    .unwrap();
    assert!(matches!(
        create(
            &state,
            scope,
            &create_key,
            body(&domain),
            W3cTraceContext::default(),
        )
        .await,
        Err(EmailDomainsError::ContractDrift)
    ));

    sqlx::query(
        "update control.commands set response_body=response_body||'{\"foreign\":true}'::jsonb
          where actor_user_id=$1 and idempotency_key=$2",
    )
    .bind(scope.principal_id)
    .bind(&check_key)
    .execute(store.pool())
    .await
    .unwrap();
    assert!(matches!(
        check(
            &state,
            scope,
            domain_id,
            &check_key,
            W3cTraceContext::default(),
        )
        .await,
        Err(EmailDomainsError::ContractDrift)
    ));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn public_check_and_disconnect_roll_back_all_state_after_post_admission_failure() {
    let (store, state, scope, _) = fixture().await;
    let created = create(
        &state,
        scope,
        &format!("email-domain-rollback-setup-{}", Uuid::new_v4()),
        body(&format!("rollback-{}.customer.fr", Uuid::new_v4().simple())),
        W3cTraceContext::default(),
    )
    .await
    .unwrap();
    let domain_id: Uuid = created.body["id"].as_str().unwrap().parse().unwrap();
    let suffix = Uuid::new_v4().simple().to_string();
    let function_name = format!("test_email_audit_fail_{suffix}");
    let trigger_name = format!("test_email_audit_fail_{suffix}");
    // The interpolated identifier is lowercase hexadecimal generated from a UUID,
    // and the UUID literal is produced by `Uuid`; no untrusted input reaches SQL.
    sqlx::query(AssertSqlSafe(format!(
        "create function public.{function_name}() returns trigger language plpgsql as $$
         begin
           if new.workshop_id='{}'::uuid
              and new.action in ('webshop-email-domain.check','webshop-email-domain.disconnect') then
             raise exception using errcode='P0001',message='injected email-domain audit failure';
           end if;
           return new;
         end $$",
        scope.workshop_id
    )))
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(AssertSqlSafe(format!(
        "create trigger {trigger_name} before insert on control.audit_events
         for each row execute function public.{function_name}()"
    )))
    .execute(store.pool())
    .await
    .unwrap();

    let mut results = Vec::new();
    for (action, disconnect_requested) in [("check", false), ("disconnect", true)] {
        let key = format!("email-domain-{action}-rollback-{}", Uuid::new_v4());
        let before_domain: (String, String, Option<Uuid>, i64) = sqlx::query_as(
            "select state,desired_state,operation_id,version
               from control.webshop_email_domains where id=$1",
        )
        .bind(domain_id)
        .fetch_one(store.pool())
        .await
        .unwrap();
        let before_operations = reconciliation_operation_count(&store, scope).await;
        let before_audits: i64 = sqlx::query_scalar(
            "select count(*) from control.audit_events
              where workshop_id=$1 and action=$2",
        )
        .bind(scope.workshop_id)
        .bind(if disconnect_requested {
            "webshop-email-domain.disconnect"
        } else {
            "webshop-email-domain.check"
        })
        .fetch_one(store.pool())
        .await
        .unwrap();
        let result = if disconnect_requested {
            disconnect(&state, scope, domain_id, &key, W3cTraceContext::default()).await
        } else {
            check(&state, scope, domain_id, &key, W3cTraceContext::default()).await
        };
        results.push(result);

        let after_domain: (String, String, Option<Uuid>, i64) = sqlx::query_as(
            "select state,desired_state,operation_id,version
               from control.webshop_email_domains where id=$1",
        )
        .bind(domain_id)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(after_domain, before_domain);
        assert_eq!(
            reconciliation_operation_count(&store, scope).await,
            before_operations
        );
        let residue: (i64, i64) = sqlx::query_as(
            "select
               (select count(*) from control.commands where idempotency_key=$1),
               (select count(*) from control.audit_events where workshop_id=$2 and action=$3)",
        )
        .bind(&key)
        .bind(scope.workshop_id)
        .bind(if disconnect_requested {
            "webshop-email-domain.disconnect"
        } else {
            "webshop-email-domain.check"
        })
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(residue, (0, before_audits));
    }
    sqlx::query(AssertSqlSafe(format!(
        "drop trigger {trigger_name} on control.audit_events"
    )))
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(AssertSqlSafe(format!(
        "drop function public.{function_name}()"
    )))
    .execute(store.pool())
    .await
    .unwrap();
    assert!(results.into_iter().all(|result| matches!(
        result,
        Err(EmailDomainsError::Persistence(
            PersistenceError::Unavailable
        ))
    )));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn public_create_rolls_back_command_and_domain_after_late_enqueue_failure() {
    let (store, state, scope, _) = fixture().await;
    let key = format!("email-domain-late-failure-{}", Uuid::new_v4());
    let domain = format!("late-{}.customer.fr", Uuid::new_v4().simple());
    let result = create(
        &state,
        scope,
        &key,
        body(&domain),
        W3cTraceContext {
            trace_parent: Some("not-a-w3c-trace-parent".into()),
            trace_state: None,
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(EmailDomainsError::Persistence(PersistenceError::Constraint))
    ));
    let residue: (i64, i64, i64, i64) = sqlx::query_as(
        "select
           (select count(*) from control.commands where idempotency_key=$1),
           (select count(*) from control.webshop_email_domains where domain_name=$2),
           (select count(*) from control.operations where idempotency_key like 'command:%' and requested_by=$3),
           (select count(*) from control.audit_events where workshop_id=$4 and action='webshop-email-domain.create')",
    )
    .bind(&key)
    .bind(&domain)
    .bind(scope.principal_id)
    .bind(scope.workshop_id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(residue, (0, 0, 0, 0));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn public_list_revalidates_durable_authority() {
    let (store, state, scope, _) = fixture().await;
    sqlx::query("update control.memberships set authority_epoch=authority_epoch+1 where workshop_id=$1 and user_id=$2")
        .bind(scope.workshop_id)
        .bind(scope.principal_id)
        .execute(store.pool())
        .await
        .unwrap();
    let result = list(
        &state,
        EmailDomainsScope {
            permission: WorkshopPermission::ViewWorkshop,
            ..scope
        },
    )
    .await;
    assert!(matches!(result, Err(EmailDomainsError::StaleAuthority)));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn enabled_capability_lock_serializes_concurrent_disable() {
    let (store, _, scope, _) = fixture().await;
    let tenant_store = store.worker_tenant_scope();
    let mut mutation = tenant_store.begin(scope.workshop_id).await.unwrap();
    assert!(
        control_persistence::api_email_domains::webshop_enabled(&mut mutation, scope.workshop_id)
            .await
            .unwrap()
    );

    let pool = store.pool().clone();
    let workshop_id = scope.workshop_id;
    let restriction = restriction_operation(&store, scope).await;
    let mut disable = tokio::spawn(async move {
        sqlx::query("update control.workshop_modules set state='restricting',operation_id=$2,version=version+1 where workshop_id=$1 and module_key='webshop'")
            .bind(workshop_id)
            .bind(restriction)
            .execute(&pool)
            .await
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut disable)
            .await
            .is_err(),
        "module disable must wait for the email-domain mutation transaction"
    );
    mutation.commit().await.unwrap();
    disable.await.unwrap().unwrap();
}
