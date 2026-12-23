use control_api::smtp::{
    ConfigurePreparation, ResetPreparation, SmtpError, SmtpScope, SmtpState, WebshopSmtpBody,
    WebshopSmtpResponse, complete_mutation, prepare_configure, prepare_reset, prepare_status,
};
use control_domain::{WorkshopPermission, WorkshopRole};
use control_persistence::Store;
use control_persistence::api_smtp::{SmtpCommandError, SmtpCommandKind};
use uuid::Uuid;

async fn fixture() -> (Store, SmtpState, SmtpScope, i32) {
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
    .bind(format!("sha256:{}", "b".repeat(64)))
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
        .bind(format!("api-smtp-{actor}@example.test"))
        .execute(store.pool())
        .await
        .unwrap();
    let workshop = Uuid::new_v4();
    sqlx::query(
        "insert into control.workshops(id,slug,display_name,time_zone)
         values($1,$2,'SMTP API','Europe/Paris')",
    )
    .bind(workshop)
    .bind(format!("smtp-api-{}", workshop.simple()))
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "insert into control.memberships(workshop_id,user_id,role)
         values($1,$2,'owner')",
    )
    .bind(workshop)
    .bind(actor)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "insert into control.workshop_modules(
           workshop_id,module_key,state,requested_by,enabled_at,registry_version
         ) values($1,'webshop','enabled',$2,now(),$3)",
    )
    .bind(workshop)
    .bind(actor)
    .bind(registry_version)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "insert into control.service_instances(
           id,workshop_id,service,base_url,secret_ref,health
         ) values($1,$2,'odoo','http://odoo.internal','docker/test/odoo','ready')",
    )
    .bind(Uuid::new_v4())
    .bind(workshop)
    .execute(store.pool())
    .await
    .unwrap();

    let scope = SmtpScope {
        workshop_id: workshop,
        principal_id: actor,
        role: WorkshopRole::Owner,
        authority_epoch: 1,
        permission: WorkshopPermission::ManageModules,
    };
    let state = SmtpState::new(store.worker_tenant_scope(), Duration::from_secs(20));
    (store, state, scope, registry_version)
}

fn body() -> WebshopSmtpBody {
    WebshopSmtpBody {
        host: "smtp.example.fr".into(),
        port: 587,
        encryption: "starttls".into(),
        username: "orders@example.fr".into(),
        password: "application-password".into(),
        from_email: "orders@example.fr".into(),
    }
}

fn provider_response() -> WebshopSmtpResponse {
    WebshopSmtpResponse {
        transport: "smtp".into(),
        configured: true,
        host: Some("smtp.example.fr".into()),
        port: Some(587),
        encryption: Some("starttls".into()),
        username: Some("orders@example.fr".into()),
        from_email: Some("orders@example.fr".into()),
        password_configured: true,
    }
}

fn reset_response() -> WebshopSmtpResponse {
    WebshopSmtpResponse {
        transport: "platform".into(),
        configured: false,
        host: None,
        port: None,
        encryption: None,
        username: None,
        from_email: None,
        password_configured: false,
    }
}

async fn command_id(store: &Store, key: &str) -> Uuid {
    sqlx::query_scalar("select id from control.commands where idempotency_key=$1")
        .bind(key)
        .fetch_one(store.pool())
        .await
        .unwrap()
}

async fn restriction_operation(store: &Store, scope: SmtpScope) -> Uuid {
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
    .bind(format!("smtp-restrict-{operation_id}"))
    .execute(store.pool())
    .await
    .unwrap();
    operation_id
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn completed_configuration_replays_before_disabled_module_precondition() {
    let (store, state, scope, _) = fixture().await;
    let key = format!("smtp-configure-{}", Uuid::new_v4());
    let prepared = prepare_configure(&state, scope, &key, body())
        .await
        .unwrap();
    let ConfigurePreparation::New { prepared, .. } = prepared else {
        panic!("first request must execute");
    };
    let completed = complete_mutation(&state, scope, prepared, provider_response())
        .await
        .unwrap();

    let restriction = restriction_operation(&store, scope).await;
    sqlx::query(
        "update control.workshop_modules
            set state='restricting',operation_id=$2,version=version+1
          where workshop_id=$1 and module_key='webshop'",
    )
    .bind(scope.workshop_id)
    .bind(restriction)
    .execute(store.pool())
    .await
    .unwrap();

    let replayed = prepare_configure(&state, scope, &key, body())
        .await
        .unwrap();
    let ConfigurePreparation::Replay(replayed) = replayed else {
        panic!("completed request must replay");
    };
    assert_eq!(replayed.status, completed.status);
    assert_eq!(replayed.body, completed.body);
    let counts: (i64, i64) = sqlx::query_as(
        "select
           (select count(*) from control.commands where idempotency_key=$1),
           (select count(*) from control.audit_events
             where workshop_id=$2 and action='webshop-smtp.configure')",
    )
    .bind(&key)
    .bind(scope.workshop_id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(counts, (1, 1));
    let persisted_response: serde_json::Value =
        sqlx::query_scalar("select response_body from control.commands where idempotency_key=$1")
            .bind(&key)
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert!(persisted_response.get("password").is_none());
    let audit_detail: serde_json::Value = sqlx::query_scalar(
        "select detail from control.audit_events
          where workshop_id=$1 and action='webshop-smtp.configure'",
    )
    .bind(scope.workshop_id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert!(!audit_detail.to_string().contains("application-password"));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn status_read_revalidates_durable_authority() {
    let (store, state, scope, _) = fixture().await;
    sqlx::query(
        "update control.memberships set authority_epoch=authority_epoch+1
          where workshop_id=$1 and user_id=$2",
    )
    .bind(scope.workshop_id)
    .bind(scope.principal_id)
    .execute(store.pool())
    .await
    .unwrap();
    let result = prepare_status(
        &state,
        SmtpScope {
            permission: WorkshopPermission::ViewWorkshop,
            ..scope
        },
    )
    .await;
    assert!(matches!(result, Err(SmtpError::StaleAuthority)));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn mutation_preflight_lock_serializes_concurrent_disable() {
    let (store, _, scope, _) = fixture().await;
    let tenant_store = store.worker_tenant_scope();
    let mut mutation = tenant_store.begin(scope.workshop_id).await.unwrap();
    assert!(matches!(
        control_persistence::api_smtp::preflight(&mut mutation, scope.workshop_id)
            .await
            .unwrap(),
        control_persistence::api_smtp::SmtpPreflight::Ready(_)
    ));

    let pool = store.pool().clone();
    let workshop_id = scope.workshop_id;
    let restriction = restriction_operation(&store, scope).await;
    let mut disable = tokio::spawn(async move {
        sqlx::query(
            "update control.workshop_modules
                set state='restricting',operation_id=$2,version=version+1
              where workshop_id=$1 and module_key='webshop'",
        )
        .bind(workshop_id)
        .bind(restriction)
        .execute(&pool)
        .await
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut disable)
            .await
            .is_err(),
        "module disable must wait for the SMTP mutation preflight transaction"
    );
    mutation.commit().await.unwrap();
    disable.await.unwrap().unwrap();
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn prepared_external_effect_retains_no_database_lock() {
    let (store, state, scope, _) = fixture().await;
    let key = format!("smtp-no-lock-{}", Uuid::new_v4());
    let prepared = prepare_configure(&state, scope, &key, body())
        .await
        .unwrap();
    let ConfigurePreparation::New {
        prepared, command, ..
    } = prepared
    else {
        panic!("first request must execute");
    };
    let restriction = restriction_operation(&store, scope).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        sqlx::query(
            "update control.workshop_modules
                set state='restricting',operation_id=$2,version=version+1
              where workshop_id=$1 and module_key='webshop'",
        )
        .bind(scope.workshop_id)
        .bind(restriction)
        .execute(store.pool()),
    )
    .await
    .expect("no preflight lock may survive across the external-effect boundary")
    .unwrap();
    assert_eq!(command.operation_key, format!("webshop-smtp:{key}"));
    let completion = complete_mutation(&state, scope, prepared, provider_response()).await;
    assert!(matches!(completion, Err(SmtpError::UnknownOutcome)));

    let retry = prepare_configure(&state, scope, &key, body())
        .await
        .unwrap();
    let ConfigurePreparation::Reconcile { command, .. } = retry else {
        panic!("an uncertain provider attempt must reconcile despite a changed module state");
    };
    assert_eq!(command.operation_key, format!("webshop-smtp:{key}"));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn in_progress_retry_reuses_the_exact_provider_operation_key() {
    let (_, state, scope, _) = fixture().await;
    let key = format!("smtp-in-progress-{}", Uuid::new_v4());
    let first = prepare_configure(&state, scope, &key, body())
        .await
        .unwrap();
    let second = prepare_configure(&state, scope, &key, body())
        .await
        .unwrap();
    let ConfigurePreparation::New { command: first, .. } = first else {
        panic!("first request must execute");
    };
    let ConfigurePreparation::Reconcile {
        command: second, ..
    } = second
    else {
        panic!("in-progress request must execute idempotently");
    };
    assert_eq!(first.operation_key, format!("webshop-smtp:{key}"));
    assert_eq!(first.operation_key, second.operation_key);
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn uncertain_configure_and_reset_remain_unknown_when_the_provider_endpoint_disappears() {
    let (store, state, scope, _) = fixture().await;
    let configure_key = format!("smtp-missing-reconcile-configure-{}", Uuid::new_v4());
    let reset_key = format!("smtp-missing-reconcile-reset-{}", Uuid::new_v4());
    assert!(matches!(
        prepare_configure(&state, scope, &configure_key, body())
            .await
            .unwrap(),
        ConfigurePreparation::New { .. }
    ));
    assert!(matches!(
        prepare_reset(&state, scope, &reset_key).await.unwrap(),
        ResetPreparation::New { .. }
    ));
    sqlx::query("delete from control.service_instances where workshop_id=$1 and service='odoo'")
        .bind(scope.workshop_id)
        .execute(store.pool())
        .await
        .unwrap();

    assert!(matches!(
        prepare_configure(&state, scope, &configure_key, body()).await,
        Err(SmtpError::UnknownOutcome)
    ));
    assert!(matches!(
        prepare_reset(&state, scope, &reset_key).await,
        Err(SmtpError::UnknownOutcome)
    ));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn post_effect_finalization_revalidates_fresh_authority() {
    let (store, state, scope, _) = fixture().await;
    let key = format!("smtp-stale-finalize-{}", Uuid::new_v4());
    let prepared = prepare_configure(&state, scope, &key, body())
        .await
        .unwrap();
    let ConfigurePreparation::New { prepared, .. } = prepared else {
        panic!("first request must execute");
    };
    let command_id = command_id(&store, &key).await;
    sqlx::query(
        "update control.memberships set authority_epoch=authority_epoch+1
          where workshop_id=$1 and user_id=$2",
    )
    .bind(scope.workshop_id)
    .bind(scope.principal_id)
    .execute(store.pool())
    .await
    .unwrap();

    let result = complete_mutation(&state, scope, prepared, provider_response()).await;
    assert!(matches!(result, Err(SmtpError::UnknownOutcome)));
    let state: String = sqlx::query_scalar("select state from control.commands where id=$1")
        .bind(command_id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(state, "admitted");
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn post_effect_completion_failure_is_an_unknown_outcome() {
    let (store, state, scope, _) = fixture().await;
    let key = format!("smtp-missing-command-{}", Uuid::new_v4());
    let prepared = prepare_configure(&state, scope, &key, body())
        .await
        .unwrap();
    let ConfigurePreparation::New { prepared, .. } = prepared else {
        panic!("first request must execute");
    };
    let command_id = command_id(&store, &key).await;
    sqlx::query("delete from control.commands where id=$1")
        .bind(command_id)
        .execute(store.pool())
        .await
        .unwrap();

    let result = complete_mutation(&state, scope, prepared, provider_response()).await;
    assert!(matches!(result, Err(SmtpError::UnknownOutcome)));
    let audit_count: i64 = sqlx::query_scalar(
        "select count(*) from control.audit_events
          where workshop_id=$1 and action='webshop-smtp.configure'",
    )
    .bind(scope.workshop_id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(audit_count, 0);
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn reset_uses_the_legacy_provider_key_and_replays_without_another_effect() {
    let (store, state, scope, _) = fixture().await;
    let key = format!("smtp-reset-{}", Uuid::new_v4());
    let first = prepare_reset(&state, scope, &key).await.unwrap();
    let ResetPreparation::New {
        prepared, command, ..
    } = first
    else {
        panic!("first reset must execute");
    };
    assert_eq!(command.operation_key, format!("webshop-smtp-reset:{key}"));
    let completed = complete_mutation(&state, scope, prepared, reset_response())
        .await
        .unwrap();

    let restriction = restriction_operation(&store, scope).await;
    sqlx::query(
        "update control.workshop_modules
            set state='restricting',operation_id=$2,version=version+1
          where workshop_id=$1 and module_key='webshop'",
    )
    .bind(scope.workshop_id)
    .bind(restriction)
    .execute(store.pool())
    .await
    .unwrap();

    let replay = prepare_reset(&state, scope, &key).await.unwrap();
    let ResetPreparation::Replay(replay) = replay else {
        panic!("completed reset must suppress another provider effect");
    };
    assert_eq!(replay.status, completed.status);
    assert_eq!(replay.body, completed.body);
    let counts: (i64, i64) = sqlx::query_as(
        "select
           (select count(*) from control.commands where idempotency_key=$1),
           (select count(*) from control.audit_events
             where workshop_id=$2 and action='webshop-smtp.reset')",
    )
    .bind(&key)
    .bind(scope.workshop_id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(counts, (1, 1));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn prepared_binding_rejects_cross_workshop_and_mutation_relabeling() {
    let (store, state, scope, _) = fixture().await;
    let key = format!("smtp-binding-{}", Uuid::new_v4());
    let first = prepare_configure(&state, scope, &key, body())
        .await
        .unwrap();
    assert!(matches!(first, ConfigurePreparation::New { .. }));
    let command_id = command_id(&store, &key).await;
    let tenant_store = store.worker_tenant_scope();

    let mut same_workshop = tenant_store.begin(scope.workshop_id).await.unwrap();
    let wrong_kind = control_persistence::api_smtp::bind_prepared_command(
        &mut same_workshop,
        command_id,
        scope.principal_id,
        scope.workshop_id,
        SmtpCommandKind::Reset,
        false,
    )
    .await;
    assert!(matches!(wrong_kind, Err(SmtpCommandError::InvalidBinding)));
    same_workshop.rollback().await.unwrap();

    let other_workshop = Uuid::new_v4();
    let mut other_scope = tenant_store.begin(other_workshop).await.unwrap();
    let moved = control_persistence::api_smtp::bind_prepared_command(
        &mut other_scope,
        command_id,
        scope.principal_id,
        other_workshop,
        SmtpCommandKind::Configure,
        false,
    )
    .await;
    assert!(matches!(moved, Err(SmtpCommandError::InvalidBinding)));
    other_scope.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn completion_rolls_back_audit_and_state_and_never_persists_a_password() {
    let (store, state, scope, _) = fixture().await;
    let key = format!("smtp-rollback-{}", Uuid::new_v4());
    let first = prepare_configure(&state, scope, &key, body())
        .await
        .unwrap();
    let ConfigurePreparation::New { prepared, .. } = first else {
        panic!("first request must execute");
    };
    let command_id = command_id(&store, &key).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let function_name = format!("test_smtp_audit_fail_{suffix}");
    let trigger_name = format!("test_smtp_audit_fail_{suffix}");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "create function public.{function_name}() returns trigger language plpgsql as $$
         begin
           if new.workshop_id='{}'::uuid and new.action='webshop-smtp.configure' then
             raise exception using errcode='P0001',message='injected SMTP audit failure';
           end if;
           return new;
         end $$",
        scope.workshop_id
    )))
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "create trigger {trigger_name} before insert on control.audit_events
         for each row execute function public.{function_name}()"
    )))
    .execute(store.pool())
    .await
    .unwrap();

    let result = complete_mutation(&state, scope, prepared, provider_response()).await;
    assert!(matches!(result, Err(SmtpError::UnknownOutcome)));
    let row: (String, Option<serde_json::Value>, i64) = sqlx::query_as(
        "select state,response_body,
           (select count(*) from control.audit_events
             where workshop_id=$2 and action='webshop-smtp.configure')
         from control.commands where id=$1",
    )
    .bind(command_id)
    .bind(scope.workshop_id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(row.0, "admitted");
    assert!(row.1.is_none());
    assert_eq!(row.2, 0);

    sqlx::query(sqlx::AssertSqlSafe(format!(
        "drop trigger {trigger_name} on control.audit_events"
    )))
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "drop function public.{function_name}()"
    )))
    .execute(store.pool())
    .await
    .unwrap();
}
use std::time::Duration;
