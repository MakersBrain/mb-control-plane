use control_api::carrier_secrets::{
    CarrierCredentials, CarrierScope, CarrierSecretBody, CarrierSecretsError, CarrierSecretsState,
    DeletePreparation, UpsertPreparation, complete_upsert, list, prepare_delete, prepare_upsert,
    validate,
};
use control_domain::{WorkshopPermission, WorkshopRole};
use control_persistence::Store;
use uuid::Uuid;

async fn fixture() -> (Store, CarrierSecretsState, CarrierScope) {
    let database_url =
        std::env::var("CONTROL_TEST_DATABASE_URL").expect("disposable PostgreSQL URL");
    let store = Store::connect(&database_url).await.unwrap();
    let mut migrator = sqlx::migrate!("./migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator.run(store.pool()).await.unwrap();

    let mut registry = store.begin().await.unwrap();
    sqlx::query("select pg_advisory_xact_lock(7182392)")
        .execute(&mut *registry)
        .await
        .unwrap();
    let registry_version: i32 = sqlx::query_scalar(
        "insert into control.capability_registry_versions(version,source_digest)
         values((select coalesce(max(version),0)+1 from control.capability_registry_versions),$1)
         returning version",
    )
    .bind(format!(
        "sha256:{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    ))
    .fetch_one(&mut *registry)
    .await
    .unwrap();
    sqlx::query(
        "insert into control.capability_registry_entries(
           registry_version,capability_key,odoo_modules,minimum_release,enforcement_adapter
         ) values($1,'shipping-boxtal',array['delivery_boxtal'],'test','odoo_modules')",
    )
    .bind(registry_version)
    .execute(&mut *registry)
    .await
    .unwrap();
    registry.commit().await.unwrap();

    let actor = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(actor)
        .bind(format!("carrier-{actor}@example.test"))
        .execute(store.pool())
        .await
        .unwrap();
    let workshop = Uuid::new_v4();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Carrier API','Europe/Paris')")
        .bind(workshop).bind(format!("carrier-{}",workshop.simple())).execute(store.pool()).await.unwrap();
    sqlx::query("insert into control.memberships(workshop_id,user_id,role) values($1,$2,'owner')")
        .bind(workshop)
        .bind(actor)
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query(
        "insert into control.workshop_modules(workshop_id,module_key,state,requested_by,enabled_at,registry_version)
         values($1,'shipping-boxtal','enabled',$2,now(),$3)",
    ).bind(workshop).bind(actor).bind(registry_version).execute(store.pool()).await.unwrap();
    sqlx::query(
        "insert into control.service_instances(id,workshop_id,service,base_url,secret_ref,health)
         values($1,$2,'odoo','http://odoo.internal','docker/test/odoo','ready')",
    )
    .bind(Uuid::new_v4())
    .bind(workshop)
    .execute(store.pool())
    .await
    .unwrap();
    let scope = CarrierScope {
        workshop_id: workshop,
        principal_id: actor,
        role: WorkshopRole::Owner,
        authority_epoch: 1,
        permission: WorkshopPermission::ManageModules,
    };
    let state = CarrierSecretsState::new(store.worker_tenant_scope());
    (store, state, scope)
}

fn body(marker: &str) -> CarrierSecretBody {
    CarrierSecretBody {
        provider: "boxtal".into(),
        environment: "test".into(),
        company_id: 1,
        carrier_id: 2,
        credentials: CarrierCredentials {
            access_key: Some(format!("access-{marker}")),
            secret_key: Some(format!("{marker}{}", "s".repeat(24))),
            webhook_secret: Some(format!("{marker}{}", "w".repeat(24))),
            public_key: None,
            private_key: None,
            webhook_signature_key: None,
        },
    }
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn completed_upsert_replays_exact_response_without_persisting_secret_material() {
    let (store, state, scope) = fixture().await;
    let sentinel = format!("sentinel-{}", Uuid::new_v4().simple());
    let request = body(&sentinel);
    let key = format!("carrier-upsert-{}", Uuid::new_v4());
    let prepared = prepare_upsert(&state, scope, &key, request).await.unwrap();
    let UpsertPreparation::Execute {
        prepared,
        existing,
        secret_id,
        storage_id,
        body: request_body,
        ..
    } = prepared
    else {
        panic!("new request must execute")
    };
    assert!(existing.is_none());
    assert!(
        prepared
            .driver_idempotency_key()
            .starts_with("carrier-secret:")
    );
    let secret_ref = format!("docker/{}/carrier/{storage_id}", scope.workshop_id);
    let completed = complete_upsert(
        &state,
        scope,
        *prepared,
        None,
        secret_id,
        &secret_ref,
        &request_body,
    )
    .await
    .unwrap();
    assert_eq!(completed.status, axum::http::StatusCode::OK);
    assert_eq!(completed.body["version"], 1);

    sqlx::query("delete from control.service_instances where workshop_id=$1 and service='odoo'")
        .bind(scope.workshop_id)
        .execute(store.pool())
        .await
        .unwrap();

    let replay = prepare_upsert(&state, scope, &key, body(&sentinel))
        .await
        .unwrap();
    let UpsertPreparation::Reply(replay) = replay else {
        panic!("completed request must replay")
    };
    assert_eq!(replay.status, completed.status);
    assert_eq!(replay.body, completed.body);
    let durable: String = sqlx::query_scalar(
        "select concat(request_digest::text,' ',coalesce(response_body::text,''),' ',
                coalesce((select string_agg(detail::text,' ') from control.audit_events
                  where workshop_id=$2 and action like 'carrier-secret.%'),''))
           from control.commands where idempotency_key=$1",
    )
    .bind(&key)
    .bind(scope.workshop_id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert!(!durable.contains(&sentinel));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn admitted_retry_reconciles_with_exact_stable_effect_identity() {
    let (_store, state, scope) = fixture().await;
    let key = format!("carrier-reconcile-{}", Uuid::new_v4());
    let first = prepare_upsert(&state, scope, &key, body("same"))
        .await
        .unwrap();
    let second = prepare_upsert(&state, scope, &key, body("same"))
        .await
        .unwrap();
    let UpsertPreparation::Execute {
        prepared: first_prepared,
        secret_id: first_secret,
        storage_id: first_storage,
        ..
    } = first
    else {
        panic!("new")
    };
    let UpsertPreparation::Execute {
        prepared: second_prepared,
        secret_id: second_secret,
        storage_id: second_storage,
        ..
    } = second
    else {
        panic!("reconcile")
    };
    assert!(!first_prepared.requires_reconciliation());
    assert!(second_prepared.requires_reconciliation());
    assert_eq!(
        first_prepared.driver_idempotency_key(),
        second_prepared.driver_idempotency_key()
    );
    assert_eq!(
        (first_secret, first_storage),
        (second_secret, second_storage)
    );
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn prepared_upsert_rejects_semantic_substitution() {
    let (_store, state, scope) = fixture().await;
    let prepared = prepare_upsert(
        &state,
        scope,
        &format!("carrier-bind-{}", Uuid::new_v4()),
        body("first"),
    )
    .await
    .unwrap();
    let UpsertPreparation::Execute {
        prepared,
        secret_id,
        storage_id,
        ..
    } = prepared
    else {
        panic!("new")
    };
    let reference = format!("docker/{}/carrier/{storage_id}", scope.workshop_id);
    let result = complete_upsert(
        &state,
        scope,
        *prepared,
        None,
        secret_id,
        &reference,
        &body("second"),
    )
    .await;
    assert!(matches!(result, Err(CarrierSecretsError::UnknownOutcome)));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn prepared_delete_rejects_caller_state_substitution_at_persistence_boundary() {
    let (store, state, scope) = fixture().await;
    let create = prepare_upsert(
        &state,
        scope,
        &format!("carrier-create-{}", Uuid::new_v4()),
        body("delete-state"),
    )
    .await
    .unwrap();
    let UpsertPreparation::Execute {
        prepared,
        secret_id,
        storage_id,
        body,
        ..
    } = create
    else {
        panic!("create")
    };
    let reference = format!("docker/{}/carrier/{storage_id}", scope.workshop_id);
    complete_upsert(&state, scope, *prepared, None, secret_id, &reference, &body)
        .await
        .unwrap();

    let delete = prepare_delete(
        &state,
        scope,
        &format!("carrier-delete-{}", Uuid::new_v4()),
        secret_id,
    )
    .await
    .unwrap();
    let DeletePreparation::Execute {
        prepared, existing, ..
    } = delete
    else {
        panic!("delete")
    };
    let mut forged = *existing;
    forged.state = "deleted".into();
    let tenant_store = store.worker_tenant_scope();
    let mut transaction = tenant_store.begin(scope.workshop_id).await.unwrap();
    let error = control_persistence::api_carrier_secrets::finalize_delete(
        &mut transaction,
        *prepared,
        &forged,
    )
    .await
    .expect_err("state substitution");
    assert!(matches!(
        error,
        control_persistence::api_carrier_secrets::CarrierPersistenceError::InvalidBinding
    ));
    transaction.rollback().await.unwrap();
    let state: String = sqlx::query_scalar("select state from control.carrier_secrets where id=$1")
        .bind(secret_id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(state, "active");
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn exact_row_binding_rolls_back_completion_after_concurrent_change() {
    let (store, state, scope) = fixture().await;
    let first_key = format!("carrier-first-{}", Uuid::new_v4());
    let first = prepare_upsert(&state, scope, &first_key, body("first-marker"))
        .await
        .unwrap();
    let UpsertPreparation::Execute {
        prepared,
        secret_id,
        storage_id,
        body: first_body,
        ..
    } = first
    else {
        panic!("new request")
    };
    let first_ref = format!("docker/{}/carrier/{storage_id}", scope.workshop_id);
    complete_upsert(
        &state,
        scope,
        *prepared,
        None,
        secret_id,
        &first_ref,
        &first_body,
    )
    .await
    .unwrap();

    let rotate_key = format!("carrier-rotate-{}", Uuid::new_v4());
    let rotate = prepare_upsert(&state, scope, &rotate_key, body("rotate-marker"))
        .await
        .unwrap();
    let UpsertPreparation::Execute {
        prepared,
        existing,
        storage_id,
        body: rotate_body,
        ..
    } = rotate
    else {
        panic!("rotation")
    };
    let existing = (*existing).expect("existing row");
    sqlx::query("update control.carrier_secrets set version=version+1 where id=$1")
        .bind(secret_id)
        .execute(store.pool())
        .await
        .unwrap();
    let new_ref = format!("docker/{}/carrier/{storage_id}", scope.workshop_id);
    let error = match complete_upsert(
        &state,
        scope,
        *prepared,
        Some(&existing),
        secret_id,
        &new_ref,
        &rotate_body,
    )
    .await
    {
        Ok(_) => panic!("concurrent row change must fence completion"),
        Err(error) => error,
    };
    assert!(matches!(error, CarrierSecretsError::UnknownOutcome));
    let persisted_ref: String =
        sqlx::query_scalar("select secret_ref from control.carrier_secrets where id=$1")
            .bind(secret_id)
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(persisted_ref, first_ref);
    let command_state: String =
        sqlx::query_scalar("select state from control.commands where idempotency_key=$1")
            .bind(rotate_key)
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(command_state, "admitted");
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn listing_is_tenant_scoped_and_authorization_fails_before_database_access() {
    let (_store, state, scope) = fixture().await;
    let forbidden = CarrierScope {
        permission: WorkshopPermission::ManageModules,
        ..scope
    };
    let error = match list(&state, forbidden).await {
        Ok(_) => panic!("wrong route capability must fail closed"),
        Err(error) => error,
    };
    assert!(matches!(error, CarrierSecretsError::Forbidden));
}

#[test]
fn sentinel_secret_is_absent_from_validation_error_and_debug_output() {
    let sentinel = format!("trace-sentinel-{}", Uuid::new_v4());
    let mut request = body(&sentinel);
    request.credentials.secret_key = Some(format!("{sentinel}\ninvalid"));
    let error = validate(&request).expect_err("multiline secret must fail closed");
    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains(&sentinel));
}
