use std::sync::atomic::{AtomicUsize, Ordering};

use control_api::internal::{
    EffectFuture, EntitlementAck, InternalEffectError, InternalEffects, InternalError,
    InternalState, MailDeliveryEventBody, TransactionalMailBody, acknowledge_entitlement,
    authorize_tenant_bridge, dispatch_product_lookup, enqueue_inventory_capture, enqueue_paperless,
    enqueue_transactional_mail, reconcile_tenant, record_mail_event,
};
use control_persistence::api_internal::{InternalPersistence, TenantBridgeCredentialStore};
use control_persistence::{Store, W3cTraceContext};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

struct RecordingEffects {
    product_calls: AtomicUsize,
}

enum ProductFault {
    Unavailable,
    ContractDrift,
    StealLease(sqlx::PgPool),
}

struct FaultEffects {
    fault: ProductFault,
    calls: AtomicUsize,
}

impl InternalEffects for FaultEffects {
    fn verify_id_token<'a>(
        &'a self,
        _command: &'a control_api::internal::VerifyIdTokenCommand,
    ) -> EffectFuture<'a, String> {
        Box::pin(async { Err(InternalEffectError::Unavailable) })
    }

    fn product_lookup<'a>(&'a self, provider: &'a str, gtin14: &'a str) -> EffectFuture<'a, Value> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match &self.fault {
                ProductFault::Unavailable => Err(InternalEffectError::Unavailable),
                ProductFault::ContractDrift => Ok(json!({"provider":"wrong","candidates":[]})),
                ProductFault::StealLease(pool) => {
                    sqlx::query("update control.product_lookup_fills set leased_by=$1 where provider=$2 and gtin14=$3")
                        .bind(Uuid::new_v4()).bind(provider).bind(gtin14).execute(pool).await.unwrap();
                    Ok(
                        json!({"provider":provider,"schema_version":1,"gtin14":gtin14,"candidates":[{"name":"must-not-publish"}]}),
                    )
                }
            }
        })
    }
}

impl InternalEffects for RecordingEffects {
    fn verify_id_token<'a>(
        &'a self,
        _command: &'a control_api::internal::VerifyIdTokenCommand,
    ) -> EffectFuture<'a, String> {
        Box::pin(async { Err(InternalEffectError::Unavailable) })
    }

    fn product_lookup<'a>(&'a self, provider: &'a str, gtin14: &'a str) -> EffectFuture<'a, Value> {
        self.product_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Ok(json!({
                "provider": provider,
                "schema_version": 1,
                "gtin14": gtin14,
                "candidates": [{"name":"recorded"}],
            }))
        })
    }
}

struct Fixture {
    store: Store,
    state: InternalState,
    workshop: Uuid,
    actor: Uuid,
    version: i32,
    admin: sqlx::PgPool,
    database_name: String,
}

impl Fixture {
    async fn cleanup(self) {
        let Self {
            store,
            state,
            admin,
            database_name,
            ..
        } = self;
        drop(state);
        drop(store);
        sqlx::query("select pg_terminate_backend(pid) from pg_stat_activity where datname=$1 and pid<>pg_backend_pid()")
            .bind(&database_name).execute(&admin).await.expect("terminate test database clients");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "drop database \"{database_name}\""
        )))
        .execute(&admin)
        .await
        .expect("drop disposable database");
    }
}

async fn fixture() -> Fixture {
    let admin_url =
        std::env::var("CONTROL_TEST_ADMIN_URL").expect("disposable PostgreSQL admin URL");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .unwrap();
    let database_name = format!("api_internal_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "create database \"{database_name}\""
    )))
    .execute(&admin)
    .await
    .unwrap();
    let slash = admin_url.rfind('/').expect("admin URL database path");
    let database_url = format!("{}{database_name}", &admin_url[..=slash]);
    let store = Store::connect(&database_url).await.unwrap();
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator.run(store.pool()).await.unwrap();
    let mut registry = store.begin().await.unwrap();
    sqlx::query("select pg_advisory_xact_lock(7182391)")
        .execute(&mut *registry)
        .await
        .unwrap();
    let version: i32 = sqlx::query_scalar(
        "insert into control.capability_registry_versions(version,source_digest)
         values((select coalesce(max(version),0)+1 from control.capability_registry_versions),$1)
         returning version",
    )
    .bind(format!(
        "sha256:{}",
        Uuid::new_v4().simple().to_string().repeat(2)
    ))
    .fetch_one(&mut *registry)
    .await
    .unwrap();
    for capability in [
        "webshop",
        "inventory-capture",
        "invoice-capture",
        "documents",
    ] {
        sqlx::query("insert into control.capability_registry_entries(registry_version,capability_key,odoo_modules,minimum_release,enforcement_adapter) values($1,$2,array[$2]::text[],'test','odoo_modules')")
            .bind(version).bind(capability).execute(&mut *registry).await.unwrap();
    }
    registry.commit().await.unwrap();
    let actor = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(actor)
        .bind(format!("api-internal-{actor}@example.test"))
        .execute(store.pool())
        .await
        .unwrap();
    let workshop = Uuid::new_v4();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Internal API','Europe/Paris')")
        .bind(workshop).bind(format!("internal-{}",workshop.simple())).execute(store.pool()).await.unwrap();
    let state = InternalState::new(
        InternalPersistence::new(store.clone(), store.worker_tenant_scope()),
        "example.test".into(),
        std::sync::Arc::new(control_persistence::W3cTraceContext::default),
    );
    Fixture {
        store,
        state,
        workshop,
        actor,
        version,
        admin,
        database_name,
    }
}

async fn create_workshop(store: &Store, label: &str) -> Uuid {
    let workshop = Uuid::new_v4();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,$3,'Europe/Paris')")
        .bind(workshop)
        .bind(format!("{label}-{}", workshop.simple()))
        .bind(label)
        .execute(store.pool())
        .await
        .unwrap();
    workshop
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn tenant_bridge_authorization_preserves_precedence_scope_and_exact_bearer() {
    let fixture = fixture().await;
    let credentials = TenantBridgeCredentialStore::new(fixture.store.clone());
    let resolver_calls = AtomicUsize::new(0);
    let missing_header = authorize_tenant_bridge(&credentials, fixture.workshop, None, |_| {
        resolver_calls.fetch_add(1, Ordering::SeqCst);
        Some("bridge-secret".into())
    })
    .await;
    assert!(matches!(
        missing_header,
        Err(control_api::internal::TenantBridgeAuthorizationError::Unauthenticated)
    ));
    assert_eq!(resolver_calls.load(Ordering::SeqCst), 0);

    let missing_service = authorize_tenant_bridge(
        &credentials,
        fixture.workshop,
        Some("Bearer bridge-secret"),
        |_| {
            resolver_calls.fetch_add(1, Ordering::SeqCst);
            Some("bridge-secret".into())
        },
    )
    .await;
    assert!(matches!(
        missing_service,
        Err(control_api::internal::TenantBridgeAuthorizationError::Unauthenticated)
    ));
    assert_eq!(resolver_calls.load(Ordering::SeqCst), 0);

    sqlx::query(
        "insert into control.service_instances(
           id,workshop_id,service,base_url,secret_ref,desired_epoch,applied_epoch)
         values($1,$2,'odoo','http://odoo.internal','docker/test/tenant-bridge',1,1)",
    )
    .bind(Uuid::new_v4())
    .bind(fixture.workshop)
    .execute(fixture.store.pool())
    .await
    .expect("insert tenant bridge service");
    let other = create_workshop(&fixture.store, "other-tenant-bridge").await;
    sqlx::query(
        "insert into control.service_instances(
           id,workshop_id,service,base_url,secret_ref,desired_epoch,applied_epoch)
         values($1,$2,'odoo','http://other-odoo.internal','docker/test/other-bridge',1,1)",
    )
    .bind(Uuid::new_v4())
    .bind(other)
    .execute(fixture.store.pool())
    .await
    .expect("insert other tenant bridge service");

    for authorization in [
        "bearer bridge-secret",
        "Bearer bridge-secret-extra",
        "Bearer Bridge-secret",
    ] {
        let result = authorize_tenant_bridge(
            &credentials,
            fixture.workshop,
            Some(authorization),
            |reference| {
                resolver_calls.fetch_add(1, Ordering::SeqCst);
                (reference == "docker/test/tenant-bridge").then(|| "bridge-secret".into())
            },
        )
        .await;
        assert!(matches!(
            result,
            Err(control_api::internal::TenantBridgeAuthorizationError::Unauthenticated)
        ));
    }
    let wrong_workshop = authorize_tenant_bridge(
        &credentials,
        other,
        Some("Bearer bridge-secret"),
        |reference| {
            resolver_calls.fetch_add(1, Ordering::SeqCst);
            (reference == "docker/test/tenant-bridge").then(|| "bridge-secret".into())
        },
    )
    .await;
    assert!(matches!(
        wrong_workshop,
        Err(control_api::internal::TenantBridgeAuthorizationError::Unauthenticated)
    ));
    let unresolved = authorize_tenant_bridge(
        &credentials,
        fixture.workshop,
        Some("Bearer bridge-secret"),
        |_| {
            resolver_calls.fetch_add(1, Ordering::SeqCst);
            None
        },
    )
    .await;
    assert!(matches!(
        unresolved,
        Err(control_api::internal::TenantBridgeAuthorizationError::Unauthenticated)
    ));
    authorize_tenant_bridge(
        &credentials,
        fixture.workshop,
        Some("Bearer bridge-secret"),
        |reference| {
            resolver_calls.fetch_add(1, Ordering::SeqCst);
            (reference == "docker/test/tenant-bridge").then(|| "bridge-secret".into())
        },
    )
    .await
    .expect("authorize exact tenant bridge");
    assert_eq!(resolver_calls.load(Ordering::SeqCst), 5);

    drop(credentials);
    fixture.cleanup().await;
}

async fn enable(store: &Store, workshop: Uuid, actor: Uuid, version: i32, module: &str) {
    sqlx::query("insert into control.workshop_modules(workshop_id,module_key,state,requested_by,enabled_at,registry_version) values($1,$2,'enabled',$3,now(),$4)")
        .bind(workshop).bind(module).bind(actor).bind(version).execute(store.pool()).await.unwrap();
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn disabled_product_lookup_rejects_before_provider_then_executes_once_and_caches() {
    let fixture = fixture().await;
    let (store, state, workshop, version) = (
        &fixture.store,
        &fixture.state,
        fixture.workshop,
        fixture.version,
    );
    let effects = RecordingEffects {
        product_calls: AtomicUsize::new(0),
    };
    let payload = json!({"gtin14":"00012345600012"});
    let denied = dispatch_product_lookup(state, &effects, workshop, &payload).await;
    assert!(matches!(
        denied,
        Err(control_api::internal::InternalError::Forbidden)
    ));
    assert_eq!(effects.product_calls.load(Ordering::SeqCst), 0);

    enable(store, workshop, fixture.actor, version, "inventory-capture").await;
    let first = dispatch_product_lookup(state, &effects, workshop, &payload)
        .await
        .unwrap();
    assert_eq!(first.0, axum::http::StatusCode::OK);
    assert_eq!(first.1["cache"], "miss");
    assert_eq!(effects.product_calls.load(Ordering::SeqCst), 1);
    let replay = dispatch_product_lookup(state, &effects, workshop, &payload)
        .await
        .unwrap();
    assert_eq!(replay.1["cache"], "hit");
    assert_eq!(effects.product_calls.load(Ordering::SeqCst), 1);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn transactional_mail_replays_exact_content_and_rejects_substitution() {
    let fixture = fixture().await;
    let (store, state, workshop, version) = (
        &fixture.store,
        &fixture.state,
        fixture.workshop,
        fixture.version,
    );
    enable(store, workshop, fixture.actor, version, "webshop").await;
    let source = format!("mail-{}", Uuid::new_v4());
    let body = |subject: &str| {
        serde_json::from_value::<TransactionalMailBody>(json!({
            "source_key":source,"recipient":" Customer@Example.FR ","subject":subject,
            "text":"hello","html":"","sender_name":"Shop","reply_to":" shop@example.fr ",
            "model":"sale.order","attachments":[]
        }))
        .unwrap()
    };
    let first = enqueue_transactional_mail(
        state,
        workshop,
        &source,
        body("Receipt"),
        W3cTraceContext {
            trace_parent: Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into()),
            trace_state: Some("vendor=opaque".into()),
        },
    )
    .await
    .unwrap();
    assert_eq!(first.0, axum::http::StatusCode::ACCEPTED);
    let replay = enqueue_transactional_mail(
        state,
        workshop,
        &source,
        body("Receipt"),
        W3cTraceContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(replay.1["outbox_id"], first.1["outbox_id"]);
    let changed = enqueue_transactional_mail(
        state,
        workshop,
        &source,
        body("Changed"),
        W3cTraceContext::default(),
    )
    .await;
    assert!(matches!(
        changed,
        Err(control_api::internal::InternalError::Conflict(
            "source_key was already used for different mail content"
        ))
    ));
    let counts:(i64,i64)=sqlx::query_as("select (select count(*) from control.outbox where workshop_id=$1 and source_key=$2),(select count(*) from control.operations where workshop_id=$1 and idempotency_key=$3)")
        .bind(workshop).bind(&source).bind(format!("odoo-mail:{workshop}:{source}")).fetch_one(store.pool()).await.unwrap();
    assert_eq!(counts, (1, 1));
    let trace: (Option<String>, Option<String>) = sqlx::query_as("select trace_parent,trace_state from control.operations where workshop_id=$1 and idempotency_key=$2")
        .bind(workshop).bind(format!("odoo-mail:{workshop}:{source}")).fetch_one(store.pool()).await.unwrap();
    assert_eq!(
        trace.0.as_deref(),
        Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    );
    assert_eq!(trace.1.as_deref(), Some("vendor=opaque"));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn product_failures_are_classified_and_lost_lease_cannot_publish_cache() {
    let fixture = fixture().await;
    enable(
        &fixture.store,
        fixture.workshop,
        fixture.actor,
        fixture.version,
        "inventory-capture",
    )
    .await;
    let payload = json!({"gtin14":"00012345600012"});

    let unavailable = FaultEffects {
        fault: ProductFault::Unavailable,
        calls: AtomicUsize::new(0),
    };
    assert!(matches!(
        dispatch_product_lookup(&fixture.state, &unavailable, fixture.workshop, &payload).await,
        Err(InternalError::Effect(InternalEffectError::Unavailable))
    ));
    let failure: (String, Option<String>) = sqlx::query_as("select state,last_error_class from control.product_lookup_fills where provider='upcitemdb' and gtin14='00012345600012'")
        .fetch_one(fixture.store.pool()).await.unwrap();
    assert_eq!(
        failure,
        ("failed".into(), Some("provider_unavailable".into()))
    );

    let drift = FaultEffects {
        fault: ProductFault::ContractDrift,
        calls: AtomicUsize::new(0),
    };
    assert!(matches!(
        dispatch_product_lookup(&fixture.state, &drift, fixture.workshop, &payload).await,
        Err(InternalError::ContractDrift)
    ));
    let failure: (String, Option<String>) = sqlx::query_as("select state,last_error_class from control.product_lookup_fills where provider='upcitemdb' and gtin14='00012345600012'")
        .fetch_one(fixture.store.pool()).await.unwrap();
    assert_eq!(failure, ("failed".into(), Some("contract_drift".into())));

    let stolen = FaultEffects {
        fault: ProductFault::StealLease(fixture.store.pool().clone()),
        calls: AtomicUsize::new(0),
    };
    assert!(matches!(
        dispatch_product_lookup(&fixture.state, &stolen, fixture.workshop, &payload).await,
        Err(InternalError::UnknownOutcome)
    ));
    let cache_count: i64 = sqlx::query_scalar("select count(*) from control.product_lookup_cache where provider='upcitemdb' and gtin14='00012345600012'")
        .fetch_one(fixture.store.pool()).await.unwrap();
    assert_eq!(
        cache_count, 0,
        "a caller that lost its exact lease published cache data"
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn mail_events_bind_the_exact_outbox_tenant_and_replay_without_duplicate_effects() {
    let fixture = fixture().await;
    let outbox = Uuid::new_v4();
    let source = format!("event-{}", Uuid::new_v4());
    sqlx::query("insert into control.outbox(id,kind,recipient,template,payload,workshop_id,source_key) values($1,'odoo_transactional','buyer@example.test','odoo-rendered-v1','{}',$2,$3)")
        .bind(outbox).bind(fixture.workshop).bind(source).execute(fixture.store.pool()).await.unwrap();
    let event_id = Uuid::new_v4();
    let provider_message = Uuid::new_v4();
    let sns_message = Uuid::new_v4();
    let domain = Uuid::new_v4();
    let occurred = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
    let body = |sns: Uuid, outbox_id: Uuid| {
        serde_json::from_value::<MailDeliveryEventBody>(json!({
            "schema_version":1,"event_id":event_id,"sns_message_id":sns,
            "email_id":provider_message,"delivery_id":outbox_id,"domain_id":domain,
            "event_type":"email_spam","created_at":occurred.format(&Rfc3339).unwrap()
        }))
        .unwrap()
    };
    assert_eq!(
        record_mail_event(&fixture.state, body(sns_message, outbox), occurred)
            .await
            .unwrap(),
        axum::http::StatusCode::CREATED
    );
    assert_eq!(
        record_mail_event(&fixture.state, body(sns_message, outbox), occurred)
            .await
            .unwrap(),
        axum::http::StatusCode::NO_CONTENT
    );
    assert!(matches!(
        record_mail_event(&fixture.state, body(Uuid::new_v4(), outbox), occurred).await,
        Err(InternalError::Conflict(_))
    ));
    assert_eq!(
        record_mail_event(
            &fixture.state,
            body(Uuid::new_v4(), Uuid::new_v4()),
            occurred
        )
        .await
        .unwrap(),
        axum::http::StatusCode::NO_CONTENT
    );
    let evidence: (Uuid, Uuid, Uuid, Uuid, String, OffsetDateTime, String, Option<Uuid>, i64) = sqlx::query_as("select event.workshop_id,event.outbox_id,event.provider_message_id,event.sns_message_id,event.event_type,event.occurred_at,suppression.reason,outbox.provider_domain_id,(select count(*) from control.email_delivery_events where event_id=$1) from control.email_delivery_events event join control.email_suppressions suppression on suppression.source_event_id=event.event_id and suppression.workshop_id=event.workshop_id join control.outbox outbox on outbox.id=event.outbox_id where event.event_id=$1")
        .bind(event_id).fetch_one(fixture.store.pool()).await.unwrap();
    assert_eq!(
        evidence,
        (
            fixture.workshop,
            outbox,
            provider_message,
            sns_message,
            "email_spam".into(),
            occurred,
            "spam".into(),
            Some(domain),
            1
        )
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn paperless_and_inventory_enqueues_are_tenant_scoped_traced_and_idempotent() {
    let fixture = fixture().await;
    let other = create_workshop(&fixture.store, "other-internal").await;
    let trace = W3cTraceContext {
        trace_parent: Some("00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01".into()),
        trace_state: Some("internal=one".into()),
    };
    assert_eq!(
        enqueue_paperless(
            &fixture.state,
            other,
            &json!({"document_id":17}),
            trace.clone()
        )
        .await
        .unwrap()
        .1,
        json!({"ignored":true})
    );
    enable(
        &fixture.store,
        fixture.workshop,
        fixture.actor,
        fixture.version,
        "invoice-capture",
    )
    .await;
    let paperless = json!({"document_id":17,"revision":"r1"});
    let first = enqueue_paperless(&fixture.state, fixture.workshop, &paperless, trace.clone())
        .await
        .unwrap();
    let replay = enqueue_paperless(
        &fixture.state,
        fixture.workshop,
        &paperless,
        W3cTraceContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(first.1["operation_id"], replay.1["operation_id"]);
    let paperless_row: (Uuid, Value, Option<String>, Option<String>) = sqlx::query_as(
        "select workshop_id,payload,trace_parent,trace_state from control.operations where id=$1",
    )
    .bind(
        first.1["operation_id"]
            .as_str()
            .unwrap()
            .parse::<Uuid>()
            .unwrap(),
    )
    .fetch_one(fixture.store.pool())
    .await
    .unwrap();
    assert_eq!(paperless_row.0, fixture.workshop);
    assert_eq!(paperless_row.1, json!({"document_id":17}));
    assert_eq!(paperless_row.2, trace.trace_parent);
    assert_eq!(paperless_row.3, trace.trace_state);

    enable(
        &fixture.store,
        fixture.workshop,
        fixture.actor,
        fixture.version,
        "inventory-capture",
    )
    .await;
    let capture_id = Uuid::new_v4();
    let asset_id = Uuid::new_v4();
    let capture = json!({"capture_id":capture_id,"assets":[{"asset_id":asset_id,"role":"front","content_sha256":"a".repeat(64)}],"task":"inventory_label","hints":{}});
    assert!(matches!(
        enqueue_inventory_capture(
            &fixture.state,
            other,
            capture.clone(),
            Some("tenant-key".into()),
            W3cTraceContext::default()
        )
        .await,
        Err(InternalError::Forbidden)
    ));
    let inventory = enqueue_inventory_capture(
        &fixture.state,
        fixture.workshop,
        capture.clone(),
        Some("capture-key".into()),
        trace.clone(),
    )
    .await
    .unwrap();
    let inventory_replay = enqueue_inventory_capture(
        &fixture.state,
        fixture.workshop,
        capture.clone(),
        Some("capture-key".into()),
        W3cTraceContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        inventory.1["operation_id"],
        inventory_replay.1["operation_id"]
    );
    let mut substituted = capture;
    substituted["hints"] = json!({"brand":"different"});
    assert!(
        enqueue_inventory_capture(
            &fixture.state,
            fixture.workshop,
            substituted,
            Some("capture-key".into()),
            W3cTraceContext::default()
        )
        .await
        .is_err()
    );
    let inventory_count: i64 = sqlx::query_scalar("select count(*) from control.operations where workshop_id=$1 and kind='inventory.capture.extract' and idempotency_key='capture-key'")
        .bind(fixture.workshop).fetch_one(fixture.store.pool()).await.unwrap();
    assert_eq!(inventory_count, 1);
    let inventory_row: (Value, Option<String>, Option<String>) = sqlx::query_as(
        "select payload,trace_parent,trace_state from control.operations where id=$1",
    )
    .bind(
        inventory.1["operation_id"]
            .as_str()
            .unwrap()
            .parse::<Uuid>()
            .unwrap(),
    )
    .fetch_one(fixture.store.pool())
    .await
    .unwrap();
    assert_eq!(inventory_row.0["capture_id"], json!(capture_id));
    assert_eq!(inventory_row.1, trace.trace_parent);
    assert_eq!(inventory_row.2, trace.trace_state);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn reconciliation_payload_audit_and_operation_are_atomic_and_tenant_bound() {
    let fixture = fixture().await;
    let database = Uuid::new_v4();
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,'tenant.example.test','Primary','ready',true)")
        .bind(database).bind(fixture.workshop).bind(format!("mb_{}", database.simple())).execute(fixture.store.pool()).await.unwrap();
    enable(
        &fixture.store,
        fixture.workshop,
        fixture.actor,
        fixture.version,
        "documents",
    )
    .await;
    sqlx::query("insert into control.webshop_domains(id,workshop_id,hostname,verification_name,verification_value,routing_target,state,desired_state,dns_state,certificate_state,canonical,created_by) values($1,$2,'shop.example.test','_mb-challenge.shop.example.test','mb-verification=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','edge.example.test','testing','active','verified','active',true,$3)")
        .bind(Uuid::new_v4()).bind(fixture.workshop).bind(fixture.actor).execute(fixture.store.pool()).await.unwrap();
    let key = format!("reconcile-{}", Uuid::new_v4());
    let trace = W3cTraceContext {
        trace_parent: Some("00-cccccccccccccccccccccccccccccccc-dddddddddddddddd-01".into()),
        trace_state: None,
    };
    let first = reconcile_tenant(&fixture.state, fixture.workshop, &key, trace.clone())
        .await
        .unwrap();
    let replay = reconcile_tenant(
        &fixture.state,
        fixture.workshop,
        &key,
        W3cTraceContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(first.1["operation_id"], replay.1["operation_id"]);
    let operation = first.1["operation_id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    let durable: (Value, Option<String>, i64) = sqlx::query_as("select payload,trace_parent,(select count(*) from control.audit_events where workshop_id=$1 and action='tenant.reconcile') from control.operations where id=$2 and workshop_id=$1")
        .bind(fixture.workshop).bind(operation).fetch_one(fixture.store.pool()).await.unwrap();
    assert_eq!(durable.0["database_id"], json!(database));
    assert_eq!(
        durable.0["database_ref"],
        json!(format!("mb_{}", database.simple()))
    );
    assert_eq!(durable.0["public_hostname"], "tenant.example.test");
    assert_eq!(durable.0["paperless_enabled"], true);
    assert_eq!(
        durable.0["paperless_hostname"],
        format!("docs-internal-{}.example.test", fixture.workshop.simple())
    );
    assert_eq!(
        durable.0["custom_hostnames"],
        json!([{"canonical":true,"hostname":"shop.example.test"}])
    );
    assert_eq!(durable.1, trace.trace_parent);
    assert_eq!(durable.2, 2, "each accepted/replayed request is audited");

    sqlx::query("create function public.reject_internal_audit() returns trigger language plpgsql as 'begin raise exception ''forced audit failure''; end'")
        .execute(fixture.store.pool()).await.unwrap();
    sqlx::query("create trigger reject_internal_audit before insert on control.audit_events for each row execute function public.reject_internal_audit()")
        .execute(fixture.store.pool()).await.unwrap();
    let failed_key = format!("reconcile-fail-{}", Uuid::new_v4());
    assert!(
        reconcile_tenant(
            &fixture.state,
            fixture.workshop,
            &failed_key,
            W3cTraceContext::default()
        )
        .await
        .is_err()
    );
    let rolled_back: i64 = sqlx::query_scalar(
        "select count(*) from control.operations where workshop_id=$1 and idempotency_key=$2",
    )
    .bind(fixture.workshop)
    .bind(failed_key)
    .fetch_one(fixture.store.pool())
    .await
    .unwrap();
    assert_eq!(
        rolled_back, 0,
        "operation survived failed audit transaction"
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn entitlement_acknowledgement_is_monotonic_service_and_tenant_scoped() {
    let fixture = fixture().await;
    let other = create_workshop(&fixture.store, "other-entitlement").await;
    for (workshop, service) in [
        (fixture.workshop, "odoo"),
        (fixture.workshop, "paperless"),
        (other, "odoo"),
    ] {
        sqlx::query("insert into control.service_instances(id,workshop_id,service,base_url,secret_ref,desired_epoch,applied_epoch) values($1,$2,$3,'http://service.internal','docker/test/internal',10,1)")
            .bind(Uuid::new_v4()).bind(workshop).bind(service).execute(fixture.store.pool()).await.unwrap();
    }
    assert_eq!(
        acknowledge_entitlement(
            &fixture.state,
            fixture.workshop,
            EntitlementAck {
                version: 7,
                service: "odoo".into()
            }
        )
        .await
        .unwrap(),
        axum::http::StatusCode::NO_CONTENT
    );
    acknowledge_entitlement(
        &fixture.state,
        fixture.workshop,
        EntitlementAck {
            version: 3,
            service: "odoo".into(),
        },
    )
    .await
    .unwrap();
    let epochs: Vec<(Uuid, String, i32, bool)> = sqlx::query_as("select workshop_id,service,applied_epoch,last_observed_at is not null from control.service_instances order by workshop_id,service")
        .fetch_all(fixture.store.pool()).await.unwrap();
    assert!(epochs.contains(&(fixture.workshop, "odoo".into(), 7, true)));
    assert!(epochs.contains(&(fixture.workshop, "paperless".into(), 1, false)));
    assert!(epochs.contains(&(other, "odoo".into(), 1, false)));
    fixture.cleanup().await;
}
