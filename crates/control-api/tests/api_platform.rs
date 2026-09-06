use control_api::authentication::{PlatformPermission, Principal};
use control_api::platform::{
    PlatformAuditQuery, PlatformError, PlatformOperationQuery, PlatformServiceOrigins,
    audit_events, authorize, email_deliveries, operations, overview, reconcile_workshop, release,
    release_tenants, releases, status, users, workshop_detail, workshops,
};
use control_persistence::Store;
use control_persistence::api_platform::PlatformOverviewStore;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

struct Fixture {
    store: Store,
    tenant_store: control_persistence::TenantStore,
    admin: sqlx::PgPool,
    database_name: String,
}

impl Fixture {
    async fn cleanup(self) {
        drop(self.store);
        drop(self.tenant_store);
        sqlx::query(
            "select pg_terminate_backend(pid) from pg_stat_activity
             where datname=$1 and pid<>pg_backend_pid()",
        )
        .bind(&self.database_name)
        .execute(&self.admin)
        .await
        .expect("terminate platform test clients");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "drop database \"{}\"",
            self.database_name
        )))
        .execute(&self.admin)
        .await
        .expect("drop platform test database");
    }
}

async fn fixture() -> Fixture {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL")
        .expect("disposable PostgreSQL admin URL for platform workflow test");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect admin database");
    let database_name = format!("api_platform_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "create database \"{database_name}\""
    )))
    .execute(&admin)
    .await
    .expect("create platform test database");
    let slash = admin_url.rfind('/').expect("admin URL database path");
    let database_url = format!("{}{database_name}", &admin_url[..=slash]);
    let store = Store::connect(&database_url)
        .await
        .expect("connect platform test database");
    let tenant_store = control_persistence::TenantStore::connect(&database_url)
        .await
        .expect("connect tenant platform test database");
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
        .run(store.pool())
        .await
        .expect("migrate platform test database");
    Fixture {
        store,
        tenant_store,
        admin,
        database_name,
    }
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn platform_overview_is_package_owned_authorized_and_coherent() {
    let fixture = fixture().await;
    let principal = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "operator".into(),
        email: "operator@example.test".into(),
        recent_strong_authentication: true,
    };
    let store = PlatformOverviewStore::new(fixture.store.clone());
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(principal.user_id)
        .bind(&principal.email)
        .execute(fixture.store.pool())
        .await
        .expect("insert platform user");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4())
        .bind(principal.user_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert platform role");
    let view_scope = authorize(&store, &principal, PlatformPermission::ViewPlatform)
        .await
        .expect("view authority");
    let response = overview(&store, &view_scope)
        .await
        .expect("empty platform overview");
    assert_eq!(response.workshops.total, 0);
    assert_eq!(response.users.total, 1);
    assert_eq!(response.operations.queued, 0);
    assert_eq!(response.degraded_services, 0);
    assert!(response.attention.is_empty());
    assert!(
        workshops(&store, &view_scope)
            .await
            .expect("empty workshop listing")
            .is_empty()
    );
    let workshop_id = Uuid::new_v4();
    let workshop_slug = format!("platform-{}", workshop_id.simple());
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Platform detail','Europe/Paris')")
        .bind(workshop_id).bind(&workshop_slug).execute(fixture.store.pool()).await
        .expect("insert workshop detail fixture");
    sqlx::query("insert into control.memberships(workshop_id,user_id,role) values($1,$2,'owner')")
        .bind(workshop_id)
        .bind(principal.user_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert platform membership");
    sqlx::query("insert into control.service_instances(id,workshop_id,service,base_url,secret_ref) values($1,$2,'paperless','http://paperless:8000','secret/test')")
        .bind(Uuid::new_v4()).bind(workshop_id).execute(fixture.store.pool()).await
        .expect("insert platform service");
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
        .bind(Uuid::new_v4()).bind(workshop_id).bind(format!("mb_{}", workshop_id.simple()))
        .bind(format!("tenant-{workshop_id}.platform.invalid"))
        .execute(fixture.store.pool()).await.expect("insert primary database");
    let detail = workshop_detail(
        &store,
        &view_scope,
        workshop_id,
        &PlatformServiceOrigins {
            scheme: "https".into(),
            tenant_domain: "platform.invalid".into(),
            tenant_public_port: None,
        },
    )
    .await
    .expect("workshop detail");
    assert_eq!(detail.slug, workshop_slug);
    assert_eq!(detail.members.len(), 1);
    assert_eq!(
        detail.services[0].external_url.as_deref(),
        Some(format!("https://docs-{}.platform.invalid", detail.slug).as_str())
    );
    assert_eq!(
        users(&store, &view_scope)
            .await
            .expect("user listing")
            .len(),
        1
    );
    assert!(
        releases(&store, &view_scope)
            .await
            .expect("empty release listing")
            .is_empty()
    );
    assert!(
        email_deliveries(&store, &view_scope)
            .await
            .expect("empty delivery listing")
            .is_empty()
    );
    assert!(
        operations(
            &store,
            &view_scope,
            PlatformOperationQuery {
                state: None,
                workshop_id: None,
                limit: None,
            },
        )
        .await
        .expect("empty operation listing")
        .is_empty()
    );
    let status = status(&store, &view_scope, "api-test", "schema-test")
        .await
        .expect("empty platform status");
    assert_eq!(status.release.api, "api-test");
    assert_eq!(status.release.schema, "schema-test");
    assert_eq!(status.queues.len(), 9);
    assert_eq!(status.services.len(), 1);
    assert!(status.workers.is_empty());
    assert!(
        audit_events(&store, &view_scope, PlatformAuditQuery { limit: None })
            .await
            .expect("empty audit listing")
            .is_empty()
    );
    assert!(matches!(
        release(&store, &view_scope, "missing").await,
        Err(PlatformError::NotFound)
    ));
    assert!(matches!(
        release_tenants(&store, &view_scope, "missing").await,
        Err(PlatformError::NotFound)
    ));
    assert!(matches!(
        operations(
            &store,
            &view_scope,
            PlatformOperationQuery {
                state: Some("invalid".into()),
                workshop_id: None,
                limit: None,
            },
        )
        .await,
        Err(PlatformError::Validation("invalid operation state"))
    ));

    let fleet_scope = authorize(&store, &principal, PlatformPermission::OperateFleet)
        .await
        .expect("fleet authority");
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let key = format!("reconcile-{workshop_id}");
    let first = reconcile_workshop(
        &mutations,
        &fleet_scope,
        workshop_id,
        &key,
        "platform.invalid",
        Uuid::new_v4(),
        control_persistence::W3cTraceContext::default(),
    )
    .await
    .expect("admit reconciliation");
    let replay = reconcile_workshop(
        &mutations,
        &fleet_scope,
        workshop_id,
        &key,
        "platform.invalid",
        Uuid::new_v4(),
        control_persistence::W3cTraceContext::default(),
    )
    .await
    .expect("replay reconciliation");
    assert_eq!(first.status, 202);
    assert_eq!(replay.body, first.body);
    assert_eq!(sqlx::query_scalar::<_, i64>("select count(*) from control.operations where kind='tenant.reconcile' and workshop_id=$1")
        .bind(workshop_id).fetch_one(fixture.store.pool()).await.expect("count reconciliation operations"), 1);
    async fn durable_counts(store: &Store) -> (i64, i64, i64) {
        (
            sqlx::query_scalar("select count(*) from control.commands")
                .fetch_one(store.pool())
                .await
                .expect("count commands"),
            sqlx::query_scalar("select count(*) from control.operations")
                .fetch_one(store.pool())
                .await
                .expect("count operations"),
            sqlx::query_scalar("select count(*) from control.audit_events")
                .fetch_one(store.pool())
                .await
                .expect("count audits"),
        )
    }
    let accepted_counts = durable_counts(&fixture.store).await;
    assert!(matches!(
        reconcile_workshop(
            &mutations,
            &fleet_scope,
            Uuid::new_v4(),
            "missing-workshop",
            "platform.invalid",
            Uuid::new_v4(),
            control_persistence::W3cTraceContext::default()
        )
        .await,
        Err(PlatformError::NotFound)
    ));
    assert_eq!(durable_counts(&fixture.store).await, accepted_counts);

    let substituted_key = "substituted-reconcile";
    sqlx::query("insert into control.commands(id,actor_user_id,scope,command_kind,idempotency_key,request_digest) values($1,$2,$3,'tenant.reconcile',$4,$5)")
        .bind(Uuid::new_v4()).bind(principal.user_id).bind(format!("platform:workshop:{workshop_id}"))
        .bind(substituted_key).bind(vec![7_u8; 32]).execute(fixture.store.pool()).await
        .expect("insert substituted command identity");
    let before_substitution = durable_counts(&fixture.store).await;
    assert!(matches!(
        reconcile_workshop(
            &mutations,
            &fleet_scope,
            workshop_id,
            substituted_key,
            "platform.invalid",
            Uuid::new_v4(),
            control_persistence::W3cTraceContext::default()
        )
        .await,
        Err(PlatformError::Conflict(
            "Idempotency-Key was already used for another request"
        ))
    ));
    assert_eq!(durable_counts(&fixture.store).await, before_substitution);

    let backup_admin = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(backup_admin)
        .bind(format!("backup-{backup_admin}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert backup administrator");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(backup_admin).execute(fixture.store.pool()).await
        .expect("insert backup administrator role");
    sqlx::query("update control.platform_role_assignments set revoked_at=now(),revoked_by=$1,revoke_reason_code='test',version=version+1 where user_id=$1 and role='technical_admin' and revoked_at is null")
        .bind(principal.user_id).execute(fixture.store.pool()).await.expect("revoke original administrator");
    let before_revoked = durable_counts(&fixture.store).await;
    assert!(matches!(
        reconcile_workshop(
            &mutations,
            &fleet_scope,
            workshop_id,
            "revoked-authority",
            "platform.invalid",
            Uuid::new_v4(),
            control_persistence::W3cTraceContext::default()
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    assert_eq!(durable_counts(&fixture.store).await, before_revoked);
    assert!(matches!(
        overview(&store, &fleet_scope).await,
        Err(control_api::platform::PlatformError::Forbidden)
    ));
    fixture.cleanup().await;
}
