use control_api::domains::{
    CustomDomainCreateBody, DnsObservationError, DomainsError, DomainsScope, DomainsState, create,
    disconnect, make_canonical, verify,
};
use control_domain::{WorkshopPermission, WorkshopRole};
use control_persistence::api_domains::DomainPersistence;
use control_persistence::{Store, W3cTraceContext};
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use uuid::Uuid;

struct PresentDns;

impl control_persistence::api_domains::DomainOwnershipObserver for PresentDns {
    type Error = DnsObservationError;

    async fn ownership_txt_present(
        &self,
        _name: String,
        _expected: String,
    ) -> Result<bool, DnsObservationError> {
        Ok(true)
    }
}

struct AbsentDns;

impl control_persistence::api_domains::DomainOwnershipObserver for AbsentDns {
    type Error = DnsObservationError;

    async fn ownership_txt_present(
        &self,
        _name: String,
        _expected: String,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }
}

struct FailingDns;

impl control_persistence::api_domains::DomainOwnershipObserver for FailingDns {
    type Error = DnsObservationError;

    async fn ownership_txt_present(
        &self,
        _name: String,
        _expected: String,
    ) -> Result<bool, Self::Error> {
        Err(DnsObservationError::Unavailable)
    }
}

struct CountingDns(Arc<AtomicUsize>);

impl control_persistence::api_domains::DomainOwnershipObserver for CountingDns {
    type Error = DnsObservationError;

    async fn ownership_txt_present(
        &self,
        _name: String,
        _expected: String,
    ) -> Result<bool, Self::Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }
}

struct ChangingDns {
    pool: sqlx::PgPool,
    workshop_id: Uuid,
    domain_id: Uuid,
}

impl control_persistence::api_domains::DomainOwnershipObserver for ChangingDns {
    type Error = DnsObservationError;

    async fn ownership_txt_present(
        &self,
        _name: String,
        _expected: String,
    ) -> Result<bool, Self::Error> {
        sqlx::query(
            "update control.webshop_domains set verification_value=$3
              where workshop_id=$1 and id=$2",
        )
        .bind(self.workshop_id)
        .bind(self.domain_id)
        .bind(format!("mb-verification={}", Uuid::new_v4().simple()))
        .execute(&self.pool)
        .await
        .map_err(|_| DnsObservationError::Unavailable)?;
        Ok(true)
    }
}

struct Fixture {
    store: Store,
    state: DomainsState,
    scope: DomainsScope,
    other_scope: DomainsScope,
    admin: sqlx::PgPool,
    database_name: String,
}

impl Fixture {
    async fn cleanup(self) {
        let Self {
            store,
            state,
            scope: _,
            other_scope: _,
            admin,
            database_name,
        } = self;
        drop(state);
        drop(store);
        sqlx::query(
            "select pg_terminate_backend(pid) from pg_stat_activity
             where datname=$1 and pid<>pg_backend_pid()",
        )
        .bind(&database_name)
        .execute(&admin)
        .await
        .expect("terminate domain test clients");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "drop database \"{database_name}\""
        )))
        .execute(&admin)
        .await
        .expect("drop domain test database");
    }
}

async fn fixture() -> Fixture {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL")
        .expect("disposable PostgreSQL admin URL for domain workflow test");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect admin database");
    let database_name = format!("api_domains_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "create database \"{database_name}\""
    )))
    .execute(&admin)
    .await
    .expect("create domain test database");
    let slash = admin_url.rfind('/').expect("admin URL database path");
    let database_url = format!("{}{database_name}", &admin_url[..=slash]);
    let store = Store::connect(&database_url)
        .await
        .expect("connect domain test database");
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
        .run(store.pool())
        .await
        .expect("migrate domain test database");
    let actor = Uuid::new_v4();
    let workshop = Uuid::new_v4();
    let other_workshop = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(actor)
        .bind(format!("domain-{actor}@example.test"))
        .execute(store.pool())
        .await
        .expect("insert actor");
    let registry: i32 = sqlx::query_scalar(
        "insert into control.capability_registry_versions(version,source_digest)
         values(1,$1) returning version",
    )
    .bind(format!("sha256:{}{}", actor.simple(), actor.simple()))
    .fetch_one(store.pool())
    .await
    .expect("insert registry version");
    sqlx::query("insert into control.capability_registry_entries(registry_version,capability_key,odoo_modules,minimum_release,enforcement_adapter) values($1,'webshop',array['website_sale'],'test','odoo_modules')")
        .bind(registry)
        .execute(store.pool())
        .await
        .expect("insert webshop capability");
    for workshop_id in [workshop, other_workshop] {
        sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Domain test','Europe/Paris')")
            .bind(workshop_id)
            .bind(format!("domain-{}", workshop_id.simple()))
            .execute(store.pool())
            .await
            .expect("insert workshop");
        sqlx::query("insert into control.memberships(workshop_id,user_id,role,status,authority_epoch) values($1,$2,'owner','active',3)")
            .bind(workshop_id)
            .bind(actor)
            .execute(store.pool())
            .await
            .expect("insert membership");
        sqlx::query("insert into control.workshop_modules(workshop_id,module_key,state,requested_by,enabled_at,registry_version) values($1,'webshop','enabled',$2,now(),$3)")
            .bind(workshop_id)
            .bind(actor)
            .bind(registry)
            .execute(store.pool())
            .await
            .expect("enable webshop");
        sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
            .bind(Uuid::new_v4())
            .bind(workshop_id)
            .bind(format!("mb_{}", workshop_id.simple()))
            .bind(format!("tenant-{}.platform.invalid", workshop_id.simple()))
            .execute(store.pool())
            .await
            .expect("insert primary database");
    }
    let state = DomainsState::new(
        DomainPersistence::new(store.worker_tenant_scope()),
        "platform.invalid".into(),
        reqwest::Client::new(),
    );
    Fixture {
        store,
        state,
        scope: DomainsScope {
            workshop_id: workshop,
            principal_id: actor,
            role: WorkshopRole::Owner,
            authority_epoch: 3,
            permission: WorkshopPermission::ManageModules,
        },
        other_scope: DomainsScope {
            workshop_id: other_workshop,
            principal_id: actor,
            role: WorkshopRole::Owner,
            authority_epoch: 3,
            permission: WorkshopPermission::ManageModules,
        },
        admin,
        database_name,
    }
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn production_domain_workflows_are_atomic_replayable_and_tenant_fenced() {
    let fixture = fixture().await;
    let hostname = format!("shop-{}.fr", Uuid::new_v4().simple());
    let first = create(
        &fixture.state,
        fixture.scope,
        "domain-create",
        CustomDomainCreateBody {
            hostname: hostname.clone(),
        },
    )
    .await
    .expect("create domain");
    let replay = create(
        &fixture.state,
        fixture.scope,
        "domain-create",
        CustomDomainCreateBody { hostname },
    )
    .await
    .expect("replay domain");
    assert_eq!(replay.status, first.status);
    assert_eq!(replay.body, first.body);
    let substituted = create(
        &fixture.state,
        fixture.scope,
        "domain-create",
        CustomDomainCreateBody {
            hostname: format!("substituted-{}.fr", Uuid::new_v4().simple()),
        },
    )
    .await;
    assert!(matches!(
        substituted,
        Err(DomainsError::Command(
            control_persistence::api_commands::CommandError::PayloadMismatch
        ))
    ));
    let domain_id =
        Uuid::parse_str(first.body["id"].as_str().expect("domain id")).expect("domain UUID");

    let other = create(
        &fixture.state,
        fixture.other_scope,
        "other-domain-create",
        CustomDomainCreateBody {
            hostname: format!("other-{}.fr", Uuid::new_v4().simple()),
        },
    )
    .await
    .expect("create other tenant domain");
    let other_domain_id = Uuid::parse_str(other.body["id"].as_str().expect("other domain id"))
        .expect("other domain UUID");
    let dns_calls = Arc::new(AtomicUsize::new(0));
    let crossed = verify(
        &fixture.state,
        &CountingDns(dns_calls.clone()),
        fixture.scope,
        other_domain_id,
        "crossed-domain-verify",
        W3cTraceContext::default(),
    )
    .await;
    assert!(matches!(crossed, Err(DomainsError::NotFound)));
    assert_eq!(dns_calls.load(Ordering::SeqCst), 0);

    let initial_version: i64 = sqlx::query_scalar(
        "select version from control.webshop_domains where workshop_id=$1 and id=$2",
    )
    .bind(fixture.scope.workshop_id)
    .bind(domain_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("load initial version");
    let unavailable = verify(
        &fixture.state,
        &FailingDns,
        fixture.scope,
        domain_id,
        "domain-dns-unavailable",
        W3cTraceContext::default(),
    )
    .await;
    assert!(matches!(
        unavailable,
        Err(DomainsError::Dns(DnsObservationError::Unavailable))
    ));
    let failed_command_count: i64 =
        sqlx::query_scalar("select count(*) from control.commands where idempotency_key=$1")
            .bind("domain-dns-unavailable")
            .fetch_one(fixture.store.pool())
            .await
            .expect("count failed DNS command");
    assert_eq!(failed_command_count, 0);
    let version_after_dns_failure: i64 = sqlx::query_scalar(
        "select version from control.webshop_domains where workshop_id=$1 and id=$2",
    )
    .bind(fixture.scope.workshop_id)
    .bind(domain_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("load version after DNS failure");
    assert_eq!(version_after_dns_failure, initial_version);

    let changed = verify(
        &fixture.state,
        &ChangingDns {
            pool: fixture.store.pool().clone(),
            workshop_id: fixture.scope.workshop_id,
            domain_id,
        },
        fixture.scope,
        domain_id,
        "domain-challenge-changed",
        W3cTraceContext::default(),
    )
    .await;
    assert!(matches!(changed, Err(DomainsError::PreconditionFailed(_))));
    let changed_command_count: i64 =
        sqlx::query_scalar("select count(*) from control.commands where idempotency_key=$1")
            .bind("domain-challenge-changed")
            .fetch_one(fixture.store.pool())
            .await
            .expect("count changed challenge command");
    assert_eq!(changed_command_count, 0);

    let absent = verify(
        &fixture.state,
        &AbsentDns,
        fixture.scope,
        domain_id,
        "domain-absent",
        W3cTraceContext::default(),
    )
    .await
    .expect("record absent TXT");
    assert!(absent.body["operation_id"].is_null());
    assert_eq!(absent.body["state"], "ownership_pending");
    let replay_dns_calls = Arc::new(AtomicUsize::new(0));
    let absent_replay = verify(
        &fixture.state,
        &CountingDns(replay_dns_calls.clone()),
        fixture.scope,
        domain_id,
        "domain-absent",
        W3cTraceContext::default(),
    )
    .await
    .expect("replay absent TXT result");
    assert_eq!(absent_replay.status, absent.status);
    assert_eq!(absent_replay.body, absent.body);
    assert_eq!(replay_dns_calls.load(Ordering::SeqCst), 0);

    let verified = verify(
        &fixture.state,
        &PresentDns,
        fixture.scope,
        domain_id,
        "domain-verify",
        W3cTraceContext::default(),
    )
    .await
    .expect("verify domain");
    assert_eq!(verified.status.as_u16(), 200);
    let post_verify_version = verified.body["version"].as_i64().expect("verified version");
    sqlx::query("update control.webshop_domains set state='active',certificate_state='active',dns_state='verified',ownership_verified_at=coalesce(ownership_verified_at,now()),provider_ref='test-provider-ref' where id=$1 and workshop_id=$2")
        .bind(domain_id)
        .bind(fixture.scope.workshop_id)
        .execute(fixture.store.pool())
        .await
        .expect("simulate reconciliation");

    let before_stale: (i64, i64, i64, i64) = sqlx::query_as(
        "select
           (select version from control.webshop_domains where workshop_id=$1 and id=$2),
           (select count(*) from control.operations where workshop_id=$1),
           (select count(*) from control.audit_events where workshop_id=$1),
           (select count(*) from control.commands where idempotency_key='domain-stale-version')",
    )
    .bind(fixture.scope.workshop_id)
    .bind(domain_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("load stale-version baseline");
    let stale_version = make_canonical(
        &fixture.state,
        fixture.scope,
        domain_id,
        post_verify_version + 99,
        "domain-stale-version",
        W3cTraceContext::default(),
    )
    .await;
    assert!(matches!(
        stale_version,
        Err(DomainsError::PreconditionFailed(_))
    ));
    let after_stale: (i64, i64, i64, i64) = sqlx::query_as(
        "select
           (select version from control.webshop_domains where workshop_id=$1 and id=$2),
           (select count(*) from control.operations where workshop_id=$1),
           (select count(*) from control.audit_events where workshop_id=$1),
           (select count(*) from control.commands where idempotency_key='domain-stale-version')",
    )
    .bind(fixture.scope.workshop_id)
    .bind(domain_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("load stale-version result");
    assert_eq!(after_stale, before_stale);
    let canonical = make_canonical(
        &fixture.state,
        fixture.scope,
        domain_id,
        verified.body["version"].as_i64().expect("verified version"),
        "domain-canonical",
        W3cTraceContext::default(),
    )
    .await
    .expect("make canonical");
    let disconnected = disconnect(
        &fixture.state,
        fixture.scope,
        domain_id,
        canonical.body["version"]
            .as_i64()
            .expect("canonical version"),
        "domain-disconnect",
        W3cTraceContext::default(),
    )
    .await
    .expect("disconnect");
    assert_eq!(disconnected.status.as_u16(), 202);

    let counts: (i64, i64, i64, i64) = sqlx::query_as(
        "select
           (select count(*) from control.webshop_domains where id=$1 and workshop_id=$2),
           (select count(*) from control.commands where scope like $3),
           (select count(*) from control.operations where workshop_id=$2 and kind='webshop-domain.reconcile'),
           (select count(*) from control.audit_events where workshop_id=$2 and target_type='webshop-domain')",
    )
    .bind(domain_id)
    .bind(fixture.scope.workshop_id)
    .bind(format!("workshop:{}:webshop-domain%", fixture.scope.workshop_id))
    .fetch_one(fixture.store.pool())
    .await
    .expect("count durable effects");
    assert_eq!(counts, (1, 5, 3, 5));

    sqlx::query(
        "update control.memberships set authority_epoch=4 where workshop_id=$1 and user_id=$2",
    )
    .bind(fixture.scope.workshop_id)
    .bind(fixture.scope.principal_id)
    .execute(fixture.store.pool())
    .await
    .expect("rotate authority");
    let stale = create(
        &fixture.state,
        fixture.scope,
        "domain-stale",
        CustomDomainCreateBody {
            hostname: format!("stale-{}.fr", Uuid::new_v4().simple()),
        },
    )
    .await;
    assert!(matches!(stale, Err(DomainsError::Forbidden)));
    let stale_commands: i64 = sqlx::query_scalar(
        "select count(*) from control.commands where idempotency_key='domain-stale'",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("count stale commands");
    assert_eq!(stale_commands, 0);
    fixture.cleanup().await;
}
