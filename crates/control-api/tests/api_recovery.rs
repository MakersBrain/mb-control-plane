use control_api::recovery::{
    DuplicateBody, RecoveryError, RecoveryScope, duplicate_database, validate_duplicate,
};
use control_domain::{WorkshopPermission, WorkshopRole, opaque_database_ref};
use control_persistence::api_recovery::RecoveryPersistence;
use control_persistence::{Store, TenantStore, W3cTraceContext};
use sqlx::AssertSqlSafe;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

struct Fixture {
    store: Store,
    tenant_store: TenantStore,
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
        .expect("terminate recovery test clients");
        sqlx::query(AssertSqlSafe(format!(
            "drop database \"{}\"",
            self.database_name
        )))
        .execute(&self.admin)
        .await
        .expect("drop recovery test database");
    }
}

async fn fixture() -> Fixture {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL")
        .expect("disposable PostgreSQL admin URL for recovery test");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect PostgreSQL administrator");
    let database_name = format!("api_recovery_{}", Uuid::new_v4().simple());
    sqlx::query(AssertSqlSafe(format!(
        "create database \"{database_name}\""
    )))
    .execute(&admin)
    .await
    .expect("create recovery test database");
    let slash = admin_url.rfind('/').expect("admin URL database path");
    let database_url = format!("{}{database_name}", &admin_url[..=slash]);
    let store = Store::connect(&database_url)
        .await
        .expect("connect recovery test database");
    let tenant_store = TenantStore::connect(&database_url)
        .await
        .expect("connect tenant recovery test database");
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
        .run(store.pool())
        .await
        .expect("migrate recovery test database");
    Fixture {
        store,
        tenant_store,
        admin,
        database_name,
    }
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn database_duplication_is_atomic_replayable_and_revalidates_authority() {
    let fixture = fixture().await;
    let actor = Uuid::new_v4();
    let workshop = Uuid::new_v4();
    let source = Uuid::new_v4();
    let slug = format!("recovery-{}", workshop.simple());
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(actor)
        .bind(format!("recovery-{actor}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert recovery actor");
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Recovery test','Europe/Paris')")
        .bind(workshop).bind(&slug).execute(fixture.store.pool()).await
        .expect("insert recovery workshop");
    sqlx::query("insert into control.memberships(workshop_id,user_id,role,status,authority_epoch) values($1,$2,'owner','active',7)")
        .bind(workshop).bind(actor).execute(fixture.store.pool()).await
        .expect("insert recovery authority");
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
        .bind(source).bind(workshop).bind(opaque_database_ref(source))
        .bind(format!("{slug}.example.test")).execute(fixture.store.pool()).await
        .expect("insert primary database");
    let persistence = RecoveryPersistence::new(fixture.store.clone(), fixture.tenant_store.clone());
    let scope = RecoveryScope {
        workshop_id: workshop,
        principal_id: actor,
        role: WorkshopRole::Owner,
        authority_epoch: 7,
        permission: WorkshopPermission::ManageDatabase,
    };

    assert!(matches!(
        validate_duplicate(
            &persistence,
            RecoveryScope {
                role: WorkshopRole::StudioManager,
                ..scope
            },
            true,
            DuplicateBody {
                label: "Replica".into(),
                confirmation: slug.clone(),
            },
        )
        .await,
        Err(RecoveryError::Forbidden)
    ));

    assert!(matches!(
        validate_duplicate(
            &persistence,
            scope,
            false,
            DuplicateBody {
                label: String::new(),
                confirmation: "wrong".into(),
            },
        )
        .await,
        Err(RecoveryError::Precondition(_))
    ));
    assert!(matches!(
        validate_duplicate(
            &persistence,
            scope,
            true,
            DuplicateBody {
                label: "Replica".into(),
                confirmation: "wrong".into(),
            },
        )
        .await,
        Err(RecoveryError::Validation(
            "confirmation must exactly match the workshop slug"
        ))
    ));

    let validated = validate_duplicate(
        &persistence,
        scope,
        true,
        DuplicateBody {
            label: "  Finance rehearsal  ".into(),
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("validate database duplicate");
    let duplicate_id = Uuid::new_v4();
    let key = format!("duplicate-{workshop}");
    let outcome = duplicate_database(
        &persistence,
        validated,
        &key,
        duplicate_id,
        Uuid::new_v4(),
        W3cTraceContext::default(),
    )
    .await
    .expect("schedule database duplicate");
    assert_eq!(outcome.status, axum::http::StatusCode::ACCEPTED);
    assert_eq!(outcome.body["id"], duplicate_id.to_string());
    let stored = sqlx::query_as::<_, (String, String, String, Option<Uuid>, bool)>(
        "select database_ref,label,state,source_database_id,routable from control.odoo_databases where id=$1",
    )
    .bind(duplicate_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read scheduled duplicate");
    assert_eq!(
        stored,
        (
            opaque_database_ref(duplicate_id),
            "Finance rehearsal".into(),
            "duplicating".into(),
            Some(source),
            false,
        )
    );
    let counts = sqlx::query_as::<_, (i64, i64, i64, i64)>(
        "select (select count(*) from control.commands where scope=$1),
                (select count(*) from control.operations where workshop_id=$2 and kind='tenant.lifecycle'),
                (select count(*) from control.audit_events where action='database.duplicate' and target_id=$3),
                (select count(*) from control.odoo_databases where workshop_id=$2 and kind='duplicate')",
    )
    .bind(format!("workshop:{workshop}:database"))
    .bind(workshop)
    .bind(duplicate_id.to_string())
    .fetch_one(fixture.store.pool())
    .await
    .expect("count duplication effects");
    assert_eq!(counts, (1, 1, 1, 1));

    let replay = validate_duplicate(
        &persistence,
        scope,
        true,
        DuplicateBody {
            label: "Finance rehearsal".into(),
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("validate duplicate replay");
    let replayed = duplicate_database(
        &persistence,
        replay,
        &key,
        Uuid::new_v4(),
        Uuid::new_v4(),
        W3cTraceContext::default(),
    )
    .await
    .expect("replay database duplicate");
    assert_eq!(replayed.body, outcome.body);

    let active = validate_duplicate(
        &persistence,
        scope,
        true,
        DuplicateBody {
            label: "Second duplicate".into(),
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("validate duplicate during active operation");
    assert!(matches!(
        duplicate_database(
            &persistence,
            active,
            "duplicate-active-operation",
            Uuid::new_v4(),
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Conflict(
            "another database operation is already running"
        ))
    ));

    let stale_confirmation = validate_duplicate(
        &persistence,
        scope,
        true,
        DuplicateBody {
            label: "Slug race".into(),
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("validate before concurrent slug change");
    let changed_slug = format!("changed-{}", workshop.simple());
    let mut rename = fixture.store.begin().await.expect("begin slug change");
    sqlx::query("update control.workshops set slug=$2 where id=$1")
        .bind(workshop)
        .bind(&changed_slug)
        .execute(&mut *rename)
        .await
        .expect("hold changed workshop slug");
    let concurrent_persistence = persistence.clone();
    let concurrent = tokio::spawn(async move {
        duplicate_database(
            &concurrent_persistence,
            stale_confirmation,
            "duplicate-slug-race",
            Uuid::new_v4(),
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await
    });
    tokio::task::yield_now().await;
    rename.commit().await.expect("commit changed workshop slug");
    assert!(matches!(
        concurrent.await.expect("join slug-race request"),
        Err(RecoveryError::Validation(
            "confirmation must exactly match the workshop slug"
        ))
    ));

    let unusable_workshop = Uuid::new_v4();
    let unusable_database = Uuid::new_v4();
    let unusable_slug = format!("unusable-{}", unusable_workshop.simple());
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Unusable recovery test','Europe/Paris')")
        .bind(unusable_workshop).bind(&unusable_slug).execute(fixture.store.pool()).await
        .expect("insert unusable recovery workshop");
    sqlx::query("insert into control.memberships(workshop_id,user_id,role,status,authority_epoch) values($1,$2,'owner','active',3)")
        .bind(unusable_workshop).bind(actor).execute(fixture.store.pool()).await
        .expect("insert unusable recovery authority");
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','suspended',true)")
        .bind(unusable_database).bind(unusable_workshop).bind(opaque_database_ref(unusable_database))
        .bind(format!("{unusable_slug}.example.test")).execute(fixture.store.pool()).await
        .expect("insert non-ready primary database");
    let unusable = validate_duplicate(
        &persistence,
        RecoveryScope {
            workshop_id: unusable_workshop,
            principal_id: actor,
            role: WorkshopRole::Owner,
            authority_epoch: 3,
            permission: WorkshopPermission::ManageDatabase,
        },
        true,
        DuplicateBody {
            label: "Unavailable primary".into(),
            confirmation: unusable_slug,
        },
    )
    .await
    .expect("validate duplicate with non-ready primary");
    assert!(matches!(
        duplicate_database(
            &persistence,
            unusable,
            "duplicate-non-ready",
            Uuid::new_v4(),
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Conflict("Odoo database is not provisioned"))
    ));
    assert_eq!(
        sqlx::query_as::<_, (i64, i64)>(
            "select (select count(*) from control.commands where scope=$1),
                    (select count(*) from control.odoo_databases where workshop_id=$2 and kind='duplicate')",
        )
        .bind(format!("workshop:{unusable_workshop}:database"))
        .bind(unusable_workshop)
        .fetch_one(fixture.store.pool())
        .await
        .expect("count non-ready rollback effects"),
        (0, 0)
    );

    let stale = validate_duplicate(
        &persistence,
        scope,
        true,
        DuplicateBody {
            label: "Stale authority".into(),
            confirmation: changed_slug,
        },
    )
    .await
    .expect("validate before authority rotation");
    sqlx::query(
        "update control.memberships set authority_epoch=8 where workshop_id=$1 and user_id=$2",
    )
    .bind(workshop)
    .bind(actor)
    .execute(fixture.store.pool())
    .await
    .expect("rotate recovery authority");
    assert!(matches!(
        duplicate_database(
            &persistence,
            stale,
            "duplicate-stale-authority",
            Uuid::new_v4(),
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Forbidden)
    ));
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, i64)>(
            "select (select count(*) from control.commands where scope=$1),
                    (select count(*) from control.operations where workshop_id=$2 and kind='tenant.lifecycle'),
                    (select count(*) from control.audit_events where action='database.duplicate' and target_id=$3),
                    (select count(*) from control.odoo_databases where workshop_id=$2 and kind='duplicate')",
        )
        .bind(format!("workshop:{workshop}:database"))
        .bind(workshop)
        .bind(duplicate_id.to_string())
        .fetch_one(fixture.store.pool())
        .await
        .expect("count effects after replay and stale authority"),
        counts
    );
    fixture.cleanup().await;
}
