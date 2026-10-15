//! Recovery persistence workflows owned for the deployment driver.

use control_persistence::driver_persistence::DriverPersistence;
use control_persistence::driver_postgres::database_connection_limit;
use control_persistence::driver_recovery::{
    DriverRecoveryError, ErasureReplayLookup, ErasureReplayRequest, RecoveryComponent,
    RecoveryReady, active_release_id, backup_archive_object_key, clear_connection_limit_marker,
    duplicate_target_ref, erasure_replay_target, existing_recovery, mark_database_ready,
    mark_recovery_ready, odoo_database_ref, record_connection_limit_marker, recovery_scope,
    source_workshop_release, stored_recovery, update_recovery_progress,
};
use control_persistence::driver_recovery_content::{
    RecoveryContentError, fence_restore_target, odoo_paperless_links, paperless_documents,
    table_exists,
};
use control_persistence::{Store, TenantStore};
use sqlx::AssertSqlSafe;
use uuid::Uuid;

#[path = "support/disposable_database.rs"]
mod disposable_database;
use disposable_database::fixture;

struct Workshop {
    id: Uuid,
    user: Uuid,
    database: Uuid,
    database_ref: String,
}

async fn workshop(store: &Store) -> Workshop {
    let id = Uuid::new_v4();
    let user = Uuid::new_v4();
    let database = Uuid::new_v4();
    let database_ref = format!("mb_{}", Uuid::new_v4().simple());
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Recovery fixture','Europe/Paris')")
        .bind(id)
        .bind(format!("recovery-{}", id.simple()))
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(user)
        .bind(format!("{}@example.test", user.simple()))
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query(
        "insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable)
         values($1,$2,'primary',$3,$4,'Primary','ready',true)",
    )
    .bind(database)
    .bind(id)
    .bind(&database_ref)
    .bind(format!("{}.example.test", id.simple()))
    .execute(store.pool())
    .await
    .unwrap();
    Workshop {
        id,
        user,
        database,
        database_ref,
    }
}

async fn recovery_point(store: &Store, workshop: &Workshop, state: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "insert into control.workshop_recovery_points(id,workshop_id,database_id,kind,label,state,requested_by,
            ready_at,verification_state,verified_at,storage_ref,archive_object_key)
         values($1,$2,$3,'backup','Fixture',$4,$5,
            case when $4='ready' then now() end,
            case when $4='ready' then 'verified' else 'pending' end,
            case when $4='ready' then now() end,
            case when $4='ready' then 's3://bucket/prefix' end,
            case when $4='ready' then 'archives/fixture.tar' end)",
    )
    .bind(id)
    .bind(workshop.id)
    .bind(workshop.database)
    .bind(state)
    .bind(workshop.user)
    .execute(store.pool())
    .await
    .unwrap();
    id
}

fn tenants(store: &Store) -> TenantStore {
    store.worker_tenant_scope()
}

fn ready<'a>() -> RecoveryReady<'a> {
    RecoveryReady {
        storage_ref: "s3://bucket/ready",
        size_bytes: 42,
        manifest_digest: DIGEST,
        format_version: "mb-workshop-recovery-v2",
        storage_location: "s3",
        source_release: "release-1",
        paperless_version: Some("2.0"),
        encryption_key_id: Some("key-1"),
        object_prefix: Some("prefix"),
        retention_days: 35,
    }
}

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn component<'a>(name: &'a str) -> RecoveryComponent<'a> {
    RecoveryComponent {
        name,
        path: "odoo/database.dump.enc",
        size_bytes: 10,
        sha256: DIGEST,
        plaintext_sha256: Some(DIGEST),
    }
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn recovery_reads_are_workshop_scoped() {
    let fixture = fixture("driver_recovery_reads").await;
    let store = &fixture.store;
    let (owner, foreign) = (workshop(store).await, workshop(store).await);
    let backup = recovery_point(store, &owner, "ready").await;
    let pending = recovery_point(store, &owner, "creating").await;
    let scoped = tenants(store);

    assert_eq!(
        backup_archive_object_key(&scoped, owner.id, backup)
            .await
            .unwrap()
            .as_deref(),
        Some("archives/fixture.tar")
    );
    assert_eq!(
        backup_archive_object_key(&scoped, owner.id, pending)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        backup_archive_object_key(&scoped, foreign.id, backup)
            .await
            .unwrap(),
        None
    );

    assert_eq!(
        recovery_scope(&scoped, owner.id, pending).await.unwrap(),
        Some(vec!["odoo".to_owned()])
    );
    assert_eq!(
        recovery_scope(&scoped, foreign.id, pending).await.unwrap(),
        None
    );

    let stored = stored_recovery(&scoped, owner.id, backup)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.storage_ref, "s3://bucket/prefix");
    assert_eq!(stored.format_version, "mb-workshop-recovery-v2");
    assert!(
        stored_recovery(&scoped, owner.id, pending)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        stored_recovery(&scoped, foreign.id, backup)
            .await
            .unwrap()
            .is_none()
    );

    assert_eq!(
        odoo_database_ref(&scoped, owner.id, owner.database)
            .await
            .unwrap()
            .as_deref(),
        Some(owner.database_ref.as_str())
    );
    assert_eq!(
        odoo_database_ref(&scoped, foreign.id, owner.database)
            .await
            .unwrap(),
        None
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn marking_ready_replaces_components_atomically() {
    let fixture = fixture("driver_recovery_ready").await;
    let store = &fixture.store;
    let (owner, foreign) = (workshop(store).await, workshop(store).await);
    let recovery = recovery_point(store, &owner, "creating").await;
    let scoped = tenants(store);

    assert_eq!(
        mark_recovery_ready(&scoped, foreign.id, recovery, &ready(), &[])
            .await
            .unwrap_err(),
        DriverRecoveryError::TargetLost,
        "another workshop cannot ready this recovery point"
    );
    assert!(
        existing_recovery(&scoped, owner.id, recovery)
            .await
            .unwrap()
            .is_none()
    );

    mark_recovery_ready(
        &scoped,
        owner.id,
        recovery,
        &ready(),
        &[component("odoo-filestore"), component("odoo-database")],
    )
    .await
    .unwrap();
    let point = existing_recovery(&scoped, owner.id, recovery)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(point.size_bytes, Some(42));
    assert_eq!(point.source_release.as_deref(), Some("release-1"));
    let names: Vec<&str> = point.components.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        ["odoo-database", "odoo-filestore"],
        "components are name-ordered"
    );
    assert!(
        existing_recovery(&scoped, foreign.id, recovery)
            .await
            .unwrap()
            .is_none()
    );

    // A duplicate component name violates the primary key mid-transaction; the
    // earlier update and delete must roll back with it.
    let mut other = ready();
    other.storage_ref = "s3://bucket/other";
    let error = mark_recovery_ready(
        &scoped,
        owner.id,
        recovery,
        &other,
        &[component("odoo-database"), component("odoo-database")],
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, DriverRecoveryError::Persistence(_)),
        "{error:?}"
    );
    let after = existing_recovery(&scoped, owner.id, recovery)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after.storage_ref, "s3://bucket/ready",
        "failed update rolled back"
    );
    assert_eq!(
        after.components.len(),
        2,
        "failed replacement kept the old components"
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn lifecycle_markers_are_scoped_compare_and_set() {
    let fixture = fixture("driver_recovery_markers").await;
    let store = &fixture.store;
    let (owner, foreign) = (workshop(store).await, workshop(store).await);
    let scoped = tenants(store);

    assert_eq!(
        record_connection_limit_marker(&scoped, foreign.id, owner.database, 7)
            .await
            .unwrap_err(),
        DriverRecoveryError::TargetLost
    );
    record_connection_limit_marker(&scoped, owner.id, owner.database, 7)
        .await
        .unwrap();
    let marker = |store: Store, id: Uuid| async move {
        sqlx::query_scalar::<_, Option<i32>>(
            "select connection_limit_before_lifecycle from control.odoo_databases where id=$1",
        )
        .bind(id)
        .fetch_one(store.pool())
        .await
        .unwrap()
    };
    assert_eq!(marker(store.clone(), owner.database).await, Some(7));

    assert_eq!(
        clear_connection_limit_marker(&scoped, owner.id, owner.database, 8)
            .await
            .unwrap_err(),
        DriverRecoveryError::TargetLost,
        "a stale limit cannot clear the marker"
    );
    assert_eq!(marker(store.clone(), owner.database).await, Some(7));
    assert_eq!(
        clear_connection_limit_marker(&scoped, foreign.id, owner.database, 7)
            .await
            .unwrap_err(),
        DriverRecoveryError::TargetLost
    );
    clear_connection_limit_marker(&scoped, owner.id, owner.database, 7)
        .await
        .unwrap();
    assert_eq!(marker(store.clone(), owner.database).await, None);

    sqlx::query("update control.odoo_databases set state='restoring' where id=$1")
        .bind(owner.database)
        .execute(store.pool())
        .await
        .unwrap();
    assert_eq!(
        mark_database_ready(&scoped, foreign.id, owner.database)
            .await
            .unwrap_err(),
        DriverRecoveryError::TargetLost
    );
    mark_database_ready(&scoped, owner.id, owner.database)
        .await
        .unwrap();
    let state: String = sqlx::query_scalar("select state from control.odoo_databases where id=$1")
        .bind(owner.database)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(state, "ready");
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn duplicate_targets_release_lookup_and_progress_are_exact() {
    let fixture = fixture("driver_recovery_misc").await;
    let store = &fixture.store;
    let (owner, foreign) = (workshop(store).await, workshop(store).await);
    let scoped = tenants(store);

    let duplicate = Uuid::new_v4();
    let duplicate_ref = format!("mb_{}", Uuid::new_v4().simple());
    sqlx::query(
        "insert into control.odoo_databases(id,workshop_id,kind,database_ref,label,state,source_database_id,routable)
         values($1,$2,'duplicate',$3,'Duplicate','duplicating',$4,false)",
    )
    .bind(duplicate)
    .bind(owner.id)
    .bind(&duplicate_ref)
    .bind(owner.database)
    .execute(store.pool())
    .await
    .unwrap();
    assert_eq!(
        duplicate_target_ref(&scoped, owner.id, owner.database, duplicate)
            .await
            .unwrap()
            .as_deref(),
        Some(duplicate_ref.as_str())
    );
    assert_eq!(
        duplicate_target_ref(&scoped, foreign.id, owner.database, duplicate)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        duplicate_target_ref(&scoped, owner.id, duplicate, owner.database)
            .await
            .unwrap(),
        None
    );
    sqlx::query("update control.odoo_databases set state='ready' where id=$1")
        .bind(duplicate)
        .execute(store.pool())
        .await
        .unwrap();
    assert_eq!(
        duplicate_target_ref(&scoped, owner.id, owner.database, duplicate)
            .await
            .unwrap(),
        None,
        "only a duplicating target is resolvable"
    );

    assert_eq!(active_release_id(store).await.unwrap(), None);
    assert_eq!(
        source_workshop_release(&scoped, owner.id, &owner.database_ref)
            .await
            .unwrap(),
        None,
        "a workshop with no adoption or service release has none recorded"
    );

    // Progress for a recovery point without an owning in-flight operation is a no-op.
    let recovery = recovery_point(store, &owner, "creating").await;
    update_recovery_progress(&scoped, owner.id, recovery, 50, "dump", "dumping")
        .await
        .unwrap();
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn erasure_replay_requires_an_applying_replay_for_the_location() {
    let fixture = fixture("driver_recovery_erasure").await;
    let store = &fixture.store;
    let (owner, foreign) = (workshop(store).await, workshop(store).await);
    let scoped = tenants(store);
    let recovery = recovery_point(store, &owner, "ready").await;

    let request = Uuid::new_v4();
    sqlx::query(
        "insert into control.data_subject_requests(id,subject_user_id,request_type,scope,status)
         values($1,$2,'erasure','{}','executing')",
    )
    .bind(request)
    .bind(owner.user)
    .execute(store.pool())
    .await
    .unwrap();
    let tombstone = Uuid::new_v4();
    sqlx::query(
        "insert into control.erasure_tombstones(id,subject_key,subject_user_id,workshop_id,source_request_id,required_locations)
         values($1,$2,$3,$4,$5,array['odoo','paperless'])",
    )
    .bind(tombstone)
    .bind(Uuid::new_v4())
    .bind(owner.user)
    .bind(owner.id)
    .bind(request)
    .execute(store.pool())
    .await
    .unwrap();
    let operation = Uuid::new_v4();
    sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,requested_by,correlation_id,idempotency_key,state,attempt,leased_by,lease_expires_at) values($1,'tenant.reconcile','tenant-reconciliation',$2,'{}',$3,$4,$5,'in_flight',1,'erasure-test',now()+interval '20 minutes')")
        .bind(operation)
        .bind(owner.id)
        .bind(owner.user)
        .bind(Uuid::new_v4())
        .bind(format!("erasure-{}", Uuid::new_v4()))
        .execute(store.pool())
        .await
        .unwrap();
    let replay = Uuid::new_v4();
    sqlx::query(
        "insert into control.erasure_restore_replays(id,tombstone_id,recovery_point_id,operation_id,required_locations,state,workshop_id)
         values($1,$2,$3,$4,array['odoo','paperless'],'applying',$5)",
    )
    .bind(replay)
    .bind(tombstone)
    .bind(recovery)
    .bind(operation)
    .bind(owner.id)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "insert into control.service_instances(id,workshop_id,service,base_url,secret_ref)
         values($1,$2,'odoo','https://odoo.example.test',$3)",
    )
    .bind(Uuid::new_v4())
    .bind(owner.id)
    .bind(format!("docker/{}/odoo", owner.id))
    .execute(store.pool())
    .await
    .unwrap();

    let ask = |workshop: Uuid, operation: Uuid, location: &'static str| {
        let scoped = scoped.clone();
        async move {
            erasure_replay_target(
                &scoped,
                workshop,
                &ErasureReplayRequest {
                    replay,
                    tombstone,
                    operation,
                    location,
                },
            )
            .await
            .unwrap()
        }
    };
    match ask(owner.id, operation, "odoo").await {
        ErasureReplayLookup::Found(target) => {
            assert_eq!(target.base_url, "https://odoo.example.test");
            assert_eq!(target.secret_ref, format!("docker/{}/odoo", owner.id));
            assert_eq!(
                target.database_ref.as_deref(),
                Some(owner.database_ref.as_str())
            );
        }
        other => panic!("expected a processor target, got {other:?}"),
    }
    assert!(matches!(
        ask(owner.id, operation, "paperless").await,
        ErasureReplayLookup::ServiceNotFound
    ));
    for (label, lookup) in [
        (
            "another operation",
            ask(owner.id, Uuid::new_v4(), "odoo").await,
        ),
        ("another workshop", ask(foreign.id, operation, "odoo").await),
        (
            "a location outside the replay",
            ask(owner.id, operation, "other").await,
        ),
    ] {
        assert!(
            matches!(lookup, ErasureReplayLookup::NotAuthorized),
            "{label}"
        );
    }
    sqlx::query("update control.erasure_restore_replays set state='pending' where id=$1")
        .bind(replay)
        .execute(store.pool())
        .await
        .unwrap();
    assert!(
        matches!(
            ask(owner.id, operation, "odoo").await,
            ErasureReplayLookup::NotAuthorized
        ),
        "a replay that is not applying authorizes nothing"
    );
    fixture.cleanup().await;
}

struct TenantDatabase {
    name: String,
}

async fn tenant_database(admin: &sqlx::PgPool) -> TenantDatabase {
    let name = format!("mb_{}", Uuid::new_v4().simple());
    sqlx::query(AssertSqlSafe(format!("create database \"{name}\"")))
        .execute(admin)
        .await
        .unwrap();
    TenantDatabase { name }
}

impl TenantDatabase {
    async fn drop(self, admin: &sqlx::PgPool) {
        sqlx::query(AssertSqlSafe(format!(
            "drop database \"{}\" with (force)",
            self.name
        )))
        .execute(admin)
        .await
        .unwrap();
    }

    async fn run(&self, persistence: &DriverPersistence, statement: &str) {
        let pool = persistence.tenant_database_pool(&self.name).await.unwrap();
        sqlx::query(AssertSqlSafe(statement.to_owned()))
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn restored_database_content_checks_read_the_target_databases() {
    let fixture = fixture("driver_recovery_content").await;
    let persistence = DriverPersistence::new(fixture.store.clone(), fixture.admin.clone());
    let odoo = tenant_database(&fixture.admin).await;
    let paperless = tenant_database(&fixture.admin).await;

    assert!(
        !table_exists(&persistence, &odoo.name, "ir_module_module")
            .await
            .unwrap()
    );
    odoo.run(&persistence, "create table ir_module_module(id int)")
        .await;
    assert!(
        table_exists(&persistence, &odoo.name, "ir_module_module")
            .await
            .unwrap()
    );
    assert!(matches!(
        table_exists(&persistence, &odoo.name, "x; drop table y")
            .await
            .unwrap_err(),
        RecoveryContentError::UnsafeIdentifier
    ));
    assert!(matches!(
        table_exists(&persistence, "bad name", "t")
            .await
            .unwrap_err(),
        RecoveryContentError::UnsafeIdentifier
    ));

    paperless
        .run(
            &persistence,
            "create table documents_document(id int primary key, checksum text)",
        )
        .await;
    paperless
        .run(
            &persistence,
            "insert into documents_document values (3,'abc'),(1,'def'),(2,'   '),(4,null)",
        )
        .await;
    let documents = paperless_documents(&persistence, &paperless.name)
        .await
        .unwrap();
    assert_eq!(
        documents.invalid_checksums, 2,
        "blank and null checksums are invalid"
    );
    assert_eq!(
        documents.ids.iter().copied().collect::<Vec<_>>(),
        [1, 2, 3, 4]
    );

    assert_eq!(
        odoo_paperless_links(&persistence, &odoo.name)
            .await
            .unwrap(),
        None
    );
    odoo.run(
        &persistence,
        "create table mb_invoice_capture(external_document_id text)",
    )
    .await;
    odoo.run(
        &persistence,
        "insert into mb_invoice_capture values ('paperless:3'),('other:9'),('paperless:77')",
    )
    .await;
    let mut links = odoo_paperless_links(&persistence, &odoo.name)
        .await
        .unwrap()
        .unwrap();
    links.sort();
    assert_eq!(
        links,
        ["paperless:3", "paperless:77"],
        "only paperless links are returned"
    );

    odoo.drop(&fixture.admin).await;
    paperless.drop(&fixture.admin).await;
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn restore_fencing_revokes_runtime_connect_and_keeps_admin_access() {
    let fixture = fixture("driver_recovery_fence").await;
    let persistence = DriverPersistence::new(fixture.store.clone(), fixture.admin.clone());
    let target = tenant_database(&fixture.admin).await;
    let connect = |role: &'static str| {
        let admin = fixture.admin.clone();
        let name = target.name.clone();
        async move {
            sqlx::query_scalar::<_, bool>("select has_database_privilege($1,$2,'CONNECT')")
                .bind(role)
                .bind(name)
                .fetch_one(&admin)
                .await
                .unwrap()
        }
    };
    assert!(
        connect("odoo").await,
        "databases grant CONNECT to PUBLIC by default"
    );

    assert!(matches!(
        fence_restore_target(&persistence, "bad name")
            .await
            .unwrap_err(),
        RecoveryContentError::UnsafeIdentifier
    ));
    fence_restore_target(&persistence, &target.name)
        .await
        .unwrap();
    assert!(!connect("odoo").await, "the runtime role loses CONNECT");
    assert!(
        database_connection_limit(&fixture.admin, &target.name)
            .await
            .unwrap()
            < 0,
        "the connection limit is unchanged by fencing"
    );
    // The administrator can still open the fenced database.
    target.run(&persistence, "select 1").await;

    target.drop(&fixture.admin).await;
    fixture.cleanup().await;
}
