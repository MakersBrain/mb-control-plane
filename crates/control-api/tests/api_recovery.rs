use control_api::recovery::{
    BackupDownloadDriver, DuplicateBody, RecoveryError, RecoveryPointBody, RecoveryScope,
    RestoreBody, create_backup, create_snapshot, database_overview, download_backup,
    duplicate_database, restore_database, validate_duplicate, validate_restore,
};
use control_domain::{WorkshopPermission, WorkshopRole, opaque_database_ref};
use control_persistence::api_recovery::RecoveryPersistence;
use control_persistence::{Store, TenantStore, W3cTraceContext};
use sqlx::AssertSqlSafe;
use sqlx::postgres::PgPoolOptions;
use url::Url;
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
    // Runtime roles are cluster-wide; grants in the schema need them to exist.
    sqlx::raw_sql(
        "do $$ declare role_name text; begin
           foreach role_name in array array['control_app','control_tenant_api','control_driver'] loop
             if not exists(select 1 from pg_roles where rolname=role_name) then
               execute format('create role %I nologin nosuperuser nobypassrls', role_name);
             end if;
           end loop;
         end $$;",
    )
    .execute(&admin)
    .await
    .expect("ensure runtime roles");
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
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
        .run(store.pool())
        .await
        .expect("migrate recovery test database");
    // As on a server: the schema owner would hide a missing right.
    let tenant_store = TenantStore::connect(&format!(
        "{database_url}?options=-c%20role%3Dcontrol_tenant_api"
    ))
    .await
    .expect("connect the tenant API role");
    Fixture {
        store,
        tenant_store,
        admin,
        database_name,
    }
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn backup_download_revalidates_authority_readiness_and_tenant_scope() {
    let fixture = fixture().await;
    let actor = Uuid::new_v4();
    let workshop = Uuid::new_v4();
    let other_workshop = Uuid::new_v4();
    let database = Uuid::new_v4();
    let other_database = Uuid::new_v4();
    let recovery_point = Uuid::new_v4();
    let other_recovery_point = Uuid::new_v4();
    let slug = format!("download-{}", workshop.simple());
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(actor)
        .bind(format!("download-{actor}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert download actor");
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Download test','Europe/Paris')")
        .bind(workshop).bind(&slug).execute(fixture.store.pool()).await
        .expect("insert download workshop");
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Other download test','Europe/Paris')")
        .bind(other_workshop).bind(format!("other-{}", other_workshop.simple()))
        .execute(fixture.store.pool()).await.expect("insert other download workshop");
    sqlx::query("insert into control.memberships(workshop_id,user_id,role,status,authority_epoch) values($1,$2,'owner','active',4)")
        .bind(workshop).bind(actor).execute(fixture.store.pool()).await
        .expect("insert download authority");
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
        .bind(database).bind(workshop).bind(opaque_database_ref(database))
        .bind(format!("{slug}.example.test")).execute(fixture.store.pool()).await
        .expect("insert download database");
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
        .bind(other_database).bind(other_workshop).bind(opaque_database_ref(other_database))
        .bind(format!("other-{}.example.test", other_workshop.simple()))
        .execute(fixture.store.pool()).await.expect("insert other download database");
    sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,kind,label,state,requested_by,ready_at,verification_state,verified_at) values($1,$2,$3,'backup','Download','ready',$4,now(),'verified',now())")
        .bind(recovery_point).bind(workshop).bind(database).bind(actor)
        .execute(fixture.store.pool()).await.expect("insert backup without archive object");
    sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,kind,label,state,requested_by,ready_at,verification_state,verified_at,archive_object_key) values($1,$2,$3,'backup','Other tenant','ready',$4,now(),'verified',now(),'archives/other.tar')")
        .bind(other_recovery_point).bind(other_workshop).bind(other_database).bind(actor)
        .execute(fixture.store.pool()).await.expect("insert other-tenant backup");

    let persistence = RecoveryPersistence::new(fixture.store.clone(), fixture.tenant_store.clone());
    let scope = RecoveryScope {
        workshop_id: workshop,
        principal_id: actor,
        role: WorkshopRole::Owner,
        authority_epoch: 4,
        permission: WorkshopPermission::ManageDatabase,
    };
    let unreachable_url = Url::parse("http://127.0.0.1:9/").expect("parse unreachable driver URL");
    let authorization = "Bearer download-test"
        .parse()
        .expect("parse driver authorization");
    let unreachable =
        BackupDownloadDriver::try_new(reqwest::Client::new(), &unreachable_url, &authorization)
            .expect("construct unreachable driver");
    assert!(matches!(
        download_backup(
            &persistence,
            &unreachable,
            RecoveryScope {
                permission: WorkshopPermission::ViewWorkshop,
                ..scope
            },
            recovery_point,
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Forbidden)
    ));
    assert!(matches!(
        download_backup(
            &persistence,
            &unreachable,
            scope,
            recovery_point,
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Conflict(
            "backup archive is not ready for download"
        ))
    ));
    assert!(matches!(
        download_backup(
            &persistence,
            &unreachable,
            scope,
            other_recovery_point,
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Conflict(
            "backup archive is not ready for download"
        ))
    ));
    sqlx::query("update control.workshop_recovery_points set archive_object_key='archives/download.tar' where id=$1")
        .bind(recovery_point).execute(fixture.store.pool()).await
        .expect("make backup downloadable");

    assert!(matches!(
        download_backup(
            &persistence,
            &unreachable,
            scope,
            recovery_point,
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::DriverTransport(_))
    ));

    sqlx::query(
        "update control.memberships set authority_epoch=5 where workshop_id=$1 and user_id=$2",
    )
    .bind(workshop)
    .bind(actor)
    .execute(fixture.store.pool())
    .await
    .expect("rotate download authority");
    assert!(matches!(
        download_backup(
            &persistence,
            &unreachable,
            scope,
            recovery_point,
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Forbidden)
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn database_overview_preserves_permission_order_and_downloadability_projection() {
    let fixture = fixture().await;
    let actor = Uuid::new_v4();
    let guardian = Uuid::new_v4();
    let workshop = Uuid::new_v4();
    let other_workshop = Uuid::new_v4();
    let cross_tenant_operation = Uuid::new_v4();
    let primary = Uuid::new_v4();
    let older_duplicate = Uuid::new_v4();
    let newer_duplicate = Uuid::new_v4();
    let downloadable_backup = Uuid::new_v4();
    let missing_object_backup = Uuid::new_v4();
    let queued_snapshot = Uuid::new_v4();
    let deleted_backup = Uuid::new_v4();
    let slug = format!("overview-{}", workshop.simple());
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(actor)
        .bind(format!("overview-{actor}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert overview actor");
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(guardian)
        .bind(format!("overview-guardian-{guardian}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert overview guardian");
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Recovery overview','Europe/Paris')")
        .bind(workshop).bind(&slug).execute(fixture.store.pool()).await
        .expect("insert overview workshop");
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Other recovery overview','Europe/Paris')")
        .bind(other_workshop).bind(format!("other-{}", other_workshop.simple()))
        .execute(fixture.store.pool()).await
        .expect("insert other overview workshop");
    sqlx::query("insert into control.memberships(workshop_id,user_id,role,status,authority_epoch) values($1,$2,'owner','active',1)")
        .bind(workshop).bind(actor).execute(fixture.store.pool()).await
        .expect("insert overview membership");
    sqlx::query("insert into control.memberships(workshop_id,user_id,role,status,authority_epoch) values($1,$2,'owner','active',1)")
        .bind(workshop).bind(guardian).execute(fixture.store.pool()).await
        .expect("insert overview guardian membership");
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable,created_at,last_restored_at) values($1,$2,'primary',$3,$4,'Primary','ready',true,'2026-01-01T10:00:00Z','2026-01-02T10:00:00Z')")
        .bind(primary).bind(workshop).bind(opaque_database_ref(primary))
        .bind(format!("{slug}.example.test")).execute(fixture.store.pool()).await
        .expect("insert overview primary database");
    for (id, label, created_at) in [
        (older_duplicate, "Older", "2026-01-03T10:00:00Z"),
        (newer_duplicate, "Newer", "2026-01-04T10:00:00Z"),
    ] {
        sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,label,state,source_database_id,routable,created_at) values($1,$2,'duplicate',$3,$4,'ready',$5,false,$6::timestamptz)")
            .bind(id).bind(workshop).bind(opaque_database_ref(id)).bind(label).bind(primary)
            .bind(created_at).execute(fixture.store.pool()).await
            .expect("insert overview duplicate database");
    }
    sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,requested_by,correlation_id,idempotency_key,state,progress_percent,progress_phase,progress_message,progress_updated_at) values($1,'tenant.lifecycle','tenant-lifecycle',$2,'{}',$3,$4,$5,'succeeded',73,'restore','cross-tenant evidence',now())")
        .bind(cross_tenant_operation).bind(other_workshop).bind(actor).bind(Uuid::new_v4())
        .bind(format!("cross-tenant-{cross_tenant_operation}"))
        .execute(fixture.store.pool()).await.expect("insert cross-tenant operation");
    sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,kind,label,state,size_bytes,requested_by,created_at,ready_at,verification_state,verified_at,archive_object_key,archive_size_bytes) values($1,$2,$3,'backup','Portable','ready',41,$4,'2026-01-06T10:00:00Z','2026-01-06T11:00:00Z','verified','2026-01-06T11:01:00Z','archives/portable.tar',42)")
        .bind(downloadable_backup).bind(workshop).bind(primary).bind(actor)
        .execute(fixture.store.pool()).await.expect("insert downloadable backup");
    sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,kind,label,state,requested_by,created_at,ready_at,verification_state,verified_at,archive_size_bytes) values($1,$2,$3,'backup','Missing object','ready',$4,'2026-01-05T12:00:00Z','2026-01-05T13:00:00Z','verified','2026-01-05T13:01:00Z',77)")
        .bind(missing_object_backup).bind(workshop).bind(primary).bind(actor)
        .execute(fixture.store.pool()).await.expect("insert backup without archive object");
    sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,operation_id,kind,label,state,requested_by,created_at) values($1,$2,$3,$4,'snapshot','Queued','queued',$5,'2026-01-05T10:00:00Z')")
        .bind(queued_snapshot).bind(workshop).bind(primary).bind(cross_tenant_operation).bind(actor)
        .execute(fixture.store.pool()).await.expect("insert queued snapshot");
    sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,kind,label,state,requested_by,created_at) values($1,$2,$3,'backup','Deleted','deleted',$4,'2026-01-07T10:00:00Z')")
        .bind(deleted_backup).bind(workshop).bind(primary).bind(actor)
        .execute(fixture.store.pool()).await.expect("insert deleted backup");

    let persistence = RecoveryPersistence::new(fixture.store.clone(), fixture.tenant_store.clone());
    assert!(matches!(
        database_overview(
            &persistence,
            RecoveryScope {
                workshop_id: workshop,
                principal_id: actor,
                role: WorkshopRole::Owner,
                authority_epoch: 1,
                permission: WorkshopPermission::ManageDatabase,
            },
        )
        .await,
        Err(RecoveryError::Forbidden)
    ));
    let response = database_overview(
        &persistence,
        RecoveryScope {
            workshop_id: workshop,
            principal_id: actor,
            role: WorkshopRole::Owner,
            authority_epoch: 1,
            permission: WorkshopPermission::ViewWorkshop,
        },
    )
    .await
    .expect("load database overview");
    let response = serde_json::to_value(response).expect("serialize database overview");
    assert_eq!(
        response,
        serde_json::json!({
            "can_manage": true,
            "primary": {
                "id": primary,
                "public_hostname": format!("{slug}.example.test"),
                "state": "ready",
                "created_at": "2026-01-01T10:00:00Z",
                "last_restored_at": "2026-01-02T10:00:00Z"
            },
            "duplicates": [
                {"id": newer_duplicate, "label": "Newer", "state": "ready", "routable": false, "created_at": "2026-01-04T10:00:00Z"},
                {"id": older_duplicate, "label": "Older", "state": "ready", "routable": false, "created_at": "2026-01-03T10:00:00Z"}
            ],
            "recovery_points": [
                {
                    "id": downloadable_backup, "kind": "backup", "label": "Portable", "state": "ready",
                    "size_bytes": 41, "created_at": "2026-01-06T10:00:00Z", "ready_at": "2026-01-06T11:00:00Z",
                    "operation_id": null, "operation_state": null, "component_scope": ["odoo"],
                    "format_version": "mb-workshop-recovery-v2", "storage_location": "local",
                    "verified_at": "2026-01-06T11:01:00Z", "expires_at": null, "progress_percent": 0,
                    "progress_phase": null, "progress_message": null, "progress_updated_at": null,
                    "archive_size_bytes": 42, "downloadable": true
                },
                {
                    "id": missing_object_backup, "kind": "backup", "label": "Missing object", "state": "ready",
                    "size_bytes": null, "created_at": "2026-01-05T12:00:00Z", "ready_at": "2026-01-05T13:00:00Z",
                    "operation_id": null, "operation_state": null, "component_scope": ["odoo"],
                    "format_version": "mb-workshop-recovery-v2", "storage_location": "local",
                    "verified_at": "2026-01-05T13:01:00Z", "expires_at": null, "progress_percent": 0,
                    "progress_phase": null, "progress_message": null, "progress_updated_at": null,
                    "archive_size_bytes": 77, "downloadable": false
                },
                {
                    "id": queued_snapshot, "kind": "snapshot", "label": "Queued", "state": "queued",
                    "size_bytes": null, "created_at": "2026-01-05T10:00:00Z", "ready_at": null,
                    "operation_id": cross_tenant_operation, "operation_state": null, "component_scope": ["odoo"],
                    "format_version": "mb-workshop-recovery-v2", "storage_location": "local",
                    "verified_at": null, "expires_at": null, "progress_percent": 0,
                    "progress_phase": null, "progress_message": null, "progress_updated_at": null,
                    "archive_size_bytes": null, "downloadable": false
                }
            ]
        })
    );

    sqlx::query(
        "update control.memberships set authority_epoch=2 where workshop_id=$1 and user_id=$2",
    )
    .bind(workshop)
    .bind(actor)
    .execute(fixture.store.pool())
    .await
    .expect("rotate overview authority");
    assert!(matches!(
        database_overview(
            &persistence,
            RecoveryScope {
                workshop_id: workshop,
                principal_id: actor,
                role: WorkshopRole::Owner,
                authority_epoch: 1,
                permission: WorkshopPermission::ViewWorkshop,
            },
        )
        .await,
        Err(RecoveryError::Forbidden)
    ));
    sqlx::query("update control.memberships set role='viewer',authority_epoch=3 where workshop_id=$1 and user_id=$2")
        .bind(workshop).bind(actor).execute(fixture.store.pool()).await
        .expect("demote overview authority");
    assert!(matches!(
        database_overview(
            &persistence,
            RecoveryScope {
                workshop_id: workshop,
                principal_id: actor,
                role: WorkshopRole::Owner,
                authority_epoch: 3,
                permission: WorkshopPermission::ViewWorkshop,
            },
        )
        .await,
        Err(RecoveryError::Forbidden)
    ));
    let demoted = database_overview(
        &persistence,
        RecoveryScope {
            workshop_id: workshop,
            principal_id: actor,
            role: WorkshopRole::Viewer,
            authority_epoch: 3,
            permission: WorkshopPermission::ViewWorkshop,
        },
    )
    .await
    .expect("load overview with current demoted role");
    assert!(!demoted.can_manage);
    sqlx::query("update control.memberships set status='revoked',revoked_at=now(),authority_epoch=4 where workshop_id=$1 and user_id=$2")
        .bind(workshop).bind(actor).execute(fixture.store.pool()).await
        .expect("revoke overview authority");
    assert!(matches!(
        database_overview(
            &persistence,
            RecoveryScope {
                workshop_id: workshop,
                principal_id: actor,
                role: WorkshopRole::Viewer,
                authority_epoch: 4,
                permission: WorkshopPermission::ViewWorkshop,
            },
        )
        .await,
        Err(RecoveryError::NotFound)
    ));
    sqlx::query("delete from control.memberships where workshop_id=$1 and user_id=$2")
        .bind(workshop)
        .bind(actor)
        .execute(fixture.store.pool())
        .await
        .expect("delete overview authority");
    assert!(matches!(
        database_overview(
            &persistence,
            RecoveryScope {
                workshop_id: workshop,
                principal_id: actor,
                role: WorkshopRole::Viewer,
                authority_epoch: 4,
                permission: WorkshopPermission::ViewWorkshop,
            },
        )
        .await,
        Err(RecoveryError::NotFound)
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn database_restore_revalidates_every_identity_and_records_atomic_replay() {
    let fixture = fixture().await;
    let actor = Uuid::new_v4();
    let workshop = Uuid::new_v4();
    let database = Uuid::new_v4();
    let recovery = Uuid::new_v4();
    let other_workshop = Uuid::new_v4();
    let other_database = Uuid::new_v4();
    let other_recovery = Uuid::new_v4();
    let slug = format!("restore-{}", workshop.simple());
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(actor)
        .bind(format!("restore-{actor}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert restore actor");
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Restore test','Europe/Paris')")
        .bind(workshop).bind(&slug).execute(fixture.store.pool()).await
        .expect("insert restore workshop");
    sqlx::query("insert into control.memberships(workshop_id,user_id,role,status,authority_epoch) values($1,$2,'owner','active',9)")
        .bind(workshop).bind(actor).execute(fixture.store.pool()).await
        .expect("insert restore authority");
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
        .bind(database).bind(workshop).bind(opaque_database_ref(database))
        .bind(format!("{slug}.example.test")).execute(fixture.store.pool()).await
        .expect("insert restore primary database");
    sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,kind,label,state,storage_ref,requested_by,created_at,ready_at,component_scope,verification_state,verified_at) values($1,$2,$3,'backup','Restore source','ready','file:///restore.tar',$4,now()-interval '2 days',now()-interval '1 day',array['odoo'],'verified',now()-interval '1 day')")
        .bind(recovery).bind(workshop).bind(database).bind(actor)
        .execute(fixture.store.pool()).await.expect("insert ready restore source");
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Other restore test','Europe/Paris')")
        .bind(other_workshop).bind(format!("other-restore-{}", other_workshop.simple()))
        .execute(fixture.store.pool()).await.expect("insert other restore workshop");
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
        .bind(other_database).bind(other_workshop).bind(opaque_database_ref(other_database))
        .bind(format!("{}.example.test", other_workshop.simple()))
        .execute(fixture.store.pool()).await.expect("insert other restore database");
    sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,kind,label,state,storage_ref,requested_by,created_at,ready_at,component_scope,verification_state,verified_at) values($1,$2,$3,'backup','Other restore source','ready','file:///other-restore.tar',$4,now()-interval '2 days',now()-interval '1 day',array['odoo'],'verified',now()-interval '1 day')")
        .bind(other_recovery).bind(other_workshop).bind(other_database).bind(actor)
        .execute(fixture.store.pool()).await.expect("insert other tenant restore source");
    let persistence = RecoveryPersistence::new(fixture.store.clone(), fixture.tenant_store.clone());
    let scope = RecoveryScope {
        workshop_id: workshop,
        principal_id: actor,
        role: WorkshopRole::Owner,
        authority_epoch: 9,
        permission: WorkshopPermission::ManageDatabase,
    };
    assert!(matches!(
        validate_restore(
            &persistence,
            RecoveryScope {
                role: WorkshopRole::StudioManager,
                ..scope
            },
            false,
            RestoreBody {
                recovery_point_id: recovery,
                confirmation: "wrong".into(),
            },
        )
        .await,
        Err(RecoveryError::Forbidden)
    ));
    assert!(matches!(
        validate_restore(
            &persistence,
            scope,
            false,
            RestoreBody {
                recovery_point_id: recovery,
                confirmation: "wrong".into(),
            },
        )
        .await,
        Err(RecoveryError::Precondition(_))
    ));
    assert!(matches!(
        validate_restore(
            &persistence,
            scope,
            true,
            RestoreBody {
                recovery_point_id: recovery,
                confirmation: "wrong".into(),
            },
        )
        .await,
        Err(RecoveryError::Validation(
            "confirmation must exactly match the workshop slug"
        ))
    ));
    let cross_tenant = validate_restore(
        &persistence,
        scope,
        true,
        RestoreBody {
            recovery_point_id: other_recovery,
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("validate cross-tenant restore preflight");
    assert!(matches!(
        restore_database(
            &persistence,
            cross_tenant,
            "restore-cross-tenant",
            Uuid::new_v4(),
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Validation(
            "recovery point is not ready and verified"
        ))
    ));
    assert_eq!(
        sqlx::query_as::<_, (i64, i64)>(
            "select (select count(*) from control.commands where scope=$1),
                    (select count(*) from control.operations where workshop_id=any($2))",
        )
        .bind(format!("workshop:{workshop}:database"))
        .bind(vec![workshop, other_workshop])
        .fetch_one(fixture.store.pool())
        .await
        .expect("count cross-tenant restore effects"),
        (0, 0)
    );
    let stale_confirmation = validate_restore(
        &persistence,
        scope,
        true,
        RestoreBody {
            recovery_point_id: recovery,
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("validate restore before slug change");
    let changed_slug = format!("changed-{}", workshop.simple());
    sqlx::query("update control.workshops set slug=$2 where id=$1")
        .bind(workshop)
        .bind(&changed_slug)
        .execute(fixture.store.pool())
        .await
        .expect("change restore workshop slug");
    assert!(matches!(
        restore_database(
            &persistence,
            stale_confirmation,
            "restore-stale-slug",
            Uuid::new_v4(),
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Validation(
            "confirmation must exactly match the workshop slug"
        ))
    ));
    sqlx::query("update control.workshops set slug=$2 where id=$1")
        .bind(workshop)
        .bind(&slug)
        .execute(fixture.store.pool())
        .await
        .expect("restore workshop slug");
    sqlx::query("update control.workshop_recovery_points set verification_state='pending',verified_at=null where id=$1")
        .bind(recovery).execute(fixture.store.pool()).await
        .expect("make restore source unverified");
    let unverified = validate_restore(
        &persistence,
        scope,
        true,
        RestoreBody {
            recovery_point_id: recovery,
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("validate unverified restore preflight");
    assert!(matches!(
        restore_database(
            &persistence,
            unverified,
            "restore-unverified",
            Uuid::new_v4(),
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Validation(
            "recovery point is not ready and verified"
        ))
    ));
    sqlx::query("update control.workshop_recovery_points set verification_state='verified',verified_at=now(),expires_at=now()-interval '1 day' where id=$1")
        .bind(recovery).execute(fixture.store.pool()).await.expect("expire restore source");
    let expired = validate_restore(
        &persistence,
        scope,
        true,
        RestoreBody {
            recovery_point_id: recovery,
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("validate expired restore preflight");
    assert!(matches!(
        restore_database(
            &persistence,
            expired,
            "restore-expired",
            Uuid::new_v4(),
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Validation(
            "recovery point is not ready and verified"
        ))
    ));
    sqlx::query("update control.workshop_recovery_points set expires_at=null,component_scope=array['odoo','paperless'] where id=$1")
        .bind(recovery).execute(fixture.store.pool()).await.expect("mismatch restore module scope");
    let scope_mismatch = validate_restore(
        &persistence,
        scope,
        true,
        RestoreBody {
            recovery_point_id: recovery,
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("validate module-mismatched restore preflight");
    assert!(matches!(
        restore_database(
            &persistence,
            scope_mismatch,
            "restore-module-mismatch",
            Uuid::new_v4(),
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Validation(
            "recovery point module scope does not match the workshop"
        ))
    ));
    sqlx::query(
        "update control.workshop_recovery_points set component_scope=array['odoo'] where id=$1",
    )
    .bind(recovery)
    .execute(fixture.store.pool())
    .await
    .expect("restore matching module scope");
    let request = Uuid::new_v4();
    sqlx::query("insert into control.data_subject_requests(id,subject_user_id,request_type) values($1,$2,'erasure')")
        .bind(request).bind(actor).execute(fixture.store.pool()).await
        .expect("insert restore erasure request");
    let subject_key =
        sqlx::query_scalar::<_, Uuid>("select audit_subject_id from control.users where id=$1")
            .bind(actor)
            .fetch_one(fixture.store.pool())
            .await
            .expect("read restore erasure subject");
    let tombstone = Uuid::new_v4();
    sqlx::query("insert into control.erasure_tombstones(id,subject_key,subject_user_id,workshop_id,source_request_id,applies_before,required_locations) values($1,$2,$3,$4,$5,now()+interval '1 day',array['odoo','backups'])")
        .bind(tombstone).bind(subject_key).bind(actor).bind(workshop).bind(request)
        .execute(fixture.store.pool()).await.expect("insert restore erasure tombstone");
    let unavailable = validate_restore(
        &persistence,
        scope,
        true,
        RestoreBody {
            recovery_point_id: recovery,
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("validate protected-lookup restore preflight");
    assert!(matches!(
        restore_database(
            &persistence,
            unavailable,
            "restore-unavailable-lookup",
            Uuid::new_v4(),
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Conflict(
            "this recovery point predates an erasure whose protected processor lookup is unavailable"
        ))
    ));
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64)>(
            "select (select count(*) from control.commands where scope=$1),
                    (select count(*) from control.operations where workshop_id=$2),
                    (select count(*) from control.erasure_restore_replays where workshop_id=$2)",
        )
        .bind(format!("workshop:{workshop}:database"))
        .bind(workshop)
        .fetch_one(fixture.store.pool())
        .await
        .expect("count rejected restore effects"),
        (0, 0, 0)
    );
    sqlx::query("insert into control.erasure_subject_lookups(tombstone_id,key_id,nonce,ciphertext) values($1,'restore-test',$2,$3)")
        .bind(tombstone).bind(vec![0_u8;12]).bind(vec![0_u8;32])
        .execute(fixture.store.pool()).await.expect("make restore erasure lookup available");
    let late_failure = validate_restore(
        &persistence,
        scope,
        true,
        RestoreBody {
            recovery_point_id: recovery,
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("validate restore used for late failure");
    assert!(matches!(
        restore_database(
            &persistence,
            late_failure,
            "restore-late-failure",
            recovery,
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Persistence(_))
    ));
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, i64, i64, String)>(
            "select (select count(*) from control.commands where scope=$1),
                    (select count(*) from control.operations where workshop_id=$2),
                    (select count(*) from control.workshop_recovery_points where workshop_id=$2),
                    (select count(*) from control.erasure_restore_replays where workshop_id=$2),
                    (select count(*) from control.audit_events where workshop_id=$2 and action='database.restore'),
                    (select state from control.odoo_databases where id=$3 and workshop_id=$2)",
        )
        .bind(format!("workshop:{workshop}:database"))
        .bind(workshop)
        .bind(database)
        .fetch_one(fixture.store.pool())
        .await
        .expect("read effects after late restore failure"),
        (0, 0, 1, 0, 0, "ready".into())
    );
    let restore = validate_restore(
        &persistence,
        scope,
        true,
        RestoreBody {
            recovery_point_id: recovery,
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("validate exact restore");
    let safety = Uuid::new_v4();
    let correlation = Uuid::new_v4();
    let trace = W3cTraceContext {
        trace_parent: Some("00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01".into()),
        trace_state: Some("restore=one".into()),
    };
    let outcome = restore_database(
        &persistence,
        restore,
        "restore-exact",
        safety,
        correlation,
        trace.clone(),
    )
    .await
    .expect("schedule exact restore");
    assert_eq!(outcome.status, axum::http::StatusCode::ACCEPTED);
    assert_eq!(outcome.body["safety_recovery_point_id"], safety.to_string());
    let operation_id = Uuid::parse_str(
        outcome.body["operation_id"]
            .as_str()
            .expect("restore operation UUID string"),
    )
    .expect("parse restore operation UUID");
    let effects = sqlx::query_as::<_, (String, serde_json::Value, Option<String>, Option<String>, String, Vec<String>, Vec<String>, Uuid)>(
        "select database.state,operation.payload,operation.trace_parent,operation.trace_state,
                safety.label,safety.component_scope,replay.required_locations,
                (select correlation_id from control.audit_events
                  where action='database.restore' and target_type='workshop_recovery_point'
                    and target_id=$4)
           from control.odoo_databases database
           join control.operations operation on operation.id=$1 and operation.workshop_id=database.workshop_id
           join control.workshop_recovery_points safety on safety.id=$2 and safety.operation_id=operation.id
           join control.erasure_restore_replays replay on replay.operation_id=operation.id
          where database.id=$3 and database.workshop_id=$5",
    )
    .bind(operation_id).bind(safety).bind(database).bind(recovery.to_string()).bind(workshop)
    .fetch_one(fixture.store.pool()).await.expect("read atomic restore effects");
    assert_eq!(effects.0, "restoring");
    assert_eq!(
        effects.1,
        serde_json::json!({
            "action":"restore","database_id":database,"recovery_point_id":recovery,
            "safety_recovery_point_id":safety,"erasure_replay_required":true,
            "erasure_tombstone_ids":[tombstone]
        })
    );
    assert_eq!(effects.2, trace.trace_parent);
    assert_eq!(effects.3, trace.trace_state);
    assert_eq!(effects.4, "Automatic pre-restore safety backup");
    assert_eq!(effects.5, ["odoo"]);
    assert_eq!(effects.6, ["odoo"]);
    assert_eq!(effects.7, correlation);
    assert_eq!(
        sqlx::query_as::<_, (String, String, i32, serde_json::Value, Uuid, Option<String>)>(
            "select command_kind,state,response_status,response_body,operation_id,result_ref
               from control.commands
              where scope=$1 and idempotency_key='restore-exact'",
        )
        .bind(format!("workshop:{workshop}:database"))
        .fetch_one(fixture.store.pool())
        .await
        .expect("read completed restore command"),
        (
            "database.restore".into(),
            "completed".into(),
            202,
            outcome.body.clone(),
            operation_id,
            None,
        )
    );
    let replay = validate_restore(
        &persistence,
        scope,
        true,
        RestoreBody {
            recovery_point_id: recovery,
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("validate exact restore replay");
    let replayed = restore_database(
        &persistence,
        replay,
        "restore-exact",
        Uuid::new_v4(),
        Uuid::new_v4(),
        W3cTraceContext::default(),
    )
    .await
    .expect("replay exact restore");
    assert_eq!(replayed.status, outcome.status);
    assert_eq!(replayed.body, outcome.body);
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, i64)>(
            "select (select count(*) from control.commands where scope=$1),
                    (select count(*) from control.operations where workshop_id=$2),
                    (select count(*) from control.workshop_recovery_points where workshop_id=$2),
                    (select count(*) from control.erasure_restore_replays where workshop_id=$2)",
        )
        .bind(format!("workshop:{workshop}:database"))
        .bind(workshop)
        .fetch_one(fixture.store.pool())
        .await
        .expect("count replay-stable restore effects"),
        (1, 1, 2, 1)
    );
    let conflicting = validate_restore(
        &persistence,
        scope,
        true,
        RestoreBody {
            recovery_point_id: recovery,
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("validate restore during active lifecycle operation");
    assert!(matches!(
        restore_database(
            &persistence,
            conflicting,
            "restore-active-operation",
            Uuid::new_v4(),
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Conflict(
            "another database operation is already running"
        ))
    ));
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, i64, i64)>(
            "select (select count(*) from control.commands where scope=$1),
                    (select count(*) from control.operations where workshop_id=$2),
                    (select count(*) from control.workshop_recovery_points where workshop_id=$2),
                    (select count(*) from control.erasure_restore_replays where workshop_id=$2),
                    (select count(*) from control.audit_events where workshop_id=$2 and action='database.restore')",
        )
        .bind(format!("workshop:{workshop}:database"))
        .bind(workshop)
        .fetch_one(fixture.store.pool())
        .await
        .expect("count effects after active restore conflict"),
        (1, 1, 2, 1, 1)
    );
    sqlx::query(
        "update control.memberships set authority_epoch=10 where workshop_id=$1 and user_id=$2",
    )
    .bind(workshop)
    .bind(actor)
    .execute(fixture.store.pool())
    .await
    .expect("rotate restore authority");
    let stale_authority = validate_restore(
        &persistence,
        scope,
        true,
        RestoreBody {
            recovery_point_id: recovery,
            confirmation: slug,
        },
    )
    .await
    .expect("validate restore before authority recheck");
    assert!(matches!(
        restore_database(
            &persistence,
            stale_authority,
            "restore-stale-authority",
            Uuid::new_v4(),
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Forbidden)
    ));
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, i64, i64, i64, String)>(
            "select (select count(*) from control.commands where scope=$1),
                    (select count(*) from control.operations where workshop_id=$2),
                    (select count(*) from control.workshop_recovery_points where workshop_id=$2),
                    (select count(*) from control.erasure_restore_replays where workshop_id=$2),
                    (select count(*) from control.audit_events where workshop_id=$2 and action='database.restore'),
                    (select state from control.odoo_databases where id=$3 and workshop_id=$2)",
        )
        .bind(format!("workshop:{workshop}:database"))
        .bind(workshop)
        .bind(database)
        .fetch_one(fixture.store.pool())
        .await
        .expect("count effects after stale restore authority"),
        (1, 1, 2, 1, 1, "restoring".into())
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn recovery_point_creation_is_atomic_replayable_and_preserves_route_semantics() {
    let fixture = fixture().await;
    let actor = Uuid::new_v4();
    let workshop = Uuid::new_v4();
    let database = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(actor)
        .bind(format!("recovery-create-{actor}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert recovery-point actor");
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Recovery creation','Europe/Paris')")
        .bind(workshop).bind(format!("recovery-create-{}", workshop.simple()))
        .execute(fixture.store.pool()).await.expect("insert recovery-point workshop");
    sqlx::query("insert into control.memberships(workshop_id,user_id,role,status,authority_epoch) values($1,$2,'owner','active',5)")
        .bind(workshop).bind(actor).execute(fixture.store.pool()).await
        .expect("insert recovery-point authority");
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
        .bind(database).bind(workshop).bind(opaque_database_ref(database))
        .bind(format!("{}.example.test", workshop.simple())).execute(fixture.store.pool()).await
        .expect("insert recovery-point primary database");
    let persistence = RecoveryPersistence::new(fixture.store.clone(), fixture.tenant_store.clone());
    let scope = RecoveryScope {
        workshop_id: workshop,
        principal_id: actor,
        role: WorkshopRole::Owner,
        authority_epoch: 5,
        permission: WorkshopPermission::ManageDatabase,
    };
    assert!(matches!(
        create_snapshot(
            &persistence,
            RecoveryScope {
                role: WorkshopRole::StudioManager,
                ..scope
            },
            RecoveryPointBody { label: None },
            "forbidden-snapshot",
            Uuid::new_v4(),
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Forbidden)
    ));
    let trace = W3cTraceContext {
        trace_parent: Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into()),
        trace_state: Some("recovery=create".into()),
    };
    let snapshot = Uuid::new_v4();
    let correlation = Uuid::new_v4();
    let created = create_snapshot(
        &persistence,
        scope,
        RecoveryPointBody { label: None },
        "recovery-snapshot",
        snapshot,
        correlation,
        trace.clone(),
    )
    .await
    .expect("schedule recovery snapshot");
    assert_eq!(created.status, axum::http::StatusCode::ACCEPTED);
    assert_eq!(created.body["id"], snapshot.to_string());
    let stored = sqlx::query_as::<
        _,
        (
            String,
            String,
            Vec<String>,
            String,
            serde_json::Value,
            Option<String>,
            Option<String>,
            Uuid,
            String,
            String,
            String,
        ),
    >(
        "select recovery.kind,recovery.label,recovery.component_scope,recovery.format_version,
                operation.payload,operation.trace_parent,operation.trace_state,
                operation.correlation_id,operation.idempotency_key,audit.action,audit.target_type
           from control.workshop_recovery_points recovery
           join control.operations operation on operation.id=recovery.operation_id
           join control.audit_events audit on audit.workshop_id=recovery.workshop_id
             and audit.target_id=recovery.id::text
          where recovery.id=$1 and recovery.workshop_id=$2",
    )
    .bind(snapshot)
    .bind(workshop)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read atomic recovery snapshot effects");
    assert_eq!(stored.0, "snapshot");
    assert_eq!(stored.1, "Manual snapshot");
    assert_eq!(stored.2, ["odoo"]);
    assert_eq!(stored.3, "mb-workshop-recovery-v2");
    assert_eq!(
        stored.4,
        serde_json::json!({"action":"snapshot","database_id":database,"recovery_point_id":snapshot})
    );
    assert_eq!(stored.5, trace.trace_parent);
    assert_eq!(stored.6, trace.trace_state);
    assert_eq!(stored.7, correlation);
    assert!(stored.8.starts_with("command:"));
    assert_eq!(stored.9, "database.snapshot");
    assert_eq!(stored.10, "workshop_recovery_point");
    let replay = create_snapshot(
        &persistence,
        scope,
        RecoveryPointBody { label: None },
        "recovery-snapshot",
        Uuid::new_v4(),
        Uuid::new_v4(),
        W3cTraceContext::default(),
    )
    .await
    .expect("replay recovery snapshot");
    assert_eq!(replay.body, created.body);
    assert!(matches!(
        create_backup(
            &persistence,
            scope,
            RecoveryPointBody { label: None },
            "recovery-backup-active",
            Uuid::new_v4(),
            Uuid::new_v4(),
            W3cTraceContext::default(),
        )
        .await,
        Err(RecoveryError::Conflict(
            "another database operation is already running"
        ))
    ));
    let operation_id = Uuid::parse_str(
        created.body["operation_id"]
            .as_str()
            .expect("operation response UUID string"),
    )
    .expect("parse operation response UUID");
    sqlx::query("update control.operations set state='succeeded',finished_at=now() where id=$1")
        .bind(operation_id)
        .execute(fixture.store.pool())
        .await
        .expect("finish recovery snapshot operation");
    sqlx::query(
        "insert into control.capability_registry_versions(version,source_digest,active)
         values(1,$1,true)",
    )
    .bind(format!("sha256:{}", "1".repeat(64)))
    .execute(fixture.store.pool())
    .await
    .expect("insert recovery documents registry version");
    sqlx::query("insert into control.capability_registry_entries(registry_version,capability_key,odoo_modules,minimum_release,enforcement_adapter) values(1,'documents',array['mb_control_bridge'],'test','odoo_modules')")
        .execute(fixture.store.pool()).await.expect("insert recovery documents registry entry");
    sqlx::query("insert into control.workshop_modules(workshop_id,module_key,state,requested_by,enabled_at,registry_version) values($1,'documents','enabled',$2,now(),1)")
        .bind(workshop).bind(actor).execute(fixture.store.pool()).await
        .expect("enable documents for recovery backup");
    let backup = Uuid::new_v4();
    create_backup(
        &persistence,
        scope,
        RecoveryPointBody {
            label: Some("  Off-site archive  ".into()),
        },
        "recovery-backup",
        backup,
        Uuid::new_v4(),
        W3cTraceContext::default(),
    )
    .await
    .expect("schedule portable recovery backup");
    assert_eq!(
        sqlx::query_as::<_, (String, String, Vec<String>, serde_json::Value)>(
            "select recovery.kind,recovery.label,recovery.component_scope,operation.payload
               from control.workshop_recovery_points recovery
               join control.operations operation on operation.id=recovery.operation_id
              where recovery.id=$1 and recovery.workshop_id=$2",
        )
        .bind(backup)
        .bind(workshop)
        .fetch_one(fixture.store.pool())
        .await
        .expect("read portable recovery backup"),
        (
            "backup".into(),
            "Off-site archive".into(),
            vec!["odoo".into(), "paperless".into()],
            serde_json::json!({"action":"backup","database_id":database,"recovery_point_id":backup}),
        )
    );
    sqlx::query(
        "update control.memberships set authority_epoch=6 where workshop_id=$1 and user_id=$2",
    )
    .bind(workshop)
    .bind(actor)
    .execute(fixture.store.pool())
    .await
    .expect("rotate recovery-point authority");
    assert!(matches!(
        create_backup(
            &persistence,
            scope,
            RecoveryPointBody { label: None },
            "stale-recovery-backup",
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
                    (select count(*) from control.operations where workshop_id=$2),
                    (select count(*) from control.workshop_recovery_points where workshop_id=$2),
                    (select count(*) from control.audit_events where workshop_id=$2 and action like 'database.%')",
        )
        .bind(format!("workshop:{workshop}:recovery"))
        .bind(workshop)
        .fetch_one(fixture.store.pool())
        .await
        .expect("count paired recovery-point effects"),
        (2, 2, 2, 2)
    );
    fixture.cleanup().await;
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
