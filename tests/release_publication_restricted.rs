use control_driver::release_generation_fs::{ReleaseGenerationDirectory, ReleaseGenerationIntent};
use control_driver::route_generation_fs::{ReleaseOverlayKind, observe_current_selector};
use control_driver::route_projection::{RouteDisposition, RouteProjection, RouteRuntime};
use control_driver::route_set_generation_fs::{
    RouteSetGenerationDirectory, RouteSetGenerationIntent,
};
use control_persistence::Store;
use control_persistence::driver_release_operation::{
    self as release, AdmissionRequest, ReleaseTenant,
};
use control_persistence::driver_release_publication as publication;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{AssertSqlSafe, postgres::PgPoolOptions};
use std::os::unix::fs::PermissionsExt;
use uuid::Uuid;
fn digest(c: char) -> String {
    format!("sha256:{}", c.to_string().repeat(64))
}
struct Fixture {
    store: Store,
    admin: sqlx::PgPool,
    database_name: String,
    database_url: String,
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
        .expect("terminate initial-release test clients");
        sqlx::query(AssertSqlSafe(format!(
            "drop database \"{}\"",
            self.database_name
        )))
        .execute(&self.admin)
        .await
        .expect("drop initial-release test database");
    }
}

async fn fixture() -> Fixture {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL")
        .expect("disposable PostgreSQL admin URL for driver release test");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect PostgreSQL administrator");
    sqlx::query(
        "do $$ begin
           if not exists(select 1 from pg_roles where rolname='control_driver_ledger') then
             create role control_driver_ledger nologin nosuperuser nobypassrls;
           end if;
           if not exists(select 1 from pg_roles where rolname='control_api') then
             create role control_api nologin nosuperuser nobypassrls;
           end if;
           if not exists(select 1 from pg_roles where rolname='control_release_worker') then
             create role control_release_worker nologin nosuperuser nobypassrls;
           end if;
           if not exists(select 1 from pg_roles where rolname='odoo') then
             create role odoo nologin;
           end if;
           if not exists(select 1 from pg_roles where rolname='postgres') then
             create role postgres nologin superuser;
           end if;
         end $$",
    )
    .execute(&admin)
    .await
    .expect("create release runtime parent role");
    let database_name = format!("driver_initial_release_{}", Uuid::new_v4().simple());
    sqlx::query(AssertSqlSafe(format!(
        "create database \"{database_name}\""
    )))
    .execute(&admin)
    .await
    .expect("create driver release test database");
    let slash = admin_url.rfind('/').expect("admin URL database path");
    let database_url = format!("{}{database_name}", &admin_url[..=slash]);
    let store = Store::connect(&database_url)
        .await
        .expect("connect driver release test database");
    let mut migrator = sqlx::migrate!("./migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
        .run(store.pool())
        .await
        .expect("migrate driver release test database");
    Fixture {
        store,
        admin,
        database_name,
        database_url,
    }
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn immutable_release_protocol_uses_restricted_role_and_sealed_generations() {
    run_protocol(false, false, false, false).await;
}
#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn immutable_release_protocol_accepts_projection_prior() {
    run_protocol(true, false, false, false).await;
}
#[path = "support/release_preupgrade_abort.rs"]
mod abort_test;
#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn certified_preupgrade_abort_preserves_failure_and_restores_prior() {
    run_protocol(false, true, false, false).await;
}
#[path = "support/release_verified_restore.rs"]
mod verified_restore_test;
#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn verified_backup_restore_requires_every_bound_receipt() {
    run_protocol(false, false, true, false).await;
}
#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn failed_rehearsal_releases_authority_without_touching_routes() {
    run_protocol(false, false, false, true).await;
}
async fn run_protocol(projection_prior: bool, abort: bool, verified_restore: bool, cancel: bool) {
    let fixture = fixture().await;
    let release_id = format!(
        "odoo-2026.09.08-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    );
    let fleet_run_id = Uuid::new_v4();
    let control_operation_id = Uuid::new_v4();
    let control_owner = format!("tenant-preparation-owner-{}", Uuid::new_v4());
    let requester = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(requester)
        .bind(format!("tenant-preparation-{requester}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert tenant preparation recovery requester");
    sqlx::query(
        "insert into control.operations(
           id,kind,queue,payload,correlation_id,idempotency_key,state,attempt,
           leased_by,lease_expires_at)
         values($1,'odoo.release.adopt','release-adoption',$2,$3,$4,'in_flight',1,$5,
                now()+interval '10 minutes')",
    )
    .bind(control_operation_id)
    .bind(json!({"phase":"adopt", "release_id":release_id}))
    .bind(Uuid::new_v4())
    .bind(format!("tenant-preparation-{control_operation_id}"))
    .bind(&control_owner)
    .execute(fixture.store.pool())
    .await
    .expect("insert tenant preparation operation");
    sqlx::query(
        "insert into control.capability_registry_versions(version,source_digest,active)
         values(1,$1,true)",
    )
    .bind(digest('1'))
    .execute(fixture.store.pool())
    .await
    .expect("insert tenant preparation registry");
    sqlx::query(
        "insert into control.application_releases(
           id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,
           odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,
           compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,
           manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,status,
           publication_idempotency_key,publication_request_digest)
         values($1,$2,'19.0',$3,$4,'{}','{}','[{}]',$5,'{}','{}','mb_control/v1',1,case when $9 then 'C' else 'A' end,
                '[]',$6,'oci://signature','oci://extension-signature','oci://sbom',now(),
                'prepared',$7,$8)",
    )
    .bind(&release_id)
    .bind("a".repeat(40))
    .bind(digest('2'))
    .bind(digest('3'))
    .bind(digest('4'))
    .bind(json!({"release_id":release_id, "capability_registry_version":1,"odoo_runtime":{"deployment_ref":format!("registry/odoo@{}",digest('2')),"subject_digest":digest('2'),"platforms":[{"platform":{"os":"linux","architecture":"amd64"},"manifest_digest":digest('b'),"config_digest":digest('c')}]}}))
    .bind(format!("tenant-preparation-publish-{release_id}"))
    .bind(vec![8_u8; 32])
    .bind(verified_restore)
    .execute(fixture.store.pool())
    .await
    .expect("insert tenant preparation release");

    let prior_release_id = format!(
        "odoo-2026.09.07-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    );
    if abort || verified_restore {
        sqlx::query("insert into control.application_releases select (jsonb_populate_record(null::control.application_releases,to_jsonb(r)||jsonb_build_object('id',$2::text,'status','active','manifest_digest','sha256:'||repeat('f',64),'odoo_subject_digest','sha256:'||repeat('d',64),'extension_subject_digest','sha256:'||repeat('e',64),'publication_idempotency_key',$2::text))).* from control.application_releases r where id=$1")
            .bind(&release_id).bind(&prior_release_id).execute(fixture.store.pool()).await.unwrap();
    }
    let identities = [
        (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        ),
        (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        ),
    ];
    let snapshot = identities
        .iter()
        .map(|(_, workshop_id, database_id, _)| {
            json!({
                "workshop_id":workshop_id,
                "database_id":database_id,
                "database_ref":format!("mb_{}",database_id.simple()),
                "paperless_enabled":false,
            })
        })
        .collect::<Vec<_>>();
    sqlx::query(
        "insert into control.release_fleet_runs(
           id,release_id,operation_id,fleet_generation,state,tenant_snapshot)
         values($1,$2,$3,1,'preparing',$4)",
    )
    .bind(fleet_run_id)
    .bind(&release_id)
    .bind(control_operation_id)
    .bind(json!(snapshot))
    .execute(fixture.store.pool())
    .await
    .expect("insert tenant preparation fleet run");

    let mut tenants = Vec::new();
    for (adoption_id, workshop_id, database_id, recovery_id) in identities {
        let database_ref = format!("mb_{}", database_id.simple());
        let public_hostname = format!("{}.tenant-preparation.example.test", workshop_id.simple());
        sqlx::query(
            "insert into control.workshops(id,slug,display_name,time_zone,status)
             values($1,$2,'Tenant preparation','Europe/Paris','active')",
        )
        .bind(workshop_id)
        .bind(format!("tenant-preparation-{}", workshop_id.simple()))
        .execute(fixture.store.pool())
        .await
        .expect("insert tenant preparation workshop");
        sqlx::query(
            "insert into control.odoo_databases(
               id,workshop_id,kind,database_ref,public_hostname,label,state,routable,last_restored_at)
             values($1,$2,'primary',$3,$4,'Tenant preparation database','ready',true,now())",
        )
        .bind(database_id)
        .bind(workshop_id)
        .bind(&database_ref)
        .bind(&public_hostname)
        .execute(fixture.store.pool())
        .await
        .expect("insert tenant preparation database");
        sqlx::query(
            "insert into control.workshop_recovery_points(
               id,workshop_id,database_id,kind,label,state,storage_ref,requested_by,ready_at,
               component_scope,verification_state,verified_at)
             values($1,$2,$3,'backup','Tenant preparation recovery','ready',$4,$5,now(),
                    array['odoo'],'verified',now())",
        )
        .bind(recovery_id)
        .bind(workshop_id)
        .bind(database_id)
        .bind(format!("file:///{recovery_id}.tar"))
        .bind(requester)
        .execute(fixture.store.pool())
        .await
        .expect("insert tenant preparation recovery point");
        sqlx::query(
            "insert into control.tenant_release_adoptions(
               id,workshop_id,database_id,release_id,registry_version,state,operation_id,
               backup_recovery_id,target_schema_epoch,source_release_id)
             values($1,$2,$3,$4,1,'pending',$5,$6,1,$7)",
        )
        .bind(adoption_id)
        .bind(workshop_id)
        .bind(database_id)
        .bind(&release_id)
        .bind(control_operation_id)
        .bind(recovery_id)
        .bind(if abort || verified_restore {
            Some(&prior_release_id)
        } else {
            None
        })
        .execute(fixture.store.pool())
        .await
        .expect("insert tenant preparation adoption");
        tenants.push(ReleaseTenant {
            id: adoption_id,
            workshop_id,
            database_id,
            database_ref,
            public_hostname,
            backup_recovery_id: recovery_id,
            component_scope: vec!["odoo".into()],
        });
    }

    for tenant in &tenants {
        let source = Uuid::new_v4();
        sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,correlation_id,idempotency_key,state) values($1,'tenant.provision','tenant-provisioning',$2,'{}',$1,$3,'succeeded')")
            .bind(source).bind(tenant.workshop_id).bind(source.to_string()).execute(fixture.store.pool()).await.unwrap();
        let projection = json!({"database_id":tenant.database_id,"database_ref":tenant.database_ref,"public_hostname":tenant.public_hostname,"paperless_mode":"absent","paperless_hostname":null,"custom_hostnames":[]});
        let projection_digest = format!(
            "sha256:{:x}",
            Sha256::digest(serde_jcs::to_vec(&projection).unwrap())
        );
        let parsed =
            RouteProjection::parse(&projection, &projection_digest, RouteDisposition::Present)
                .unwrap();
        let prior_bytes = parsed
            .render(Some(RouteRuntime {
                odoo_upstream: "mb-dev1-odoo-green",
                paperless_upstream: None,
            }))
            .unwrap();
        sqlx::query("insert into control.workshop_route_projections(workshop_id,generation,projection_digest,projection,source_operation_id,source_operation_attempt,disposition) values($1,1,$2,$3,$4,1,'present')")
            .bind(tenant.workshop_id).bind(&projection_digest).bind(projection).bind(source).execute(fixture.store.pool()).await.unwrap();
        sqlx::query("insert into control.deployment_driver_operations(id,action,idempotency_key,request_digest,state,response,workshop_id,route_generation,route_projection_digest,route_fence_token,target_key) values($1,'route-project',$2,repeat('a',64),'succeeded','{}',$3,1,$4,4,'route/'||$3::text)")
            .bind(source).bind(source.to_string()).bind(tenant.workshop_id).bind(&projection_digest).execute(fixture.store.pool()).await.unwrap();
        sqlx::query("insert into control.workshop_route_projection_state(workshop_id,desired_generation,desired_digest,desired_disposition,applied_generation,applied_digest,applied_disposition,applied_rendered_digest,applied_driver_operation_id,applied_fence_token) values($1,1,$2,'present',1,$2,'present',$3,$4,4) on conflict(workshop_id) do update set desired_generation=1,desired_digest=$2,desired_disposition='present',applied_generation=1,applied_digest=$2,applied_disposition='present',applied_rendered_digest=$3,applied_driver_operation_id=$4,applied_fence_token=4")
            .bind(tenant.workshop_id).bind(&projection_digest).bind(prior_bytes.rendered_digest()).bind(source).execute(fixture.store.pool()).await.unwrap();
        sqlx::query("insert into control.workshop_route_application_leases(workshop_id,state,fence_token,initialization_required) values($1,'idle',4,false) on conflict(workshop_id) do update set state='idle',fence_token=4,initialization_required=false")
            .bind(tenant.workshop_id).execute(fixture.store.pool()).await.unwrap();
    }

    sqlx::query("update control.route_set_publication_protocol_state set mode='generation_v1',activation_epoch=1,activated_at=now(),normal_ready=true,recovery_ready=true,startup_ready=true,release_ready=true").execute(fixture.store.pool()).await.unwrap();
    let restricted = Store::connect(&format!(
        "{}?options=-c%20role%3Dcontrol_driver_ledger",
        fixture.database_url
    ))
    .await
    .unwrap();
    let admission = release::admit(
        &restricted,
        &AdmissionRequest {
            control_operation_id,
            control_operation_attempt: 1,
            control_operation_owner: &control_owner,
            idempotency_key: &format!("publication-{fleet_run_id}"),
            target_key: &format!("fleet/{fleet_run_id}"),
            fleet_run_id: Some(fleet_run_id),
            request_digest: &"b".repeat(64),
            instance_owner: Uuid::new_v4(),
            execution_token: Uuid::new_v4(),
            resource_lease_token: Uuid::new_v4(),
            ttl_seconds: 1200,
        },
    )
    .await
    .unwrap();
    assert_eq!(admission.outcome, "acquired");
    let lease = admission.into_authority().unwrap();
    let overlay = publication::admit(&restricted, &lease).await.unwrap();
    assert_eq!(overlay.target_slot, "blue");
    assert!(publication::renew(&restricted, &lease).await.unwrap());
    let rows = publication::snapshot(&restricted, &lease).await.unwrap();
    assert_eq!(rows.len(), 2);
    let root = std::env::temp_dir().join(format!("release-route-protocol-{}", Uuid::new_v4()));
    std::fs::create_dir_all(root.join("generations/boot-live")).unwrap();
    for path in [
        &root,
        &root.join("generations"),
        &root.join("generations/boot-live"),
    ] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o750)).unwrap();
    }
    std::os::unix::fs::symlink("generations/boot-live", root.join("current")).unwrap();
    let mut startup = RouteSetGenerationDirectory::create_or_open(
        &root,
        if projection_prior {
            RouteSetGenerationIntent::new(
                Uuid::new_v4(),
                control_driver::route_generation_fs::RouteSetPublicationKind::Projection,
                1,
                rows[0].workshop_id,
                4,
            )
            .unwrap()
        } else {
            RouteSetGenerationIntent::new_startup(Uuid::new_v4(), Uuid::new_v4(), 1).unwrap()
        },
    )
    .unwrap();
    let mut sealer = startup.begin_seal().unwrap();
    let mut prior_bytes = Vec::new();
    for row in &rows {
        let projection = RouteProjection::parse(
            &row.canonical_projection,
            &row.projection_digest,
            RouteDisposition::Present,
        )
        .unwrap();
        let rendered = projection
            .render(Some(RouteRuntime {
                odoo_upstream: "mb-dev1-odoo-green",
                paperless_upstream: None,
            }))
            .unwrap();
        let bytes = rendered.contents().unwrap().as_bytes();
        if projection_prior {
            sealer
                .stage_present(
                    row.workshop_id,
                    row.generation,
                    &row.projection_digest,
                    &row.applied_rendered_digest,
                    bytes,
                )
                .unwrap();
        } else {
            sealer
                .stage_startup_present(
                    row.workshop_id,
                    row.generation,
                    &row.projection_digest,
                    Some(&row.applied_rendered_digest),
                    bytes,
                )
                .unwrap();
        }
        prior_bytes.push((row.workshop_id, bytes.to_vec()));
    }
    let plan = sealer.finish().unwrap();
    let startup = startup.seal(plan).unwrap();
    let prior_evidence = startup.evidence().clone();
    let boot = observe_current_selector(&root).unwrap();
    startup.publish(&boot).unwrap();
    let mut selected = observe_current_selector(&root).unwrap();
    let prior_identity = serde_json::to_value(&prior_evidence.identity).unwrap();
    sqlx::query("update control.operations set lease_expires_at=clock_timestamp()-interval '1 second' where id=$1")
        .bind(control_operation_id).execute(fixture.store.pool()).await.unwrap();
    assert!(
        publication::prior(
            &restricted,
            &lease,
            selected.target(),
            selected.directory_device() as i64,
            selected.directory_inode() as i64,
            &prior_identity
        )
        .await
        .is_err()
    );
    sqlx::query("update control.operations set lease_expires_at=clock_timestamp()+interval '10 minutes' where id=$1")
        .bind(control_operation_id).execute(fixture.store.pool()).await.unwrap();

    assert!(
        publication::prior(
            &restricted,
            &lease,
            "generations/boot-live",
            selected.directory_device() as i64,
            selected.directory_inode() as i64,
            &prior_identity
        )
        .await
        .is_err()
    );
    publication::prior(
        &restricted,
        &lease,
        selected.target(),
        selected.directory_device() as i64,
        selected.directory_inode() as i64,
        &prior_identity,
    )
    .await
    .unwrap();
    if cancel {
        assert!(
            publication::cancel_before_maintenance(&restricted, &lease)
                .await
                .unwrap()
        );
        assert_eq!(observe_current_selector(&root).unwrap(), selected);
        let status: (String, String, i64) = sqlx::query_as("select p.phase,l.state,(select count(*) from control.tenant_release_adoptions where operation_id=p.control_operation_id and state='failed' and failure_class='release_rehearsal_failed') from control.fleet_release_route_publications p cross join control.deployment_driver_resource_leases l where p.driver_operation_id=$1 and l.resource_key='runtime/shared-odoo'")
            .bind(lease.driver_operation_id()).fetch_one(fixture.store.pool()).await.unwrap();
        assert_eq!(
            status,
            ("cancelled".into(), "idle".into(), tenants.len() as i64)
        );
        assert!(
            !publication::cancel_before_maintenance(&restricted, &lease)
                .await
                .unwrap()
        );
        restricted.pool().close().await;
        fixture.cleanup().await;
        return;
    }
    let mut final_digest = String::new();
    for kind in [
        ReleaseOverlayKind::Maintenance,
        ReleaseOverlayKind::Candidate,
    ] {
        if kind == ReleaseOverlayKind::Candidate {
            publication::begin_effects(&restricted, &lease)
                .await
                .unwrap();
        }
        let mut generation = ReleaseGenerationDirectory::create_or_open(
            &root,
            ReleaseGenerationIntent::new(
                fleet_run_id,
                lease.driver_operation_id(),
                lease.fence_token(),
                kind,
                "blue",
            )
            .unwrap(),
        )
        .unwrap();
        let mut sealer = generation.begin_seal().unwrap();
        for row in &rows {
            let projection = RouteProjection::parse(
                &row.canonical_projection,
                &row.projection_digest,
                RouteDisposition::Present,
            )
            .unwrap();
            let rendered = if kind == ReleaseOverlayKind::Maintenance {
                projection.render_maintenance().unwrap()
            } else {
                projection
                    .render(Some(RouteRuntime {
                        odoo_upstream: "mb-dev1-odoo-blue",
                        paperless_upstream: None,
                    }))
                    .unwrap()
            };
            let evidence = sealer
                .stage_route(
                    row.workshop_id,
                    row.generation,
                    &row.projection_digest,
                    &row.applied_rendered_digest,
                    rendered.contents().unwrap().as_bytes(),
                )
                .unwrap();
            publication::record(
                &restricted,
                &lease,
                kind.as_str(),
                row,
                &evidence.rendered_digest,
            )
            .await
            .unwrap();
        }
        let plan = sealer.finish().unwrap();
        let sealed = generation.seal(plan).unwrap();
        let e = sealed.sealed_evidence().clone();
        let sql_digest: String =
            sqlx::query_scalar("select control.release_route_overlay_digest($1,$2)")
                .bind(lease.driver_operation_id())
                .bind(kind.as_str())
                .fetch_one(fixture.store.pool())
                .await
                .unwrap();
        assert_eq!(e.identity.route_set_digest, sql_digest);
        let args = publication::Sealed {
            kind: kind.as_str(),
            selector: e.selector.target(),
            device: e.selector.directory_device() as i64,
            inode: e.selector.directory_inode() as i64,
            count: e.route_count as i32,
            digest: &e.identity.route_set_digest,
        };
        publication::seal(&restricted, &lease, &args).await.unwrap();
        if verified_restore && kind == ReleaseOverlayKind::Candidate {
            verified_restore_test::run(
                &fixture,
                &restricted,
                &lease,
                &tenants,
                &prior_release_id,
                control_operation_id,
                &control_owner,
                &root,
                &prior_evidence.selector,
            )
            .await;
            restricted.pool().close().await;
            std::fs::remove_dir_all(&root).unwrap();
            fixture.cleanup().await;
            return;
        }
        if abort && kind == ReleaseOverlayKind::Candidate {
            abort_test::run(
                &fixture,
                &restricted,
                &lease,
                &tenants,
                &prior_release_id,
                control_operation_id,
                &control_owner,
                &root,
                &prior_evidence.selector,
            )
            .await;
            restricted.pool().close().await;
            std::fs::remove_dir_all(&root).unwrap();
            fixture.cleanup().await;
            return;
        }
        publication::start(&restricted, &lease, kind.as_str())
            .await
            .unwrap();
        sealed.publish(&selected).unwrap();
        selected = observe_current_selector(&root).unwrap();
        assert_eq!(selected, e.selector);
        publication::observe(&restricted, &lease, fleet_run_id, "blue", &args)
            .await
            .unwrap();
        for (workshop, bytes) in &prior_bytes {
            assert_eq!(
                std::fs::read(
                    root.join(prior_evidence.selector.target())
                        .join(format!("{workshop}.conf"))
                )
                .unwrap(),
                *bytes
            );
        }
        final_digest = e.identity.route_set_digest;
    }
    for phase in [
        "isolating",
        "backing_up",
        "upgrading",
        "verifying",
        "prepared",
    ] {
        sqlx::query("update control.tenant_release_adoptions set state=$2,version=version+1 where operation_id=$1").bind(control_operation_id).bind(phase).execute(fixture.store.pool()).await.unwrap();
    }
    let prepared:Value=sqlx::query_scalar("select jsonb_agg(jsonb_build_object('adoption_id',a.id,'workshop_id',a.workshop_id,'database_id',a.database_id,'database_ref',d.database_ref,'public_hostname',d.public_hostname) order by a.created_at,a.id) from control.tenant_release_adoptions a join control.odoo_databases d on d.id=a.database_id where a.operation_id=$1").bind(control_operation_id).fetch_one(fixture.store.pool()).await.unwrap();
    let run = release::fleet_run(&restricted, &lease, fleet_run_id, &release_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        release::begin_activation(&restricted, &lease, &run, "blue")
            .await
            .unwrap()
    );
    let action = Uuid::new_v4();
    let intent = release::create_activation_intent(
        &restricted,
        &lease,
        &run,
        &release::NewActivationIntent {
            id: Uuid::new_v4(),
            target_slot: "blue",
            odoo_subject_digest: &digest('2'),
            extension_subject_digest: &digest('3'),
            pair_qualification_digest: &digest('5'),
            prepared_tenants: &prepared,
            gateway_configuration_digest: &final_digest,
            driver_action_id: action,
        },
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        release::observe_activation_intent(&restricted, &lease, &intent)
            .await
            .unwrap()
    );
    let response = json!({"evidence":{"release_id":release_id,"odoo_subject_digest":digest('2'),"extension_subject_digest":digest('3'),"odoo_manifest_digest":digest('b'),"odoo_config_digest":digest('c'),"extension_manifest_digest":digest('6'),"extension_config_digest":digest('7'),"payload_digest":digest('8'),"extension_volume":"mb-dev1-ext-6666666666666666-8888888888888888","pair_qualification_digest":digest('5'),"bridge_contract_digest":digest('9'),"installed_addon_versions":{},"runtime_key":"shared-odoo","target_slot":"blue","runtime_container":"mb-dev1-odoo-blue","runtime_role":"mb_runtime_2222222222222222","runtime_deployment_ref":format!("registry/odoo@{}",digest('b')),"runtime_config_digest":digest('a'),"prepared_tenants":prepared,"fleet_generation":1,"tenant_snapshot":snapshot,"gateway_configuration_digest":final_digest,"driver_action_id":action,"driver_operation_id":lease.driver_operation_id(),"driver_fence_token":lease.fence_token(),"old_runtime_database_access_revoked":true,"tenant_recovery_verified":true,"candidate_smoke_verified":true,"candidate_restart_policy":"unless-stopped","retained_restart_policy":"no"}});
    for (field, value) in [
        (
            "runtime_deployment_ref",
            json!(format!("wrong/odoo@{}", digest('b'))),
        ),
        ("odoo_config_digest", json!(digest('d'))),
        (
            "runtime_deployment_ref",
            json!(format!("registry/odoo@{}", digest('2'))),
        ),
    ] {
        let mut wrong = response.clone();
        wrong["evidence"][field] = value;
        assert!(
            !publication::finish(&restricted, &lease, &wrong)
                .await
                .unwrap()
        );
    }
    // The original-authority replay boundary must reject SQL NULL, not treat
    // three-valued comparisons as proof of the original owner or fence.
    for null_argument in 0..5 {
        let outcome: String = sqlx::query_scalar(
            "select outcome from control.finish_immutable_release_route_publication($1,$2,$3,$4,$5,$6,$7)")
            .bind(lease.driver_operation_id())
            .bind((null_argument != 0).then_some(lease.instance_owner()))
            .bind((null_argument != 1).then_some(lease.execution_token()))
            .bind((null_argument != 2).then_some(lease.resource_lease_token()))
            .bind((null_argument != 3).then_some(lease.resource_lease_token()))
            .bind((null_argument != 4).then_some(lease.fence_token()))
            .bind(&response).fetch_one(restricted.pool()).await.unwrap();
        assert_eq!(
            outcome, "conflict",
            "NULL original authority argument {null_argument}"
        );
    }
    // A recovery completion is replayable even before the publication parent
    // reaches completed. Seed only this durable boundary in a rolled-back
    // transaction, then read it with the actual restricted driver identity.
    let mut replay = fixture.store.pool().begin().await.unwrap();
    sqlx::query(
        "insert into control.fleet_release_route_publication_completions(
        driver_operation_id,fleet_run_id,candidate_selector,candidate_directory_device,
        candidate_directory_inode,candidate_route_set_digest,target_slot,
        original_global_fence_token,stored_response)
        select driver_operation_id,fleet_run_id,candidate_selector,candidate_directory_device,
        candidate_directory_inode,candidate_route_set_digest,target_slot,
        original_global_fence_token,$2
        from control.fleet_release_route_publications where driver_operation_id=$1",
    )
    .bind(lease.driver_operation_id())
    .bind(&response)
    .execute(&mut *replay)
    .await
    .unwrap();
    sqlx::query("set local role control_driver_ledger")
        .execute(&mut *replay)
        .await
        .unwrap();
    let (outcome, stored): (String, Value) = sqlx::query_as(
        "select outcome,stored_response from control.finish_immutable_release_route_publication($1,$2,$3,$4,$5,$6,$7)")
        .bind(lease.driver_operation_id()).bind(lease.instance_owner()).bind(lease.execution_token())
        .bind(lease.resource_lease_token()).bind(lease.resource_lease_token()).bind(lease.fence_token())
        .bind(&response).fetch_one(&mut *replay).await.unwrap();
    assert_eq!(outcome, "replay");
    assert_eq!(stored, response);
    let driver_state: String =
        sqlx::query_scalar("select state from control.deployment_driver_operations where id=$1")
            .bind(lease.driver_operation_id())
            .fetch_one(&mut *replay)
            .await
            .unwrap();
    assert_eq!(
        driver_state, "in_progress",
        "completion replay cannot redo finalization"
    );
    replay.rollback().await.unwrap();
    assert!(
        publication::finish(&restricted, &lease, &response)
            .await
            .unwrap()
    );
    assert!(
        publication::finish(&restricted, &lease, &response)
            .await
            .unwrap()
    );
    let state:String=sqlx::query_scalar("select state from control.deployment_driver_resource_leases where resource_key='runtime/shared-odoo'").fetch_one(fixture.store.pool()).await.unwrap();
    assert_eq!(state, "idle");
    assert_release_receipt_reused(
        &fixture,
        &restricted,
        &rows[0],
        lease.driver_operation_id(),
        fleet_run_id,
    )
    .await;
    restricted.pool().close().await;
    fixture.cleanup().await;
    for entry in std::fs::read_dir(root.join("generations")).unwrap() {
        std::fs::set_permissions(
            entry.unwrap().path(),
            std::fs::Permissions::from_mode(0o750),
        )
        .unwrap();
    }
    std::fs::remove_dir_all(root).unwrap();
}

async fn assert_release_receipt_reused(
    fixture: &Fixture,
    restricted: &Store,
    row: &publication::Snapshot,
    release_driver: Uuid,
    fleet: Uuid,
) {
    use control_persistence::driver_route_set_publication as route_set;
    let operation = Uuid::new_v4();
    sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,correlation_id,idempotency_key,state,attempt,leased_by,lease_expires_at) values($1,'tenant.reconcile','tenant-reconciliation',$2,'{}',$1,$3,'in_flight',1,'release-followup-test',now()+interval '5 minutes')")
        .bind(operation).bind(row.workshop_id).bind(format!("followup-{operation}"))
        .execute(fixture.store.pool()).await.unwrap();
    let key = format!("route-followup-{operation}");
    let request_digest = "d".repeat(64);
    let mut request = route_set::AdmissionRequest {
        control_operation_id: operation,
        control_operation_attempt: 1,
        control_operation_owner: "release-followup-test",
        workshop_id: row.workshop_id,
        publication_kind: "projection",
        idempotency_key: &key,
        request_digest: &request_digest,
        projection_generation: row.generation,
        projection_digest: &row.projection_digest,
        instance_owner: Uuid::new_v4(),
        execution_token: Uuid::new_v4(),
        global_lease_token: Uuid::new_v4(),
        route_lease_token: Uuid::new_v4(),
        ttl_seconds: 60,
    };
    let before: i64 =
        sqlx::query_scalar("select count(*) from control.deployment_driver_operations")
            .fetch_one(fixture.store.pool())
            .await
            .unwrap();
    let receipt = route_set::read_current_receipt(restricted, &request, "present")
        .await
        .unwrap()
        .expect("completed release route is reusable by a new reconciliation");
    assert_eq!(
        receipt["route_evidence"]["driver_operation_id"],
        release_driver.to_string()
    );
    assert_eq!(
        receipt["release_route_evidence"]["driver_operation_id"],
        release_driver.to_string()
    );
    assert_eq!(
        receipt["release_route_evidence"]["fleet_run_id"],
        fleet.to_string()
    );
    assert_eq!(
        receipt["release_route_evidence"]["overlay_kind"],
        "candidate"
    );
    assert!(receipt.get("route_set_evidence").is_none());
    let route = control_persistence::route_projection::RouteProjection {
        payload: row.canonical_projection.clone(),
        generation: row.generation,
        projection_digest: row.projection_digest.clone(),
        disposition: "present",
        odoo: None,
    };
    control_worker::routes::confirm_application(&receipt, row.workshop_id, &route)
        .expect("worker accepts the exact completed release receipt");

    request.control_operation_owner = "wrong-worker";
    assert!(
        route_set::read_current_receipt(restricted, &request, "present")
            .await
            .unwrap()
            .is_none()
    );
    request.control_operation_owner = "release-followup-test";
    request.projection_generation += 1;
    assert!(
        route_set::read_current_receipt(restricted, &request, "present")
            .await
            .unwrap()
            .is_none()
    );
    request.projection_generation -= 1;
    assert!(
        route_set::read_current_receipt(restricted, &request, "absent")
            .await
            .unwrap()
            .is_none()
    );
    let after: i64 =
        sqlx::query_scalar("select count(*) from control.deployment_driver_operations")
            .fetch_one(fixture.store.pool())
            .await
            .unwrap();
    assert_eq!(before, after, "receipt reuse must not mint route authority");
}
