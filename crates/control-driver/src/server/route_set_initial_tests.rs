use super::*;
use control_persistence::{
    LeasedOperation, Store, TenantStore, W3cTraceContext, route_projection,
    worker_application::{self, WorkerService},
};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use std::os::unix::fs::{PermissionsExt, symlink};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn first_tenant_route_publishes_from_startup_with_restricted_roles() {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").unwrap();
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .unwrap();
    sqlx::raw_sql("do $$ begin if not exists(select 1 from pg_roles where rolname='control_provisioning_worker') then create role control_provisioning_worker nologin nosuperuser nobypassrls; end if; if not exists(select 1 from pg_roles where rolname='control_driver_ledger') then create role control_driver_ledger nologin nosuperuser nobypassrls; end if; end $$;").execute(&admin).await.unwrap();
    let database = format!("provisioning_projection_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("create database {database}")))
        .execute(&admin)
        .await
        .unwrap();
    let url = format!("{}{database}", &admin_url[..=admin_url.rfind('/').unwrap()]);
    let store = Store::connect(&url).await.unwrap();
    control_persistence::migrate_embedded_registry(&store)
        .await
        .unwrap();
    sqlx::query("update control.route_set_publication_protocol_state set normal_ready=true,recovery_ready=true,startup_ready=true,release_ready=true,mode='generation_v1',activation_epoch=1,activated_at=now() where singleton").execute(store.pool()).await.unwrap();
    let driver = Store::connect(&format!("{url}?options=-c%20role%3Dcontrol_driver_ledger"))
        .await
        .unwrap();
    let root = std::env::temp_dir().join(format!("first-route-{}", Uuid::new_v4()));
    std::fs::create_dir_all(root.join("generations/boot-live")).unwrap();
    for (path, mode) in [
        (root.clone(), 0o750),
        (root.join("generations"), 0o750),
        (root.join("generations/boot-live"), 0o750),
    ] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    symlink("generations/boot-live", root.join("current")).unwrap();
    let prior = route_generation_fs::observe_current_selector(&root).unwrap();
    let intent = RouteSetGenerationIntent::new_startup(Uuid::new_v4(), Uuid::new_v4(), 1).unwrap();
    let mut generation = RouteSetGenerationDirectory::create_or_open(&root, intent).unwrap();
    let plan = generation.begin_seal().unwrap().finish().unwrap();
    let sealed = generation.seal(plan).unwrap();
    let startup_identity = sealed.evidence().identity.clone();
    let (_published, _) = sealed.publish(&prior).unwrap();
    let role_url = format!("{url}?options=-c%20role%3Dcontrol_provisioning_worker");
    let restricted = Store::connect(&role_url).await.unwrap();
    let tenant = TenantStore::connect(&role_url).await.unwrap();
    let role: String = sqlx::query_scalar("select current_user::text")
        .fetch_one(restricted.pool())
        .await
        .unwrap();
    assert_eq!(role, "control_provisioning_worker");
    let release = "odoo-2026.09.14-aaaaaaaaaaaa";
    let digest = format!("sha256:{}", "a".repeat(64));
    let registry: i32 =
        sqlx::query_scalar("select version from control.capability_registry_versions where active")
            .fetch_one(store.pool())
            .await
            .unwrap();
    sqlx::query("insert into control.application_releases(id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,publication_idempotency_key,publication_request_digest,status) values($1,repeat('a',40),'19.0',$2,$2,jsonb_build_object('deployment_ref','docker.io/library/odoo@'||$2),'{}','[{}]',$2,'{}','{}','mb_control/v1',1,'A','[]',$3,'oci://signature','oci://extension-signature','oci://sbom',now(),$1,$4,'active')")
        .bind(release).bind(&digest).bind(json!({"capability_registry_version":registry})).bind(vec![7_u8;32]).execute(store.pool()).await.unwrap();
    let workshop = Uuid::new_v4();
    let owner = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,'owner@example.test')")
        .bind(owner)
        .execute(store.pool())
        .await
        .unwrap();
    for (id, slug) in [(workshop, "provision-test")] {
        sqlx::query(
            "insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,$2,'UTC')",
        )
        .bind(id)
        .bind(slug)
        .execute(store.pool())
        .await
        .unwrap();
        sqlx::query("insert into control.memberships(workshop_id,user_id,role,status) values($1,$2,'owner','active')").bind(id).bind(owner).execute(store.pool()).await.unwrap();
        let hostname = format!("{slug}.shop.example.test");
        sqlx::query("insert into control.webshop_domains(id,workshop_id,hostname,verification_name,verification_value,routing_target,state,created_by) values($1,$2,$3,'_mb-challenge.'||$3,'mb-verification='||replace(gen_random_uuid()::text,'-',''),'target.example.test','testing',$4)")
            .bind(Uuid::new_v4()).bind(id).bind(hostname).bind(owner).execute(store.pool()).await.unwrap();
    }
    let database_id = Uuid::new_v4();
    let database_ref = format!("mb_{}", database_id.simple());
    let hostname = "provision-test.example.test";
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,routable) values($1,$2,'primary',$3,$4,'Primary',true)")
        .bind(database_id).bind(workshop).bind(&database_ref).bind(hostname).execute(store.pool()).await.unwrap();
    let operation_id = Uuid::new_v4();
    sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,requested_by,correlation_id,idempotency_key,state,attempt,leased_by,lease_expires_at) values($1,'tenant.provision','tenant-provisioning',$2,'{}',$3,$4,$5,'in_flight',1,'projection-test',now()+interval '20 minutes')")
        .bind(operation_id).bind(workshop).bind(owner).bind(Uuid::new_v4()).bind(operation_id.to_string()).execute(store.pool()).await.unwrap();
    let operation = LeasedOperation {
        id: operation_id,
        kind: "tenant.provision".into(),
        workshop_id: Some(workshop),
        target_user_id: None,
        desired_epoch: None,
        payload: json!({}),
        attempt: 1,
        max_attempts: 12,
        leased_by: "projection-test".into(),
        reconciling: false,
        trace_parent: None,
        trace_state: None,
    };
    let response = json!({"release_id":release,"odoo":{"base_url":"http://odoo:8069","secret_ref":"file:/run/secrets/test","database":{"database_ref":database_ref,"public_hostname":hostname}}});
    for _ in 0..1 {
        let mut transaction = tenant.begin_repeatable_read(workshop).await.unwrap();
        route_projection::lock_authority(&mut transaction, &operation)
            .await
            .expect("lock exact provisioning lease");
        let service = worker_application::upsert_driver_service(
            &mut transaction,
            WorkerService::Odoo,
            &response["odoo"],
            &response,
        )
        .await
        .expect("record verified driver service");
        worker_application::record_provisioned_database(
            &mut transaction,
            &operation,
            &database_ref,
            hostname,
            &response,
            service,
        )
        .await
        .expect("record ready database and active release adoption");
        let projection =
            route_projection::materialize(&mut transaction, &operation, "example.test", false)
                .await
                .expect("materialize provisioning route");
        assert_eq!(
            projection.payload["custom_hostnames"],
            json!([{"hostname":"provision-test.shop.example.test","canonical":false}])
        );
        let visible: i64 = sqlx::query_scalar("select count(*) from control.webshop_domains")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
        assert_eq!(visible, 1, "custom hostname reads remain tenant scoped");
        route_projection::commit_projection(transaction, projection)
            .await
            .expect("commit route projection before external publication");
        let projection_digest:String=sqlx::query_scalar("select desired_digest from control.workshop_route_projection_state where workshop_id=$1").bind(workshop).fetch_one(store.pool()).await.unwrap();
        let mut request = publication::AdmissionRequest {
            control_operation_id: operation.id,
            control_operation_attempt: 1,
            control_operation_owner: &operation.leased_by,
            workshop_id: workshop,
            publication_kind: "projection",
            idempotency_key: "first-route",
            request_digest: &"a".repeat(64),
            projection_generation: 1,
            projection_digest: &projection_digest,
            instance_owner: Uuid::new_v4(),
            execution_token: Uuid::new_v4(),
            global_lease_token: Uuid::new_v4(),
            route_lease_token: Uuid::new_v4(),
            ttl_seconds: 300,
        };
        request.control_operation_owner = "stale-owner";
        assert_eq!(
            publication::admit(&driver, &request).await.unwrap().outcome,
            "upstream_lease_lost"
        );
        request.control_operation_owner = &operation.leased_by;
        let uninitialized_other = Uuid::new_v4();
        sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,'uninitialized-other','Other','UTC')").bind(uninitialized_other).execute(store.pool()).await.unwrap();
        assert_eq!(
            publication::admit(&driver, &request).await.unwrap().outcome,
            "fleet_not_ready",
            "only the exact target may lack an applied baseline"
        );
        sqlx::query("delete from control.workshop_route_application_leases where workshop_id=$1")
            .bind(uninitialized_other)
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("delete from control.workshop_route_projection_state where workshop_id=$1")
            .bind(uninitialized_other)
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("delete from control.workshops where id=$1")
            .bind(uninitialized_other)
            .execute(store.pool())
            .await
            .unwrap();
        let lease = match admit(&driver, &request, "present", 300)
            .await
            .expect("admit first target")
        {
            ProjectionAdmission::Acquired(lease) => lease,
            _ => panic!("first route must acquire"),
        };
        let snapshot = publication::read_snapshot(&driver, &lease.durable(), None, 20)
            .await
            .unwrap();
        assert_eq!(snapshot.len(), 1);
        assert!(snapshot[0].applied_rendered_digest.is_none());
        let rendered =
            b"server { listen 8080; server_name provision-test.example.test; return 200; }\n";
        let rendered_digest = route_generation_fs::digest_bytes(rendered);
        let result = publish(
            &driver,
            &root,
            &lease,
            rendered,
            &rendered_digest,
            async || {
                Ok(
                    crate::route_generation_fs::RunningRouteWorkerIdentity::RouteSet(
                        startup_identity.clone(),
                    ),
                )
            },
            async |identity| {
                let selected = route_generation_fs::observe_current_selector(&root).unwrap();
                let actual = crate::startup_generation_fs::observe_prior_route_worker_identity(
                    &root, &selected,
                )
                .unwrap();
                assert_eq!(
                    actual,
                    Some(
                        crate::route_generation_fs::RunningRouteWorkerIdentity::RouteSet(
                            identity.clone()
                        )
                    )
                );
                Ok(())
            },
        )
        .await;
        if result.is_err() {
            let diagnostic:serde_json::Value=sqlx::query_scalar("select jsonb_build_object('phase',phase,'prior',prior_selector,'records',(select count(*) from control.workshop_route_set_publication_records r where r.publication_id=p.publication_id)) from control.workshop_route_set_publications p where publication_id=$1").bind(lease.publication_id).fetch_one(store.pool()).await.unwrap();
            eprintln!("publication test state: {diagnostic}");
        }
        let result = result.expect("seal, publish, observe and complete first target");
        assert_eq!(result["outcome"], "applied");
        let applied:Option<i64>=sqlx::query_scalar("select applied_generation from control.workshop_route_projection_state where workshop_id=$1").bind(workshop).fetch_one(store.pool()).await.unwrap();
        assert_eq!(applied, Some(1));
        let reconcile_id = Uuid::new_v4();
        sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,requested_by,correlation_id,idempotency_key,state,attempt,leased_by,lease_expires_at) values($1,'tenant.reconcile','tenant-reconciliation',$2,'{}',$3,$4,$5,'in_flight',1,'reconcile-test',now()+interval '20 minutes')")
            .bind(reconcile_id).bind(workshop).bind(owner).bind(Uuid::new_v4()).bind(reconcile_id.to_string()).execute(store.pool()).await.unwrap();
        request.control_operation_id = reconcile_id;
        request.control_operation_owner = "reconcile-test";
        request.idempotency_key = "new-reconcile-same-projection";
        request.execution_token = Uuid::new_v4();
        let replay = match admit(&driver, &request, "present", 300)
            .await
            .expect("unchanged reconcile reuses receipt")
        {
            ProjectionAdmission::Replay(response) => response,
            _ => panic!("unchanged reconcile must not mint a publication"),
        };
        assert_eq!(replay, result, "replay retains exact real applied receipt");
        let receipts:i64=sqlx::query_scalar("select count(*) from control.workshop_route_set_publications where publication_kind='projection'").fetch_one(store.pool()).await.unwrap();
        assert_eq!(receipts, 1);
        request.control_operation_owner = "stale-owner";
        assert!(
            publication::read_current_receipt(&driver, &request, "present")
                .await
                .unwrap()
                .is_none()
        );
        request.control_operation_owner = "reconcile-test";
        request.projection_generation = 2;
        assert!(
            publication::read_current_receipt(&driver, &request, "present")
                .await
                .unwrap()
                .is_none()
        );
        request.projection_generation = 1;
        assert!(
            publication::read_current_receipt(&driver, &request, "absent")
                .await
                .unwrap()
                .is_none()
        );
        request.workshop_id = Uuid::new_v4();
        assert!(
            publication::read_current_receipt(&driver, &request, "present")
                .await
                .unwrap()
                .is_none()
        );
        worker_application::finalize_provisioning(
            &tenant,
            &operation,
            workshop,
            W3cTraceContext::default(),
        )
        .await
        .expect("finalize and enqueue owner reconciliation");
    }
    let result:(String,String,i64,i64)=sqlx::query_as("select w.status,d.state,(select count(*) from control.tenant_release_adoptions where workshop_id=w.id),(select count(*) from control.operations where workshop_id=w.id and kind='membership.reconcile') from control.workshops w join control.odoo_databases d on d.workshop_id=w.id where w.id=$1")
        .bind(workshop).fetch_one(store.pool()).await.unwrap();
    assert_eq!(result, ("trial".into(), "ready".into(), 1, 1));
    let targets: Vec<String> = sqlx::query_scalar(
        "select target from control.membership_targets where workshop_id=$1 order by target",
    )
    .bind(workshop)
    .fetch_all(store.pool())
    .await
    .unwrap();
    assert_eq!(targets, vec!["odoo", "rauthy"]);
    let forbidden:(bool,bool,bool)=sqlx::query_as("select has_column_privilege(current_user,'control.odoo_databases','database_ref','UPDATE'),has_column_privilege(current_user,'control.workshops','slug','UPDATE'),has_table_privilege(current_user,'control.application_releases','UPDATE')").fetch_one(restricted.pool()).await.unwrap();
    assert_eq!(forbidden, (false, false, false));
    sqlx::query("update control.operations set state='succeeded',finished_at=now(),leased_by=null,lease_expires_at=null where workshop_id=$1 and state='in_flight'").bind(workshop).execute(store.pool()).await.unwrap();
    sqlx::query("insert into control.runtime_release_slots(runtime_key,slot,release_id,state,odoo_subject_digest,odoo_manifest_digest,odoo_config_digest,extension_subject_digest,extension_manifest_digest,extension_config_digest,payload_digest,extension_volume,pair_qualification_digest,bridge_contract_digest,installed_addon_versions,evidence) values('shared-odoo','blue',$1,'active',$2,$2,$2,$2,$2,$2,$2,'mb-ext-aaaaaaaaaaaaaaaa-aaaaaaaaaaaaaaaa',$2,$2,'{}',jsonb_build_object('runtime_deployment_ref','docker.io/library/odoo@'||$2,'runtime_config_digest',$2))")
        .bind(release).bind(&digest).execute(store.pool()).await.unwrap();
    let effect = publish_startup_for_receipt_test(&store, &driver, &root, workshop).await;
    let fresh = Uuid::new_v4();
    sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,requested_by,correlation_id,idempotency_key,state,attempt,leased_by,lease_expires_at) values($1,'tenant.reconcile','tenant-reconciliation',$2,'{}',$3,$4,$5,'in_flight',1,'after-startup',now()+interval '20 minutes')")
        .bind(fresh).bind(workshop).bind(owner).bind(Uuid::new_v4()).bind(fresh.to_string()).execute(store.pool()).await.unwrap();
    let projection_digest: String = sqlx::query_scalar(
        "select applied_digest from control.workshop_route_projection_state where workshop_id=$1",
    )
    .bind(workshop)
    .fetch_one(store.pool())
    .await
    .unwrap();
    let request = publication::AdmissionRequest {
        control_operation_id: fresh,
        control_operation_attempt: 1,
        control_operation_owner: "after-startup",
        workshop_id: workshop,
        publication_kind: "projection",
        idempotency_key: "after-startup",
        request_digest: &"a".repeat(64),
        projection_generation: 1,
        projection_digest: &projection_digest,
        instance_owner: Uuid::new_v4(),
        execution_token: Uuid::new_v4(),
        global_lease_token: Uuid::new_v4(),
        route_lease_token: Uuid::new_v4(),
        ttl_seconds: 300,
    };
    let receipt = match admit(&driver, &request, "present", 300).await.unwrap() {
        ProjectionAdmission::Replay(response) => response,
        _ => panic!("startup receipt must replay"),
    };
    assert_eq!(
        receipt["route_evidence"]["effect_run_id"],
        effect.to_string()
    );
    assert!(
        receipt["route_evidence"]
            .get("driver_operation_id")
            .is_none()
    );
    assert_eq!(receipt["route_set_evidence"]["publication_kind"], "startup");
    driver.pool().close().await;
    restricted.pool().close().await;
    store.pool().close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "drop database {database} with (force)"
    )))
    .execute(&admin)
    .await
    .unwrap();
    admin.close().await;
}

async fn publish_startup_for_receipt_test(
    store: &Store,
    driver: &Store,
    root: &std::path::Path,
    workshop: Uuid,
) -> Uuid {
    let owner = Uuid::new_v4();
    let execution = Uuid::new_v4();
    let global = Uuid::new_v4();
    let route = Uuid::new_v4();
    let (outcome,publication,effect,fence,count):(String,Option<Uuid>,Option<Uuid>,Option<i64>,Option<i32>)=sqlx::query_as("select outcome,publication_id,effect_run_id,global_fence_token,snapshot_count from control.admit_route_set_startup_publication($1,'restart-test',repeat('b',64),$2,$3,$4,$5,300,1::smallint)")
        .bind(Uuid::new_v4()).bind(owner).bind(execution).bind(global).bind(route).fetch_one(driver.pool()).await.unwrap();
    assert_eq!(outcome, "acquired");
    assert_eq!(count, Some(1));
    let publication = publication.unwrap();
    let effect = effect.unwrap();
    let fence = fence.unwrap();
    let prior = route_generation_fs::observe_current_selector(root).unwrap();
    let prior_identity =
        crate::startup_generation_fs::observe_prior_route_worker_identity(root, &prior)
            .unwrap()
            .unwrap();
    let prior_json = match prior_identity {
        crate::route_generation_fs::RunningRouteWorkerIdentity::RouteSet(value) => {
            serde_json::to_value(value).unwrap()
        }
        _ => panic!("expected route-set prior"),
    };
    let recorded: String = sqlx::query_scalar(
        "select control.record_route_set_startup_prior($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(publication)
    .bind(owner)
    .bind(execution)
    .bind(global)
    .bind(route)
    .bind(fence)
    .bind(prior.target())
    .bind(prior.directory_device() as i64)
    .bind(prior.directory_inode() as i64)
    .bind(prior_json)
    .fetch_one(driver.pool())
    .await
    .unwrap();
    assert_eq!(recorded, "recorded");
    let (generation,digest,baseline,route_fence,evidence):(i64,String,Option<String>,i64,serde_json::Value)=sqlx::query_as("select s.generation,s.projection_digest,s.baseline_applied_rendered_digest,r.route_fence_token,jsonb_build_object('effect_run_id',p.startup_effect_run_id,'workshop_id',s.workshop_id,'database_id',r.database_id,'database_ref',r.database_ref,'unresolved_operation',r.unresolved_operation,'outcome','ready','odoo_runtime',jsonb_build_object('slot',m.active_runtime_slot,'release_id',m.active_runtime_release_id,'subject_digest',m.active_runtime_subject_digest,'deployment_ref',m.active_runtime_deployment_ref,'config_digest',m.active_runtime_config_digest,'slot_version',m.active_runtime_slot_version),'paperless_runtime',null,'verified_at','test-observation') from control.workshop_route_set_publication_snapshot s join control.workshop_route_set_startup_runtime_snapshot r using(publication_id,workshop_id) join control.workshop_route_set_startup_metadata m using(publication_id) join control.workshop_route_set_publications p using(publication_id) where s.publication_id=$1")
        .bind(publication).fetch_one(store.pool()).await.unwrap();
    let intent = RouteSetGenerationIntent::new_startup(publication, effect, fence).unwrap();
    let mut candidate = RouteSetGenerationDirectory::create_or_open(root, intent).unwrap();
    let contents =
        std::fs::read(root.join(prior.target()).join(format!("{workshop}.conf"))).unwrap();
    let mut sealer = candidate.begin_seal().unwrap();
    let entry = sealer
        .stage_startup_present(
            workshop,
            generation,
            &digest,
            baseline.as_deref(),
            &contents,
        )
        .unwrap();
    let recorded:String=sqlx::query_scalar("select control.record_route_set_startup_entry($1,$2,$3,$4,$5,$6,$7,$8,$9,'present',$10,$11,'ready',$12,$13)")
        .bind(publication).bind(owner).bind(execution).bind(global).bind(route).bind(fence).bind(workshop).bind(generation).bind(&digest).bind(baseline).bind(route_fence).bind(evidence).bind(&entry.rendered_digest).fetch_one(driver.pool()).await.unwrap();
    assert_eq!(recorded, "recorded");
    let plan = sealer.finish().unwrap();
    let sealed = candidate.seal(plan).unwrap();
    let selected = sealed.evidence();
    let result: String = sqlx::query_scalar(
        "select control.seal_route_set_startup_publication($1,$2,$3,$4,$5,$6,1,1,$7,$8,$9)",
    )
    .bind(publication)
    .bind(owner)
    .bind(execution)
    .bind(global)
    .bind(route)
    .bind(fence)
    .bind(&selected.identity.route_set_digest)
    .bind(selected.selector.directory_device() as i64)
    .bind(selected.selector.directory_inode() as i64)
    .fetch_one(driver.pool())
    .await
    .unwrap();
    assert_eq!(result, "sealed");
    let result: String =
        sqlx::query_scalar("select control.start_route_set_startup_publication($1,$2,$3,$4,$5,$6)")
            .bind(publication)
            .bind(owner)
            .bind(execution)
            .bind(global)
            .bind(route)
            .bind(fence)
            .fetch_one(driver.pool())
            .await
            .unwrap();
    assert_eq!(result, "started");
    let (published, _) = sealed.publish(&prior).unwrap();
    let selected = published.observe_selected().unwrap();
    let result: String = sqlx::query_scalar(
        "select control.observe_route_set_startup_publication($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(publication)
    .bind(owner)
    .bind(execution)
    .bind(global)
    .bind(route)
    .bind(fence)
    .bind(selected.selector.target())
    .bind(serde_json::to_value(&selected.identity).unwrap())
    .fetch_one(driver.pool())
    .await
    .unwrap();
    assert_eq!(result, "observed");
    let outcome: String = sqlx::query_scalar(
        "select outcome from control.finish_route_set_startup_publication($1,$2,$3,$4,$5,$6)",
    )
    .bind(publication)
    .bind(owner)
    .bind(execution)
    .bind(global)
    .bind(route)
    .bind(fence)
    .fetch_one(driver.pool())
    .await
    .unwrap();
    assert_eq!(outcome, "applied");
    effect
}
