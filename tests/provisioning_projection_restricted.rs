//! Runs every tenant-provisioning persistence phase with its deployed SQL role.
use control_persistence::{
    LeasedOperation, Store, TenantStore, W3cTraceContext, route_projection,
    worker_application::{self, WorkerService},
};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn provisioning_role_records_routes_and_finalizes_owner_reconciliation() {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").unwrap();
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .unwrap();
    sqlx::raw_sql("do $$ begin if not exists(select 1 from pg_roles where rolname='control_provisioning_worker') then create role control_provisioning_worker nologin nosuperuser nobypassrls; end if; end $$;").execute(&admin).await.unwrap();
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
    sqlx::query("insert into control.application_releases(id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,publication_idempotency_key,publication_request_digest,status) values($1,repeat('a',40),'19.0',$2,$2,'{}','{}','[{}]',$2,'{}','{}','mb_control/v1',1,'A','[]',$3,'oci://signature','oci://extension-signature','oci://sbom',now(),$1,$4,'active')")
        .bind(release).bind(&digest).bind(json!({"capability_registry_version":registry})).bind(vec![7_u8;32]).execute(store.pool()).await.unwrap();
    let workshop = Uuid::new_v4();
    let other = Uuid::new_v4();
    let owner = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,'owner@example.test')")
        .bind(owner)
        .execute(store.pool())
        .await
        .unwrap();
    for (id, slug) in [
        (workshop, "provision-test"),
        (other, "other-provision-test"),
    ] {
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
    for _ in 0..2 {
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
        // The external route publication is the workflow boundary; this test
        // exercises its subsequent SQL phase, without contacting a driver.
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
