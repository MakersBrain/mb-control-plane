//! Exercises pre-effect membership snapshots with the deployed worker role.
use control_persistence::{
    Store, TenantStore,
    worker_application::{
        self, MembershipReconciliation, MembershipTarget, MembershipTargetOutcome,
    },
};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn membership_worker_reads_exact_tenant_and_records_target_without_source_writes() {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").unwrap();
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .unwrap();
    sqlx::raw_sql("do $$ begin if not exists(select 1 from pg_roles where rolname='control_membership_worker') then create role control_membership_worker nologin nosuperuser nobypassrls; end if; end $$;").execute(&admin).await.unwrap();
    let database = format!("membership_snapshot_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("create database {database}")))
        .execute(&admin)
        .await
        .unwrap();
    let url = format!("{}{database}", &admin_url[..=admin_url.rfind('/').unwrap()]);
    let store = Store::connect(&url).await.unwrap();
    control_persistence::migrate_embedded_registry(&store)
        .await
        .unwrap();
    let role_url = format!("{url}?options=-c%20role%3Dcontrol_membership_worker");
    let restricted = Store::connect(&role_url).await.unwrap();
    let tenant = TenantStore::connect(&role_url).await.unwrap();
    let role: String = sqlx::query_scalar("select current_user::text")
        .fetch_one(restricted.pool())
        .await
        .unwrap();
    assert_eq!(role, "control_membership_worker");
    let owner = Uuid::new_v4();
    let workshops = [Uuid::new_v4(), Uuid::new_v4()];
    sqlx::query("insert into control.users(id,email) values($1,'owner@example.test')")
        .bind(owner)
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.external_identities(id,user_id,issuer,subject) values($1,$2,'https://auth.example.test','owner-subject')").bind(Uuid::new_v4()).bind(owner).execute(store.pool()).await.unwrap();
    for (index, workshop) in workshops.iter().enumerate() {
        sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Test','UTC')").bind(workshop).bind(format!("membership-test-{index}")).execute(store.pool()).await.unwrap();
        sqlx::query("insert into control.memberships(workshop_id,user_id,role,status) values($1,$2,'owner','active')").bind(workshop).bind(owner).execute(store.pool()).await.unwrap();
        sqlx::query("insert into control.service_instances(id,workshop_id,service,base_url,secret_ref,health) values($1,$2,'odoo',$3,'file:/test-token','ready')").bind(Uuid::new_v4()).bind(workshop).bind(format!("http://odoo-{index}:8069")).execute(store.pool()).await.unwrap();
        sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,routable) values($1,$2,'primary',$3,$4,'Primary',true)").bind(Uuid::new_v4()).bind(workshop).bind(format!("mb_{}",workshop.simple())).bind(format!("workshop-{index}.example.test")).execute(store.pool()).await.unwrap();
        sqlx::query("insert into control.membership_targets(workshop_id,user_id,target,desired_epoch) values($1,$2,'odoo',1)").bind(workshop).bind(owner).execute(store.pool()).await.unwrap();
        sqlx::query("insert into control.entitlements(workshop_id,version,plan,status,signature) values($1,1,'trial','active','test-signature')").bind(workshop).execute(store.pool()).await.unwrap();
    }
    for (index, workshop) in workshops.iter().enumerate() {
        let MembershipReconciliation::Current(snapshot) =
            worker_application::load_membership_reconciliation(&tenant, *workshop, owner, 1)
                .await
                .expect("load complete pre-effect snapshot as worker")
        else {
            panic!("current membership expected")
        };
        assert_eq!(
            snapshot.odoo_service.base_url,
            format!("http://odoo-{index}:8069")
        );
        assert_eq!(
            snapshot.odoo_service.database_reference,
            Some(format!("mb_{}", workshop.simple()))
        );
        assert!(snapshot.paperless_service.is_none());
        let entitlement = worker_application::load_entitlement_application(&tenant, *workshop)
            .await
            .expect("same queue entitlement snapshot");
        assert_eq!(
            entitlement.odoo_service.database_reference,
            snapshot.odoo_service.database_reference
        );
    }
    worker_application::record_membership_target(
        &tenant,
        workshops[0],
        owner,
        MembershipTarget::Odoo,
        1,
        MembershipTargetOutcome::Ready,
    )
    .await
    .unwrap();
    let applied: Vec<i32> = sqlx::query_scalar(
        "select applied_epoch from control.membership_targets where workshop_id=$1",
    )
    .bind(workshops[1])
    .fetch_all(store.pool())
    .await
    .unwrap();
    assert_eq!(applied, vec![0]);
    let forbidden:(bool,bool,bool,bool)=sqlx::query_as("select has_table_privilege(current_user,'control.odoo_databases','UPDATE'),has_table_privilege(current_user,'control.odoo_databases','INSERT'),has_table_privilege(current_user,'control.entitlements','UPDATE'),has_table_privilege(current_user,'control.entitlements','INSERT')").fetch_one(restricted.pool()).await.unwrap();
    assert_eq!(forbidden, (false, false, false, false));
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
