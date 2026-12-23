use control_persistence::Store;
use control_persistence::driver_services::persist_paperless_runtime_spec;
use uuid::Uuid;

const DATABASE_URL: &str = "CONTROL_TEST_DATABASE_URL";

async fn store() -> Store {
    let url = std::env::var(DATABASE_URL).expect("disposable CONTROL_TEST_DATABASE_URL");
    Store::connect(&url).await.expect("connect to PostgreSQL")
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn interrupted_connection_limit_recovery_is_bounded_and_composite() {
    use control_persistence::driver_postgres::{
        InterruptedConnectionLimit, finish_connection_limit_recovery, interrupted_connection_limits,
    };

    let store = store().await;
    let workshop_id = Uuid::new_v4();
    let other_workshop_id = Uuid::new_v4();
    let database_id = Uuid::new_v4();
    let suffix = database_id.simple().to_string();
    sqlx::query(
        "insert into control.workshops(id,slug,display_name,time_zone)
         values($1,$2,'Interrupted lifecycle fixture','Europe/Paris'),
               ($3,$4,'Other lifecycle fixture','Europe/Paris')",
    )
    .bind(workshop_id)
    .bind(format!("lifecycle-{suffix}"))
    .bind(other_workshop_id)
    .bind(format!("lifecycle-other-{suffix}"))
    .execute(store.pool())
    .await
    .expect("insert lifecycle workshops");
    sqlx::query(
        "insert into control.odoo_databases(
           id,workshop_id,kind,database_ref,public_hostname,label,state,routable,
           connection_limit_before_lifecycle
         ) values($1,$2,'primary',$3,$4,'Primary','ready',true,27)",
    )
    .bind(database_id)
    .bind(workshop_id)
    .bind(control_domain::opaque_database_ref(database_id))
    .bind(format!("lifecycle-{suffix}.example.test"))
    .execute(store.pool())
    .await
    .expect("insert interrupted lifecycle database");

    let physical = control_persistence::driver_postgres::physical_database_identity(
        &store,
        workshop_id,
        database_id,
    )
    .await
    .expect("resolve composite physical identity")
    .expect("exact composite identity exists");
    assert_eq!(physical.workshop_id(), workshop_id);
    assert_eq!(physical.database_id(), database_id);
    assert_eq!(
        physical.database_ref(),
        control_domain::opaque_database_ref(database_id)
    );
    assert!(
        control_persistence::driver_postgres::physical_database_identity(
            &store,
            other_workshop_id,
            database_id,
        )
        .await
        .expect("cross-workshop lookup is deterministic")
        .is_none()
    );

    let recoveries = interrupted_connection_limits(store.pool())
        .await
        .expect("discover bounded recoveries");
    assert!(recoveries.len() <= 100);
    let recovery = recoveries
        .into_iter()
        .find(|recovery| recovery.database_id == database_id)
        .expect("discover exact composite recovery");
    assert_eq!(recovery.workshop_id, workshop_id);
    assert_eq!(recovery.prior_limit, 27);

    let substituted = InterruptedConnectionLimit {
        workshop_id: other_workshop_id,
        ..recovery.clone()
    };
    assert!(
        !finish_connection_limit_recovery(store.pool(), &substituted)
            .await
            .expect("reject cross-tenant substitution")
    );
    let retained: Option<i32> = sqlx::query_scalar(
        "select connection_limit_before_lifecycle
           from control.odoo_databases where id=$1 and workshop_id=$2",
    )
    .bind(database_id)
    .bind(workshop_id)
    .fetch_one(store.pool())
    .await
    .expect("read retained marker");
    assert_eq!(retained, Some(27));
    assert!(
        finish_connection_limit_recovery(store.pool(), &recovery)
            .await
            .expect("finish exact composite recovery")
    );
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn paperless_runtime_spec_persistence_is_exact_and_tenant_service_bound() {
    let store = store().await;
    let workshop = Uuid::new_v4();
    let other_workshop = Uuid::new_v4();
    for (id, slug) in [
        (workshop, "paperless-owner"),
        (other_workshop, "paperless-other"),
    ] {
        sqlx::query(
            "insert into control.workshops(id,slug,display_name,time_zone)
             values($1,$2,'Driver services fixture','UTC')",
        )
        .bind(id)
        .bind(format!("{slug}-{}", id.simple()))
        .execute(store.pool())
        .await
        .expect("insert driver services workshop");
    }
    for (id, owner, service) in [
        (Uuid::new_v4(), workshop, "paperless"),
        (Uuid::new_v4(), workshop, "odoo"),
        (Uuid::new_v4(), other_workshop, "paperless"),
    ] {
        sqlx::query(
            "insert into control.service_instances(id,workshop_id,service,base_url,secret_ref)
             values($1,$2,$3,$4,'infisical://fixture')",
        )
        .bind(id)
        .bind(owner)
        .bind(service)
        .bind(format!("https://{service}-{owner}.example.test"))
        .execute(store.pool())
        .await
        .expect("insert driver services instance");
    }
    let runtime_spec = serde_json::json!({
        "version": 1,
        "image": "ghcr.io/paperless@sha256:fixture",
        "config_digest": "b".repeat(64),
        "container_name": "paperless-fixture",
        "database_ref": "paperless_fixture",
        "database_role": "paperless_fixture",
        "redis_identity": "paperless-fixture",
        "public_hostname": "paperless.example.test",
        "volumes": ["data", "media", "consume"],
    });
    assert!(
        persist_paperless_runtime_spec(&store, workshop, &runtime_spec)
            .await
            .expect("persist exact Paperless runtime specification")
    );
    let rows: Vec<(Uuid, String, Option<serde_json::Value>)> = sqlx::query_as(
        "select workshop_id,service,runtime_spec from control.service_instances
         where workshop_id in ($1,$2) order by workshop_id,service",
    )
    .bind(workshop)
    .bind(other_workshop)
    .fetch_all(store.pool())
    .await
    .expect("read isolated service runtime specifications");
    assert_eq!(
        rows.iter()
            .filter(|(_, _, spec)| spec.is_some())
            .map(|(owner, service, spec)| (*owner, service.as_str(), spec.as_ref()))
            .collect::<Vec<_>>(),
        vec![(workshop, "paperless", Some(&runtime_spec))]
    );
    assert!(
        !persist_paperless_runtime_spec(&store, Uuid::new_v4(), &runtime_spec)
            .await
            .expect("classify missing Paperless service")
    );
}
