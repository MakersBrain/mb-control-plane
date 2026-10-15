//! Initial preparation recovery under the actual restricted driver role.
use control_persistence::Store;
use serde_json::json;
use sqlx::{AssertSqlSafe, postgres::PgPoolOptions};
use uuid::Uuid;

#[derive(Clone)]
struct ReleaseDriverLeaseCall {
    control_operation_id: Uuid,
    control_operation_attempt: i32,
    control_operation_owner: String,
    idempotency_key: String,
    target_key: String,
    fleet_run_id: Option<Uuid>,
    request_digest: String,
    instance_owner: Uuid,
    execution_token: Uuid,
    resource_lease_token: Uuid,
}

impl ReleaseDriverLeaseCall {
    fn named_admission(
        &self,
    ) -> control_persistence::driver_release_operation::AdmissionRequest<'_> {
        control_persistence::driver_release_operation::AdmissionRequest {
            control_operation_id: self.control_operation_id,
            control_operation_attempt: self.control_operation_attempt,
            control_operation_owner: &self.control_operation_owner,
            idempotency_key: &self.idempotency_key,
            target_key: &self.target_key,
            fleet_run_id: self.fleet_run_id,
            request_digest: &self.request_digest,
            instance_owner: self.instance_owner,
            execution_token: self.execution_token,
            resource_lease_token: self.resource_lease_token,
            ttl_seconds: 300,
        }
    }
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_DATABASE_URL"]
async fn initial_unprepared_recovery_is_restricted_and_fenced() {
    use control_persistence::driver_release_operation::{admit, finish_dispatch_uncertain, renew};
    let shared_url = std::env::var("CONTROL_TEST_DATABASE_URL").unwrap();
    let mut admin_url = url::Url::parse(&shared_url).unwrap();
    admin_url.set_path("postgres");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(admin_url.as_str())
        .await
        .unwrap();
    sqlx::query("do $$ begin if not exists(select 1 from pg_roles where rolname='control_driver_ledger') then create role control_driver_ledger nologin; end if; end $$").execute(&admin).await.unwrap();
    let database = format!("control_initial_abort_{}", Uuid::new_v4().simple());
    sqlx::query(AssertSqlSafe(format!("create database {database}")))
        .execute(&admin)
        .await
        .unwrap();
    let mut test_url = admin_url.clone();
    test_url.set_path(&database);
    let store = Store::connect(test_url.as_str()).await.unwrap();
    control_persistence::migrate_embedded_registry(&store)
        .await
        .unwrap();
    let old = insert_leased_release_operation(store.pool(), "initial-abort-old").await;
    let release_id = old.target_key.strip_prefix("initial/").unwrap();
    sqlx::query("insert into control.application_releases(id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,publication_idempotency_key,publication_request_digest,status) values($1,repeat('a',64),'19.0','sha256:'||repeat('a',64),'sha256:'||repeat('b',64),'{}','{}','[{}]','sha256:'||repeat('c',64),'{}','{}','mb_control/v1',1,'C','[]',$2,'oci://signature','oci://extension','oci://sbom',now(),$1,decode(repeat('d',64),'hex'),'preflighting')")
        .bind(release_id).bind(json!({
            "odoo_runtime":{"subject_digest":format!("sha256:{}","a".repeat(64)),"deployment_ref":format!("docker.io/library/odoo@sha256:{}","a".repeat(64)),
                "platforms":[{"platform":{"os":"linux","architecture":"amd64"},"manifest_digest":format!("sha256:{}","b".repeat(64)),"config_digest":format!("sha256:{}","c".repeat(64))}]},
            "extension_bundle":{"platforms":[{"platform":{"os":"linux","architecture":"amd64"},"manifest_digest":format!("sha256:{}","d".repeat(64)),"payload_digest":format!("sha256:{}","e".repeat(64))}]}
        })).execute(store.pool()).await.unwrap();
    let authority = admit(&store, &old.named_admission())
        .await
        .unwrap()
        .into_authority()
        .unwrap();
    assert!(finish_dispatch_uncertain(&store, &authority).await.unwrap());
    sqlx::query("update control.operations set attempt=2,leased_by='initial-abort-new',lease_expires_at=now()+interval '20 minutes' where id=$1").bind(old.control_operation_id).execute(store.pool()).await.unwrap();
    let mut next = old.clone();
    next.control_operation_attempt = 2;
    next.control_operation_owner = "initial-abort-new".into();
    next.instance_owner = Uuid::new_v4();
    next.execution_token = Uuid::new_v4();
    next.resource_lease_token = Uuid::new_v4();
    let mut connection = store.pool().acquire().await.unwrap();
    sqlx::query("set role control_driver_ledger")
        .execute(&mut *connection)
        .await
        .unwrap();
    async fn recover(
        connection: &mut sqlx::PgConnection,
        call: &ReleaseDriverLeaseCall,
    ) -> (String, Option<Uuid>, Option<i64>) {
        sqlx::query_as("select outcome,driver_operation_id,fence_token from control.reacquire_unprepared_initial_release($1,$2,$3,$4,$5,$6,$7,$8,$9,300)")
            .bind(call.control_operation_id).bind(call.control_operation_attempt).bind(&call.control_operation_owner)
            .bind(&call.idempotency_key).bind(&call.target_key).bind(&call.request_digest)
            .bind(call.instance_owner).bind(call.execution_token).bind(call.resource_lease_token)
            .fetch_one(connection).await.unwrap()
    }
    let mut stale = next.clone();
    stale.control_operation_owner = "wrong-owner".into();
    assert_ne!(recover(&mut connection, &stale).await.0, "acquired");
    stale = next.clone();
    stale.request_digest = "b".repeat(64);
    assert_ne!(recover(&mut connection, &stale).await.0, "acquired");
    // A durable effects marker is sufficient to retain quarantine, even after
    // transient preparation records have disappeared.
    sqlx::query("reset role")
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::query("begin")
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::query("update control.deployment_driver_operations set release_effects_started_at=now() where id=$1").bind(authority.driver_operation_id()).execute(&mut *connection).await.unwrap();
    sqlx::query("set local role control_driver_ledger")
        .execute(&mut *connection)
        .await
        .unwrap();
    assert_ne!(recover(&mut connection, &next).await.0, "acquired");
    sqlx::query("rollback")
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::query("set role control_driver_ledger")
        .execute(&mut *connection)
        .await
        .unwrap();
    let acquired = recover(&mut connection, &next).await;
    assert_eq!(acquired.0, "acquired");
    assert_eq!(acquired.1, Some(authority.driver_operation_id()));
    assert!(acquired.2.unwrap() > authority.fence_token());
    assert!(
        !renew(&store, &authority, 300).await.unwrap(),
        "old authority remains fenced"
    );
    assert_ne!(
        recover(&mut connection, &next).await.0,
        "acquired",
        "duplicate recovery cannot mint another fence"
    );
    let durable: (String, i32, Option<String>) = sqlx::query_as("select state,execution_attempt,safe_error from control.deployment_driver_operations where id=$1")
        .bind(authority.driver_operation_id()).fetch_one(store.pool()).await.unwrap();
    assert_eq!(
        durable,
        ("in_progress".into(), 2, None),
        "recovery resumes work and never fabricates success"
    );
    let receipt: (String, i64, i64) = sqlx::query_as("select decision,original_fence_token,reacquired_fence_token from control.initial_release_no_effect_recoveries where driver_operation_id=$1")
        .bind(authority.driver_operation_id()).fetch_one(store.pool()).await.unwrap();
    assert_eq!(
        receipt,
        (
            "not_applied".into(),
            authority.fence_token(),
            acquired.2.unwrap()
        )
    );
    let denied = sqlx::query("select * from control.initial_release_no_effect_recoveries")
        .fetch_all(&mut *connection)
        .await
        .unwrap_err();
    assert_eq!(
        denied.as_database_error().unwrap().code().as_deref(),
        Some("42501")
    );
    let immutable = sqlx::query(
        "delete from control.initial_release_no_effect_recoveries where driver_operation_id=$1",
    )
    .bind(authority.driver_operation_id())
    .execute(store.pool())
    .await
    .unwrap_err();
    assert_eq!(
        immutable.as_database_error().unwrap().code().as_deref(),
        Some("23514")
    );
    // A later start failure has real, verified preparation. Forward recovery
    // records that fact rather than pretending those effects never happened.
    let volume = "mb-dev1-ext-dddddddddddddddd-eeeeeeeeeeeeeeee";
    sqlx::query("update control.deployment_driver_operations set release_effects_started_at=now() where id=$1")
        .bind(authority.driver_operation_id()).execute(store.pool()).await.unwrap();
    sqlx::query("insert into control.extension_volume_preparations(volume_name,release_id,extension_manifest_digest,payload_digest,lease_id,lease_expires_at,verified_at) values($1,$2,'sha256:'||repeat('d',64),'sha256:'||repeat('e',64),$3,now()+interval '2 hours',now())")
        .bind(volume).bind(release_id).bind(next.execution_token).execute(store.pool()).await.unwrap();
    let uncertain: bool = sqlx::query_scalar("select control.finish_release_driver_operation($1,$2,$3,$4,$5,'unknown',null,'runtime_outcome_unknown')")
        .bind(authority.driver_operation_id()).bind(next.instance_owner).bind(next.execution_token)
        .bind(next.resource_lease_token).bind(acquired.2.unwrap()).fetch_one(&mut *connection).await.unwrap();
    assert!(uncertain);
    sqlx::query("update control.operations set attempt=3,leased_by='initial-forward',lease_expires_at=now()+interval '20 minutes' where id=$1")
        .bind(old.control_operation_id).execute(store.pool()).await.unwrap();
    let mut forward = next.clone();
    forward.control_operation_attempt = 3;
    forward.control_operation_owner = "initial-forward".into();
    forward.instance_owner = Uuid::new_v4();
    forward.execution_token = Uuid::new_v4();
    forward.resource_lease_token = Uuid::new_v4();
    let observation = json!({
        "runtime_container_id":"f".repeat(64),"runtime_container_name":"mb-test-odoo-blue","slot":"blue",
        "runtime_image_ref":format!("docker.io/library/odoo@sha256:{}","b".repeat(64)),
        "runtime_image_config_digest":format!("sha256:{}","c".repeat(64)),
        "runtime_config_digest":format!("sha256:{}","f".repeat(64)),
        "runtime_role":"mb_runtime_aaaaaaaaaaaaaaaa",
        "extension_manifest_digest":format!("sha256:{}","d".repeat(64)),
        "payload_digest":format!("sha256:{}","e".repeat(64))
    });
    async fn resume(
        connection: &mut sqlx::PgConnection,
        call: &ReleaseDriverLeaseCall,
        driver: Uuid,
        fence: i64,
        observation: &serde_json::Value,
    ) -> (String, Option<Uuid>, Option<i64>) {
        sqlx::query_as("select outcome,driver_operation_id,fence_token from control.reacquire_prepared_initial_release($1,$2,$3,$4,$5,$6,$7,$8,$9,1200,$10,$11,$12,$13,$14)")
            .bind(call.control_operation_id).bind(call.control_operation_attempt).bind(&call.control_operation_owner)
            .bind(&call.idempotency_key).bind(&call.target_key).bind(&call.request_digest)
            .bind(call.instance_owner).bind(call.execution_token).bind(call.resource_lease_token)
            .bind(driver).bind(fence).bind(format!("sha256:{}","c".repeat(64)))
            .bind("mb-dev1-ext-dddddddddddddddd-eeeeeeeeeeeeeeee").bind(observation)
            .fetch_one(connection).await.unwrap()
    }
    let driver = authority.driver_operation_id();
    let fence = acquired.2.unwrap();
    assert_ne!(
        resume(&mut connection, &forward, driver, fence + 1, &observation)
            .await
            .0,
        "acquired"
    );
    let mut substituted = observation.clone();
    substituted["runtime_image_config_digest"] = json!(format!("sha256:{}", "9".repeat(64)));
    assert_ne!(
        resume(&mut connection, &forward, driver, fence, &substituted)
            .await
            .0,
        "acquired"
    );
    sqlx::query(
        "update control.extension_volume_preparations set verified_at=null where volume_name=$1",
    )
    .bind(volume)
    .execute(store.pool())
    .await
    .unwrap();
    assert_ne!(
        resume(&mut connection, &forward, driver, fence, &observation)
            .await
            .0,
        "acquired"
    );
    sqlx::query(
        "update control.extension_volume_preparations set verified_at=now() where volume_name=$1",
    )
    .bind(volume)
    .execute(store.pool())
    .await
    .unwrap();
    let restricted_pool = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("set role control_driver_ledger")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(test_url.as_str())
        .await
        .unwrap();
    let restricted = Store::from_existing_pool(restricted_pool);
    let context = control_persistence::driver_release_operation::initial_forward_recovery_context(
        &restricted,
        &forward.named_admission(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(context.driver_operation_id, driver);
    assert_eq!(context.fence_token, fence);
    let resumed_authority =
        control_persistence::driver_release_operation::reacquire_observed_initial(
            &restricted,
            &forward.named_admission(),
            &context,
            &observation,
        )
        .await
        .unwrap()
        .into_authority()
        .unwrap();
    let resumed = (
        "acquired".to_owned(),
        Some(resumed_authority.driver_operation_id()),
        Some(resumed_authority.fence_token()),
    );
    assert_eq!(resumed, ("acquired".into(), Some(driver), Some(fence + 1)));
    assert_ne!(
        resume(&mut connection, &forward, driver, fence, &observation)
            .await
            .0,
        "acquired"
    );
    let receipt: (String,i64,i64) = sqlx::query_as("select decision,original_fence_token,reacquired_fence_token from control.initial_release_forward_recoveries where driver_operation_id=$1")
        .bind(driver).fetch_one(store.pool()).await.unwrap();
    assert_eq!(receipt, ("resume_preparation".into(), fence, fence + 1));
    let slots: i64 = sqlx::query_scalar("select count(*) from control.runtime_release_slots")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(
        slots, 0,
        "forward recovery cannot fabricate a prepared runtime"
    );
    restricted.pool().close().await;
    drop(connection);
    store.pool().close().await;
    sqlx::query(AssertSqlSafe(format!(
        "drop database {database} with (force)"
    )))
    .execute(&admin)
    .await
    .unwrap();
}

async fn insert_leased_release_operation(
    pool: &sqlx::PgPool,
    owner: &str,
) -> ReleaseDriverLeaseCall {
    let control_operation_id = Uuid::new_v4();
    let release_suffix = Uuid::new_v4().simple().to_string();
    let release_id = format!("odoo-2026.08.22-{}", &release_suffix[..12]);
    sqlx::query(
        "insert into control.operations(
           id,kind,queue,payload,correlation_id,idempotency_key,state,attempt,
           leased_by,lease_expires_at
         ) values($1,'odoo.release.adopt','release-adoption',$2,$3,$4,
                  'in_flight',1,$5,now()+interval '20 minutes')",
    )
    .bind(control_operation_id)
    .bind(json!({"phase":"preflight", "release_id":release_id}))
    .bind(Uuid::new_v4())
    .bind(format!("release-driver-control:{control_operation_id}"))
    .bind(owner)
    .execute(pool)
    .await
    .unwrap();
    ReleaseDriverLeaseCall {
        control_operation_id,
        control_operation_attempt: 1,
        control_operation_owner: owner.to_owned(),
        idempotency_key: format!("release-driver-request:{}", Uuid::new_v4()),
        target_key: format!("initial/{release_id}"),
        fleet_run_id: None,
        request_digest: "a".repeat(64),
        instance_owner: Uuid::new_v4(),
        execution_token: Uuid::new_v4(),
        resource_lease_token: Uuid::new_v4(),
    }
}
