//! Real-role regression for the retained first-release preparation barrier.
use control_persistence::{Store, driver_release_operation as release};
use serde_json::json;
use sqlx::{PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

struct Fixture {
    admin: PgPool,
    store: Store,
    restricted: Store,
    database: String,
    release_id: String,
    operation: Uuid,
    idempotency: String,
    target: String,
    digest: String,
    image_digest: String,
}

impl Fixture {
    async fn new() -> Self {
        let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").unwrap();
        let admin = PgPoolOptions::new()
            .max_connections(2)
            .connect(&admin_url)
            .await
            .unwrap();
        sqlx::query("do $$ begin if not exists(select 1 from pg_roles where rolname='control_driver_ledger') then create role control_driver_ledger nologin; end if; end $$").execute(&admin).await.unwrap();
        let database = format!("release_preparation_{}", Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("create database {database}")))
            .execute(&admin)
            .await
            .unwrap();
        let url = format!("{}{database}", &admin_url[..=admin_url.rfind('/').unwrap()]);
        let store = Store::connect(&url).await.unwrap();
        control_persistence::migrate_embedded_registry(&store)
            .await
            .unwrap();
        let restricted_pool = PgPoolOptions::new()
            .max_connections(2)
            .after_connect(|connection, _| {
                Box::pin(async move {
                    sqlx::query("set role control_driver_ledger")
                        .execute(connection)
                        .await?;
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .unwrap();
        let restricted = Store::from_existing_pool(restricted_pool);
        let release_id = format!("odoo-2026.09.14-{}", Uuid::new_v4().simple());
        let image_digest = format!("sha256:{}", Uuid::new_v4().simple().to_string().repeat(2));
        sqlx::query("insert into control.application_releases(id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,publication_idempotency_key,publication_request_digest,status) values($1,repeat('a',40),'19.0',$2,$2,'{}','{}','[{}]',$2,'{}','{}','mb_control/v1',1,'A','[]','{}','oci://signature','oci://extension-signature','oci://sbom',now(),$1,$3,'preflighting')")
            .bind(&release_id).bind(&image_digest).bind(vec![7_u8;32]).execute(store.pool()).await.unwrap();
        let operation = Uuid::new_v4();
        sqlx::query("insert into control.operations(id,kind,queue,payload,correlation_id,idempotency_key,state,attempt,leased_by,lease_expires_at) values($1,'odoo.release.adopt','release-adoption',$2,$3,$4,'in_flight',1,'preparation-test',now()+interval '20 minutes')")
            .bind(operation).bind(json!({"phase":"preflight","release_id":release_id})).bind(Uuid::new_v4()).bind(operation.to_string()).execute(store.pool()).await.unwrap();
        let target = format!("initial/{release_id}");
        Self {
            admin,
            store,
            restricted,
            database,
            release_id,
            operation,
            idempotency: Uuid::new_v4().to_string(),
            target,
            digest: "a".repeat(64),
            image_digest,
        }
    }

    fn request(&self) -> release::AdmissionRequest<'_> {
        release::AdmissionRequest {
            control_operation_id: self.operation,
            control_operation_attempt: 1,
            control_operation_owner: "preparation-test",
            idempotency_key: &self.idempotency,
            target_key: &self.target,
            fleet_run_id: None,
            request_digest: &self.digest,
            instance_owner: Uuid::new_v4(),
            execution_token: Uuid::new_v4(),
            resource_lease_token: Uuid::new_v4(),
            ttl_seconds: 300,
        }
    }

    async fn admit(&self) -> release::Lease {
        let result = release::admit(&self.restricted, &self.request())
            .await
            .unwrap();
        assert_eq!(result.outcome, "acquired");
        result.into_authority().unwrap()
    }

    async fn quarantine(&self, connection: &mut sqlx::PgConnection, driver: Uuid) {
        sqlx::query("update control.deployment_driver_resource_leases set state='quarantined',quarantined_at=now(),safe_error='runtime_outcome_unknown',lease_token=null,lease_expires_at=null where resource_key='runtime/shared-odoo'").execute(&mut *connection).await.unwrap();
        sqlx::query("update control.deployment_driver_operations set safe_error='runtime_outcome_unknown',lease_expires_at=now()-interval '1 second' where id=$1").bind(driver).execute(connection).await.unwrap();
    }

    async fn reacquire(&self, connection: &mut sqlx::PgConnection) -> String {
        sqlx::query_scalar("select outcome from control.reacquire_unprepared_initial_release($1,1,'preparation-test',$2,$3,$4,$5,$6,$7,300)")
            .bind(self.operation).bind(&self.idempotency).bind(&self.target).bind(&self.digest).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(Uuid::new_v4()).fetch_one(connection).await.unwrap()
    }

    async fn cleanup(self) {
        self.restricted.pool().close().await;
        self.store.pool().close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "drop database {} with (force)",
            self.database
        )))
        .execute(&self.admin)
        .await
        .unwrap();
        self.admin.close().await;
    }
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn restricted_preparation_retains_barrier_after_preparation_gc() {
    let fixture = Fixture::new().await;
    let lease = fixture.admit().await;
    let outcome = release::admit_extension_volume_preparation(
        &fixture.restricted,
        &lease,
        &release::ExtensionVolumePreparationRequest {
            volume_name: "mb-ext-aaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb",
            release_id: &fixture.release_id,
            extension_manifest_digest: &fixture.image_digest,
            payload_digest: &fixture.image_digest,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        outcome,
        release::ExtensionVolumeAdmission::Acquired(_)
    ));
    let marked:bool=sqlx::query_scalar("select release_effects_started_at is not null from control.deployment_driver_operations where id=$1").bind(lease.driver_operation_id()).fetch_one(fixture.store.pool()).await.unwrap();
    assert!(marked);
    let runtime_role = format!("mb_runtime_{}", &fixture.image_digest[7..23]);
    let role = release::release_runtime_role(
        &fixture.restricted,
        fixture.store.pool(),
        &lease,
        &runtime_role,
    )
    .await
    .unwrap();
    assert!(matches!(
        role,
        release::RuntimeRoleObservation::Absent(_) | release::RuntimeRoleObservation::Present(_)
    ));
    sqlx::query(
        "delete from control.extension_volume_preparations where volume_name='mb-ext-aaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb'",
    )
    .execute(fixture.store.pool())
    .await
    .unwrap();
    let mut connection = fixture.store.pool().acquire().await.unwrap();
    fixture
        .quarantine(&mut connection, lease.driver_operation_id())
        .await;
    assert_eq!(fixture.reacquire(&mut connection).await, "effects_present");
    drop(connection);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn stale_preparation_waiting_for_recovery_cannot_cross_new_fence() {
    let fixture = Fixture::new().await;
    let lease = fixture.admit().await;
    let driver = lease.driver_operation_id();
    let mut transaction = fixture.store.pool().begin().await.unwrap();
    sqlx::query("select id from control.operations where id=$1 for update")
        .bind(fixture.operation)
        .execute(&mut *transaction)
        .await
        .unwrap();
    let store = fixture.restricted.clone();
    let release_id = fixture.release_id.clone();
    let digest = fixture.image_digest.clone();
    let pending = tokio::spawn(async move {
        release::admit_extension_volume_preparation(
            &store,
            &lease,
            &release::ExtensionVolumePreparationRequest {
                volume_name: "mb-ext-cccccccccccccccc-dddddddddddddddd",
                release_id: &release_id,
                extension_manifest_digest: &digest,
                payload_digest: &digest,
            },
        )
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(75)).await;
    assert!(
        !pending.is_finished(),
        "admission must wait for the upstream lock"
    );
    fixture.quarantine(&mut transaction, driver).await;
    assert_eq!(fixture.reacquire(&mut transaction).await, "acquired");
    transaction.commit().await.unwrap();
    assert!(matches!(
        pending.await.unwrap().unwrap(),
        release::ExtensionVolumeAdmission::AuthorityLost
    ));
    let rows: i64 =
        sqlx::query_scalar("select count(*) from control.extension_volume_preparations")
            .fetch_one(fixture.store.pool())
            .await
            .unwrap();
    assert_eq!(rows, 0);
    fixture.cleanup().await;
}
