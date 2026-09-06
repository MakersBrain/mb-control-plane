use control_persistence::Store;
use control_persistence::driver_release_operation::{
    AdmissionRequest, InitialRuntimeSlotSelection, NewPreparedInitialRuntime,
    PrepareInitialRuntimeOutcome, admit, initial_application_release, initial_release_preparable,
    initial_runtime_slot, prepared_initial_runtime, record_prepared_initial_runtime,
};
use serde_json::json;
use sqlx::AssertSqlSafe;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

struct Fixture {
    store: Store,
    admin: sqlx::PgPool,
    database_name: String,
}

#[derive(sqlx::FromRow)]
struct StoredPreparedInitialRuntime {
    runtime_key: String,
    slot: String,
    release_id: String,
    state: String,
    odoo_subject_digest: String,
    odoo_manifest_digest: String,
    odoo_config_digest: String,
    extension_subject_digest: String,
    extension_manifest_digest: String,
    extension_config_digest: String,
    payload_digest: String,
    extension_volume: String,
    pair_qualification_digest: String,
    bridge_contract_digest: String,
    installed_addon_versions: serde_json::Value,
    evidence: serde_json::Value,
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
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
        .run(store.pool())
        .await
        .expect("migrate driver release test database");
    Fixture {
        store,
        admin,
        database_name,
    }
}

fn digest(character: char) -> String {
    format!("sha256:{}", character.to_string().repeat(64))
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn initial_runtime_materialization_requires_exact_live_release_authority() {
    let fixture = fixture().await;
    let release_id = format!(
        "odoo-2026.09.06-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    );
    let manifest_digest = digest('a');
    let control_operation_id = Uuid::new_v4();
    let control_owner = format!("initial-release-owner-{}", Uuid::new_v4());
    sqlx::query(
        "insert into control.operations(
           id,kind,queue,payload,correlation_id,idempotency_key,state,attempt,
           leased_by,lease_expires_at)
         values($1,'odoo.release.adopt','release-adoption',$2,$3,$4,'in_flight',1,$5,
                now()+interval '10 minutes')",
    )
    .bind(control_operation_id)
    .bind(json!({
        "phase": "preflight",
        "release_id": release_id,
        "manifest_digest": manifest_digest,
    }))
    .bind(Uuid::new_v4())
    .bind(format!("initial-release-control-{control_operation_id}"))
    .bind(&control_owner)
    .execute(fixture.store.pool())
    .await
    .expect("insert initial release operation");
    sqlx::query(
        "insert into control.capability_registry_versions(version,source_digest,active)
         values(1,$1,true)",
    )
    .bind(digest('1'))
    .execute(fixture.store.pool())
    .await
    .expect("insert active registry");
    sqlx::query(
        "insert into control.application_releases(
           id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,
           odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,
           compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,
           manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,status,
           publication_idempotency_key,publication_request_digest)
         values($1,$2,'19.0',$3,$4,'{}','{}','[{}]',$5,'{}','{}','mb_control/v1',1,'A',
                '[]',$6,'oci://signature','oci://extension-signature','oci://sbom',now(),
                'preflighting',$7,$8)",
    )
    .bind(&release_id)
    .bind("b".repeat(40))
    .bind(digest('2'))
    .bind(digest('3'))
    .bind(&manifest_digest)
    .bind(json!({"release_id": release_id, "capability_registry_version": 1}))
    .bind(format!("publish-{release_id}"))
    .bind(vec![7_u8; 32])
    .execute(fixture.store.pool())
    .await
    .expect("insert initial application release");

    let instance_owner = Uuid::new_v4();
    let execution_token = Uuid::new_v4();
    let resource_lease_token = Uuid::new_v4();
    let admission = admit(
        &fixture.store,
        &AdmissionRequest {
            control_operation_id,
            control_operation_attempt: 1,
            control_operation_owner: &control_owner,
            idempotency_key: &format!("initial-release-{release_id}"),
            target_key: &format!("initial/{release_id}"),
            fleet_run_id: None,
            request_digest: &"c".repeat(64),
            instance_owner,
            execution_token,
            resource_lease_token,
            ttl_seconds: 300,
        },
    )
    .await
    .expect("admit initial release");
    assert_eq!(admission.outcome, "acquired");
    let authority = admission
        .into_authority()
        .expect("initial release authority");

    let release = initial_application_release(&fixture.store, &authority, &release_id)
        .await
        .expect("read initial release")
        .expect("initial release exists");
    assert_eq!(release.manifest_digest, manifest_digest);
    assert_eq!(release.status, "preflighting");
    assert!(
        initial_release_preparable(&fixture.store, &authority, &release_id, 1)
            .await
            .expect("check initial release gate")
    );
    assert!(
        prepared_initial_runtime(&fixture.store, &authority, &release_id)
            .await
            .expect("read prepared runtime")
            .is_none()
    );
    assert_eq!(
        initial_runtime_slot(&fixture.store, &authority, &release_id, 1)
            .await
            .expect("select initial runtime slot"),
        InitialRuntimeSlotSelection::Available("blue".into())
    );

    let installed_addons = json!({"mb_control_bridge": "19.0.1.0.0"});
    let evidence = json!({"manifest_digest": manifest_digest, "verified": true});
    let odoo_subject_digest = digest('2');
    let odoo_manifest_digest = digest('4');
    let odoo_config_digest = digest('5');
    let extension_subject_digest = digest('3');
    let extension_manifest_digest = digest('6');
    let extension_config_digest = digest('7');
    let payload_digest = digest('8');
    let pair_qualification_digest = digest('9');
    let bridge_contract_digest = digest('d');
    let request = NewPreparedInitialRuntime {
        target_slot: "blue",
        release_id: &release_id,
        registry_version: 1,
        odoo_subject_digest: &odoo_subject_digest,
        odoo_manifest_digest: &odoo_manifest_digest,
        odoo_config_digest: &odoo_config_digest,
        extension_subject_digest: &extension_subject_digest,
        extension_manifest_digest: &extension_manifest_digest,
        extension_config_digest: &extension_config_digest,
        payload_digest: &payload_digest,
        extension_volume: "mb-ext-0123456789abcdef-fedcba9876543210",
        pair_qualification_digest: &pair_qualification_digest,
        bridge_contract_digest: &bridge_contract_digest,
        installed_addon_versions: &installed_addons,
        evidence: &evidence,
    };

    sqlx::query("update control.deployment_driver_operations set execution_token=$2 where id=$1")
        .bind(authority.driver_operation_id())
        .bind(Uuid::new_v4())
        .execute(fixture.store.pool())
        .await
        .expect("substitute execution token");
    assert!(
        initial_application_release(&fixture.store, &authority, &release_id)
            .await
            .is_err()
    );
    assert_eq!(
        record_prepared_initial_runtime(&fixture.store, &authority, &request)
            .await
            .expect("classify substituted authority"),
        PrepareInitialRuntimeOutcome::AuthorityLost
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("select count(*) from control.runtime_release_slots")
            .fetch_one(fixture.store.pool())
            .await
            .expect("count slots after substitution"),
        0
    );
    sqlx::query("update control.deployment_driver_operations set execution_token=$2 where id=$1")
        .bind(authority.driver_operation_id())
        .bind(authority.execution_token())
        .execute(fixture.store.pool())
        .await
        .expect("restore execution token");

    sqlx::query(
        "update control.operations set lease_expires_at=now()-interval '1 second' where id=$1",
    )
    .bind(control_operation_id)
    .execute(fixture.store.pool())
    .await
    .expect("expire upstream authority");
    assert_eq!(
        record_prepared_initial_runtime(&fixture.store, &authority, &request)
            .await
            .expect("classify expired authority"),
        PrepareInitialRuntimeOutcome::AuthorityLost
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("select count(*) from control.runtime_release_slots")
            .fetch_one(fixture.store.pool())
            .await
            .expect("count slots after expiry"),
        0
    );
    sqlx::query(
        "update control.operations set lease_expires_at=now()+interval '10 minutes' where id=$1",
    )
    .bind(control_operation_id)
    .execute(fixture.store.pool())
    .await
    .expect("restore upstream authority");

    assert_eq!(
        record_prepared_initial_runtime(&fixture.store, &authority, &request)
            .await
            .expect("record prepared initial runtime"),
        PrepareInitialRuntimeOutcome::Recorded
    );
    let prepared = prepared_initial_runtime(&fixture.store, &authority, &release_id)
        .await
        .expect("replay prepared runtime")
        .expect("prepared runtime exists");
    assert_eq!(prepared.odoo_subject_digest, digest('2'));
    assert_eq!(prepared.evidence, evidence);
    let stored = sqlx::query_as::<_, StoredPreparedInitialRuntime>(
        "select runtime_key,slot,release_id,state,odoo_subject_digest,
                odoo_manifest_digest,odoo_config_digest,extension_subject_digest,
                extension_manifest_digest,extension_config_digest,payload_digest,
                extension_volume,pair_qualification_digest,bridge_contract_digest,
                installed_addon_versions,evidence
           from control.runtime_release_slots
          where runtime_key='shared-odoo' and slot='blue'",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("read every prepared initial-runtime field");
    assert_eq!(stored.runtime_key, "shared-odoo");
    assert_eq!(stored.slot, request.target_slot);
    assert_eq!(stored.release_id, request.release_id);
    assert_eq!(stored.state, "prepared");
    assert_eq!(stored.odoo_subject_digest, request.odoo_subject_digest);
    assert_eq!(stored.odoo_manifest_digest, request.odoo_manifest_digest);
    assert_eq!(stored.odoo_config_digest, request.odoo_config_digest);
    assert_eq!(
        stored.extension_subject_digest,
        request.extension_subject_digest
    );
    assert_eq!(
        stored.extension_manifest_digest,
        request.extension_manifest_digest
    );
    assert_eq!(
        stored.extension_config_digest,
        request.extension_config_digest
    );
    assert_eq!(stored.payload_digest, request.payload_digest);
    assert_eq!(stored.extension_volume, request.extension_volume);
    assert_eq!(
        stored.pair_qualification_digest,
        request.pair_qualification_digest
    );
    assert_eq!(
        stored.bridge_contract_digest,
        request.bridge_contract_digest
    );
    assert_eq!(
        stored.installed_addon_versions,
        *request.installed_addon_versions
    );
    assert_eq!(stored.evidence, *request.evidence);

    sqlx::query(
        "insert into control.workshops(id,slug,display_name,time_zone)
         values($1,$2,'Late fleet member','Europe/Paris')",
    )
    .bind(Uuid::new_v4())
    .bind(format!("late-fleet-{}", Uuid::new_v4().simple()))
    .execute(fixture.store.pool())
    .await
    .expect("make fleet non-empty after external preparation");
    let late_request = NewPreparedInitialRuntime {
        target_slot: "green",
        ..request
    };
    assert_eq!(
        record_prepared_initial_runtime(&fixture.store, &authority, &late_request)
            .await
            .expect("revalidate empty-fleet gate"),
        PrepareInitialRuntimeOutcome::NotPreparable
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("select count(*) from control.runtime_release_slots")
            .fetch_one(fixture.store.pool())
            .await
            .expect("count slots after fleet race"),
        1
    );

    fixture.cleanup().await;
}
