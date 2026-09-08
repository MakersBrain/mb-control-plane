use std::collections::BTreeMap;

use control_persistence::Store;
use control_persistence::driver_release_database_identity::{
    ReleaseDatabaseIdentityError, ReleaseDatabaseIdentityReader,
};
use control_persistence::driver_release_operation::{
    AdmissionRequest, InitialRuntimeSlotSelection, NewPreparedInitialRuntime,
    PrepareInitialRuntimeOutcome, ReleaseDatabaseIsolation, ReleaseDatabaseIsolationProof,
    ReleaseDatabaseRollbackAdmission, ReleaseDatabaseRollbackProof,
    ReleaseDatabaseRollbackRecording, ReleaseTenant, RuntimeRoleCreation, RuntimeRoleObservation,
    admit, admit_release_database_rollback, apply_release_database_rollback,
    create_release_runtime_role, initial_application_release, initial_release_preparable,
    initial_runtime_slot, isolate_release_database, prepared_initial_runtime,
    record_prepared_initial_runtime, record_release_database_rollback, release_runtime_role,
    verify_release_database_isolation, verify_release_database_rollback,
};
use serde_json::json;
use sqlx::AssertSqlSafe;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use uuid::Uuid;

struct Fixture {
    store: Store,
    admin: sqlx::PgPool,
    database_name: String,
    database_url: String,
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
    sqlx::query(
        "do $$ begin
           if not exists(select 1 from pg_roles where rolname='odoo') then
             create role odoo nologin;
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
        database_url,
    }
}

async fn release_identity_pool(fixture: &Fixture) -> sqlx::PgPool {
    named_release_identity_pool(&fixture.database_url, "release-identity-test").await
}

async fn named_release_identity_pool(database_url: &str, application_name: &str) -> sqlx::PgPool {
    let options = database_url
        .parse::<PgConnectOptions>()
        .expect("parse release identity database URL")
        .application_name(application_name);
    PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect dedicated release identity pool")
}

async fn verify_release_identity(
    fixture: &Fixture,
    workshop_id: Uuid,
    addons: &BTreeMap<String, String>,
) -> Result<
    control_persistence::driver_release_database_identity::ReleaseDatabaseIdentitySnapshot,
    ReleaseDatabaseIdentityError,
> {
    let pool = release_identity_pool(fixture).await;
    let closure_probe = pool.clone();
    let result = ReleaseDatabaseIdentityReader::new(pool)
        .verify(workshop_id, addons)
        .await;
    assert!(
        closure_probe.is_closed(),
        "release identity reader must close its dedicated pool"
    );
    result
}

fn digest(character: char) -> String {
    format!("sha256:{}", character.to_string().repeat(64))
}

async fn set_operation_lease(store: &Store, operation_id: Uuid, live: bool) {
    sqlx::query(
        "update control.operations
            set lease_expires_at=case when $2 then now()+interval '10 minutes'
                                      else now()-interval '1 second' end
          where id=$1",
    )
    .bind(operation_id)
    .bind(live)
    .execute(store.pool())
    .await
    .expect("set rollback operation lease state");
}

async fn set_recovery_verification(store: &Store, recovery_point_id: Uuid, verified: bool) {
    sqlx::query(
        "update control.workshop_recovery_points
            set verification_state=case when $2 then 'verified' else 'failed' end,
                verified_at=case when $2 then now() else null end
          where id=$1",
    )
    .bind(recovery_point_id)
    .bind(verified)
    .execute(store.pool())
    .await
    .expect("set rollback recovery verification state");
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn release_database_identity_snapshot_is_exact_fail_closed_and_closes_every_pool() {
    let fixture = fixture().await;
    let workshop_id = Uuid::new_v4();
    let addons = BTreeMap::from([
        ("mb_control_bridge".to_owned(), "19.0.1.0.0".to_owned()),
        ("mb_webshop".to_owned(), "19.0.2.0.0".to_owned()),
    ]);

    assert_eq!(
        verify_release_identity(&fixture, workshop_id, &BTreeMap::new()).await,
        Err(ReleaseDatabaseIdentityError::AddonsMissing)
    );
    assert_eq!(
        verify_release_identity(&fixture, workshop_id, &addons).await,
        Err(ReleaseDatabaseIdentityError::RegistryUnavailable)
    );

    for statement in [
        "create table public.ir_module_module(
             name text primary key,state text,latest_version text)",
        "create table public.ir_model_data(id bigint primary key)",
        "create table public.res_company(
             id bigint primary key,mb_control_workshop_id text)",
    ] {
        sqlx::query(statement)
            .execute(fixture.store.pool())
            .await
            .expect("create Odoo release identity table");
    }
    assert_eq!(
        verify_release_identity(&fixture, workshop_id, &addons).await,
        Err(ReleaseDatabaseIdentityError::AddonMissing {
            module: "mb_control_bridge".to_owned(),
        })
    );

    sqlx::query(
        "insert into public.ir_module_module(name,state,latest_version)
         values('mb_webshop','installed','19.0.2.0.0'),
               ('mb_control_bridge','uninstalled','19.0.1.0.0')",
    )
    .execute(fixture.store.pool())
    .await
    .expect("seed Odoo addon observations");
    assert_eq!(
        verify_release_identity(&fixture, workshop_id, &addons).await,
        Err(ReleaseDatabaseIdentityError::AddonNotInstalled {
            module: "mb_control_bridge".to_owned(),
        })
    );

    sqlx::query(
        "update public.ir_module_module set state='installed',latest_version=null
          where name='mb_control_bridge'",
    )
    .execute(fixture.store.pool())
    .await
    .expect("remove Odoo addon version");
    assert_eq!(
        verify_release_identity(&fixture, workshop_id, &addons).await,
        Err(ReleaseDatabaseIdentityError::AddonVersionMissing {
            module: "mb_control_bridge".to_owned(),
        })
    );

    sqlx::query(
        "update public.ir_module_module set latest_version='19.0.9.0.0'
          where name='mb_control_bridge'",
    )
    .execute(fixture.store.pool())
    .await
    .expect("drift Odoo addon version");
    assert_eq!(
        verify_release_identity(&fixture, workshop_id, &addons).await,
        Err(ReleaseDatabaseIdentityError::AddonVersionDrift {
            module: "mb_control_bridge".to_owned(),
        })
    );

    sqlx::query(
        "update public.ir_module_module set latest_version='19.0.1.0.0'
          where name='mb_control_bridge'",
    )
    .execute(fixture.store.pool())
    .await
    .expect("restore Odoo addon version");
    assert_eq!(
        verify_release_identity(&fixture, workshop_id, &addons).await,
        Err(ReleaseDatabaseIdentityError::WorkshopIdentityMissing)
    );

    sqlx::query(
        "insert into public.res_company(id,mb_control_workshop_id)
         values(1,$1),(2,$1)",
    )
    .bind(workshop_id.to_string())
    .execute(fixture.store.pool())
    .await
    .expect("seed multiple Odoo workshop identities");
    assert_eq!(
        verify_release_identity(&fixture, workshop_id, &addons).await,
        Err(ReleaseDatabaseIdentityError::WorkshopIdentityMultiple)
    );

    sqlx::query("delete from public.res_company")
        .execute(fixture.store.pool())
        .await
        .expect("remove multiple Odoo workshop identities");
    sqlx::query("insert into public.res_company(id,mb_control_workshop_id) values(1,$1)")
        .bind(Uuid::new_v4().to_string())
        .execute(fixture.store.pool())
        .await
        .expect("seed conflicting Odoo workshop identity");
    assert_eq!(
        verify_release_identity(&fixture, workshop_id, &addons).await,
        Err(ReleaseDatabaseIdentityError::WorkshopIdentityConflict)
    );

    sqlx::query("update public.res_company set mb_control_workshop_id=$1 where id=1")
        .bind(workshop_id.to_string())
        .execute(fixture.store.pool())
        .await
        .expect("restore exact Odoo workshop identity");
    let snapshot = verify_release_identity(&fixture, workshop_id, &addons)
        .await
        .expect("verify exact release database identity");
    assert_eq!(snapshot.workshop_id(), workshop_id);
    assert_eq!(snapshot.installed_addons(), &addons);

    let mut mutation = fixture
        .store
        .begin()
        .await
        .expect("begin concurrent Odoo identity mutation");
    sqlx::query("lock table public.ir_module_module in access exclusive mode")
        .execute(&mut *mutation)
        .await
        .expect("hold release addon observation behind concurrent mutation");
    let observation_name = format!("release-identity-snapshot-{}", Uuid::new_v4());
    let observation_database_url = fixture.database_url.clone();
    let observation_addons = addons.clone();
    let observation_application_name = observation_name.clone();
    let observation = tokio::spawn(async move {
        let pool =
            named_release_identity_pool(&observation_database_url, &observation_application_name)
                .await;
        let closure_probe = pool.clone();
        let result = ReleaseDatabaseIdentityReader::new(pool)
            .verify(workshop_id, &observation_addons)
            .await;
        (result, closure_probe.is_closed())
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let blocked = sqlx::query_scalar::<_, bool>(
                "select exists(
                   select 1 from pg_stat_activity
                    where application_name=$1 and wait_event_type='Lock')",
            )
            .bind(&observation_name)
            .fetch_one(&fixture.admin)
            .await
            .expect("observe blocked release identity reader");
            if blocked {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("release identity reader must reach the controlled relation lock");

    let drifted_workshop_id = Uuid::new_v4();
    sqlx::query(
        "update public.ir_module_module set latest_version='19.0.9.0.0'
          where name='mb_control_bridge'",
    )
    .execute(&mut *mutation)
    .await
    .expect("concurrently drift Odoo addon version");
    sqlx::query("update public.res_company set mb_control_workshop_id=$1 where id=1")
        .bind(drifted_workshop_id.to_string())
        .execute(&mut *mutation)
        .await
        .expect("concurrently drift Odoo workshop identity");
    mutation
        .commit()
        .await
        .expect("publish concurrent Odoo identity mutation");

    let (concurrent_result, concurrent_pool_closed) =
        tokio::time::timeout(std::time::Duration::from_secs(5), observation)
            .await
            .expect("release identity reader must complete after mutation")
            .expect("release identity reader task must not panic");
    assert!(
        concurrent_pool_closed,
        "concurrent release identity reader must close its dedicated pool"
    );
    let concurrent_snapshot = concurrent_result
        .expect("repeatable-read observation must retain its pre-mutation snapshot");
    assert_eq!(concurrent_snapshot.workshop_id(), workshop_id);
    assert_eq!(concurrent_snapshot.installed_addons(), &addons);
    assert_eq!(
        verify_release_identity(&fixture, workshop_id, &addons).await,
        Err(ReleaseDatabaseIdentityError::AddonVersionDrift {
            module: "mb_control_bridge".to_owned(),
        }),
        "the next snapshot must fail closed on the committed addon drift"
    );

    sqlx::query(
        "update public.ir_module_module set latest_version='19.0.1.0.0'
          where name='mb_control_bridge'",
    )
    .execute(fixture.store.pool())
    .await
    .expect("restore Odoo addon version after concurrent mutation");
    assert_eq!(
        verify_release_identity(&fixture, workshop_id, &addons).await,
        Err(ReleaseDatabaseIdentityError::WorkshopIdentityConflict),
        "the next snapshot must fail closed on the committed workshop drift"
    );
    sqlx::query("update public.res_company set mb_control_workshop_id=$1 where id=1")
        .bind(workshop_id.to_string())
        .execute(fixture.store.pool())
        .await
        .expect("restore exact Odoo workshop identity after concurrent mutation");

    sqlx::query("drop table public.ir_model_data")
        .execute(fixture.store.pool())
        .await
        .expect("remove required Odoo registry table");
    assert_eq!(
        verify_release_identity(&fixture, workshop_id, &addons).await,
        Err(ReleaseDatabaseIdentityError::RegistryUnavailable)
    );

    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn initial_runtime_materialization_requires_exact_live_release_authority() {
    let fixture = fixture().await;
    let release_id = format!(
        "odoo-2026.09.06-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    );
    let role_identity = Uuid::new_v4().simple().to_string();
    let odoo_subject_digest = format!("sha256:{role_identity}{role_identity}");
    let runtime_role = format!("mb_runtime_{}", &role_identity[..16]);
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
    .bind(&odoo_subject_digest)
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

    let substituted_role = "mb_runtime_ffffffffffffffff";
    let runtime_password = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4";
    assert_eq!(
        release_runtime_role(&fixture.store, &fixture.admin, &authority, substituted_role,)
            .await
            .expect("reject substituted release runtime role"),
        RuntimeRoleObservation::RoleMismatch
    );
    assert!(
        !sqlx::query_scalar::<_, bool>("select exists(select 1 from pg_roles where rolname=$1)")
            .bind(substituted_role)
            .fetch_one(&fixture.admin)
            .await
            .expect("verify substituted role does not exist")
    );
    let bound_role =
        match release_runtime_role(&fixture.store, &fixture.admin, &authority, &runtime_role)
            .await
            .expect("observe exact absent release runtime role")
        {
            RuntimeRoleObservation::Absent(role) => role,
            _ => panic!("exact derived role must be absent"),
        };
    assert_eq!(bound_role.name(), runtime_role);
    sqlx::query("update control.deployment_driver_operations set execution_token=$2 where id=$1")
        .bind(authority.driver_operation_id())
        .bind(Uuid::new_v4())
        .execute(fixture.store.pool())
        .await
        .expect("substitute role-preparation execution token");
    assert_eq!(
        create_release_runtime_role(
            &fixture.store,
            &fixture.admin,
            &authority,
            &bound_role,
            runtime_password,
        )
        .await
        .expect("reject role creation under substituted authority"),
        RuntimeRoleCreation::AuthorityLost
    );
    assert!(
        !sqlx::query_scalar::<_, bool>("select exists(select 1 from pg_roles where rolname=$1)")
            .bind(&runtime_role)
            .fetch_one(&fixture.admin)
            .await
            .expect("verify substituted authority created no role")
    );
    sqlx::query("update control.deployment_driver_operations set execution_token=$2 where id=$1")
        .bind(authority.driver_operation_id())
        .bind(authority.execution_token())
        .execute(fixture.store.pool())
        .await
        .expect("restore role-preparation execution token");
    sqlx::query(
        "update control.operations set lease_expires_at=now()-interval '1 second' where id=$1",
    )
    .bind(control_operation_id)
    .execute(fixture.store.pool())
    .await
    .expect("expire role-preparation authority");
    assert_eq!(
        create_release_runtime_role(
            &fixture.store,
            &fixture.admin,
            &authority,
            &bound_role,
            runtime_password,
        )
        .await
        .expect("reject role creation under expired authority"),
        RuntimeRoleCreation::AuthorityLost
    );
    assert!(
        !sqlx::query_scalar::<_, bool>("select exists(select 1 from pg_roles where rolname=$1)")
            .bind(&runtime_role)
            .fetch_one(&fixture.admin)
            .await
            .expect("verify expired authority created no role")
    );
    sqlx::query(
        "update control.operations set lease_expires_at=now()+interval '10 minutes' where id=$1",
    )
    .bind(control_operation_id)
    .execute(fixture.store.pool())
    .await
    .expect("restore role-preparation authority");
    assert_eq!(
        create_release_runtime_role(
            &fixture.store,
            &fixture.admin,
            &authority,
            &bound_role,
            runtime_password,
        )
        .await
        .expect("create release runtime role"),
        RuntimeRoleCreation::Created
    );
    assert!(matches!(
        release_runtime_role(
            &fixture.store,
            &fixture.admin,
            &authority,
            &runtime_role
        )
        .await
        .expect("replay existing release runtime role"),
        RuntimeRoleObservation::Present(role) if role.name() == runtime_role
    ));

    let installed_addons = json!({"mb_control_bridge": "19.0.1.0.0"});
    let evidence = json!({"manifest_digest": manifest_digest, "verified": true});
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
    assert_eq!(prepared.odoo_subject_digest, odoo_subject_digest);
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

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn fleet_runtime_role_is_derived_from_the_fleet_release_subject() {
    let fixture = fixture().await;
    let release_id = format!(
        "odoo-2026.09.06-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    );
    let workshop_id = Uuid::new_v4();
    let database_id = Uuid::new_v4();
    let adoption_id = Uuid::new_v4();
    let fleet_run_id = Uuid::new_v4();
    let control_operation_id = Uuid::new_v4();
    let control_owner = format!("fleet-role-owner-{}", Uuid::new_v4());
    let database_ref = format!("mb_{}", database_id.simple());
    let role_identity = Uuid::new_v4().simple().to_string();
    let subject_digest = format!("sha256:{role_identity}{role_identity}");
    let expected_role = format!("mb_runtime_{}", &role_identity[..16]);
    sqlx::query(
        "insert into control.workshops(id,slug,display_name,time_zone,status)
         values($1,$2,'Fleet role target','Europe/Paris','active')",
    )
    .bind(workshop_id)
    .bind(format!("fleet-role-{}", workshop_id.simple()))
    .execute(fixture.store.pool())
    .await
    .expect("insert fleet role workshop");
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
    .bind(format!("fleet-role-control-{control_operation_id}"))
    .bind(&control_owner)
    .execute(fixture.store.pool())
    .await
    .expect("insert fleet role operation");
    sqlx::query(
        "insert into control.capability_registry_versions(version,source_digest,active)
         values(1,$1,true)",
    )
    .bind(digest('1'))
    .execute(fixture.store.pool())
    .await
    .expect("insert fleet active registry");
    sqlx::query(
        "insert into control.application_releases(
           id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,
           odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,
           compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,
           manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,status,
           publication_idempotency_key,publication_request_digest)
         values($1,$2,'19.0',$3,$4,'{}','{}','[{}]',$5,'{}','{}','mb_control/v1',1,'A',
                '[]',$6,'oci://signature','oci://extension-signature','oci://sbom',now(),
                'prepared',$7,$8)",
    )
    .bind(&release_id)
    .bind("f".repeat(40))
    .bind(&subject_digest)
    .bind(digest('3'))
    .bind(digest('4'))
    .bind(json!({"release_id":release_id, "capability_registry_version":1}))
    .bind(format!("fleet-role-publish-{release_id}"))
    .bind(vec![9_u8; 32])
    .execute(fixture.store.pool())
    .await
    .expect("insert fleet application release");
    let snapshot = json!([{
        "workshop_id":workshop_id,
        "database_id":database_id,
        "database_ref":database_ref,
        "paperless_enabled":false,
    }]);
    sqlx::query(
        "insert into control.release_fleet_runs(
           id,release_id,operation_id,fleet_generation,state,tenant_snapshot)
         values($1,$2,$3,1,'preparing',$4)",
    )
    .bind(fleet_run_id)
    .bind(&release_id)
    .bind(control_operation_id)
    .bind(&snapshot)
    .execute(fixture.store.pool())
    .await
    .expect("insert fleet run");
    sqlx::query(
        "insert into control.odoo_databases(
           id,workshop_id,kind,database_ref,public_hostname,label,state,routable,last_restored_at)
         values($1,$2,'primary',$3,$4,'Fleet role database','ready',true,now())",
    )
    .bind(database_id)
    .bind(workshop_id)
    .bind(&database_ref)
    .bind(format!("{}.fleet-role.example.test", workshop_id.simple()))
    .execute(fixture.store.pool())
    .await
    .expect("insert fleet role database");
    sqlx::query(
        "insert into control.tenant_release_adoptions(
           id,workshop_id,database_id,release_id,registry_version,state,
           operation_id,target_schema_epoch)
         values($1,$2,$3,$4,1,'pending',$5,1)",
    )
    .bind(adoption_id)
    .bind(workshop_id)
    .bind(database_id)
    .bind(&release_id)
    .bind(control_operation_id)
    .execute(fixture.store.pool())
    .await
    .expect("insert fleet adoption");

    let admission = admit(
        &fixture.store,
        &AdmissionRequest {
            control_operation_id,
            control_operation_attempt: 1,
            control_operation_owner: &control_owner,
            idempotency_key: &format!("fleet-role-{fleet_run_id}"),
            target_key: &format!("fleet/{fleet_run_id}"),
            fleet_run_id: Some(fleet_run_id),
            request_digest: &"d".repeat(64),
            instance_owner: Uuid::new_v4(),
            execution_token: Uuid::new_v4(),
            resource_lease_token: Uuid::new_v4(),
            ttl_seconds: 300,
        },
    )
    .await
    .expect("admit fleet release role preparation");
    assert_eq!(admission.outcome, "acquired");
    let authority = admission.into_authority().expect("fleet release authority");
    assert_eq!(
        release_runtime_role(
            &fixture.store,
            &fixture.admin,
            &authority,
            "mb_runtime_ffffffffffffffff",
        )
        .await
        .expect("reject substituted fleet runtime role"),
        RuntimeRoleObservation::RoleMismatch
    );
    let bound_role =
        match release_runtime_role(&fixture.store, &fixture.admin, &authority, &expected_role)
            .await
            .expect("derive fleet runtime role")
        {
            RuntimeRoleObservation::Absent(role) => role,
            _ => panic!("derived fleet runtime role must be absent"),
        };
    assert_eq!(bound_role.name(), expected_role);

    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL")
        .expect("disposable PostgreSQL admin URL for fleet role lock proof");
    let catalog_blocker = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect role catalog blocker");
    let warm_control_one = fixture
        .store
        .pool()
        .acquire()
        .await
        .expect("warm first control connection");
    let warm_control_two = fixture
        .store
        .pool()
        .acquire()
        .await
        .expect("warm second control connection");
    let warm_control_three = fixture
        .store
        .pool()
        .acquire()
        .await
        .expect("warm third control connection");
    drop((warm_control_one, warm_control_two, warm_control_three));
    let mut blocked_catalog = catalog_blocker
        .begin()
        .await
        .expect("begin role catalog blocker");
    sqlx::query("lock table pg_catalog.pg_authid in access exclusive mode")
        .execute(&mut *blocked_catalog)
        .await
        .expect("block external role creation");

    let creation_store = fixture.store.clone();
    let creation_postgres = fixture.admin.clone();
    let mut creation = tokio::spawn(async move {
        let outcome = create_release_runtime_role(
            &creation_store,
            &creation_postgres,
            &authority,
            &bound_role,
            "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2H1g0F9e8D7c6",
        )
        .await;
        (outcome, authority, bound_role)
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        !creation.is_finished(),
        "external role creation must be held by the catalog blocker"
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let mut probe = fixture
                .store
                .begin()
                .await
                .expect("begin fleet identity lock probe");
            let result = sqlx::query(
                "select id from control.release_fleet_runs where id=$1 for update nowait",
            )
            .bind(fleet_run_id)
            .execute(&mut *probe)
            .await;
            match result {
                Ok(_) => probe.rollback().await.expect("release fleet lock probe"),
                Err(error)
                    if error
                        .as_database_error()
                        .is_some_and(|database| database.code().as_deref() == Some("55P03")) =>
                {
                    probe
                        .rollback()
                        .await
                        .expect("rollback successful fleet lock probe");
                    break;
                }
                Err(error) => panic!("unexpected fleet identity lock probe failure: {error}"),
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("external role creation must retain the fleet identity lock");

    let mut fleet_writer = fixture
        .store
        .begin()
        .await
        .expect("begin concurrent fleet identity writer");
    sqlx::query("set local lock_timeout='250ms'")
        .execute(&mut *fleet_writer)
        .await
        .expect("bound fleet writer wait");
    let locked_out = sqlx::query("update control.release_fleet_runs set release_id=$2 where id=$1")
        .bind(fleet_run_id)
        .bind("odoo-2099.01.01-substituted")
        .execute(&mut *fleet_writer)
        .await
        .expect_err("fleet release identity must stay locked across external role creation");
    assert_eq!(
        locked_out
            .as_database_error()
            .expect("fleet writer database error")
            .code()
            .as_deref(),
        Some("55P03")
    );
    fleet_writer
        .rollback()
        .await
        .expect("rollback blocked fleet identity writer");
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "select release_id from control.release_fleet_runs where id=$1",
        )
        .bind(fleet_run_id)
        .fetch_one(fixture.store.pool())
        .await
        .expect("read fleet release identity after blocked substitution"),
        release_id
    );

    blocked_catalog
        .rollback()
        .await
        .expect("release role catalog blocker");
    let (creation_result, authority, _created_role) =
        tokio::time::timeout(std::time::Duration::from_secs(5), &mut creation)
            .await
            .expect("external role creation must finish after catalog unlock")
            .expect("join external role creation");
    assert_eq!(
        creation_result.expect("create exact fleet runtime role"),
        RuntimeRoleCreation::Created
    );
    assert!(
        sqlx::query_scalar::<_, bool>("select exists(select 1 from pg_roles where rolname=$1)")
            .bind(&expected_role)
            .fetch_one(&fixture.admin)
            .await
            .expect("verify exact fleet runtime role")
    );
    assert!(
        !sqlx::query_scalar::<_, bool>("select exists(select 1 from pg_roles where rolname=$1)")
            .bind("mb_runtime_ffffffffffffffff")
            .fetch_one(&fixture.admin)
            .await
            .expect("verify substituted fleet role was not created")
    );

    let prior_identity = Uuid::new_v4().simple().to_string();
    let prior_subject_digest = format!("sha256:{prior_identity}{prior_identity}");
    let old_role = format!("mb_runtime_{}", &prior_identity[..16]);
    let other_role = format!("mb_runtime_{}", &Uuid::new_v4().simple().to_string()[..16]);
    sqlx::query(AssertSqlSafe(format!("create role \"{old_role}\" nologin")))
        .execute(&fixture.admin)
        .await
        .expect("create prior fleet runtime role");
    sqlx::query(AssertSqlSafe(format!(
        "create role \"{other_role}\" nologin"
    )))
    .execute(&fixture.admin)
    .await
    .expect("create unrelated fleet runtime role");
    sqlx::query(
        "insert into control.runtime_release_slots(
           runtime_key,slot,release_id,state,odoo_subject_digest,odoo_manifest_digest,
           odoo_config_digest,extension_subject_digest,extension_manifest_digest,
           extension_config_digest,payload_digest,extension_volume,pair_qualification_digest,
           bridge_contract_digest,installed_addon_versions,activated_at,evidence)
         values('shared-odoo','green',$1,'active',$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'{}',now(),'{}')",
    )
    .bind(&release_id)
    .bind(&prior_subject_digest)
    .bind(digest('a'))
    .bind(digest('b'))
    .bind(digest('c'))
    .bind(digest('d'))
    .bind(digest('e'))
    .bind(digest('f'))
    .bind("mb-ext-aaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb")
    .bind(digest('1'))
    .bind(digest('2'))
    .execute(fixture.store.pool())
    .await
    .expect("insert active prior fleet runtime");
    sqlx::query(AssertSqlSafe(format!("create database \"{database_ref}\"")))
        .execute(&fixture.admin)
        .await
        .expect("create fleet tenant database");
    sqlx::query(AssertSqlSafe(format!(
        "grant connect on database \"{database_ref}\" to public,odoo,\"{old_role}\",\"{other_role}\""
    )))
    .execute(&fixture.admin)
    .await
    .expect("seed pre-isolation database access");
    let runtime_role_authority =
        match release_runtime_role(&fixture.store, &fixture.admin, &authority, &expected_role)
            .await
            .expect("reauthenticate fleet runtime role")
        {
            RuntimeRoleObservation::Present(role) => role,
            _ => panic!("created exact fleet runtime role must be present"),
        };
    sqlx::query("update control.release_fleet_runs set driver_fence_token=$2 where id=$1")
        .bind(fleet_run_id)
        .bind(authority.fence_token())
        .execute(fixture.store.pool())
        .await
        .expect("bind fleet database isolation fence");
    let mut tenant = ReleaseTenant {
        id: adoption_id,
        workshop_id,
        database_id,
        database_ref: database_ref.clone(),
        public_hostname: format!("{}.fleet-role.example.test", workshop_id.simple()),
        backup_recovery_id: Uuid::new_v4(),
        component_scope: vec!["odoo".into()],
    };
    assert!(matches!(
        isolate_release_database(
            &fixture.store,
            &fixture.admin,
            &authority,
            &tenant,
            &runtime_role_authority,
        )
        .await
        .expect("reject database isolation before isolating phase"),
        ReleaseDatabaseIsolation::IdentityMismatch
    ));
    sqlx::query(
        "update control.tenant_release_adoptions
            set state='isolating',started_at=now(),version=version+1 where id=$1",
    )
    .bind(adoption_id)
    .execute(fixture.store.pool())
    .await
    .expect("enter required database isolation phase");
    let exact_database_ref = tenant.database_ref.clone();
    tenant.database_ref = format!("mb_{}", Uuid::new_v4().simple());
    assert!(matches!(
        isolate_release_database(
            &fixture.store,
            &fixture.admin,
            &authority,
            &tenant,
            &runtime_role_authority,
        )
        .await
        .expect("reject substituted release database"),
        ReleaseDatabaseIsolation::IdentityMismatch
    ));
    tenant.database_ref.clone_from(&exact_database_ref);
    assert!(
        sqlx::query_scalar::<_, bool>("select has_database_privilege('odoo',$1,'connect')")
            .bind(&database_ref)
            .fetch_one(&fixture.admin)
            .await
            .expect("substituted database attempt preserves prior access")
    );

    sqlx::query("update control.deployment_driver_operations set execution_token=$2 where id=$1")
        .bind(authority.driver_operation_id())
        .bind(Uuid::new_v4())
        .execute(fixture.store.pool())
        .await
        .expect("substitute database-isolation execution token");
    assert!(matches!(
        isolate_release_database(
            &fixture.store,
            &fixture.admin,
            &authority,
            &tenant,
            &runtime_role_authority,
        )
        .await
        .expect("reject stale database-isolation authority"),
        ReleaseDatabaseIsolation::AuthorityLost
    ));
    sqlx::query("update control.deployment_driver_operations set execution_token=$2 where id=$1")
        .bind(authority.driver_operation_id())
        .bind(authority.execution_token())
        .execute(fixture.store.pool())
        .await
        .expect("restore database-isolation execution token");
    let isolated = match isolate_release_database(
        &fixture.store,
        &fixture.admin,
        &authority,
        &tenant,
        &runtime_role_authority,
    )
    .await
    .expect("isolate exact fleet release database")
    {
        ReleaseDatabaseIsolation::Isolated(isolated) => isolated,
        _ => panic!("exact fleet release database must be isolated"),
    };
    assert!(
        !sqlx::query_scalar::<_, bool>("select has_database_privilege('odoo',$1,'connect')")
            .bind(&database_ref)
            .fetch_one(&fixture.admin)
            .await
            .expect("verify legacy Odoo access revoked")
    );
    assert!(
        !sqlx::query_scalar::<_, bool>("select has_database_privilege($1,$2,'connect')")
            .bind(&old_role)
            .bind(&database_ref)
            .fetch_one(&fixture.admin)
            .await
            .expect("verify prior runtime role access revoked")
    );
    assert!(
        sqlx::query_scalar::<_, bool>("select has_database_privilege($1,$2,'connect')")
            .bind(&expected_role)
            .bind(&database_ref)
            .fetch_one(&fixture.admin)
            .await
            .expect("verify exact runtime role access granted")
    );
    sqlx::query(
        "update control.operations set lease_expires_at=now()-interval '1 second' where id=$1",
    )
    .bind(control_operation_id)
    .execute(fixture.store.pool())
    .await
    .expect("expire database-isolation proof authority");
    assert_eq!(
        verify_release_database_isolation(&fixture.store, &fixture.admin, &authority, &isolated,)
            .await
            .expect("reject stale database-isolation proof"),
        ReleaseDatabaseIsolationProof::AuthorityLost
    );
    sqlx::query(
        "update control.operations set lease_expires_at=now()+interval '10 minutes' where id=$1",
    )
    .bind(control_operation_id)
    .execute(fixture.store.pool())
    .await
    .expect("restore database-isolation proof authority");
    sqlx::query(AssertSqlSafe(format!(
        "grant connect on database \"{database_ref}\" to \"{old_role}\""
    )))
    .execute(&fixture.admin)
    .await
    .expect("reintroduce prior runtime role access");
    assert_eq!(
        verify_release_database_isolation(&fixture.store, &fixture.admin, &authority, &isolated,)
            .await
            .expect("detect reintroduced prior runtime role access"),
        ReleaseDatabaseIsolationProof::PrivilegeDrift
    );
    sqlx::query(AssertSqlSafe(format!(
        "revoke connect on database \"{database_ref}\" from \"{old_role}\""
    )))
    .execute(&fixture.admin)
    .await
    .expect("remove reintroduced prior runtime role access");
    assert_eq!(
        verify_release_database_isolation(&fixture.store, &fixture.admin, &authority, &isolated,)
            .await
            .expect("verify exact database isolation"),
        ReleaseDatabaseIsolationProof::Verified
    );

    let recovery_requester = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(recovery_requester)
        .bind(format!(
            "rollback-{}@example.test",
            recovery_requester.simple()
        ))
        .execute(fixture.store.pool())
        .await
        .expect("insert rollback recovery requester");
    sqlx::query(
        "insert into control.workshop_recovery_points(
           id,workshop_id,database_id,kind,label,state,storage_ref,requested_by,ready_at,
           component_scope,verification_state,verified_at)
         values($1,$2,$3,'backup','Fleet rollback recovery','ready','file:///rollback.tar',$4,now(),
           array['odoo'],'verified',now())",
    )
    .bind(tenant.backup_recovery_id)
    .bind(workshop_id)
    .bind(database_id)
    .bind(recovery_requester)
    .execute(fixture.store.pool())
    .await
    .expect("insert rollback recovery point");
    sqlx::query(
        "update control.tenant_release_adoptions
            set state='backing_up',backup_recovery_id=$2,version=version+1 where id=$1",
    )
    .bind(adoption_id)
    .bind(tenant.backup_recovery_id)
    .execute(fixture.store.pool())
    .await
    .expect("enter rollback-eligible phase");
    let exact_recovery_point_id = tenant.backup_recovery_id;
    tenant.backup_recovery_id = Uuid::new_v4();
    assert!(matches!(
        admit_release_database_rollback(
            &fixture.store,
            &authority,
            &tenant,
            &runtime_role_authority,
        )
        .await
        .expect("reject substituted rollback recovery point"),
        ReleaseDatabaseRollbackAdmission::IdentityMismatch
    ));
    tenant.backup_recovery_id = exact_recovery_point_id;
    set_recovery_verification(&fixture.store, tenant.backup_recovery_id, false).await;
    assert!(matches!(
        admit_release_database_rollback(
            &fixture.store,
            &authority,
            &tenant,
            &runtime_role_authority,
        )
        .await
        .expect("reject unverified rollback recovery point"),
        ReleaseDatabaseRollbackAdmission::IdentityMismatch
    ));
    set_recovery_verification(&fixture.store, tenant.backup_recovery_id, true).await;
    sqlx::query(
        "update control.workshop_recovery_points
            set created_at=now()-interval '2 days',expires_at=now()-interval '1 day'
          where id=$1",
    )
    .bind(tenant.backup_recovery_id)
    .execute(fixture.store.pool())
    .await
    .expect("expire rollback recovery point");
    assert!(matches!(
        admit_release_database_rollback(
            &fixture.store,
            &authority,
            &tenant,
            &runtime_role_authority,
        )
        .await
        .expect("reject expired rollback recovery point"),
        ReleaseDatabaseRollbackAdmission::IdentityMismatch
    ));
    assert!(
        sqlx::query_scalar::<_, bool>("select has_database_privilege($1,$2,'connect')")
            .bind(&expected_role)
            .bind(&database_ref)
            .fetch_one(&fixture.admin)
            .await
            .expect("prove expired recovery admission made no database change")
    );
    sqlx::query("update control.workshop_recovery_points set expires_at=null where id=$1")
        .bind(tenant.backup_recovery_id)
        .execute(fixture.store.pool())
        .await
        .expect("restore unexpired rollback recovery point");
    for (case, substituted_id, substituted_workshop, substituted_database, substituted_ref) in [
        (
            "adoption id",
            Uuid::new_v4(),
            workshop_id,
            database_id,
            exact_database_ref.clone(),
        ),
        (
            "workshop id",
            adoption_id,
            Uuid::new_v4(),
            database_id,
            exact_database_ref.clone(),
        ),
        (
            "database id",
            adoption_id,
            workshop_id,
            Uuid::new_v4(),
            exact_database_ref.clone(),
        ),
        (
            "database ref",
            adoption_id,
            workshop_id,
            database_id,
            format!("mb_{}", Uuid::new_v4().simple()),
        ),
    ] {
        let substituted = ReleaseTenant {
            id: substituted_id,
            workshop_id: substituted_workshop,
            database_id: substituted_database,
            database_ref: substituted_ref,
            public_hostname: tenant.public_hostname.clone(),
            backup_recovery_id: tenant.backup_recovery_id,
            component_scope: tenant.component_scope.clone(),
        };
        assert!(
            matches!(
                admit_release_database_rollback(
                    &fixture.store,
                    &authority,
                    &substituted,
                    &runtime_role_authority,
                )
                .await
                .unwrap_or_else(|error| panic!("reject substituted rollback {case}: {error}")),
                ReleaseDatabaseRollbackAdmission::IdentityMismatch
            ),
            "substituted rollback {case} must not be admitted"
        );
    }
    set_operation_lease(&fixture.store, control_operation_id, false).await;
    assert!(matches!(
        admit_release_database_rollback(
            &fixture.store,
            &authority,
            &tenant,
            &runtime_role_authority,
        )
        .await
        .expect("reject stale rollback authority"),
        ReleaseDatabaseRollbackAdmission::AuthorityLost
    ));
    set_operation_lease(&fixture.store, control_operation_id, true).await;
    sqlx::query(AssertSqlSafe(format!(
        "alter database \"{database_ref}\" owner to \"{other_role}\""
    )))
    .execute(&fixture.admin)
    .await
    .expect("seed observable owner before failed rollback mutation");
    sqlx::query(AssertSqlSafe(format!(
        "grant connect on database \"{database_ref}\" to public,odoo,\"{expected_role}\""
    )))
    .execute(&fixture.admin)
    .await
    .expect("seed observable privileges before failed rollback mutation");
    let failure_admission = match admit_release_database_rollback(
        &fixture.store,
        &authority,
        &tenant,
        &runtime_role_authority,
    )
    .await
    .expect("admit rollback used to force final grant failure")
    {
        ReleaseDatabaseRollbackAdmission::Admitted(admitted) => admitted,
        _ => panic!("exact rollback authority must be admitted for failure proof"),
    };
    sqlx::query(AssertSqlSafe(format!("drop role \"{old_role}\"")))
        .execute(&fixture.admin)
        .await
        .expect("remove prior role to force rollback grant failure");
    assert!(
        apply_release_database_rollback(&fixture.admin, failure_admission)
            .await
            .is_err(),
        "missing prior role must fail the final rollback grant"
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "select owner.rolname
               from pg_database database
               join pg_roles owner on owner.oid=database.datdba
              where database.datname=$1",
        )
        .bind(&database_ref)
        .fetch_one(&fixture.admin)
        .await
        .expect("read database owner after failed rollback mutation"),
        other_role,
        "ALTER DATABASE must roll back when the final GRANT fails"
    );
    for role in ["public", "odoo", expected_role.as_str()] {
        assert!(
            sqlx::query_scalar::<_, bool>("select has_database_privilege($1,$2,'connect')")
                .bind(role)
                .bind(&database_ref)
                .fetch_one(&fixture.admin)
                .await
                .unwrap_or_else(|error| panic!(
                    "read {role} privilege after failed rollback mutation: {error}"
                )),
            "REVOKE from {role} must roll back when the final GRANT fails"
        );
    }
    sqlx::query(AssertSqlSafe(format!("create role \"{old_role}\" nologin")))
        .execute(&fixture.admin)
        .await
        .expect("restore prior runtime role after forced grant failure");
    sqlx::query(AssertSqlSafe(format!(
        "alter database \"{database_ref}\" owner to postgres"
    )))
    .execute(&fixture.admin)
    .await
    .expect("restore pre-rollback database owner");
    sqlx::query(AssertSqlSafe(format!(
        "revoke connect on database \"{database_ref}\" from public,odoo,\"{expected_role}\""
    )))
    .execute(&fixture.admin)
    .await
    .expect("restore isolated privileges after forced grant failure");
    let admitted = match admit_release_database_rollback(
        &fixture.store,
        &authority,
        &tenant,
        &runtime_role_authority,
    )
    .await
    .expect("restore exact prior runtime privileges")
    {
        ReleaseDatabaseRollbackAdmission::Admitted(admitted) => admitted,
        _ => panic!("exact rollback authority must prepare database privileges"),
    };
    assert_eq!(admitted.workshop_id(), workshop_id);
    assert_eq!(admitted.database_ref(), database_ref);
    assert_eq!(admitted.recovery_storage_ref(), "file:///rollback.tar");
    assert_eq!(admitted.recovery_component_scope(), ["odoo"]);
    assert_eq!(
        admitted.recovery_format_version(),
        "mb-workshop-recovery-v2"
    );
    let mut recovery_writer = fixture
        .store
        .begin()
        .await
        .expect("begin concurrent rollback recovery writer");
    sqlx::query("set local lock_timeout='250ms'")
        .execute(&mut *recovery_writer)
        .await
        .expect("bound rollback recovery writer wait");
    let locked_out = sqlx::query(
        "update control.workshop_recovery_points
            set verification_state='failed',verified_at=null where id=$1",
    )
    .bind(tenant.backup_recovery_id)
    .execute(&mut *recovery_writer)
    .await
    .expect_err("recovery identity must remain locked across the restore boundary");
    assert_eq!(
        locked_out
            .as_database_error()
            .expect("rollback recovery writer database error")
            .code()
            .as_deref(),
        Some("55P03")
    );
    recovery_writer
        .rollback()
        .await
        .expect("rollback blocked recovery writer");
    for (field, statement, replacement) in [
        (
            "slot",
            "update control.runtime_release_slots set slot=$2 where runtime_key=$1 and state='active'",
            "blue".to_owned(),
        ),
        (
            "subject",
            "update control.runtime_release_slots set odoo_subject_digest=$2 where runtime_key=$1 and state='active'",
            digest('9'),
        ),
    ] {
        let mut runtime_writer = fixture.store.begin().await.unwrap_or_else(|error| {
            panic!("begin concurrent prior-runtime {field} writer: {error}")
        });
        sqlx::query("set local lock_timeout='250ms'")
            .execute(&mut *runtime_writer)
            .await
            .unwrap_or_else(|error| panic!("bound prior-runtime {field} writer wait: {error}"));
        let locked_out = sqlx::query(statement)
            .bind("shared-odoo")
            .bind(replacement)
            .execute(&mut *runtime_writer)
            .await
            .unwrap_err();
        assert_eq!(
            locked_out
                .as_database_error()
                .unwrap_or_else(|| panic!("prior-runtime {field} writer database error"))
                .code()
                .as_deref(),
            Some("55P03"),
            "admission must lock the active prior-runtime {field}"
        );
        runtime_writer.rollback().await.unwrap_or_else(|error| {
            panic!("rollback blocked prior-runtime {field} writer: {error}")
        });
    }
    let rollback = apply_release_database_rollback(&fixture.admin, admitted)
        .await
        .expect("restore exact prior runtime privileges");
    assert_eq!(rollback.prior_slot(), "green");
    set_operation_lease(&fixture.store, control_operation_id, false).await;
    assert_eq!(
        verify_release_database_rollback(&fixture.store, &fixture.admin, &authority, &rollback)
            .await
            .expect("reject stale post-drain rollback proof"),
        ReleaseDatabaseRollbackProof::AuthorityLost
    );
    set_operation_lease(&fixture.store, control_operation_id, true).await;
    set_recovery_verification(&fixture.store, tenant.backup_recovery_id, false).await;
    assert_eq!(
        verify_release_database_rollback(&fixture.store, &fixture.admin, &authority, &rollback)
            .await
            .expect("reject substituted post-drain identity"),
        ReleaseDatabaseRollbackProof::IdentityMismatch
    );
    set_recovery_verification(&fixture.store, tenant.backup_recovery_id, true).await;
    assert_eq!(
        verify_release_database_rollback(&fixture.store, &fixture.admin, &authority, &rollback)
            .await
            .expect("verify exact rollback privileges"),
        ReleaseDatabaseRollbackProof::Verified
    );
    sqlx::query(AssertSqlSafe(format!(
        "grant connect on database \"{database_ref}\" to \"{expected_role}\""
    )))
    .execute(&fixture.admin)
    .await
    .expect("reintroduce failed runtime privilege");
    assert_eq!(
        verify_release_database_rollback(&fixture.store, &fixture.admin, &authority, &rollback)
            .await
            .expect("detect failed runtime privilege drift"),
        ReleaseDatabaseRollbackProof::PrivilegeDrift
    );
    sqlx::query(AssertSqlSafe(format!(
        "revoke connect on database \"{database_ref}\" from \"{expected_role}\""
    )))
    .execute(&fixture.admin)
    .await
    .expect("restore exact rollback privileges");
    sqlx::query(AssertSqlSafe(format!(
        "grant connect on database \"{database_ref}\" to odoo"
    )))
    .execute(&fixture.admin)
    .await
    .expect("reintroduce legacy Odoo privilege");
    assert_eq!(
        verify_release_database_rollback(&fixture.store, &fixture.admin, &authority, &rollback)
            .await
            .expect("detect legacy Odoo privilege drift"),
        ReleaseDatabaseRollbackProof::PrivilegeDrift
    );
    sqlx::query(AssertSqlSafe(format!(
        "revoke connect on database \"{database_ref}\" from odoo"
    )))
    .execute(&fixture.admin)
    .await
    .expect("remove legacy Odoo privilege");
    sqlx::query(AssertSqlSafe(format!(
        "grant connect on database \"{database_ref}\" to public"
    )))
    .execute(&fixture.admin)
    .await
    .expect("reintroduce public privilege");
    assert_eq!(
        verify_release_database_rollback(&fixture.store, &fixture.admin, &authority, &rollback)
            .await
            .expect("detect public privilege drift"),
        ReleaseDatabaseRollbackProof::PrivilegeDrift
    );
    sqlx::query(AssertSqlSafe(format!(
        "revoke connect on database \"{database_ref}\" from public"
    )))
    .execute(&fixture.admin)
    .await
    .expect("remove public privilege");
    sqlx::query(AssertSqlSafe(format!(
        "grant connect on database \"{database_ref}\" to \"{other_role}\""
    )))
    .execute(&fixture.admin)
    .await
    .expect("reintroduce unrelated runtime privilege");
    assert_eq!(
        verify_release_database_rollback(&fixture.store, &fixture.admin, &authority, &rollback)
            .await
            .expect("detect unrelated runtime privilege drift"),
        ReleaseDatabaseRollbackProof::PrivilegeDrift
    );
    sqlx::query(AssertSqlSafe(format!(
        "revoke connect on database \"{database_ref}\" from \"{other_role}\""
    )))
    .execute(&fixture.admin)
    .await
    .expect("remove unrelated runtime privilege");
    let (evidence_before, version_before) = sqlx::query_as::<_, (serde_json::Value, i64)>(
        "select evidence,version from control.tenant_release_adoptions where id=$1",
    )
    .bind(adoption_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read adoption before rollback evidence");
    set_operation_lease(&fixture.store, control_operation_id, false).await;
    assert_eq!(
        record_release_database_rollback(&fixture.store, &authority, &rollback)
            .await
            .expect("reject stale final rollback evidence"),
        ReleaseDatabaseRollbackRecording::AuthorityLost
    );
    assert_eq!(
        sqlx::query_as::<_, (serde_json::Value, i64)>(
            "select evidence,version from control.tenant_release_adoptions where id=$1",
        )
        .bind(adoption_id)
        .fetch_one(fixture.store.pool())
        .await
        .expect("prove stale finalizer made no mutation"),
        (evidence_before.clone(), version_before)
    );
    set_operation_lease(&fixture.store, control_operation_id, true).await;
    assert_eq!(
        record_release_database_rollback(&fixture.store, &authority, &rollback,)
            .await
            .expect("record exact rollback evidence"),
        ReleaseDatabaseRollbackRecording::Recorded
    );
    let rollback_evidence = sqlx::query_scalar::<_, serde_json::Value>(
        "select evidence from control.tenant_release_adoptions where id=$1",
    )
    .bind(adoption_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read rollback evidence");
    assert_eq!(
        rollback_evidence["rollback_recovery_point_id"],
        json!(tenant.backup_recovery_id)
    );
    assert_eq!(
        rollback_evidence["prior_runtime_subject_digest"],
        prior_subject_digest
    );
    assert_eq!(rollback_evidence["prior_runtime_reconnected"], true);
    assert_eq!(
        rollback_evidence["maintenance_removed_after_reconnect"],
        true
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "select version from control.tenant_release_adoptions where id=$1",
        )
        .bind(adoption_id)
        .fetch_one(fixture.store.pool())
        .await
        .expect("read exact rollback evidence version"),
        version_before + 1
    );

    sqlx::query(AssertSqlSafe(format!("drop database \"{database_ref}\"")))
        .execute(&fixture.admin)
        .await
        .expect("drop fleet tenant database");
    sqlx::query(AssertSqlSafe(format!(
        "drop role \"{old_role}\",\"{other_role}\",\"{expected_role}\""
    )))
    .execute(&fixture.admin)
    .await
    .expect("drop fleet runtime roles");
    fixture.cleanup().await;
}
