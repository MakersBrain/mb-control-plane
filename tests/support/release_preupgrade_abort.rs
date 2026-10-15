use super::*;
use control_driver::route_generation_fs::PriorSelector;
use control_persistence::{
    driver_release_preupgrade_abort as abort, driver_release_route_recovery as recovery,
};
#[expect(
    clippy::too_many_arguments,
    reason = "shared fixture describes the entire certified release"
)]
pub(super) async fn run(
    f: &Fixture,
    restricted: &Store,
    lease: &release::Lease,
    tenants: &[ReleaseTenant],
    prior_release: &str,
    operation: Uuid,
    owner: &str,
    root: &std::path::Path,
    prior: &PriorSelector,
) {
    sqlx::query("insert into control.runtime_release_slots(runtime_key,slot,release_id,state,odoo_subject_digest,odoo_manifest_digest,odoo_config_digest,extension_subject_digest,extension_manifest_digest,extension_config_digest,payload_digest,extension_volume,pair_qualification_digest,bridge_contract_digest,installed_addon_versions,activated_at,evidence) values('shared-odoo','green',$1,'active',$2,$2,$2,$2,$2,$2,$2,'mb-ext-aaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb',$2,$2,'{}',now(),$3)")
        .bind(prior_release).bind(digest('d')).bind(json!({"runtime_deployment_ref":"test/image","runtime_config_digest":digest('e')})).execute(f.store.pool()).await.unwrap();
    for (index, t) in tenants.iter().enumerate() {
        sqlx::query("update control.workshop_recovery_points set state='queued',storage_ref=null,ready_at=null,verification_state='pending',verified_at=null where id=$1").bind(t.backup_recovery_id).execute(f.store.pool()).await.unwrap();
        if index == 1 {
            sqlx::query("update control.tenant_release_adoptions set version=version+1,evidence=jsonb_build_object('required_addon_versions',jsonb_build_object('mb_control_bridge','19.0.1.0.0')) where id=$1")
                .bind(t.id).execute(f.store.pool()).await.unwrap();
            continue;
        }
        for state in ["isolating", "backing_up", "failed"] {
            sqlx::query("update control.tenant_release_adoptions set state=$2,version=version+1,started_at=coalesce(started_at,now()),evidence=jsonb_build_object('old_runtime_access_revoked',true),failure_class=case when $2='failed' then 'release_preparation_rollback_failed' else null end where id=$1")
                .bind(t.id).bind(state).execute(f.store.pool()).await.unwrap();
        }
    }
    assert!(publication::quarantine(restricted, lease).await.unwrap());
    sqlx::query("update control.operations set attempt=attempt+1 where id=$1")
        .bind(operation)
        .execute(f.store.pool())
        .await
        .unwrap();
    sqlx::query("update control.release_fleet_runs set state='failed' where operation_id=$1")
        .bind(operation)
        .execute(f.store.pool())
        .await
        .unwrap();
    sqlx::query("update control.application_releases set status='failed',version=version+1 where id=(select release_id from control.release_fleet_runs where operation_id=$1)").bind(operation).execute(f.store.pool()).await.unwrap();
    let worker = Store::connect(&format!(
        "{}?options=-c%20role%3Dcontrol_release_worker",
        f.database_url
    ))
    .await
    .unwrap();
    for (op, expected) in [(operation, true), (Uuid::new_v4(), false)] {
        let eligible: bool =
            sqlx::query_scalar("select control.worker_release_preupgrade_abort_eligible($1)")
                .bind(op)
                .fetch_one(worker.pool())
                .await
                .unwrap();
        assert_eq!(eligible, expected);
    }
    worker.pool().close().await;
    let actor = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(actor)
        .bind(format!("abort-retry-{actor}@example.test"))
        .execute(f.store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,grant_reason_code) select $1,id,'technical_admin','test' from control.users where id<>$2 order by id limit 1").bind(Uuid::new_v4()).bind(actor).execute(f.store.pool()).await.unwrap();
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,grant_reason_code) values($1,$2,'auditor','test')").bind(Uuid::new_v4()).bind(actor).execute(f.store.pool()).await.unwrap();
    sqlx::query("update control.operations set state='dead_letter',max_attempts=attempt,leased_by=null,lease_expires_at=null,finished_at=now() where id=$1").bind(operation).execute(f.store.pool()).await.unwrap();
    let api_store = Store::connect(&format!(
        "{}?options=-c%20role%3Dcontrol_api",
        f.database_url
    ))
    .await
    .unwrap();
    let api = control_persistence::api_operations::OperationPersistence::new(api_store.clone());
    let retry = || control_persistence::api_operations::RetryOperationCommand {
        operation_id: operation,
        observed_kind: "odoo.release.adopt",
        observed_workshop_id: None,
        principal_id: actor,
        operator_observed: true,
        permission: control_persistence::api_operations::OperationRetryPermission::ManageMembers,
        idempotency_key: "certified-abort-retry",
        correlation_id: operation,
    };
    assert!(matches!(
        api.retry_operation(retry()).await,
        Err(control_persistence::api_operations::OperationWorkflowError::Forbidden)
    ));
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,grant_reason_code) values($1,$2,'technical_admin','test')").bind(Uuid::new_v4()).bind(actor).execute(f.store.pool()).await.unwrap();
    let retried = api.retry_operation(retry()).await.unwrap();
    assert_eq!(retried.body["state"], "awaiting_reconciliation");
    api.retry_operation(retry()).await.unwrap();
    let scheduling: (i32, i32, String) =
        sqlx::query_as("select attempt,max_attempts,state from control.operations where id=$1")
            .bind(operation)
            .fetch_one(f.store.pool())
            .await
            .unwrap();
    assert_eq!(scheduling, (2, 3, "awaiting_reconciliation".into()));
    api_store.pool().close().await;
    sqlx::query("update control.operations set state='in_flight',attempt=attempt+1,leased_by=$2,lease_expires_at=now()+interval '10 minutes' where id=$1").bind(operation).bind(owner).execute(f.store.pool()).await.unwrap();
    assert!(
        abort::certify(restricted, operation, 3, "wrong")
            .await
            .unwrap()
            .is_none()
    );
    let mut drift = f.store.begin().await.unwrap();
    sqlx::query("update control.tenant_release_adoptions set version=version+1,evidence=evidence||jsonb_build_object('backup_verified',true) where id=$1").bind(tenants[0].id).execute(&mut *drift).await.unwrap();
    sqlx::query("set local role control_driver_ledger")
        .execute(&mut *drift)
        .await
        .unwrap();
    let ineligible: Option<Value> =
        sqlx::query_scalar("select control.certify_release_preupgrade_abort($1,3,$2)")
            .bind(operation)
            .bind(owner)
            .fetch_one(&mut *drift)
            .await
            .unwrap();
    assert!(
        ineligible.is_none(),
        "later preparation evidence must prohibit backup-free abort"
    );
    drift.rollback().await.unwrap();
    let context = abort::certify(restricted, operation, 3, owner)
        .await
        .unwrap()
        .expect("certified isolated no-upgrade boundary");
    let request = recovery::ClaimRequest {
        driver_operation_id: lease.driver_operation_id(),
        control_operation_id: operation,
        control_operation_attempt: 3,
        control_operation_owner: owner,
        reconciliation_owner: Uuid::new_v4(),
        reconciliation_token: Uuid::new_v4(),
        ttl_seconds: 300,
    };
    let acquired = recovery::claim(restricted, &request).await.unwrap();
    assert_eq!(acquired.claim_mode.as_deref(), Some("restore_prior"));
    let claim = recovery::ClaimLease {
        request,
        claim_fence: acquired.claim_fence.unwrap(),
    };
    assert_eq!(
        recovery::authorize_exchange(restricted, &claim, "restore_prior", None)
            .await
            .unwrap(),
        "invalid"
    );
    for role in [
        "mb_runtime_dddddddddddddddd",
        "mb_runtime_2222222222222222",
        "odoo",
    ] {
        sqlx::query(AssertSqlSafe(format!("do $$ begin if not exists(select 1 from pg_roles where rolname='{role}') then create role {role} nologin; end if; end $$"))).execute(&f.admin).await.unwrap();
    }
    for t in tenants {
        sqlx::query(AssertSqlSafe(format!(
            "create database \"{}\"",
            t.database_ref
        )))
        .execute(&f.admin)
        .await
        .unwrap();
    }
    abort::restore_database_access(restricted, &f.admin, &claim)
        .await
        .unwrap();
    let mut ids = tenants
        .iter()
        .map(|t| t.workshop_id.to_string())
        .collect::<Vec<_>>();
    ids.sort();
    abort::record_runtime_restored(restricted,&claim,&json!({"runtime_container_id":"a".repeat(64),"prior_slot":"green","verified_workshops":ids})).await.unwrap();
    assert_eq!(
        recovery::authorize_exchange(restricted, &claim, "restore_prior", None)
            .await
            .unwrap(),
        "authorized"
    );
    let p = &context["publication"];
    let artifact = |kind: &str, started: bool| {
        json!({"selector":p[format!("{kind}_selector")],"directory_device":p[format!("{kind}_directory_device")],"directory_inode":p[format!("{kind}_directory_inode")],"publication_started":started,
        "loaded_identity":{"protocol_version":1,"fleet_run_id":context["fleet_run_id"],"driver_operation_id":lease.driver_operation_id(),"original_global_fence_token":lease.fence_token(),"overlay_kind":kind,"route_set_digest":p[format!("{kind}_route_set_digest")],"target_slot":"blue"}})
    };
    let mut maintenance = ReleaseGenerationDirectory::open_existing_published(
        root,
        ReleaseGenerationIntent::new(
            context["fleet_run_id"].as_str().unwrap().parse().unwrap(),
            lease.driver_operation_id(),
            lease.fence_token(),
            ReleaseOverlayKind::Maintenance,
            "blue",
        )
        .unwrap(),
        p["maintenance_route_set_digest"].as_str().unwrap(),
        tenants.len(),
    )
    .unwrap();
    maintenance.restore_prior(prior).unwrap();
    let selected = observe_current_selector(root).unwrap();
    assert_eq!(&selected, prior);
    let evidence = json!({"protocol_version":1,"driver_operation_id":lease.driver_operation_id(),"fleet_run_id":context["fleet_run_id"],"claim_fence":claim.claim_fence,"resolution_kind":"prior","observed_selector":prior.target(),"observed_directory_device":prior.directory_device(),"observed_directory_inode":prior.directory_inode(),"observed_loaded_identity":p["prior_loaded_identity"],"maintenance_artifact":artifact("maintenance",true),"candidate_artifact":artifact("candidate",false)});
    assert_eq!(
        recovery::resolve(restricted, &claim, "prior", &evidence)
            .await
            .unwrap(),
        "recorded"
    );
    assert_eq!(
        abort::finish_certified(restricted, &claim)
            .await
            .unwrap()
            .outcome,
        "not_applied"
    );
    assert!(matches!(
        abort::finish_certified(restricted, &claim)
            .await
            .unwrap()
            .outcome
            .as_str(),
        "replay" | "not_applied"
    ));
    let states: (String, i64) = sqlx::query_as(
        "select min(state),count(*) from control.tenant_release_adoptions where operation_id=$1",
    )
    .bind(operation)
    .fetch_one(f.store.pool())
    .await
    .unwrap();
    assert_eq!(states, ("rolled_back".into(), 2));
    for t in tenants {
        sqlx::query(AssertSqlSafe(format!(
            "drop database \"{}\"",
            t.database_ref
        )))
        .execute(&f.admin)
        .await
        .unwrap();
    }
}
