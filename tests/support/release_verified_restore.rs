use super::*;
use control_driver::route_generation_fs::PriorSelector;
use control_persistence::{
    driver_release_route_recovery as recovery, driver_release_verified_restore as restore,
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
        sqlx::query("update control.workshop_recovery_points set state='ready',storage_ref=$2,ready_at=now(),verification_state='verified',verified_at=now(),manifest_digest=repeat('a',64),source_release=$3,encryption_key_id='test-key',storage_location='s3' where id=$1")
            .bind(t.backup_recovery_id).bind(format!("s3://test/workshops/{}/recovery/{}",t.workshop_id,t.backup_recovery_id)).bind(prior_release).execute(f.store.pool()).await.unwrap();
        let phases = if index == 0 {
            vec!["isolating", "backing_up", "upgrading", "failed"]
        } else {
            vec![
                "isolating",
                "backing_up",
                "upgrading",
                "verifying",
                "prepared",
            ]
        };
        for state in phases {
            sqlx::query("update control.tenant_release_adoptions set state=$2,version=version+1,started_at=coalesce(started_at,now()),evidence=jsonb_build_object('old_runtime_access_revoked',true,'verified_recovery_point_id',backup_recovery_id),failure_class=case when $2='failed' then 'release_preparation_rollback_failed' else null end where id=$1")
                .bind(t.id).bind(state).execute(f.store.pool()).await.unwrap();
        }
    }
    assert!(publication::quarantine(restricted, lease).await.unwrap());
    sqlx::query("update control.operations set attempt=attempt+1 where id=$1")
        .bind(operation)
        .execute(f.store.pool())
        .await
        .unwrap();
    assert!(
        restore::certify(restricted, operation, 2, "wrong")
            .await
            .unwrap()
            .is_none()
    );
    sqlx::query(
        "update control.workshop_recovery_points set verification_state='pending' where id=$1",
    )
    .bind(tenants[0].backup_recovery_id)
    .execute(f.store.pool())
    .await
    .unwrap();
    assert!(
        restore::certify(restricted, operation, 2, owner)
            .await
            .unwrap()
            .is_none()
    );
    sqlx::query(
        "update control.workshop_recovery_points set verification_state='verified' where id=$1",
    )
    .bind(tenants[0].backup_recovery_id)
    .execute(f.store.pool())
    .await
    .unwrap();
    let context = restore::certify(restricted, operation, 2, owner)
        .await
        .unwrap()
        .expect("exact verified backup recovery certificate");
    assert_eq!(context["release_change_class"], "C");
    let request = recovery::ClaimRequest {
        driver_operation_id: lease.driver_operation_id(),
        control_operation_id: operation,
        control_operation_attempt: 2,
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
    assert!(
        restore::begin_database_restore(restricted, &claim, tenants[0].workshop_id, Uuid::new_v4())
            .await
            .is_err()
    );
    for (index, t) in tenants.iter().enumerate() {
        let admitted = restore::begin_database_restore(
            restricted,
            &claim,
            t.workshop_id,
            t.backup_recovery_id,
        )
        .await
        .unwrap();
        let heartbeat = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            f.store.renew_lease(operation, owner, 2),
        )
        .await
        .expect("restore admission must not block the worker heartbeat")
        .unwrap();
        assert!(matches!(
            heartbeat,
            control_persistence::LeaseRenewal::Renewed
        ));
        assert!(recovery::renew(restricted, &claim).await.unwrap());
        restore::record_database_restored(admitted).await.unwrap();
        if index == 0 {
            assert!(
                restore::restore_database_access(restricted, &f.admin, &claim)
                    .await
                    .is_err(),
                "all snapshots must be restored before opening prior runtime"
            );
        }
    }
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
    restore::restore_database_access(restricted, &f.admin, &claim)
        .await
        .unwrap();
    let mut ids = tenants
        .iter()
        .map(|t| t.workshop_id.to_string())
        .collect::<Vec<_>>();
    ids.sort();
    restore::record_runtime_restored(restricted,&claim,&json!({"runtime_container_id":"a".repeat(64),"prior_slot":"green","verified_workshops":ids})).await.unwrap();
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
        restore::finish_certified(restricted, &claim)
            .await
            .unwrap()
            .outcome,
        "not_applied"
    );
    assert!(matches!(
        restore::finish_certified(restricted, &claim)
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
    let class: String = sqlx::query_scalar("select change_class from control.application_releases where id=(select release_id from control.release_fleet_runs where operation_id=$1)")
        .bind(operation).fetch_one(f.store.pool()).await.unwrap();
    assert_eq!(
        class, "C",
        "verified restoration must preserve the release change class"
    );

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
