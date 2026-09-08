use control_persistence::Store;
use control_persistence::driver_executor_quiescence::{
    ExecutorObservationError, active_driver_count, release_executor_count,
};
use control_persistence::driver_fleet_reconciliation_state::{
    Authority, FleetStateError, finish as finish_fleet, fleet_run, release,
};
use control_persistence::driver_release_retention::{
    ReleaseRetentionError, RetentionClaimLease, RetentionClaimRequest,
    claim as claim_release_retention, discover as discover_release_retention,
    finish as finish_release_retention, renew as renew_release_retention,
};
use control_persistence::driver_release_runtime_observation::{
    RuntimeObservationError, TenantRequest, connected_identity, database_acl_matches,
    retained_slot, tenants,
};
use control_persistence::driver_route_set_publication::{
    AdmissionRequest, CompletionEvidence, EntryEvidence, PriorEvidence, PublicationLease,
    ResultRequest, RouteSetPublicationError, SealEvidence, SelectedGeneration, admit, finish,
    observe, quarantine, read_result, read_snapshot, record_entry, record_prior, renew, seal,
    start,
};
use control_persistence::driver_route_set_recovery::{
    ClaimRequest, Observation as RecoveryObservation, ReadState, RecoveryClaim,
    RouteSetRecoveryError, TerminalDecision, claim, discover, finish as finish_recovery,
    read_state as read_recovery_state, renew as renew_recovery, resolve_observation,
};
use control_persistence::driver_route_set_retention::{
    RetentionClaimLease as RouteSetRetentionClaimLease,
    RetentionClaimRequest as RouteSetRetentionClaimRequest, claim as claim_route_set_retention,
    discover as discover_route_set_retention, finish as finish_route_set_retention,
    renew as renew_route_set_retention,
};
use control_persistence::driver_services::{active_odoo_artifacts, persist_paperless_runtime_spec};
use control_persistence::driver_startup_publication::{
    ActiveRuntimeIdentity, Admission as StartupAdmission, Candidate as StartupCandidate,
    Lease as StartupLease, Observation as StartupObservation, Resolution as StartupResolution,
    StartupPublicationError, admit as admit_startup, begin as begin_startup,
    claim_interrupted as claim_startup, finish as finish_startup,
    finish_interrupted as finish_interrupted_startup, observe as observe_startup,
    read_batch as read_startup_batch, record_candidate as record_startup_candidate,
    record_prior as record_startup_prior, renew as renew_startup, seal as seal_startup,
    start as start_startup,
};
use sha2::{Digest, Sha256};
use sqlx::AssertSqlSafe;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use uuid::Uuid;

const DATABASE_URL: &str = "CONTROL_TEST_DATABASE_URL";
const RELEASE_ID: &str = "odoo-2026.09.05-abcdef0";
const BARE_DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn tagged_digest(character: char) -> String {
    format!("sha256:{}", character.to_string().repeat(64))
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn route_set_retention_adapter_is_bounded_closed_and_fenced() {
    let store = store().await;
    // This integration binary runs several ignored fixtures against one
    // disposable database.  Retention discovery is intentionally global, so
    // isolate this fixture before asserting that its three rows produce one
    // eligible candidate (the older fixtures may leave completed publications
    // behind).
    sqlx::query(
        "truncate table control.workshop_route_set_publication_targets,
                              control.workshop_route_set_publications cascade",
    )
    .execute(store.pool())
    .await
    .expect("isolate route-set retention fixture");
    sqlx::query(
        "insert into control.deployment_driver_resource_leases(resource_key,state,fence_token)
         values('runtime/shared-odoo','idle',0)
         on conflict (resource_key) do update
            set state='idle', driver_operation_id=null, lease_owner=null,
                lease_token=null, lease_expires_at=null, heartbeat_at=null,
                quarantined_at=null, safe_error=null, updated_at=now()",
    )
    .execute(store.pool())
    .await
    .expect("reset route-set retention global lease");
    let missing_publication = Uuid::new_v4();
    let owner = Uuid::new_v4();
    let token = Uuid::new_v4();
    assert!(
        discover_route_set_retention(&store, None, 1)
            .await
            .expect("discover bounded route-set retention page")
            .len()
            <= 1
    );
    assert!(
        claim_route_set_retention(
            &store,
            &RouteSetRetentionClaimRequest {
                publication_id: Uuid::nil(),
                instance_owner: owner,
                claim_token: token,
                ttl_seconds: 90,
            },
        )
        .await
        .is_err()
    );
    let missing = claim_route_set_retention(
        &store,
        &RouteSetRetentionClaimRequest {
            publication_id: missing_publication,
            instance_owner: owner,
            claim_token: token,
            ttl_seconds: 90,
        },
    )
    .await
    .expect("classify missing route-set retention subject");
    assert_eq!(missing.outcome, "not_found");
    let missing_lease = RouteSetRetentionClaimLease {
        publication_id: missing_publication,
        instance_owner: owner,
        claim_token: token,
        claim_fence: 1,
        ttl_seconds: 90,
    };
    assert!(
        !renew_route_set_retention(&store, &missing_lease)
            .await
            .expect("reject renewal without a durable route-set claim")
    );
    assert_eq!(
        finish_route_set_retention(
            &store,
            &missing_lease,
            "already_absent",
            &serde_json::json!({}),
        )
        .await
        .expect("classify missing route-set retention finish"),
        "not_found"
    );
    sqlx::query(
        "update control.route_set_publication_protocol_state
            set mode='generation_v1',activation_epoch=greatest(activation_epoch,1),
                activated_at=coalesce(activated_at,now()),normal_ready=true,
                recovery_ready=true,startup_ready=true,release_ready=true,updated_at=now()
          where singleton",
    )
    .execute(store.pool())
    .await
    .expect("activate generation protocol for eligible route-set retention");

    let workshop = Uuid::new_v4();
    sqlx::query(
        "insert into control.workshops(id,slug,display_name,time_zone)
         values($1,$2,'Route-set retention fixture','UTC')",
    )
    .bind(workshop)
    .bind(format!("route-set-retention-{}", workshop.simple()))
    .execute(store.pool())
    .await
    .expect("insert route-set retention workshop");
    let mut publications = Vec::new();
    for (index, digest_character) in [(0_i64, 'a'), (1, 'b'), (2, 'c')] {
        let operation = Uuid::new_v4();
        let driver_operation = Uuid::new_v4();
        let publication = Uuid::new_v4();
        let generation = index + 1;
        let global_fence = index + 10;
        let route_fence = index + 20;
        let digest = tagged_digest(digest_character);
        let selector = format!("generations/route-{}-projection", publication.simple());
        let identity = serde_json::json!({
            "protocol_version": 1,
            "publication_id": publication,
            "publication_kind": "projection",
            "global_fence_token": global_fence,
            "target_workshop_id": workshop,
            "target_route_fence_token": route_fence,
            "route_set_digest": digest,
        });
        sqlx::query(
            "insert into control.operations(
               id,kind,queue,workshop_id,payload,correlation_id,idempotency_key,state,attempt)
             values($1,'tenant.reconcile','tenant-reconciliation',$2,'{}',$3,$4,'succeeded',1)",
        )
        .bind(operation)
        .bind(workshop)
        .bind(Uuid::new_v4())
        .bind(format!("route-set-retention-control-{operation}"))
        .execute(store.pool())
        .await
        .expect("insert route-set retention control operation");
        sqlx::query(
            "insert into control.workshop_route_projections(
               workshop_id,generation,projection_digest,projection,source_operation_id,
               source_operation_attempt,disposition)
             values($1,$2,$3,'{}',$4,1,'present')",
        )
        .bind(workshop)
        .bind(generation)
        .bind(&digest)
        .bind(operation)
        .execute(store.pool())
        .await
        .expect("insert route-set retention projection");
        sqlx::query(
            "insert into control.deployment_driver_operations(
               id,idempotency_key,workshop_id,action,request_digest,state,response)
             values($1,$2,$3,'route-project',$4,'succeeded','{}')",
        )
        .bind(driver_operation)
        .bind(format!("route-set-retention-driver-{driver_operation}"))
        .bind(workshop)
        .bind(digest.trim_start_matches("sha256:"))
        .execute(store.pool())
        .await
        .expect("insert route-set retention driver operation");
        sqlx::query(
            "insert into control.workshop_route_set_publications(
               publication_id,protocol_version,publication_kind,driver_operation_id,
               control_operation_id,control_operation_attempt,control_operation_lease_owner,
               original_instance_owner,original_execution_token,original_global_lease_token,
               original_route_lease_token,original_global_fence_token,target_workshop_id,
               selector,snapshot_count,phase,prior_selector,prior_directory_device,
               prior_directory_inode,prior_recorded_at,sealed_count,sealed_present_count,
               route_set_digest,candidate_directory_device,candidate_directory_inode,
               publication_started_at,observed_selector,observed_loaded_identity,observed_at,
               finished_at,final_response,correlation_id,retention_not_before)
             values($1,1,'projection',$2,$3,1,$4,$5,$6,$7,$8,$9,$10,$11,1,'completed',
               'generations/boot-live',2,3,now()-make_interval(days=>$12::int),1,1,$13,5,7,
               now()-make_interval(days=>$12::int),$11,$14,
               now()-make_interval(days=>$12::int),now()-make_interval(days=>$12::int),'{}',$15,
               now()-interval '1 day')",
        )
        .bind(publication)
        .bind(driver_operation)
        .bind(operation)
        .bind(format!("route-set-retention-owner-{operation}"))
        .bind(owner)
        .bind(Uuid::new_v4())
        .bind(Uuid::new_v4())
        .bind(Uuid::new_v4())
        .bind(global_fence)
        .bind(workshop)
        .bind(&selector)
        .bind(33 - index)
        .bind(&digest)
        .bind(&identity)
        .bind(Uuid::new_v4())
        .execute(store.pool())
        .await
        .expect("insert terminal route-set retention publication");
        sqlx::query(
            "insert into control.workshop_route_set_publication_targets(
               publication_id,workshop_id,prior_applied_generation,prior_applied_digest,
               prior_applied_disposition,prior_applied_rendered_digest,
               prior_applied_driver_operation_id,prior_applied_fence_token,target_generation,
               target_projection_digest,target_disposition,target_route_fence_token)
             values($1,$2,1,$3,'present',$4,$5,1,$6,$7,'present',$8)",
        )
        .bind(publication)
        .bind(workshop)
        .bind(tagged_digest('9'))
        .bind(tagged_digest('8'))
        .bind(driver_operation)
        .bind(generation)
        .bind(&digest)
        .bind(route_fence)
        .execute(store.pool())
        .await
        .expect("insert route-set retention target identity");
        publications.push((publication, selector, identity));
    }
    let (publication, selector, _) = &publications[0];
    let (_, observed_selector, observed_identity) = &publications[2];
    let discovered = discover_route_set_retention(&store, None, 100)
        .await
        .expect("discover eligible route-set retention subject");
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].publication_id, *publication);
    let request = RouteSetRetentionClaimRequest {
        publication_id: *publication,
        instance_owner: owner,
        claim_token: token,
        ttl_seconds: 90,
    };
    let acquired = claim_route_set_retention(&store, &request)
        .await
        .expect("acquire route-set retention subject");
    assert_eq!(acquired.outcome, "acquired");
    let fence = acquired
        .claim_fence
        .expect("acquired route-set claim fence");
    let replay = claim_route_set_retention(&store, &request)
        .await
        .expect("replay exact route-set retention claim");
    assert_eq!(
        (replay.outcome.as_str(), replay.claim_fence),
        ("replay", Some(fence))
    );
    let evidence = serde_json::json!({
        "protocol_version": 1,
        "publication_id": publication,
        "claim_fence": fence,
        "resolution": "already_absent",
        "selector": selector,
        "expected_intent": acquired.expected_intent.expect("route-set claim intent"),
        "expected_identity": acquired.expected_identity.expect("route-set claim identity"),
        "observed_current_selector": observed_selector,
        "observed_current_identity": observed_identity,
        "target_present": false,
        "observed_target_device": null,
        "observed_target_inode": null,
        "mismatch_kind": null,
        "observed_target_identity": null,
    });
    let lease = RouteSetRetentionClaimLease {
        publication_id: *publication,
        instance_owner: owner,
        claim_token: token,
        claim_fence: fence,
        ttl_seconds: 90,
    };
    assert!(
        renew_route_set_retention(&store, &lease)
            .await
            .expect("renew exact route-set claim")
    );
    for substituted in [
        RouteSetRetentionClaimLease {
            publication_id: *publication,
            instance_owner: Uuid::new_v4(),
            claim_token: token,
            claim_fence: fence,
            ttl_seconds: 90,
        },
        RouteSetRetentionClaimLease {
            publication_id: *publication,
            instance_owner: owner,
            claim_token: Uuid::new_v4(),
            claim_fence: fence,
            ttl_seconds: 90,
        },
        RouteSetRetentionClaimLease {
            publication_id: *publication,
            instance_owner: owner,
            claim_token: token,
            claim_fence: fence + 1,
            ttl_seconds: 90,
        },
    ] {
        assert!(
            !renew_route_set_retention(&store, &substituted)
                .await
                .expect("reject substituted route-set authority")
        );
        assert_eq!(
            finish_route_set_retention(&store, &substituted, "already_absent", &evidence)
                .await
                .expect("reject substituted route-set finish"),
            "claim_lost"
        );
    }
    assert_eq!(
        finish_route_set_retention(&store, &lease, "already_absent", &evidence)
            .await
            .expect("finish exact route-set retention"),
        "already_absent"
    );
    assert_eq!(
        finish_route_set_retention(&store, &lease, "already_absent", &evidence)
            .await
            .expect("replay exact route-set retention finish"),
        "replay"
    );
    let mut changed = evidence.clone();
    changed["observed_current_selector"] = serde_json::json!("generations/boot-other");
    assert_eq!(
        finish_route_set_retention(&store, &lease, "already_absent", &changed)
            .await
            .expect("reject changed route-set evidence"),
        "conflict"
    );
    let stored = sqlx::query_as::<_, (i64, serde_json::Value)>(
        "select count(*) over(),evidence from control.route_set_generation_retention_attempts
          where publication_id=$1",
    )
    .bind(publication)
    .fetch_one(store.pool())
    .await
    .expect("read immutable route-set retention evidence");
    assert_eq!(stored, (1, evidence));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn release_retention_adapter_is_bounded_closed_and_fenced() {
    let store = store().await;
    let operation = Uuid::new_v4();
    let owner = Uuid::new_v4();
    let token = Uuid::new_v4();
    assert!(
        discover_release_retention(&store, None, 1)
            .await
            .expect("discover bounded release-retention page")
            .len()
            <= 1
    );
    assert!(matches!(
        claim_release_retention(
            &store,
            &RetentionClaimRequest {
                driver_operation_id: Uuid::nil(),
                overlay_kind: "candidate",
                instance_owner: owner,
                claim_token: token,
                ttl_seconds: 90,
            },
        )
        .await,
        Err(ReleaseRetentionError::InvalidRequest)
    ));
    let missing = claim_release_retention(
        &store,
        &RetentionClaimRequest {
            driver_operation_id: operation,
            overlay_kind: "candidate",
            instance_owner: owner,
            claim_token: token,
            ttl_seconds: 90,
        },
    )
    .await
    .expect("classify missing release-retention subject");
    assert_eq!(missing.outcome, "not_found");
    assert!(missing.claim_fence.is_none());
    let missing_lease = RetentionClaimLease {
        driver_operation_id: operation,
        overlay_kind: "candidate",
        instance_owner: owner,
        claim_token: token,
        claim_fence: 1,
        ttl_seconds: 90,
    };
    assert!(
        !renew_release_retention(&store, &missing_lease)
            .await
            .expect("reject renewal without an exact durable claim")
    );
    assert_eq!(
        finish_release_retention(
            &store,
            &missing_lease,
            "already_absent",
            &serde_json::json!({}),
        )
        .await
        .expect("classify completion without an exact durable subject"),
        "not_found"
    );
    sqlx::query(
        "update control.route_set_publication_protocol_state
            set mode='generation_v1',activation_epoch=greatest(activation_epoch,1),
                activated_at=coalesce(activated_at,now()),normal_ready=true,
                recovery_ready=true,startup_ready=true,release_ready=true,updated_at=now()
          where singleton",
    )
    .execute(store.pool())
    .await
    .expect("activate generation protocol for eligible release retention");

    let control_operation = Uuid::new_v4();
    let driver_operation = Uuid::new_v4();
    let fleet_run = Uuid::new_v4();
    let release_id = format!("odoo-2026.09.08-{}", &fleet_run.simple().to_string()[..12]);
    let owner_name = format!("retention-owner-{owner}");
    sqlx::query(
        "insert into control.operations(
           id,kind,queue,payload,correlation_id,idempotency_key,state,attempt,
           leased_by,lease_expires_at)
         values($1,'odoo.release.adopt','release-adoption','{}',$2,$3,'succeeded',1,null,null)",
    )
    .bind(control_operation)
    .bind(Uuid::new_v4())
    .bind(format!("retention-control-{control_operation}"))
    .execute(store.pool())
    .await
    .expect("insert retention control operation");
    sqlx::query(
        "insert into control.application_releases(
           id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,
           odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,
           compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,
           manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,status,
           publication_idempotency_key,publication_request_digest)
         values($1,$2,'19.0',$3,$4,'{}','{}','[{}]',$5,'{}','{}','mb_control/v1',1,'A',
                '[]','{}','oci://signature','oci://extension-signature','oci://sbom',now(),
                'retained',$6,$7)",
    )
    .bind(&release_id)
    .bind("9".repeat(40))
    .bind(tagged_digest('8'))
    .bind(tagged_digest('7'))
    .bind(tagged_digest('6'))
    .bind(format!("retention-publication-{release_id}"))
    .bind(vec![9_u8; 32])
    .execute(store.pool())
    .await
    .expect("insert retained application release");
    sqlx::query(
        "insert into control.release_fleet_runs(
           id,release_id,operation_id,fleet_generation,state,tenant_snapshot,target_slot)
         values($1,$2,$3,1,'active','[{}]','green')",
    )
    .bind(fleet_run)
    .bind(&release_id)
    .bind(control_operation)
    .execute(store.pool())
    .await
    .expect("insert terminal retention fleet run");
    sqlx::query(
        "insert into control.deployment_driver_operations(
           id,idempotency_key,workshop_id,action,request_digest,state,response)
         values($1,$2,null,'release',$3,'succeeded','{}')",
    )
    .bind(driver_operation)
    .bind(format!("retention-driver-{driver_operation}"))
    .bind("5".repeat(64))
    .execute(store.pool())
    .await
    .expect("insert terminal release driver operation");
    sqlx::query(
        "insert into control.fleet_release_route_snapshots(
           driver_operation_id,fleet_run_id,protocol_version,original_global_fence_token,
           snapshot_count)
         values($1,$2,2,1,1)",
    )
    .bind(driver_operation)
    .bind(fleet_run)
    .execute(store.pool())
    .await
    .expect("insert release route snapshot header");
    let maintenance_selector = format!("generations/release-{}-maintenance", fleet_run.simple());
    let candidate_selector = format!("generations/release-{}-candidate", fleet_run.simple());
    let maintenance_digest = tagged_digest('4');
    let candidate_digest = tagged_digest('3');
    sqlx::query(
        "insert into control.fleet_release_route_publications(
           driver_operation_id,fleet_run_id,protocol_version,original_instance_owner,
           original_execution_token,original_global_lease_token,original_route_lease_token,
           original_global_fence_token,control_operation_id,control_operation_attempt,
           control_operation_lease_owner,target_slot,snapshot_count,phase,
           prior_selector,prior_directory_device,prior_directory_inode,prior_recorded_at,
           maintenance_selector,maintenance_count,maintenance_sealed_count,
           maintenance_route_set_digest,maintenance_directory_device,maintenance_directory_inode,
           maintenance_publication_started_at,maintenance_observed_at,external_effects_started_at,
           candidate_selector,candidate_count,candidate_sealed_count,candidate_route_set_digest,
           candidate_directory_device,candidate_directory_inode,candidate_publication_started_at,
           candidate_observed_at)
         values($1,$2,1,$3,$4,$5,$6,1,$7,1,$8,'green',1,'awaiting_worker_finalize',
                'generations/boot-live',2,3,now()-interval '31 days',$9,1,1,$10,5,7,
                now()-interval '31 days',now()-interval '31 days',now()-interval '31 days',
                $11,1,1,$12,11,13,now()-interval '31 days',now()-interval '31 days')",
    )
    .bind(driver_operation)
    .bind(fleet_run)
    .bind(owner)
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(control_operation)
    .bind(&owner_name)
    .bind(&maintenance_selector)
    .bind(&maintenance_digest)
    .bind(&candidate_selector)
    .bind(&candidate_digest)
    .execute(store.pool())
    .await
    .expect("insert fully sealed release route publication");
    sqlx::query(
        "insert into control.fleet_release_route_publication_completions(
           driver_operation_id,fleet_run_id,candidate_selector,candidate_directory_device,
           candidate_directory_inode,candidate_route_set_digest,target_slot,
           original_global_fence_token,stored_response,completed_at)
         values($1,$2,$3,11,13,$4,'green',1,'{\"evidence\":{}}',now()-interval '31 days')",
    )
    .bind(driver_operation)
    .bind(fleet_run)
    .bind(&candidate_selector)
    .bind(&candidate_digest)
    .execute(store.pool())
    .await
    .expect("materialize eligible release-retention subjects");

    let request = RetentionClaimRequest {
        driver_operation_id: driver_operation,
        overlay_kind: "maintenance",
        instance_owner: owner,
        claim_token: token,
        ttl_seconds: 90,
    };
    let acquired = claim_release_retention(&store, &request)
        .await
        .expect("acquire eligible release-retention subject");
    assert_eq!(acquired.outcome, "acquired");
    let fence = acquired.claim_fence.expect("acquired claim fence");
    assert_eq!(acquired.fleet_run_id, Some(fleet_run));
    assert_eq!(
        acquired.selector.as_deref(),
        Some(maintenance_selector.as_str())
    );
    let replayed = claim_release_retention(&store, &request)
        .await
        .expect("replay exact release-retention claim");
    assert_eq!(replayed.outcome, "replay");
    assert_eq!(replayed.claim_fence, Some(fence));
    let evidence = serde_json::json!({
        "protocol_version": 1,
        "driver_operation_id": driver_operation,
        "overlay_kind": "maintenance",
        "claim_fence": fence,
        "resolution": "already_absent",
        "selector": maintenance_selector,
        "expected_intent": acquired.expected_intent.expect("claim intent"),
        "expected_identity": acquired.expected_identity.expect("claim identity"),
        "observed_current_selector": candidate_selector,
        "observed_current_identity": {
            "protocol_version": 1,
            "fleet_run_id": fleet_run,
            "driver_operation_id": driver_operation,
            "original_global_fence_token": 1,
            "overlay_kind": "candidate",
            "route_set_digest": candidate_digest,
            "target_slot": "green",
        },
        "target_present": false,
        "observed_target_device": null,
        "observed_target_inode": null,
        "mismatch_kind": null,
        "observed_target_identity": null,
    });
    let lease = RetentionClaimLease {
        driver_operation_id: driver_operation,
        overlay_kind: "maintenance",
        instance_owner: owner,
        claim_token: token,
        claim_fence: fence,
        ttl_seconds: 90,
    };
    assert!(
        renew_release_retention(&store, &lease)
            .await
            .expect("renew exact release-retention claim")
    );
    for substituted in [
        RetentionClaimLease {
            driver_operation_id: driver_operation,
            overlay_kind: "maintenance",
            instance_owner: Uuid::new_v4(),
            claim_token: token,
            claim_fence: fence,
            ttl_seconds: 90,
        },
        RetentionClaimLease {
            driver_operation_id: driver_operation,
            overlay_kind: "maintenance",
            instance_owner: owner,
            claim_token: Uuid::new_v4(),
            claim_fence: fence,
            ttl_seconds: 90,
        },
        RetentionClaimLease {
            driver_operation_id: driver_operation,
            overlay_kind: "maintenance",
            instance_owner: owner,
            claim_token: token,
            claim_fence: fence + 1,
            ttl_seconds: 90,
        },
    ] {
        assert!(
            !renew_release_retention(&store, &substituted)
                .await
                .expect("reject substituted release-retention authority")
        );
        assert_eq!(
            finish_release_retention(&store, &substituted, "already_absent", &evidence)
                .await
                .expect("reject substituted release-retention completion authority"),
            "claim_lost"
        );
    }
    assert_eq!(
        finish_release_retention(&store, &lease, "already_absent", &evidence)
            .await
            .expect("finish exact release-retention claim"),
        "already_absent"
    );
    assert_eq!(
        finish_release_retention(&store, &lease, "already_absent", &evidence)
            .await
            .expect("replay exact release-retention completion"),
        "replay"
    );
    let mut changed_evidence = evidence.clone();
    changed_evidence["observed_current_selector"] = serde_json::json!("generations/boot-other");
    assert_eq!(
        finish_release_retention(&store, &lease, "already_absent", &changed_evidence)
            .await
            .expect("reject changed release-retention completion evidence"),
        "conflict"
    );
    let stored = sqlx::query_as::<_, (i64, serde_json::Value)>(
        "select count(*) over(),evidence
           from control.fleet_release_generation_retention_attempts
          where driver_operation_id=$1 and overlay_kind='maintenance'",
    )
    .bind(driver_operation)
    .fetch_one(store.pool())
    .await
    .expect("read immutable release-retention completion evidence");
    assert_eq!(stored, (1, evidence));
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

fn signed_evidence(character: char) -> serde_json::Value {
    let subject = tagged_digest(character);
    serde_json::json!({
        "reference": format!("registry.example/evidence@{subject}"),
        "subject_digest": subject,
        "sha256_digest": tagged_digest('f'),
    })
}

fn fleet_release_manifest(release_id: &str) -> (serde_json::Value, String) {
    let platform = serde_json::json!({"os":"linux","architecture":"amd64"});
    let runtime_subject = tagged_digest('1');
    let runtime_manifest = tagged_digest('2');
    let runtime_config = tagged_digest('3');
    let extension_subject = tagged_digest('4');
    let extension_manifest = tagged_digest('5');
    let extension_config = tagged_digest('6');
    let payload = tagged_digest('7');
    let qualified = serde_json::json!({
        "official_source_ref": format!("docker.io/library/odoo@{runtime_subject}"),
        "deployment_ref": format!("docker.io/library/odoo@{runtime_subject}"),
        "subject_digest": runtime_subject,
        "subject_kind": "image_index",
        "platform": platform,
        "manifest_digest": runtime_manifest,
        "config_digest": runtime_config,
    });
    let addons = serde_json::json!({"mb_control_bridge":"19.0.1.0.0"});
    let pair_input = serde_json::json!({
        "runtime": qualified,
        "extension": {
            "subject_digest": extension_subject,
            "manifest_digest": extension_manifest,
            "config_digest": extension_config,
        },
        "payload_digest": payload,
        "bridge_contract_digest": tagged_digest('8'),
        "addon_versions": addons,
        "qualification_result": "passed",
    });
    let qualification = format!(
        "sha256:{:x}",
        Sha256::digest(serde_jcs::to_vec(&pair_input).expect("canonical pair input"))
    );
    let manifest = serde_json::json!({
        "schema_version": 2,
        "release_id": release_id,
        "source_commit": "a".repeat(40),
        "built_at": "2026-08-21T12:00:00Z",
        "odoo_runtime": {
            "official_source_ref": format!("docker.io/library/odoo@{runtime_subject}"),
            "deployment_ref": format!("docker.io/library/odoo@{runtime_subject}"),
            "subject_digest": runtime_subject,
            "subject_kind": "image_index",
            "version": "19.0",
            "platforms": [{
                "platform": platform,
                "manifest_digest": runtime_manifest,
                "config_digest": runtime_config,
                "evidence": {
                    "sbom": signed_evidence('9'),
                    "vulnerability_report": signed_evidence('a'),
                    "scanner": "pinned",
                    "advisory_snapshot_at": "2026-08-21T12:00:00Z",
                    "policy_digest": tagged_digest('b'),
                    "sbom_kind": "observed",
                    "capability_checks_digest": tagged_digest('c'),
                },
            }],
        },
        "extension_bundle": {
            "oci_ref": format!("registry.example/extension@{extension_subject}"),
            "subject_digest": extension_subject,
            "subject_kind": "image_index",
            "platforms": [{
                "platform": platform,
                "manifest_digest": extension_manifest,
                "config_digest": extension_config,
                "payload_digest": payload,
                "python_implementation": "cpython",
                "python_abi": "cp312",
                "python_platform": "linux_x86_64",
                "dependency_inventory_digest": tagged_digest('d'),
                "lock_file_digest": tagged_digest('e'),
                "qualified_odoo_runtime": qualified,
                "signature": signed_evidence('b'),
                "sbom": signed_evidence('c'),
                "vulnerability_report": signed_evidence('d'),
            }],
        },
        "pair_qualifications": [{
            "platform": platform,
            "odoo_manifest_digest": runtime_manifest,
            "extension_manifest_digest": extension_manifest,
            "payload_digest": payload,
            "qualification_result": "passed",
            "qualification_digest": qualification,
        }],
        "addons": addons,
        "locked_dependencies": [],
        "upgradeable_from": [],
        "database_runtime_compatibility": {},
        "bridge_contract": "mb_control/v1",
        "bridge_contract_digest": tagged_digest('8'),
        "schema_epoch": 1,
        "change_class": "A",
        "required_postconditions": ["registry_load", "health"],
        "capability_registry_version": 1,
        "admission_signature": signed_evidence('e'),
    });
    (manifest, qualification)
}

async fn startup_projection_set_digest(store: &Store, effect_run_id: Uuid) -> String {
    let rows: Vec<(Uuid, i64, String, String, String, String)> = sqlx::query_as(
        "select workshop_id,generation,projection_digest,disposition,action,rendered_digest
           from control.workshop_route_startup_runtime_reservations
          where effect_run_id=$1 and candidate_recorded_at is not null
          order by workshop_id",
    )
    .bind(effect_run_id)
    .fetch_all(store.pool())
    .await
    .expect("read exact startup candidate set");
    let mut hasher = Sha256::new();
    hasher.update(b"mb-startup-route-generation-v1\0");
    for (workshop, generation, projection, disposition, action, rendered) in rows {
        hasher.update(workshop.as_bytes());
        hasher.update(generation.to_be_bytes());
        for value in [projection, disposition, action, rendered] {
            hasher.update(
                u32::try_from(value.len())
                    .expect("bounded startup digest field")
                    .to_be_bytes(),
            );
            hasher.update(value.as_bytes());
        }
    }
    format!("sha256:{:x}", hasher.finalize())
}

async fn store() -> Store {
    let url = std::env::var(DATABASE_URL).expect("disposable CONTROL_TEST_DATABASE_URL");
    Store::connect(&url).await.expect("connect to PostgreSQL")
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn active_runtime_adapters_select_the_exact_paired_and_retained_slots() {
    let store = store().await;
    assert!(
        active_odoo_artifacts(&store)
            .await
            .expect("read absent active Odoo pair")
            .is_none()
    );

    let release_id = "odoo-2026.09.08-abcdef0";
    let runtime_subject = format!("sha256:{}", "1".repeat(64));
    let extension_subject = format!("sha256:{}", "2".repeat(64));
    let manifest = serde_json::json!({"fixture":"active-odoo-pair"});
    sqlx::query(
        "insert into control.application_releases(
           id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,
           odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,
           compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,
           manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,status,
           publication_idempotency_key,publication_request_digest)
         values($1,$2,'19.0',$3,$4,'{}','{}','[{}]',$5,'{}','{}','mb_control/v1',1,'A','[]',
           $6,'oci://signature','oci://extension-signature','oci://sbom',now(),'active',$7,$8)",
    )
    .bind(release_id)
    .bind("c".repeat(40))
    .bind(&runtime_subject)
    .bind(&extension_subject)
    .bind(format!("sha256:{}", "3".repeat(64)))
    .bind(&manifest)
    .bind(format!("driver-services/{release_id}"))
    .bind(vec![1_u8; 32])
    .execute(store.pool())
    .await
    .expect("insert active application release");
    let extension_volume = "mb-ext-1111111111111111-2222222222222222";
    sqlx::query(
        "insert into control.runtime_release_slots(
           runtime_key,slot,release_id,state,odoo_subject_digest,odoo_manifest_digest,
           odoo_config_digest,extension_subject_digest,extension_manifest_digest,
           extension_config_digest,payload_digest,extension_volume,pair_qualification_digest,
           bridge_contract_digest,installed_addon_versions,started_at,verified_at,activated_at,evidence)
         values('shared-odoo','blue',$1,'active',$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'{}',
           now(),now(),now(),'{}')",
    )
    .bind(release_id)
    .bind(&runtime_subject)
    .bind(format!("sha256:{}", "4".repeat(64)))
    .bind(format!("sha256:{}", "5".repeat(64)))
    .bind(&extension_subject)
    .bind(format!("sha256:{}", "6".repeat(64)))
    .bind(format!("sha256:{}", "7".repeat(64)))
    .bind(format!("sha256:{}", "8".repeat(64)))
    .bind(extension_volume)
    .bind(format!("sha256:{}", "9".repeat(64)))
    .bind(format!("sha256:{}", "a".repeat(64)))
    .execute(store.pool())
    .await
    .expect("insert active paired Odoo slot");
    assert_eq!(
        retained_slot(&store, "green")
            .await
            .expect("read retained active runtime slot"),
        "blue"
    );
    assert_eq!(
        retained_slot(&store, "future").await,
        Err(RuntimeObservationError::InvalidRequest)
    );
    let artifacts = active_odoo_artifacts(&store)
        .await
        .expect("read active Odoo pair")
        .expect("active Odoo pair exists");
    assert_eq!(
        (
            artifacts.manifest,
            artifacts.runtime_subject_digest,
            artifacts.extension_subject_digest,
            artifacts.extension_volume,
        ),
        (
            manifest,
            runtime_subject,
            extension_subject,
            extension_volume.to_owned(),
        )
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

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn startup_route_reader_catalog_preserves_bounded_gap_free_keyset_contract() {
    let store = store().await;
    let definition = sqlx::query_scalar::<_, String>(
        "select pg_get_functiondef(
           'control.read_startup_route_rebuild_batch(uuid,uuid,uuid,uuid,bigint,uuid,integer)'
           ::regprocedure)",
    )
    .fetch_one(store.pool())
    .await
    .expect("read installed route reader definition");
    let normalized: String = definition.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        normalized.contains("p_after_workshop is null or reservation.workshop_id>p_after_workshop")
    );
    assert!(normalized.contains("order by reservation.workshop_id limit p_limit"));
    assert!(normalized.contains("p_limit between 1 and 500"));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn read_adapters_bind_postgres_types_and_validate_returned_identities() {
    let store = store().await;
    let connected = connected_identity(store.pool())
        .await
        .expect("read connected identity");
    assert!(!connected.current_user.is_empty());

    let release_count = release_executor_count(store.pool(), "mb-release-v1-bind-check")
        .await
        .expect("bind release application name");
    let driver_count = active_driver_count(store.pool(), "mb-driver-v1-bind-check")
        .await
        .expect("bind driver application name");
    assert!(release_count >= 0 && driver_count >= 0);

    let rows = discover(&store, None, 1)
        .await
        .expect("bind recovery page cursor and bound");
    assert!(rows.len() <= 1);

    assert!(matches!(
        release(&store, RELEASE_ID).await,
        Err(FleetStateError::InvalidOutcome)
    ));
    assert!(matches!(
        fleet_run(&store, Uuid::new_v4(), RELEASE_ID, 1).await,
        Err(FleetStateError::InvalidOutcome)
    ));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn executor_observers_match_exact_postgres_application_names() {
    let store = store().await;
    let url = std::env::var(DATABASE_URL).expect("disposable CONTROL_TEST_DATABASE_URL");
    let release_name = "mb-release-v1-exact-observation";
    let release_options = url
        .parse::<PgConnectOptions>()
        .expect("parse release observer database URL")
        .application_name(release_name);
    let release_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(release_options)
        .await
        .expect("connect exact release executor");
    let _release_connection = release_pool.acquire().await.expect("hold release executor");
    assert_eq!(
        release_executor_count(store.pool(), release_name).await,
        Ok(1)
    );
    assert_eq!(
        release_executor_count(store.pool(), "mb-release-v1-other").await,
        Ok(0)
    );

    let driver_name = "mb-driver-v1-exact-observation";
    let driver_options = url
        .parse::<PgConnectOptions>()
        .expect("parse driver observer database URL")
        .application_name(driver_name);
    let driver_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(driver_options)
        .await
        .expect("connect exact driver executor");
    let mut driver_connection = driver_pool.acquire().await.expect("hold driver executor");
    assert_eq!(active_driver_count(store.pool(), driver_name).await, Ok(0));
    sqlx::query("begin")
        .execute(&mut *driver_connection)
        .await
        .expect("leave exact driver executor in transaction");
    assert_eq!(active_driver_count(store.pool(), driver_name).await, Ok(1));
    assert_eq!(
        active_driver_count(store.pool(), "mb-driver-v1-other").await,
        Ok(0)
    );
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn malformed_authority_and_unbounded_values_are_rejected_before_sql() {
    let store = store().await;
    assert_eq!(
        release_executor_count(store.pool(), &"x".repeat(64)).await,
        Err(ExecutorObservationError::InvalidRequest)
    );
    assert_eq!(
        database_acl_matches(store.pool(), "bad-role", "control_test").await,
        Err(RuntimeObservationError::InvalidRequest)
    );

    let tenant_request = TenantRequest {
        reconciliation_id: Uuid::nil(),
        instance_owner: Uuid::new_v4(),
        execution_token: Uuid::new_v4(),
        fleet_run_id: Uuid::new_v4(),
        release_id: RELEASE_ID,
        control_operation_id: Uuid::new_v4(),
        driver_operation_id: Uuid::new_v4(),
        original_instance_owner: Uuid::new_v4(),
        original_global_fence_token: 1,
    };
    assert!(matches!(
        tenants(&store, &tenant_request).await,
        Err(RuntimeObservationError::InvalidRequest)
    ));

    let claim_request = ClaimRequest {
        publication_id: Uuid::nil(),
        reconciliation_operation_id: Uuid::new_v4(),
        reconciliation_operation_attempt: 1,
        reconciliation_operation_owner: "worker",
        reconciliation_owner: Uuid::new_v4(),
        reconciliation_token: Uuid::new_v4(),
        ttl_seconds: 60,
    };
    assert!(matches!(
        claim(&store, &claim_request).await,
        Err(RouteSetRecoveryError::InvalidRequest)
    ));

    let publication_id = Uuid::new_v4();
    let selector = format!("generations/route-{}-projection", publication_id.simple());
    let invalid_lease = PublicationLease {
        publication_id,
        driver_operation_id: Uuid::new_v4(),
        publication_kind: "projection",
        target_workshop_id: Uuid::new_v4(),
        target_projection_generation: 1,
        target_projection_digest: DIGEST,
        instance_owner: Uuid::new_v4(),
        execution_token: Uuid::new_v4(),
        global_lease_token: Uuid::new_v4(),
        route_lease_token: Uuid::new_v4(),
        global_fence_token: 0,
        target_route_fence_token: 1,
        selector: &selector,
        snapshot_count: 1,
        ttl_seconds: 60,
    };
    assert!(matches!(
        renew(&store, &invalid_lease).await,
        Err(RouteSetPublicationError::InvalidRequest)
    ));

    let startup_effect_run = Uuid::new_v4();
    let startup_lease = StartupLease {
        effect_run_id: startup_effect_run,
        instance_owner: Uuid::new_v4(),
        execution_token: Uuid::new_v4(),
        global_lease_token: Uuid::new_v4(),
        route_lease_token: Uuid::new_v4(),
        global_fence_token: 0,
        reserved_count: 1,
        staging_selector: format!("generations/startup-{startup_effect_run}"),
        active_runtime: None,
        fleet_release_unresolved: false,
    };
    assert!(matches!(
        renew_startup(&store, &startup_lease, 60).await,
        Err(StartupPublicationError::InvalidRequest)
    ));

    let authority = Authority {
        id: Uuid::nil(),
        instance_owner: Uuid::new_v4(),
        execution_token: Uuid::new_v4(),
    };
    assert!(matches!(
        finish_fleet(&store, &authority, "inconclusive", None).await,
        Err(FleetStateError::InvalidRequest)
    ));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn invalid_admission_is_stable_and_does_not_create_a_replay_receipt() {
    let store = store().await;
    let operation = Uuid::new_v4();
    let workshop = Uuid::new_v4();
    let idempotency_key = format!("driver-adapter-pg/{operation}");
    let request = AdmissionRequest {
        control_operation_id: operation,
        control_operation_attempt: 1,
        control_operation_owner: "driver-adapter-pg",
        workshop_id: workshop,
        publication_kind: "projection",
        idempotency_key: &idempotency_key,
        request_digest: BARE_DIGEST,
        projection_generation: 1,
        projection_digest: DIGEST,
        instance_owner: Uuid::new_v4(),
        execution_token: Uuid::new_v4(),
        global_lease_token: Uuid::new_v4(),
        route_lease_token: Uuid::new_v4(),
        ttl_seconds: 60,
    };
    let first = admit(&store, &request)
        .await
        .expect("closed admission result");
    let second = admit(&store, &request).await.expect("stable retry result");
    assert_eq!(first.outcome, second.outcome);

    let durable_count: i64 = sqlx::query_scalar(
        "select count(*) from control.workshop_route_set_publications where control_operation_id=$1",
    )
    .bind(operation)
    .fetch_one(store.pool())
    .await
    .expect("check failed admission rollback");
    assert_eq!(durable_count, 0);

    let result_request = ResultRequest {
        control_operation_id: operation,
        workshop_id: workshop,
        idempotency_key: &idempotency_key,
        request_digest: BARE_DIGEST,
        expected_generation: 1,
        expected_projection_digest: DIGEST,
        expected_disposition: "present",
    };
    let result = read_result(&store, &result_request)
        .await
        .expect("read result with exact bind order");
    assert_eq!(result.outcome, "absent");
    assert_eq!(result.response, None);

    assert!(!matches!(first.outcome.as_str(), "acquired" | "replay"));
    assert!(!matches!(second.outcome.as_str(), "acquired" | "replay"));
    assert!(!matches!(
        read_result(
            &store,
            &ResultRequest {
                request_digest: "not-a-digest",
                ..result_request
            }
        )
        .await,
        Ok(_) | Err(RouteSetPublicationError::InvalidOutcome)
    ));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn route_publication_mutation_replay_and_fences_are_enforced_end_to_end() {
    let store = store().await;
    sqlx::query("truncate table control.application_releases,control.runtime_release_slots,control.workshop_route_effect_runs,control.workshops cascade")
        .execute(store.pool())
        .await
        .expect("isolate disposable database fixture");
    sqlx::query(
        "insert into control.deployment_driver_resource_leases(resource_key,state,fence_token)
         values('runtime/shared-odoo','idle',0)",
    )
    .execute(store.pool())
    .await
    .expect("restore global idle lease after fixture isolation");
    sqlx::query(
        "insert into control.capability_registry_versions(version,source_digest)
         values(1,$1) on conflict (version) do nothing",
    )
    .bind(tagged_digest('0'))
    .execute(store.pool())
    .await
    .expect("ensure the referenced capability registry version exists");
    sqlx::query(
        "update control.route_set_publication_protocol_state
         set normal_ready=true,recovery_ready=true,startup_ready=true,release_ready=true,
             mode='generation_v1',activation_epoch=greatest(activation_epoch,1),
             activated_at=coalesce(activated_at,now()),updated_at=now()
         where singleton",
    )
    .execute(store.pool())
    .await
    .expect("activate generation protocol in disposable database");

    let workshop = Uuid::new_v4();
    let other_workshop = Uuid::new_v4();
    let operation = Uuid::new_v4();
    for (id, label) in [(workshop, "target"), (other_workshop, "other")] {
        sqlx::query(
            "insert into control.workshops(id,slug,display_name,time_zone)
             values($1,$2,$3,'UTC')",
        )
        .bind(id)
        .bind(format!("driver-adapter-{}", id.simple()))
        .bind(format!("Driver adapter {label}"))
        .execute(store.pool())
        .await
        .expect("insert workshop fixture");
    }
    sqlx::query(
        "insert into control.operations(id,kind,queue,workshop_id,payload,correlation_id,
           idempotency_key,state,attempt,leased_by,lease_expires_at)
         values($1,'tenant.reconcile','tenant-reconciliation',$2,'{}',$3,$4,
           'in_flight',1,'driver-adapter-pg',now()+interval '10 minutes')",
    )
    .bind(operation)
    .bind(workshop)
    .bind(Uuid::new_v4())
    .bind(format!("driver-adapter-pg/{operation}"))
    .execute(store.pool())
    .await
    .expect("insert leased operation fixture");

    let canonical_projection = |database_id: Uuid, hostname: &str| {
        serde_json::json!({
            "database_id": database_id,
            "database_ref": control_domain::opaque_database_ref(database_id),
            "public_hostname": hostname,
            "paperless_mode": "absent",
            "paperless_hostname": null,
            "custom_hostnames": [],
        })
    };
    let projection_digest = |value: &serde_json::Value| {
        format!(
            "sha256:{:x}",
            Sha256::digest(serde_jcs::to_vec(value).expect("canonical projection"))
        )
    };
    let target_database = Uuid::new_v4();
    let other_database = Uuid::new_v4();
    for (database, owner, hostname) in [
        (target_database, workshop, "target.example.test"),
        (other_database, other_workshop, "other.example.test"),
    ] {
        sqlx::query(
            "insert into control.odoo_databases(
               id,workshop_id,kind,database_ref,public_hostname,label,state,routable)
             values($1,$2,'primary',$3,$4,'Primary','ready',true)",
        )
        .bind(database)
        .bind(owner)
        .bind(control_domain::opaque_database_ref(database))
        .bind(hostname)
        .execute(store.pool())
        .await
        .expect("insert routable database fixture");
    }
    let target_old_projection = canonical_projection(target_database, "old.example.test");
    let target_desired_projection = canonical_projection(target_database, "target.example.test");
    let old_digest = projection_digest(&target_old_projection);
    let desired_digest = projection_digest(&target_desired_projection);
    for (generation, digest, projection) in [
        (1_i64, old_digest.as_str(), &target_old_projection),
        (2_i64, desired_digest.as_str(), &target_desired_projection),
    ] {
        sqlx::query(
            "insert into control.workshop_route_projections(
               workshop_id,generation,projection_digest,projection,source_operation_id,
               source_operation_attempt,disposition)
             values($1,$2,$3,$4,$5,1,'present')",
        )
        .bind(workshop)
        .bind(generation)
        .bind(digest)
        .bind(projection)
        .bind(operation)
        .execute(store.pool())
        .await
        .expect("insert projection fixture");
    }
    let prior_driver: Uuid = sqlx::query_scalar(
        "insert into control.deployment_driver_operations(
           idempotency_key,workshop_id,action,request_digest,state,response,target_key,
           route_generation,route_projection_digest,route_fence_token)
         values($1,$2,'route-project',repeat('5',64),'succeeded','{}',
           'route/'||$2::text,1,$3,1) returning id",
    )
    .bind(format!("driver-adapter-old/{operation}"))
    .bind(workshop)
    .bind(&old_digest)
    .fetch_one(store.pool())
    .await
    .expect("insert prior driver receipt");
    sqlx::query(
        "update control.workshop_route_projection_state set
           desired_generation=2,desired_digest=$2,desired_disposition='present',
           applied_generation=1,applied_digest=$3,applied_disposition='present',
           applied_rendered_digest=$4,applied_driver_operation_id=$5,applied_fence_token=1
         where workshop_id=$1",
    )
    .bind(workshop)
    .bind(&desired_digest)
    .bind(&old_digest)
    .bind(format!("sha256:{}", "3".repeat(64)))
    .bind(prior_driver)
    .execute(store.pool())
    .await
    .expect("seed projection state");

    let other_operation = Uuid::new_v4();
    sqlx::query(
        "insert into control.operations(id,kind,queue,workshop_id,payload,correlation_id,
           idempotency_key,state,attempt,leased_by,lease_expires_at)
         values($1,'tenant.reconcile','tenant-reconciliation',$2,'{}',$3,$4,
           'in_flight',1,'other-driver-adapter-pg',now()+interval '10 minutes')",
    )
    .bind(other_operation)
    .bind(other_workshop)
    .bind(Uuid::new_v4())
    .bind(format!("driver-adapter-other/{other_operation}"))
    .execute(store.pool())
    .await
    .expect("insert other tenant operation");
    let other_projection = canonical_projection(other_database, "other.example.test");
    let other_digest = projection_digest(&other_projection);
    sqlx::query(
        "insert into control.workshop_route_projections(
           workshop_id,generation,projection_digest,projection,source_operation_id,
           source_operation_attempt,disposition)
         values($1,1,$2,$3,$4,1,'present')",
    )
    .bind(other_workshop)
    .bind(&other_digest)
    .bind(&other_projection)
    .bind(other_operation)
    .execute(store.pool())
    .await
    .expect("insert other projection");
    let other_driver: Uuid = sqlx::query_scalar(
        "insert into control.deployment_driver_operations(
           idempotency_key,workshop_id,action,request_digest,state,response,target_key,
           route_generation,route_projection_digest,route_fence_token)
         values($1,$2,'route-project',repeat('6',64),'succeeded','{}',
           'route/'||$2::text,1,$3,1) returning id",
    )
    .bind(format!("driver-adapter-other-old/{other_operation}"))
    .bind(other_workshop)
    .bind(&other_digest)
    .fetch_one(store.pool())
    .await
    .expect("insert other driver receipt");
    sqlx::query(
        "update control.workshop_route_projection_state set
           desired_generation=1,desired_digest=$2,desired_disposition='present',
           applied_generation=1,applied_digest=$2,applied_disposition='present',
           applied_rendered_digest=$3,applied_driver_operation_id=$4,applied_fence_token=1
         where workshop_id=$1",
    )
    .bind(other_workshop)
    .bind(&other_digest)
    .bind(format!("sha256:{}", "5".repeat(64)))
    .bind(other_driver)
    .execute(store.pool())
    .await
    .expect("seed other projection state");

    let idempotency_key = format!("driver-adapter-publish/{operation}");
    let owner = Uuid::new_v4();
    let execution_token = Uuid::new_v4();
    let global_token = Uuid::new_v4();
    let route_token = Uuid::new_v4();
    let request = AdmissionRequest {
        control_operation_id: operation,
        control_operation_attempt: 1,
        control_operation_owner: "driver-adapter-pg",
        workshop_id: workshop,
        publication_kind: "projection",
        idempotency_key: &idempotency_key,
        request_digest: BARE_DIGEST,
        projection_generation: 2,
        projection_digest: &desired_digest,
        instance_owner: owner,
        execution_token,
        global_lease_token: global_token,
        route_lease_token: route_token,
        ttl_seconds: 300,
    };
    let acquired = admit(&store, &request).await.expect("acquire publication");
    assert_eq!(acquired.outcome, "acquired");
    let replay = admit(&store, &request)
        .await
        .expect("read committed admission receipt");
    assert_eq!(replay.outcome, "replay");
    assert_eq!(replay.publication_id, acquired.publication_id);
    assert_eq!(replay.driver_operation_id, acquired.driver_operation_id);

    let selector = acquired.selector.as_deref().expect("selector");
    let lease = PublicationLease {
        publication_id: acquired.publication_id.expect("publication id"),
        driver_operation_id: acquired.driver_operation_id.expect("driver operation id"),
        publication_kind: "projection",
        target_workshop_id: workshop,
        target_projection_generation: 2,
        target_projection_digest: &desired_digest,
        instance_owner: owner,
        execution_token,
        global_lease_token: global_token,
        route_lease_token: route_token,
        global_fence_token: acquired.global_fence_token.expect("global fence"),
        target_route_fence_token: acquired.target_route_fence_token.expect("route fence"),
        selector,
        snapshot_count: acquired.snapshot_count.expect("snapshot count"),
        ttl_seconds: 300,
    };
    assert!(renew(&store, &lease).await.expect("renew exact authority"));
    let stale = PublicationLease {
        publication_id: lease.publication_id,
        driver_operation_id: lease.driver_operation_id,
        publication_kind: lease.publication_kind,
        target_workshop_id: lease.target_workshop_id,
        target_projection_generation: lease.target_projection_generation,
        target_projection_digest: lease.target_projection_digest,
        instance_owner: lease.instance_owner,
        execution_token: lease.execution_token,
        global_lease_token: lease.global_lease_token,
        route_lease_token: lease.route_lease_token,
        global_fence_token: lease.global_fence_token,
        target_route_fence_token: lease.target_route_fence_token + 1,
        selector: lease.selector,
        snapshot_count: lease.snapshot_count,
        ttl_seconds: lease.ttl_seconds,
    };
    assert!(!renew(&store, &stale).await.expect("reject stale fence"));

    let prior_effect_run = Uuid::new_v4();
    let prior_selector = format!("generations/startup-{prior_effect_run}");
    let prior_identity = serde_json::json!({
        "effect_run_id": prior_effect_run,
        "sealed_digest": format!("sha256:{}", "6".repeat(64)),
    });
    assert_eq!(
        record_prior(
            &store,
            &lease,
            &PriorEvidence {
                selector: &prior_selector,
                directory_device: 10,
                directory_inode: 20,
                loaded_identity: Some(&prior_identity),
            },
        )
        .await
        .expect("record prior selector"),
        "recorded"
    );
    let snapshot = read_snapshot(&store, &lease, None, 500)
        .await
        .expect("read immutable fleet snapshot");
    assert_eq!(snapshot.len(), 2);
    let mut target_rendered = None;
    let mut present_count = 0_i32;
    for row in &snapshot {
        let rendered = if row.is_target {
            format!(
                "sha256:{:064x}",
                u128::from_be_bytes(*row.workshop_id.as_bytes())
            )
        } else {
            row.applied_rendered_digest.clone()
        };
        if row.disposition == "present" {
            present_count += 1;
        }
        let entry = EntryEvidence {
            workshop_id: row.workshop_id,
            projection_generation: row.generation,
            projection_digest: &row.projection_digest,
            disposition: &row.disposition,
            applied_rendered_digest: Some(&row.applied_rendered_digest),
            rendered_digest: &rendered,
        };
        assert_eq!(
            record_entry(&store, &lease, &entry)
                .await
                .expect("record snapshot entry"),
            "recorded"
        );
        if row.is_target {
            target_rendered = Some(rendered);
        }
    }
    let route_set_digest: String =
        sqlx::query_scalar("select control.route_set_publication_digest($1)")
            .bind(lease.publication_id)
            .fetch_one(store.pool())
            .await
            .expect("derive canonical set digest from recorded entries");
    let seal_evidence = SealEvidence {
        selector: lease.selector,
        directory_device: 30,
        directory_inode: 40,
        record_count: lease.snapshot_count,
        present_count,
        route_set_digest: &route_set_digest,
    };
    assert_eq!(
        seal(&store, &lease, &seal_evidence)
            .await
            .expect("seal set"),
        "sealed"
    );
    assert_eq!(
        start(&store, &lease).await.expect("start publication"),
        "started"
    );
    let loaded_identity = serde_json::json!({
        "protocol_version": 1,
        "publication_id": lease.publication_id,
        "publication_kind": lease.publication_kind,
        "global_fence_token": lease.global_fence_token,
        "target_workshop_id": lease.target_workshop_id,
        "target_route_fence_token": lease.target_route_fence_token,
        "route_set_digest": route_set_digest,
    });
    assert_eq!(
        observe(
            &store,
            &lease,
            &SelectedGeneration {
                selector: lease.selector,
                directory_device: 30,
                directory_inode: 40,
                loaded_identity: &loaded_identity,
            },
        )
        .await
        .expect("observe selected generation"),
        "observed"
    );
    let target_rendered = target_rendered.expect("target entry rendered digest");
    let target_applied_rendered = format!("sha256:{}", "3".repeat(64));
    let completion = CompletionEvidence {
        route_set_digest: &route_set_digest,
        route_count: lease.snapshot_count,
        present_count,
        directory_device: 30,
        directory_inode: 40,
        target: EntryEvidence {
            workshop_id: workshop,
            projection_generation: 2,
            projection_digest: &desired_digest,
            disposition: "present",
            applied_rendered_digest: Some(&target_applied_rendered),
            rendered_digest: &target_rendered,
        },
    };
    let finished = finish(&store, &lease, &completion)
        .await
        .expect("finish publication");
    assert_eq!(finished.outcome, "completed");
    assert!(finished.response.is_some());
    let stored = read_result(
        &store,
        &ResultRequest {
            control_operation_id: operation,
            workshop_id: workshop,
            idempotency_key: &idempotency_key,
            request_digest: BARE_DIGEST,
            expected_generation: 2,
            expected_projection_digest: &desired_digest,
            expected_disposition: "present",
        },
    )
    .await
    .expect("validate stored completion through the shared response contract");
    assert_eq!(stored.outcome, "completed");
    assert!(
        !quarantine(&store, &lease)
            .await
            .expect("terminal quarantine is rejected")
    );
    sqlx::query(
        "update control.route_set_publication_protocol_state set
           mode='flat_v1',activation_epoch=0,activated_at=null,
           normal_ready=false,recovery_ready=false,startup_ready=false,release_ready=false,
           updated_at=now() where singleton",
    )
    .execute(store.pool())
    .await
    .expect("exercise legacy startup adapter under its owned protocol mode");
    let runtime_release_id = format!("odoo-2026.09.05-{}", operation.simple());
    let runtime_subject = format!("sha256:{}{}", operation.simple(), operation.simple());
    let extension_subject = format!(
        "sha256:{}{}",
        other_operation.simple(),
        other_operation.simple()
    );
    sqlx::query(
        "insert into control.application_releases(
           id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,
           odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,
           compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,
           manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,status,
           publication_idempotency_key,publication_request_digest)
         values($1,$2,'19.0',$3,$4,'{}','{}','[{}]',$5,'{}','{}','mb_control/v1',1,'A','[]',
           '{}','oci://signature','oci://extension-signature','oci://sbom',now(),'prepared',$6,$7)",
    )
    .bind(&runtime_release_id)
    .bind("c".repeat(40))
    .bind(&runtime_subject)
    .bind(&extension_subject)
    .bind(format!("sha256:{}{}", workshop.simple(), workshop.simple()))
    .bind(format!("driver-adapter-release/{operation}"))
    .bind(vec![1_u8; 32])
    .execute(store.pool())
    .await
    .expect("insert prepared release for active runtime");
    sqlx::query(
        "insert into control.runtime_release_slots(
           runtime_key,slot,release_id,state,odoo_subject_digest,odoo_manifest_digest,
           odoo_config_digest,extension_subject_digest,extension_manifest_digest,
           extension_config_digest,payload_digest,extension_volume,pair_qualification_digest,
           bridge_contract_digest,installed_addon_versions,started_at,verified_at,activated_at,evidence)
         values('shared-odoo','blue',$1,'active',$2,$3,$4,$5,$6,$7,$8,
           'mb-ext-1111111111111111-2222222222222222',$9,$10,'{}',now(),now(),now(),$11)",
    )
    .bind(&runtime_release_id)
    .bind(&runtime_subject)
    .bind(format!("sha256:{}", "8".repeat(64)))
    .bind(format!("sha256:{}", "9".repeat(64)))
    .bind(format!("sha256:{}", "a".repeat(64)))
    .bind(format!("sha256:{}", "b".repeat(64)))
    .bind(format!("sha256:{}", "c".repeat(64)))
    .bind(format!("sha256:{}", "d".repeat(64)))
    .bind(format!("sha256:{}", "e".repeat(64)))
    .bind(format!("sha256:{}", "f".repeat(64)))
    .bind(serde_json::json!({
        "runtime_deployment_ref": format!("registry.example/odoo@{runtime_subject}"),
        "runtime_config_digest": format!("sha256:{}", "9".repeat(64)),
    }))
    .execute(store.pool())
    .await
    .expect("insert exact active runtime identity for startup snapshot");

    let startup_owner = Uuid::new_v4();
    let startup_execution = Uuid::new_v4();
    let startup_global = Uuid::new_v4();
    let startup_route = Uuid::new_v4();
    let startup_key = format!("driver-adapter-startup/{operation}");
    let startup_digest = "b".repeat(64);
    let startup = admit_startup(
        &store,
        &StartupAdmission {
            boot_id: Uuid::new_v4(),
            idempotency_key: &startup_key,
            request_digest: &startup_digest,
            instance_owner: startup_owner,
            execution_token: startup_execution,
            global_lease_token: startup_global,
            route_lease_token: startup_route,
            ttl_seconds: 300,
        },
    )
    .await
    .expect("admit startup publication");
    assert_eq!(startup.outcome, "acquired");
    let active_runtime = match (
        startup.active_runtime_slot.clone(),
        startup.active_runtime_release_id.clone(),
        startup.active_runtime_subject_digest.clone(),
        startup.active_runtime_deployment_ref.clone(),
        startup.active_runtime_config_digest.clone(),
        startup.active_runtime_slot_version,
    ) {
        (
            Some(slot),
            Some(release_id),
            Some(subject_digest),
            Some(deployment_ref),
            Some(config_digest),
            Some(slot_version),
        ) => Some(ActiveRuntimeIdentity {
            slot,
            release_id,
            subject_digest,
            deployment_ref,
            config_digest,
            slot_version,
        }),
        (None, None, None, None, None, None) => None,
        _ => panic!("startup returned partial runtime identity"),
    };
    let startup_lease = StartupLease {
        effect_run_id: startup.effect_run_id.expect("startup effect run"),
        instance_owner: startup_owner,
        execution_token: startup_execution,
        global_lease_token: startup_global,
        route_lease_token: startup_route,
        global_fence_token: startup.global_fence_token.expect("startup fence"),
        reserved_count: startup.reserved_count.expect("startup route count"),
        staging_selector: startup.staging_selector.clone().expect("startup selector"),
        active_runtime,
        fleet_release_unresolved: startup
            .fleet_release_unresolved
            .expect("release resolution"),
    };
    assert!(
        renew_startup(&store, &startup_lease, 300)
            .await
            .expect("renew startup")
    );
    let startup_prior = StartupObservation {
        selector: lease.selector,
        directory_device: 30,
        directory_inode: 40,
        effect_run_id: None,
        projection_set_digest: None,
    };
    let recorded_startup = record_startup_prior(&store, &startup_lease, &startup_prior)
        .await
        .expect("record startup prior")
        .expect("startup authority retained");
    assert!(
        begin_startup(&store, &recorded_startup)
            .await
            .expect("begin startup candidate staging")
    );
    let startup_rows = read_startup_batch(&store, &recorded_startup, None, 500)
        .await
        .expect("read bounded startup candidate page");
    assert_eq!(
        startup_rows.len(),
        usize::try_from(startup_lease.reserved_count).expect("bounded reserved count")
    );
    let active_runtime = startup_lease
        .active_runtime
        .as_ref()
        .expect("startup froze the active runtime");
    let mut startup_after = None;
    for row in &startup_rows {
        let rendered_digest = format!(
            "sha256:{:x}",
            Sha256::digest(format!("startup-rendered/{}", row.workshop_id))
        );
        let runtime_evidence = serde_json::json!({
            "effect_run_id": startup_lease.effect_run_id,
            "workshop_id": row.workshop_id,
            "database_id": row.database_id,
            "database_ref": row.database_ref,
            "unresolved_operation": row.unresolved_operation,
            "outcome": "ready",
            "odoo_runtime": {
                "slot": active_runtime.slot,
                "release_id": active_runtime.release_id,
                "subject_digest": active_runtime.subject_digest,
                "deployment_ref": active_runtime.deployment_ref,
                "config_digest": active_runtime.config_digest,
                "slot_version": active_runtime.slot_version,
            },
            "paperless_runtime": null,
            "verified_at": "2026-09-05T12:00:00Z",
        });
        let candidate_evidence = serde_json::json!({
            "effect_run_id": startup_lease.effect_run_id,
            "workshop_id": row.workshop_id,
            "generation": row.generation,
            "projection_digest": row.projection_digest,
            "disposition": row.disposition,
            "action": row.action,
            "route_fence_token": row.route_fence_token,
            "rendered_digest": rendered_digest,
            "runtime_evidence": runtime_evidence,
        });
        assert!(
            record_startup_candidate(
                &store,
                &recorded_startup,
                &StartupCandidate {
                    expected_after: startup_after,
                    workshop_id: row.workshop_id,
                    generation: row.generation,
                    projection_digest: &row.projection_digest,
                    disposition: &row.disposition,
                    action: &row.action,
                    route_fence_token: row.route_fence_token,
                    runtime_outcome: "ready",
                    runtime_evidence: &runtime_evidence,
                    rendered_digest: &rendered_digest,
                    candidate_evidence: &candidate_evidence,
                },
            )
            .await
            .expect("record exact startup candidate")
        );
        startup_after = Some(row.workshop_id);
    }
    let startup_set_digest =
        startup_projection_set_digest(&store, startup_lease.effect_run_id).await;
    assert!(
        seal_startup(
            &store,
            &recorded_startup,
            startup_lease.reserved_count,
            &startup_set_digest,
        )
        .await
        .expect("seal exact startup candidate set")
    );
    assert!(
        start_startup(&store, &recorded_startup, &startup_set_digest)
            .await
            .expect("linearize startup selector publication")
    );
    let startup_observation = StartupObservation {
        selector: &startup_lease.staging_selector,
        directory_device: 50,
        directory_inode: 60,
        effect_run_id: Some(startup_lease.effect_run_id),
        projection_set_digest: Some(&startup_set_digest),
    };
    assert!(
        observe_startup(&store, &recorded_startup, &startup_observation)
            .await
            .expect("observe exact startup selector")
    );
    let startup_response = serde_json::json!({
        "effect_run_id": startup_lease.effect_run_id,
        "global_fence_token": startup_lease.global_fence_token,
        "workshop_count": startup_lease.reserved_count,
        "projection_set_digest": startup_set_digest,
        "gateway_reload_digest": tagged_digest('e'),
    });
    assert!(
        finish_startup(
            &store,
            &recorded_startup,
            &startup_response,
            &startup_set_digest,
        )
        .await
        .expect("finish exact startup publication")
    );
    let interrupted_startup_owner = Uuid::new_v4();
    let interrupted_startup_execution = Uuid::new_v4();
    let interrupted_startup_global = Uuid::new_v4();
    let interrupted_startup_route = Uuid::new_v4();
    let interrupted_startup = admit_startup(
        &store,
        &StartupAdmission {
            boot_id: Uuid::new_v4(),
            idempotency_key: &format!("driver-adapter-interrupted-startup/{operation}"),
            request_digest: &"d".repeat(64),
            instance_owner: interrupted_startup_owner,
            execution_token: interrupted_startup_execution,
            global_lease_token: interrupted_startup_global,
            route_lease_token: interrupted_startup_route,
            ttl_seconds: 300,
        },
    )
    .await
    .expect("admit startup publication that will be interrupted");
    assert_eq!(interrupted_startup.outcome, "acquired");
    let interrupted_startup_run = interrupted_startup
        .effect_run_id
        .expect("interrupted startup effect run");
    sqlx::query(
        "with effect as (
           update control.workshop_route_effect_runs set lease_expires_at=now()-interval '1 second'
           where id=$1
         ), global_lease as (
           update control.deployment_driver_resource_leases
           set lease_expires_at=now()-interval '1 second'
           where resource_key='runtime/shared-odoo'
         ) update control.workshop_route_application_leases
           set lease_expires_at=now()-interval '1 second' where effect_run_id=$1",
    )
    .bind(interrupted_startup_run)
    .execute(store.pool())
    .await
    .expect("expire every interrupted startup authority dimension");
    let startup_reconciliation_owner = Uuid::new_v4();
    let startup_reconciliation_token = Uuid::new_v4();
    let startup_claim_result = claim_startup(
        &store,
        startup_reconciliation_owner,
        startup_reconciliation_token,
        300,
    )
    .await
    .expect("claim the interrupted startup publication");
    assert_eq!(startup_claim_result.outcome(), "acquired");
    assert_eq!(
        startup_claim_result.row().effect_run_id,
        Some(interrupted_startup_run)
    );
    let startup_claim = startup_claim_result
        .acquired_claim()
        .expect("promote only the SQL-bound interrupted claim authority");
    assert!(
        finish_interrupted_startup(
            &store,
            &startup_claim,
            &StartupResolution {
                outcome: "unstarted",
                observation: None,
                response: None,
            },
        )
        .await
        .expect("finish the exact interrupted startup claim")
    );
    sqlx::query(
        "update control.route_set_publication_protocol_state set
           mode='generation_v1',activation_epoch=1,activated_at=now(),
           normal_ready=true,recovery_ready=true,startup_ready=true,release_ready=true,
           updated_at=now() where singleton",
    )
    .execute(store.pool())
    .await
    .expect("restore generation protocol after startup adapter exercise");

    let recovery_operation = Uuid::new_v4();
    let recovery_projection = canonical_projection(target_database, "recovered.example.test");
    let recovery_projection_digest = projection_digest(&recovery_projection);
    sqlx::query(
        "insert into control.operations(id,kind,queue,workshop_id,payload,correlation_id,
           idempotency_key,state,attempt,leased_by,lease_expires_at)
         values($1,'tenant.reconcile','tenant-reconciliation',$2,'{}',$3,$4,
           'in_flight',1,'driver-adapter-recovery-source',now()+interval '10 minutes')",
    )
    .bind(recovery_operation)
    .bind(workshop)
    .bind(Uuid::new_v4())
    .bind(format!(
        "driver-adapter-recovery-source/{recovery_operation}"
    ))
    .execute(store.pool())
    .await
    .expect("insert recovery source operation");
    sqlx::query(
        "insert into control.workshop_route_projections(
           workshop_id,generation,projection_digest,projection,source_operation_id,
           source_operation_attempt,disposition)
         values($1,3,$2,$3,$4,1,'present')",
    )
    .bind(workshop)
    .bind(&recovery_projection_digest)
    .bind(&recovery_projection)
    .bind(recovery_operation)
    .execute(store.pool())
    .await
    .expect("insert interrupted target projection");
    sqlx::query(
        "update control.workshop_route_projection_state set
           desired_generation=3,desired_digest=$2,desired_disposition='present'
         where workshop_id=$1",
    )
    .bind(workshop)
    .bind(&recovery_projection_digest)
    .execute(store.pool())
    .await
    .expect("select interrupted target projection");
    let recovery_key = format!("driver-adapter-recovery-publication/{recovery_operation}");
    let recovery_owner = Uuid::new_v4();
    let recovery_execution = Uuid::new_v4();
    let recovery_global = Uuid::new_v4();
    let recovery_route = Uuid::new_v4();
    let recovery_admission = admit(
        &store,
        &AdmissionRequest {
            control_operation_id: recovery_operation,
            control_operation_attempt: 1,
            control_operation_owner: "driver-adapter-recovery-source",
            workshop_id: workshop,
            publication_kind: "projection",
            idempotency_key: &recovery_key,
            request_digest: &"c".repeat(64),
            projection_generation: 3,
            projection_digest: &recovery_projection_digest,
            instance_owner: recovery_owner,
            execution_token: recovery_execution,
            global_lease_token: recovery_global,
            route_lease_token: recovery_route,
            ttl_seconds: 60,
        },
    )
    .await
    .expect("admit publication that will be interrupted");
    assert_eq!(recovery_admission.outcome, "acquired");
    let recovery_selector = recovery_admission
        .selector
        .as_deref()
        .expect("recovery selector");
    let interrupted_lease = PublicationLease {
        publication_id: recovery_admission
            .publication_id
            .expect("interrupted publication"),
        driver_operation_id: recovery_admission
            .driver_operation_id
            .expect("interrupted driver"),
        publication_kind: "projection",
        target_workshop_id: workshop,
        target_projection_generation: 3,
        target_projection_digest: &recovery_projection_digest,
        instance_owner: recovery_owner,
        execution_token: recovery_execution,
        global_lease_token: recovery_global,
        route_lease_token: recovery_route,
        global_fence_token: recovery_admission
            .global_fence_token
            .expect("interrupted global fence"),
        target_route_fence_token: recovery_admission
            .target_route_fence_token
            .expect("interrupted route fence"),
        selector: recovery_selector,
        snapshot_count: recovery_admission
            .snapshot_count
            .expect("interrupted count"),
        ttl_seconds: 60,
    };
    assert_eq!(
        record_prior(
            &store,
            &interrupted_lease,
            &PriorEvidence {
                selector: lease.selector,
                directory_device: 30,
                directory_inode: 40,
                loaded_identity: Some(&loaded_identity),
            },
        )
        .await
        .expect("record interrupted publication prior"),
        "recorded"
    );
    sqlx::query(
        "with upstream as (
           update control.operations set lease_expires_at=now()-interval '1 second' where id=$1
         ), driver as (
           update control.deployment_driver_operations set lease_expires_at=now()-interval '1 second' where id=$2
         ), global_lease as (
           update control.deployment_driver_resource_leases set lease_expires_at=now()-interval '1 second'
           where resource_key='runtime/shared-odoo'
         ) update control.workshop_route_application_leases
           set lease_expires_at=now()-interval '1 second' where workshop_id=$3",
    )
    .bind(recovery_operation)
    .bind(interrupted_lease.driver_operation_id)
    .bind(workshop)
    .execute(store.pool())
    .await
    .expect("expire all interrupted authority dimensions");
    let reconciliation_operation = Uuid::new_v4();
    let reconciliation_owner = Uuid::new_v4();
    let reconciliation_token = Uuid::new_v4();
    sqlx::query(
        "insert into control.operations(id,kind,queue,workshop_id,payload,correlation_id,
           idempotency_key,state,attempt,leased_by,lease_expires_at)
         values($1,'tenant.reconcile','tenant-reconciliation',$2,$3,$4,$5,
           'in_flight',1,'driver-adapter-recovery',now()+interval '10 minutes')",
    )
    .bind(reconciliation_operation)
    .bind(workshop)
    .bind(serde_json::json!({"route_set_publication_id": interrupted_lease.publication_id,"protocol_version":1}))
    .bind(Uuid::new_v4())
    .bind(format!("driver-adapter-recovery/{reconciliation_operation}"))
    .execute(store.pool())
    .await
    .expect("insert leased reconciliation operation");
    let claimed = claim(
        &store,
        &ClaimRequest {
            publication_id: interrupted_lease.publication_id,
            reconciliation_operation_id: reconciliation_operation,
            reconciliation_operation_attempt: 1,
            reconciliation_operation_owner: "driver-adapter-recovery",
            reconciliation_owner,
            reconciliation_token,
            ttl_seconds: 300,
        },
    )
    .await
    .expect("claim interrupted publication");
    assert_eq!(claimed.outcome, "acquired");
    let recovery_claim = RecoveryClaim {
        publication_id: interrupted_lease.publication_id,
        reconciliation_operation_id: reconciliation_operation,
        reconciliation_operation_attempt: 1,
        reconciliation_operation_owner: "driver-adapter-recovery",
        reconciliation_owner,
        reconciliation_token,
        claim_fence: claimed.claim_fence.expect("claim fence"),
        claim_mode: claimed.claim_mode.as_deref().expect("claim mode"),
        ttl_seconds: 300,
    };
    let discovery_cursor = Uuid::from_u128(
        interrupted_lease
            .publication_id
            .as_u128()
            .checked_sub(1)
            .expect("random publication UUID has a predecessor"),
    );
    let discovered = discover(&store, Some(discovery_cursor), 1)
        .await
        .expect("discover claimed route-set publication");
    assert_eq!(discovered.len(), 1);
    assert_eq!(
        discovered[0].publication_id,
        interrupted_lease.publication_id
    );
    assert_eq!(
        renew_recovery(&store, &recovery_claim)
            .await
            .expect("renew exact recovery claim"),
        "renewed"
    );
    let forged_token_claim = RecoveryClaim {
        publication_id: recovery_claim.publication_id,
        reconciliation_operation_id: recovery_claim.reconciliation_operation_id,
        reconciliation_operation_attempt: recovery_claim.reconciliation_operation_attempt,
        reconciliation_operation_owner: recovery_claim.reconciliation_operation_owner,
        reconciliation_owner: recovery_claim.reconciliation_owner,
        reconciliation_token: Uuid::new_v4(),
        claim_fence: recovery_claim.claim_fence,
        claim_mode: recovery_claim.claim_mode,
        ttl_seconds: recovery_claim.ttl_seconds,
    };
    assert_eq!(
        renew_recovery(&store, &forged_token_claim)
            .await
            .expect("reject forged recovery token"),
        "claim_lost"
    );
    let forged_fence_claim = RecoveryClaim {
        publication_id: recovery_claim.publication_id,
        reconciliation_operation_id: recovery_claim.reconciliation_operation_id,
        reconciliation_operation_attempt: recovery_claim.reconciliation_operation_attempt,
        reconciliation_operation_owner: recovery_claim.reconciliation_operation_owner,
        reconciliation_owner: recovery_claim.reconciliation_owner,
        reconciliation_token: recovery_claim.reconciliation_token,
        claim_fence: recovery_claim.claim_fence + 1,
        claim_mode: recovery_claim.claim_mode,
        ttl_seconds: recovery_claim.ttl_seconds,
    };
    assert_eq!(
        renew_recovery(&store, &forged_fence_claim)
            .await
            .expect("reject forged recovery fence"),
        "claim_lost"
    );
    let claimed_state = match read_recovery_state(&store, &recovery_claim)
        .await
        .expect("read claimed recovery state")
    {
        ReadState::Claimed(state) => state,
        ReadState::ClaimLost => panic!("fresh recovery claim was lost"),
    };
    let recovery_observation = RecoveryObservation {
        resolution_kind: "prior",
        selector: Some(lease.selector),
        directory_device: Some(30),
        directory_inode: Some(40),
        loaded_identity: Some(&loaded_identity),
    };
    let resolution = resolve_observation(
        &store,
        &recovery_claim,
        &claimed_state,
        &recovery_observation,
    )
    .await
    .expect("record exact prior resolution");
    assert_eq!(resolution.outcome, "recorded");
    let resolution_evidence = resolution.evidence.expect("resolution evidence");
    let decision_digest: String = sqlx::query_scalar(
        "with decision as (select encode(public.digest(
           convert_to('mb-route-set-terminal-decision-v1','UTF8')||uuid_send($1::uuid)
           ||int8send($2::bigint)||uuid_send($3::uuid)||int4send(1)
           ||int4send(octet_length(convert_to('driver-adapter-recovery','UTF8')))
           ||convert_to('driver-adapter-recovery','UTF8')||uuid_send($4::uuid)
           ||public.digest(convert_to('mb-route-set-reconciliation-token-v1','UTF8')||uuid_send($5::uuid),'sha256')
           ||int4send(5)||convert_to('prior','UTF8')||int4send(6)||convert_to('accept','UTF8')
           ||public.digest(convert_to($6::jsonb::text,'UTF8'),'sha256'),'sha256'),'hex') digest),
         authorized as (update control.operations set payload=payload||jsonb_build_object(
           'route_set_resolution_claim_fence',$2,'route_set_resolution_kind','prior',
           'route_set_terminal_decision','accept','route_set_terminal_decision_digest',decision.digest)
           from decision where id=$3 returning decision.digest) select digest from authorized",
    )
    .bind(recovery_claim.publication_id)
    .bind(recovery_claim.claim_fence)
    .bind(reconciliation_operation)
    .bind(reconciliation_owner)
    .bind(reconciliation_token)
    .bind(&resolution_evidence)
    .fetch_one(store.pool())
    .await
    .expect("authorize reviewed recovery decision");
    let recovery_finished = finish_recovery(
        &store,
        &recovery_claim,
        &TerminalDecision {
            resolution_kind: "prior",
            decision: "accept",
            decision_digest: &decision_digest,
            evidence: &resolution_evidence,
            state: claimed_state.document(),
        },
    )
    .await
    .expect("finish prior recovery without repeating external effects");
    assert_eq!(recovery_finished.outcome, "completed");

    sqlx::query(
        "update control.route_set_publication_protocol_state set
           mode='flat_v1',activation_epoch=0,activated_at=null,
           normal_ready=false,recovery_ready=false,startup_ready=false,release_ready=false,
           updated_at=now() where singleton",
    )
    .execute(store.pool())
    .await
    .expect("select the fleet reconciliation protocol owned by this adapter");
    let fleet_release_id = format!("odoo-2026.09.05-{}", Uuid::new_v4().simple());
    let (fleet_manifest, pair_qualification_digest) = fleet_release_manifest(&fleet_release_id);
    let fleet_subject_digest = tagged_digest('1');
    let fleet_extension_digest = tagged_digest('4');
    sqlx::query(
        "insert into control.application_releases(
           id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,
           odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,
           compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,
           manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,status,
           publication_idempotency_key,publication_request_digest)
         values($1,$2,'19.0',$3,$4,$5->'odoo_runtime',$5->'extension_bundle',
           $5->'pair_qualifications',$6,$5->'addons',$5->'database_runtime_compatibility',
           $5->>'bridge_contract',1,'A',$5->'required_postconditions',$5,
           'oci://signature','oci://extension-signature','oci://sbom',now(),'prepared',$7,$8)",
    )
    .bind(&fleet_release_id)
    .bind("a".repeat(40))
    .bind(&fleet_subject_digest)
    .bind(&fleet_extension_digest)
    .bind(&fleet_manifest)
    .bind(tagged_digest('0'))
    .bind(format!("driver-adapter-fleet-release/{fleet_release_id}"))
    .bind(vec![2_u8; 32])
    .execute(store.pool())
    .await
    .expect("insert fully typed prepared fleet release");
    let loaded_release = release(&store, &fleet_release_id)
        .await
        .expect("validate persisted release through the typed manifest contract");
    assert_eq!(loaded_release.manifest, fleet_manifest);
    assert_eq!(loaded_release.odoo_subject_digest, fleet_subject_digest);

    let fleet_operation = Uuid::new_v4();
    let fleet_operation_owner = format!("driver-adapter-fleet/{fleet_operation}");
    sqlx::query(
        "insert into control.operations(
           id,kind,queue,payload,correlation_id,idempotency_key,state,attempt,
           max_attempts,leased_by,lease_expires_at)
         values($1,'odoo.release.adopt','release-adoption',$2,$3,$4,
           'in_flight',1,3,$5,now()+interval '10 minutes')",
    )
    .bind(fleet_operation)
    .bind(serde_json::json!({"phase":"adopt","release_id":fleet_release_id}))
    .bind(Uuid::new_v4())
    .bind(format!("driver-adapter-fleet-operation/{fleet_operation}"))
    .bind(&fleet_operation_owner)
    .execute(store.pool())
    .await
    .expect("insert leased fleet adoption operation");
    let adoption_id = Uuid::new_v4();
    let recovery_point_id = Uuid::new_v4();
    let recovery_requester = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(recovery_requester)
        .bind(format!(
            "driver-adapter-{}@example.test",
            recovery_requester.simple()
        ))
        .execute(store.pool())
        .await
        .expect("insert recovery requester");
    sqlx::query(
        "insert into control.workshop_recovery_points(
           id,workshop_id,database_id,kind,label,state,requested_by,ready_at,
           component_scope,verification_state,verified_at)
         values($1,$2,$3,'backup','Fleet adapter recovery','ready',$4,now(),
           array['odoo'],'verified',now())",
    )
    .bind(recovery_point_id)
    .bind(workshop)
    .bind(target_database)
    .bind(recovery_requester)
    .execute(store.pool())
    .await
    .expect("insert verified tenant recovery evidence");
    sqlx::query(
        "insert into control.tenant_release_adoptions(
           id,workshop_id,database_id,release_id,registry_version,state,
           operation_id,backup_recovery_id,target_schema_epoch,verified_at)
         values($1,$2,$3,$4,1,'prepared',$5,$6,1,now())",
    )
    .bind(adoption_id)
    .bind(workshop)
    .bind(target_database)
    .bind(&fleet_release_id)
    .bind(fleet_operation)
    .bind(recovery_point_id)
    .execute(store.pool())
    .await
    .expect("insert prepared tenant adoption");
    let database_ref = control_domain::opaque_database_ref(target_database);
    let tenant_snapshot = serde_json::json!([{
        "workshop_id": workshop,
        "database_id": target_database,
        "database_ref": database_ref,
        "paperless_enabled": false,
    }]);
    let prepared_tenants = serde_json::json!([{
        "adoption_id": adoption_id,
        "workshop_id": workshop,
        "database_id": target_database,
        "database_ref": database_ref,
        "public_hostname": "target.example.test",
    }]);
    let next_fence: i64 = sqlx::query_scalar(
        "select fence_token+1 from control.deployment_driver_resource_leases
         where resource_key='runtime/shared-odoo'",
    )
    .fetch_one(store.pool())
    .await
    .expect("read next global driver fence");
    let fleet_run_id = Uuid::new_v4();
    sqlx::query(
        "insert into control.release_fleet_runs(
           id,release_id,operation_id,fleet_generation,state,tenant_snapshot,
           target_slot,driver_fence_token)
         values($1,$2,$3,7,'activating',$4,'blue',$5)",
    )
    .bind(fleet_run_id)
    .bind(&fleet_release_id)
    .bind(fleet_operation)
    .bind(&tenant_snapshot)
    .bind(next_fence)
    .execute(store.pool())
    .await
    .expect("insert exact fleet run");
    let loaded_run = fleet_run(&store, fleet_run_id, &fleet_release_id, next_fence)
        .await
        .expect("validate exact active fleet run");
    assert_eq!(loaded_run.tenant_snapshot, tenant_snapshot);
    assert_eq!(loaded_run.fleet_generation, 7);
    assert_eq!(loaded_run.operation_id, fleet_operation);

    let fleet_driver_operation = Uuid::new_v4();
    let fleet_idempotency_key = format!("driver-adapter-fleet/{fleet_run_id}");
    let fleet_request_digest = "7".repeat(64);
    sqlx::query(
        "insert into control.deployment_driver_operations(
           id,idempotency_key,workshop_id,action,request_digest,state,safe_error,
           control_operation_id,control_operation_attempt,
           control_operation_lease_owner,target_key,execution_attempt,
           release_executor_protocol_version)
         values($1,$2,null,'release',$3,'in_progress','runtime_outcome_unknown',
           $4,1,$5,$6,1,1)",
    )
    .bind(fleet_driver_operation)
    .bind(&fleet_idempotency_key)
    .bind(&fleet_request_digest)
    .bind(fleet_operation)
    .bind(&fleet_operation_owner)
    .bind(format!("fleet/{fleet_run_id}"))
    .execute(store.pool())
    .await
    .expect("insert quarantined release driver receipt");
    let original_fleet_owner = Uuid::new_v4();
    sqlx::query(
        "update control.deployment_driver_resource_leases set
           state='quarantined',authority_kind='release',fence_token=$1,
           driver_operation_id=$2,effect_run_id=null,lease_owner=$3,
           lease_token=null,lease_expires_at=null,heartbeat_at=now(),
           quarantined_at=now(),safe_error='runtime_outcome_unknown',updated_at=now()
         where resource_key='runtime/shared-odoo'",
    )
    .bind(next_fence)
    .bind(fleet_driver_operation)
    .bind(original_fleet_owner)
    .execute(store.pool())
    .await
    .expect("quarantine exact original fleet authority");
    let intent_id = Uuid::new_v4();
    let driver_action_id = Uuid::new_v4();
    let gateway_digest = tagged_digest('8');
    sqlx::query(
        "insert into control.fleet_activation_intents(
           id,fleet_run_id,release_id,runtime_key,target_slot,
           odoo_subject_digest,extension_subject_digest,pair_qualification_digest,
           prepared_tenants,gateway_configuration_digest,driver_action_id,
           driver_fence_token,gateway_identity_version)
         values($1,$2,$3,'shared-odoo','blue',$4,$5,$6,$7,$8,$9,$10,1)",
    )
    .bind(intent_id)
    .bind(fleet_run_id)
    .bind(&fleet_release_id)
    .bind(&fleet_subject_digest)
    .bind(&fleet_extension_digest)
    .bind(&pair_qualification_digest)
    .bind(&prepared_tenants)
    .bind(&gateway_digest)
    .bind(driver_action_id)
    .bind(next_fence)
    .execute(store.pool())
    .await
    .expect("insert immutable fleet activation identity");
    let fleet_owner = Uuid::new_v4();
    let fleet_token = Uuid::new_v4();
    let fleet_admission = sqlx::query_as::<
        _,
        (
            String,
            Option<Uuid>,
            Option<Uuid>,
            Option<i64>,
            Option<serde_json::Value>,
            Option<serde_json::Value>,
        ),
    >(
        "select outcome,reconciliation_id,driver_operation_id,
                original_fence_token,activation_identity,stored_response
         from control.admit_fleet_release_reconciliation(
           $1,1,$2,$3,$4,$5,$6,$7,$8,120)",
    )
    .bind(fleet_operation)
    .bind(&fleet_operation_owner)
    .bind(&fleet_idempotency_key)
    .bind(format!("fleet/{fleet_run_id}"))
    .bind(fleet_run_id)
    .bind(&fleet_request_digest)
    .bind(fleet_owner)
    .bind(fleet_token)
    .fetch_one(store.pool())
    .await
    .expect("admit exact forward fleet reconciliation");
    assert_eq!(fleet_admission.0, "acquired");
    assert_eq!(fleet_admission.2, Some(fleet_driver_operation));
    assert_eq!(fleet_admission.3, Some(next_fence));
    let fleet_reconciliation_id = fleet_admission.1.expect("fleet reconciliation id");
    let observed_tenants = tenants(
        &store,
        &TenantRequest {
            reconciliation_id: fleet_reconciliation_id,
            instance_owner: fleet_owner,
            execution_token: fleet_token,
            fleet_run_id,
            release_id: &fleet_release_id,
            control_operation_id: fleet_operation,
            driver_operation_id: fleet_driver_operation,
            original_instance_owner: original_fleet_owner,
            original_global_fence_token: next_fence,
        },
    )
    .await
    .expect("observe the exact prepared fleet tenants");
    assert_eq!(observed_tenants.len(), 1);
    assert_eq!(observed_tenants[0].adoption_id, adoption_id);
    assert_eq!(observed_tenants[0].workshop_id, workshop);
    assert_eq!(observed_tenants[0].database_id, target_database);
    assert!(
        observed_tenants[0]
            .component_scope
            .iter()
            .any(|component| component == "odoo")
    );
    let connected = connected_identity(store.pool())
        .await
        .expect("observe PostgreSQL test identity");
    let quoted_database = format!("\"{}\"", connected.current_database.replace('"', "\"\""));
    sqlx::query(AssertSqlSafe(format!(
        "revoke connect on database {quoted_database} from public"
    )))
    .execute(store.pool())
    .await
    .expect("isolate test database ACL");
    let acl_matches = database_acl_matches(
        store.pool(),
        &connected.current_user,
        &connected.current_database,
    )
    .await
    .expect("observe exact runtime database ACL");
    sqlx::query(AssertSqlSafe(format!(
        "grant connect on database {quoted_database} to public"
    )))
    .execute(store.pool())
    .await
    .expect("restore test database ACL");
    assert!(acl_matches);
    let gateway_identity = serde_json::json!({
        "protocol_version": 1,
        "fleet_run_id": fleet_run_id,
        "driver_action_id": driver_action_id,
        "original_driver_fence_token": next_fence,
        "gateway_configuration_digest": gateway_digest,
        "target_slot": "blue",
    });
    let fleet_response = serde_json::json!({
        "evidence": {
            "release_id": fleet_release_id,
            "odoo_subject_digest": fleet_subject_digest,
            "extension_subject_digest": fleet_extension_digest,
            "odoo_manifest_digest": tagged_digest('2'),
            "odoo_config_digest": tagged_digest('3'),
            "extension_manifest_digest": tagged_digest('5'),
            "extension_config_digest": tagged_digest('6'),
            "payload_digest": tagged_digest('7'),
            "extension_volume": "mb-control-ext-1111111111111111-2222222222222222",
            "pair_qualification_digest": pair_qualification_digest,
            "bridge_contract_digest": tagged_digest('8'),
            "installed_addon_versions": {"mb_control_bridge":"19.0.1.0.0"},
            "runtime_key": "shared-odoo",
            "target_slot": "blue",
            "runtime_container": "mb-odoo-blue",
            "runtime_role": "mb_runtime_1111111111111111",
            "runtime_deployment_ref": format!("docker.io/library/odoo@{}", tagged_digest('1')),
            "runtime_config_digest": tagged_digest('9'),
            "prepared_tenants": prepared_tenants,
            "fleet_generation": 7,
            "tenant_snapshot": tenant_snapshot,
            "gateway_configuration_digest": gateway_digest,
            "driver_action_id": driver_action_id,
            "driver_operation_id": fleet_driver_operation,
            "driver_fence_token": next_fence,
            "old_runtime_database_access_revoked": true,
            "tenant_recovery_verified": true,
            "candidate_smoke_verified": true,
            "candidate_restart_policy": "unless-stopped",
            "retained_restart_policy": "no",
        },
        "reconciliation": {
            "id": fleet_reconciliation_id,
            "kind": "fleet_activation_forward",
            "protocol_version": 1,
            "external_executor_quiescent": true,
            "candidate_runtime_verified": true,
            "gateway_identity_verified": true,
            "target_database_access_verified": true,
            "old_runtime_retired": true,
            "forward_only": true,
            "original_executor": {
                "instance_owner": original_fleet_owner,
                "protocol_version": 1,
            },
            "gateway_identity": gateway_identity,
        },
    });
    assert!(
        finish_fleet(
            &store,
            &Authority {
                id: fleet_reconciliation_id,
                instance_owner: fleet_owner,
                execution_token: fleet_token,
            },
            "succeeded",
            Some(&fleet_response),
        )
        .await
        .expect("finish exact forward fleet reconciliation")
    );
    let fleet_terminal: (String, String, bool, bool) = sqlx::query_as(
        "select operation.state,reconciliation.state,
                intent.activated_at is not null,resource.state='idle'
         from control.deployment_driver_operations operation
         join control.fleet_release_reconciliations reconciliation
           on reconciliation.driver_operation_id=operation.id
         join control.fleet_activation_intents intent on intent.id=$2
         join control.deployment_driver_resource_leases resource
           on resource.resource_key='runtime/shared-odoo'
         where operation.id=$1",
    )
    .bind(fleet_driver_operation)
    .bind(intent_id)
    .fetch_one(store.pool())
    .await
    .expect("read terminal fleet reconciliation state");
    assert_eq!(
        fleet_terminal,
        ("succeeded".into(), "succeeded".into(), true, true)
    );

    let mismatch = AdmissionRequest {
        workshop_id: other_workshop,
        ..request
    };
    let mismatch_result = admit(&store, &mismatch)
        .await
        .expect("closed tenant mismatch");
    assert!(!matches!(
        mismatch_result.outcome.as_str(),
        "acquired" | "replay"
    ));
    let mismatched_rows: i64 = sqlx::query_scalar(
        "select count(*) from control.workshop_route_set_publications
         where control_operation_id=$1 and target_workshop_id=$2",
    )
    .bind(operation)
    .bind(other_workshop)
    .fetch_one(store.pool())
    .await
    .expect("verify tenant mismatch rollback");
    assert_eq!(mismatched_rows, 0);
}
