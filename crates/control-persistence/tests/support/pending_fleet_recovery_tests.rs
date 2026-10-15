use super::*;
use control_persistence::driver_release_operation::{
    pending_fleet_recovery_context, reacquire_pending_fleet,
};

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn pending_fleet_recovery_preserves_identity_and_rejects_effects() {
    exercise_pending_fleet_recovery(false).await;
    exercise_pending_fleet_recovery(true).await;
}

async fn exercise_pending_fleet_recovery(effects: bool) {
    let fixture = fixture().await;
    let release_id = format!(
        "odoo-2026.09.08-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    );
    let fleet_run_id = Uuid::new_v4();
    let control_operation_id = Uuid::new_v4();
    let control_owner = format!("tenant-preparation-owner-{}", Uuid::new_v4());
    let requester = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(requester)
        .bind(format!("tenant-preparation-{requester}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert tenant preparation recovery requester");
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
    .bind(format!("tenant-preparation-{control_operation_id}"))
    .bind(&control_owner)
    .execute(fixture.store.pool())
    .await
    .expect("insert tenant preparation operation");
    sqlx::query(
        "insert into control.capability_registry_versions(version,source_digest,active)
         values(1,$1,true)",
    )
    .bind(digest('1'))
    .execute(fixture.store.pool())
    .await
    .expect("insert tenant preparation registry");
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
    .bind("a".repeat(40))
    .bind(digest('2'))
    .bind(digest('3'))
    .bind(digest('4'))
    .bind(json!({"release_id":release_id, "capability_registry_version":1}))
    .bind(format!("tenant-preparation-publish-{release_id}"))
    .bind(vec![8_u8; 32])
    .execute(fixture.store.pool())
    .await
    .expect("insert tenant preparation release");

    let identities = [
        (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        ),
        (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        ),
    ];
    let snapshot = identities
        .iter()
        .map(|(_, workshop_id, database_id, _)| {
            json!({
                "workshop_id":workshop_id,
                "database_id":database_id,
                "database_ref":format!("mb_{}",database_id.simple()),
                "paperless_enabled":false,
            })
        })
        .collect::<Vec<_>>();
    sqlx::query(
        "insert into control.release_fleet_runs(
           id,release_id,operation_id,fleet_generation,state,tenant_snapshot)
         values($1,$2,$3,1,'preparing',$4)",
    )
    .bind(fleet_run_id)
    .bind(&release_id)
    .bind(control_operation_id)
    .bind(json!(snapshot))
    .execute(fixture.store.pool())
    .await
    .expect("insert tenant preparation fleet run");

    let mut tenants = Vec::new();
    for (adoption_id, workshop_id, database_id, recovery_id) in identities {
        let database_ref = format!("mb_{}", database_id.simple());
        let public_hostname = format!("{}.tenant-preparation.example.test", workshop_id.simple());
        sqlx::query(
            "insert into control.workshops(id,slug,display_name,time_zone,status)
             values($1,$2,'Tenant preparation','Europe/Paris','active')",
        )
        .bind(workshop_id)
        .bind(format!("tenant-preparation-{}", workshop_id.simple()))
        .execute(fixture.store.pool())
        .await
        .expect("insert tenant preparation workshop");
        sqlx::query(
            "insert into control.odoo_databases(
               id,workshop_id,kind,database_ref,public_hostname,label,state,routable,last_restored_at)
             values($1,$2,'primary',$3,$4,'Tenant preparation database','ready',true,now())",
        )
        .bind(database_id)
        .bind(workshop_id)
        .bind(&database_ref)
        .bind(&public_hostname)
        .execute(fixture.store.pool())
        .await
        .expect("insert tenant preparation database");
        sqlx::query(
            "insert into control.workshop_recovery_points(
               id,workshop_id,database_id,kind,label,state,storage_ref,requested_by,ready_at,
               component_scope,verification_state,verified_at)
             values($1,$2,$3,'backup','Tenant preparation recovery','queued',nullif($4,$4),$5,null,
                    array['odoo'],'pending',null)",
        )
        .bind(recovery_id)
        .bind(workshop_id)
        .bind(database_id)
        .bind(format!("file:///{recovery_id}.tar"))
        .bind(requester)
        .execute(fixture.store.pool())
        .await
        .expect("insert tenant preparation recovery point");
        sqlx::query(
            "insert into control.tenant_release_adoptions(
               id,workshop_id,database_id,release_id,registry_version,state,operation_id,
               backup_recovery_id,target_schema_epoch)
             values($1,$2,$3,$4,1,'pending',$5,$6,1)",
        )
        .bind(adoption_id)
        .bind(workshop_id)
        .bind(database_id)
        .bind(&release_id)
        .bind(control_operation_id)
        .bind(recovery_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert tenant preparation adoption");
        tenants.push(ReleaseTenant {
            id: adoption_id,
            workshop_id,
            database_id,
            database_ref,
            public_hostname,
            backup_recovery_id: recovery_id,
            component_scope: vec!["odoo".into()],
        });
    }

    let driver_id = Uuid::new_v4();
    let key = format!("tenant-preparation-{fleet_run_id}");
    sqlx::query("insert into control.deployment_driver_operations(id,action,idempotency_key,request_digest,state,safe_error,control_operation_id,control_operation_attempt,control_operation_lease_owner,target_key,execution_attempt,release_executor_protocol_version) values($1,'release',$2,repeat('b',64),'in_progress','runtime_outcome_unknown',$3,1,$4,$5,1,1)")
      .bind(driver_id).bind(&key).bind(control_operation_id).bind(&control_owner).bind(format!("fleet/{fleet_run_id}")).execute(fixture.store.pool()).await.unwrap();
    sqlx::query("update control.deployment_driver_resource_leases set state='quarantined',fence_token=16,driver_operation_id=$1,lease_owner=$2,heartbeat_at=now(),quarantined_at=now(),safe_error='runtime_outcome_unknown' where resource_key='runtime/shared-odoo'")
      .bind(driver_id).bind(Uuid::new_v4()).execute(fixture.store.pool()).await.unwrap();
    sqlx::query("update control.release_fleet_runs set driver_fence_token=16 where id=$1")
        .bind(fleet_run_id)
        .execute(fixture.store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.runtime_release_slots(runtime_key,slot,release_id,state,odoo_subject_digest,odoo_manifest_digest,odoo_config_digest,extension_subject_digest,extension_manifest_digest,extension_config_digest,payload_digest,extension_volume,pair_qualification_digest,bridge_contract_digest,installed_addon_versions,activated_at,evidence) values('shared-odoo','blue',$1,'active',$2,$2,$2,$2,$2,$2,$2,'mb-ext-aaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb',$2,$2,'{}',now(),$3)")
      .bind(&release_id).bind(digest('2')).bind(json!({"runtime_deployment_ref":"image@sha256:prior","runtime_config_digest":digest('3')})).execute(fixture.store.pool()).await.unwrap();
    for tenant in &tenants {
        let source = Uuid::new_v4();
        sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,correlation_id,idempotency_key,state) values($1,'tenant.provision','tenant-provisioning',$2,'{}',$1,$3,'succeeded')").bind(source).bind(tenant.workshop_id).bind(source.to_string()).execute(fixture.store.pool()).await.unwrap();
        let projection = json!({"database_id":tenant.database_id,"database_ref":tenant.database_ref,"public_hostname":tenant.public_hostname,"paperless_mode":"absent","paperless_hostname":null,"custom_hostnames":[]});
        sqlx::query("insert into control.workshop_route_projections(workshop_id,generation,projection_digest,projection,source_operation_id,source_operation_attempt,disposition) values($1,1,$2,$3,$4,1,'present')").bind(tenant.workshop_id).bind(digest('a')).bind(projection).bind(source).execute(fixture.store.pool()).await.unwrap();
        let prior_driver = Uuid::new_v4();
        sqlx::query("insert into control.deployment_driver_operations(id,workshop_id,action,idempotency_key,request_digest,state,response,target_key,route_generation,route_projection_digest,route_fence_token) values($1,$2,'route-project',$3,repeat('c',64),'succeeded','{}',$4,1,$5,4)").bind(prior_driver).bind(tenant.workshop_id).bind(prior_driver.to_string()).bind(format!("route/{}",tenant.workshop_id)).bind(digest('a')).execute(fixture.store.pool()).await.unwrap();
        sqlx::query("insert into control.workshop_route_projection_state(workshop_id,desired_generation,desired_digest,desired_disposition,applied_generation,applied_digest,applied_disposition,applied_rendered_digest,applied_driver_operation_id,applied_fence_token) values($1,1,$2,'present',1,$2,'present',$3,$4,4) on conflict(workshop_id) do update set desired_generation=excluded.desired_generation,desired_digest=excluded.desired_digest,desired_disposition=excluded.desired_disposition,applied_generation=excluded.applied_generation,applied_digest=excluded.applied_digest,applied_disposition=excluded.applied_disposition,applied_rendered_digest=excluded.applied_rendered_digest,applied_driver_operation_id=excluded.applied_driver_operation_id,applied_fence_token=excluded.applied_fence_token").bind(tenant.workshop_id).bind(digest('a')).bind(digest('b')).bind(prior_driver).execute(fixture.store.pool()).await.unwrap();
        sqlx::query("insert into control.workshop_route_application_leases(workshop_id,state,fence_token,initialization_required) values($1,'idle',4,false) on conflict(workshop_id) do update set state='idle',fence_token=4,initialization_required=false").bind(tenant.workshop_id).execute(fixture.store.pool()).await.unwrap();
    }
    let restricted = Store::connect(&format!(
        "{}?options=-c%20role%3Dcontrol_driver_ledger",
        fixture.database_url
    ))
    .await
    .unwrap();
    let target = format!("fleet/{fleet_run_id}");
    let request_digest = "b".repeat(64);
    let request = AdmissionRequest {
        control_operation_id,
        control_operation_attempt: 1,
        control_operation_owner: &control_owner,
        idempotency_key: &key,
        target_key: &target,
        fleet_run_id: Some(fleet_run_id),
        request_digest: &request_digest,
        instance_owner: Uuid::new_v4(),
        execution_token: Uuid::new_v4(),
        resource_lease_token: Uuid::new_v4(),
        ttl_seconds: 300,
    };
    let expected = pending_fleet_recovery_context(&restricted, &request)
        .await
        .unwrap()
        .expect("all pending snapshot eligible");
    let publication = Uuid::new_v4();
    let effect = Uuid::new_v4();
    let observed = json!({"runtime_container_id":"a".repeat(64),"prior_directory_device":1,"prior_directory_inode":2, "prior_selector":format!("generations/route-{}-startup",publication.simple()),"prior_loaded_identity":{"protocol_version":1,"publication_id":publication,"publication_kind":"startup","startup_effect_run_id":effect,"global_fence_token":15,"route_set_digest":digest('c')}});
    let mut wrong = expected.clone();
    wrong["fence_token"] = json!(15);
    assert!(
        reacquire_pending_fleet(&restricted, &request, &wrong, &observed)
            .await
            .unwrap()
            .into_authority()
            .is_none()
    );
    if effects {
        sqlx::query("update control.tenant_release_adoptions set state='isolating',version=version+1 where id=$1").bind(tenants[0].id).execute(fixture.store.pool()).await.unwrap();
        assert!(
            pending_fleet_recovery_context(&restricted, &request)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            reacquire_pending_fleet(&restricted, &request, &expected, &observed)
                .await
                .unwrap()
                .into_authority()
                .is_none()
        );
    } else {
        let recovered = reacquire_pending_fleet(&restricted, &request, &expected, &observed)
            .await
            .unwrap();
        assert_eq!(recovered.reserved_workshops.len(), 2);
        let authority = recovered
            .into_authority()
            .expect("resume exact same operation");
        assert_eq!(authority.driver_operation_id(), driver_id);
        assert_eq!(authority.fence_token(), 17);
        let counts:(i64,i64,i64)=sqlx::query_as("select (select count(*) from control.pending_fleet_release_recoveries),(select count(*) from control.fleet_release_route_snapshot_items),(select count(*) from control.tenant_release_adoptions where state='pending' and version=1)").fetch_one(fixture.store.pool()).await.unwrap();
        assert_eq!(counts, (1, 2, 2));
        let publication =
            control_persistence::driver_release_publication::admit(&restricted, &authority)
                .await
                .unwrap();
        assert_eq!(publication.reserved_workshops.len(), 2);
        assert!(
            reacquire_pending_fleet(&restricted, &request, &expected, &observed)
                .await
                .unwrap()
                .into_authority()
                .is_none()
        );
        assert!(
            sqlx::query("update control.pending_fleet_release_recoveries set recovered_at=now()")
                .execute(fixture.store.pool())
                .await
                .is_err()
        );
    }
    restricted.pool().close().await;
    fixture.cleanup().await;
}
