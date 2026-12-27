use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use control_domain::IntegrationError;
use control_persistence::lifecycle::ErasureReplay;
use control_persistence::privacy_crypto::ErasureSubject;
use control_persistence::route_projection::CommittedRouteProjection;
use control_persistence::{LeasedOperation, Store};
use control_worker::lifecycle::LifecycleEffects;
use control_worker::routes::{ConfirmedRouteApplication, RouteDriver};
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Clone, Copy)]
enum Fault {
    None,
    Tombstone,
    Effect,
    MalformedReceipt,
    ReceiptWrite,
    Finalize,
}

struct RecordingEffects {
    store: Store,
    events: Arc<Mutex<Vec<&'static str>>>,
    fault: Fault,
    recovery: Uuid,
    database: Uuid,
}

struct TombstoneDriver<'a> {
    events: &'a Arc<Mutex<Vec<&'static str>>>,
    fault: Fault,
}

#[derive(Clone, Copy)]
enum RestoreFault {
    None,
    Maintenance,
    Effect,
    /// The safety backup is stored and marked ready, then the restore fails.
    AfterSafetyBackup,
    /// The restore failed and the workshop is back as it was.
    Undone,
    Erasure,
    Exit,
}

struct RestoreEffects {
    store: Store,
    database: Uuid,
    events: Arc<Mutex<Vec<&'static str>>>,
    fault: RestoreFault,
    effect: Uuid,
}

#[async_trait]
impl LifecycleEffects for RestoreEffects {
    async fn apply_tombstone(
        &self,
        _: &LeasedOperation,
        _: Uuid,
        _: &CommittedRouteProjection,
    ) -> Result<ConfirmedRouteApplication, IntegrationError> {
        Err(IntegrationError::ContractDrift)
    }

    async fn enter_maintenance(
        &self,
        _: &LeasedOperation,
        workshop: Uuid,
    ) -> Result<Value, IntegrationError> {
        self.events.lock().unwrap().push("maintenance");
        if matches!(self.fault, RestoreFault::Maintenance) {
            return Err(IntegrationError::Unavailable);
        }
        Ok(
            json!({"outcome":"maintenance","effect_run_id":self.effect,"workshop_id":workshop,"route_present":true,"route_evidence":{"applied":true}}),
        )
    }

    async fn exit_maintenance(
        &self,
        _: &LeasedOperation,
        workshop: Uuid,
        effect: Uuid,
    ) -> Result<Value, IntegrationError> {
        let finalized = sqlx::query_scalar::<_, bool>("select state='ready' and last_restored_at is not null from control.odoo_databases where id=$1 and workshop_id=$2")
            .bind(self.database)
            .bind(workshop)
            .fetch_one(self.store.pool())
            .await
            .map_err(|_| IntegrationError::Unavailable)?;
        if !finalized && !matches!(self.fault, RestoreFault::Undone) {
            return Err(IntegrationError::ContractDrift);
        }
        self.events.lock().unwrap().push("exit");
        if matches!(self.fault, RestoreFault::Exit) {
            return Err(IntegrationError::Unavailable);
        }
        Ok(
            json!({"outcome":"restored","effect_run_id":effect,"workshop_id":workshop,"route_present":true,"route_evidence":{"applied":true}}),
        )
    }

    async fn execute(
        &self,
        operation: &LeasedOperation,
        _: Uuid,
    ) -> Result<Value, IntegrationError> {
        self.events.lock().unwrap().push("restore_effect");
        if matches!(
            self.fault,
            RestoreFault::AfterSafetyBackup | RestoreFault::Undone
        ) {
            // The driver does this itself, before it touches the workshop.
            sqlx::query("update control.workshop_recovery_points set state='ready',storage_ref='opaque/ref',ready_at=now(),verification_state='verified',verified_at=now(),manifest_digest=$2,format_version='mb-workshop-recovery-v2',storage_location='local' where operation_id=$1")
                .bind(operation.id)
                .bind("a".repeat(64))
                .execute(self.store.pool())
                .await
                .unwrap();
        }
        if matches!(self.fault, RestoreFault::AfterSafetyBackup) {
            return Err(IntegrationError::Unavailable);
        }
        if matches!(self.fault, RestoreFault::Undone) {
            return Ok(
                json!({"action":"restore","restore_status":"rolled_back","safe_error":"restore_failed_rolled_back","safety_recovery_point":receipt()}),
            );
        }
        if matches!(self.fault, RestoreFault::Effect) {
            return Err(IntegrationError::Unavailable);
        }
        Ok(
            json!({"action":"restore","restore_status":"restored","safety_recovery_point":receipt()}),
        )
    }

    fn decrypt_subject(&self, _: &ErasureReplay) -> Result<ErasureSubject, IntegrationError> {
        self.events.lock().unwrap().push("decrypt");
        Ok(ErasureSubject {
            control_user_id: Uuid::new_v4(),
            rauthy_subject: "subject".into(),
        })
    }

    async fn replay_erasure(
        &self,
        _: &LeasedOperation,
        _: Uuid,
        _: &ErasureReplay,
        location: &str,
        _: &ErasureSubject,
    ) -> Result<(), IntegrationError> {
        self.events.lock().unwrap().push(if location == "odoo" {
            "erasure_odoo"
        } else {
            "erasure_paperless"
        });
        if matches!(self.fault, RestoreFault::Erasure) {
            return Err(IntegrationError::Unavailable);
        }
        Ok(())
    }
}

#[async_trait]
impl RouteDriver for TombstoneDriver<'_> {
    async fn apply_route(
        &self,
        _: &LeasedOperation,
        workshop: Uuid,
        _: &str,
        payload: &Value,
    ) -> Result<Value, IntegrationError> {
        self.events.lock().unwrap().push("tombstone");
        if matches!(self.fault, Fault::Tombstone) {
            return Err(IntegrationError::Unavailable);
        }
        Ok(json!({
            "outcome":"applied",
            "workshop_id":workshop,
            "route_evidence":{
                "route_generation":payload["route_generation"],
                "disposition":"absent"
            }
        }))
    }
}

fn receipt() -> Value {
    let digest = "a".repeat(64);
    json!({
        "storage_ref":"opaque/ref",
        "size_bytes":42,
        "manifest_digest":digest,
        "format_version":"mb-workshop-recovery-v2",
        "storage_location":"local",
        "source_release":"test-release",
        "retention_days":35,
        "components":[{"name":"odoo-database","path":"db.dump","size_bytes":42,"sha256":digest}]
    })
}

#[async_trait]
impl LifecycleEffects for RecordingEffects {
    async fn apply_tombstone(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        projection: &CommittedRouteProjection,
    ) -> Result<ConfirmedRouteApplication, IntegrationError> {
        let prepared: (String, String, String, String) = sqlx::query_as(
            "select database.state,recovery.state,deletion.state,workshop.status
               from control.odoo_databases database
               join control.workshop_recovery_points recovery on recovery.id=$2
               join control.workshop_deletions deletion on deletion.final_recovery_point_id=recovery.id
               join control.workshops workshop on workshop.id=database.workshop_id
              where database.id=$1 and database.workshop_id=$3",
        )
        .bind(self.database)
        .bind(self.recovery)
        .bind(workshop)
        .fetch_one(self.store.pool())
        .await
        .map_err(|_| IntegrationError::ContractDrift)?;
        if prepared
            != (
                "snapshotting".into(),
                "creating".into(),
                "quarantining".into(),
                "deleting".into(),
            )
            || projection.projection().disposition != "absent"
        {
            return Err(IntegrationError::ContractDrift);
        }
        self.events
            .lock()
            .unwrap()
            .push("prepared_and_tombstone_committed");
        let confirmation = control_worker::routes::apply(
            operation,
            workshop,
            "test-delete",
            control_worker::routes::select_root(projection),
            &TombstoneDriver {
                events: &self.events,
                fault: self.fault,
            },
        )
        .await?;
        self.events.lock().unwrap().push("tombstone_confirmed");
        Ok(confirmation)
    }

    async fn enter_maintenance(
        &self,
        _: &LeasedOperation,
        _: Uuid,
    ) -> Result<Value, IntegrationError> {
        Err(IntegrationError::ContractDrift)
    }

    async fn exit_maintenance(
        &self,
        _: &LeasedOperation,
        _: Uuid,
        _: Uuid,
    ) -> Result<Value, IntegrationError> {
        Err(IntegrationError::ContractDrift)
    }

    async fn execute(&self, _: &LeasedOperation, _: Uuid) -> Result<Value, IntegrationError> {
        if self.events.lock().unwrap().last() != Some(&"tombstone_confirmed") {
            return Err(IntegrationError::ContractDrift);
        }
        self.events.lock().unwrap().push("effect");
        match self.fault {
            Fault::Effect => return Err(IntegrationError::Unavailable),
            Fault::MalformedReceipt => return Ok(json!({"action":"delete"})),
            Fault::ReceiptWrite => {
                sqlx::query(
                    "update control.workshop_recovery_points set state='failed' where id=$1",
                )
                .bind(self.recovery)
                .execute(self.store.pool())
                .await
                .unwrap();
            }
            Fault::Finalize => {
                sqlx::query("update control.odoo_databases set state='failed' where id=$1")
                    .bind(self.database)
                    .execute(self.store.pool())
                    .await
                    .unwrap();
            }
            Fault::None | Fault::Tombstone => {}
        }
        Ok(json!({"action":"delete","recovery_point":receipt()}))
    }

    fn decrypt_subject(&self, _: &ErasureReplay) -> Result<ErasureSubject, IntegrationError> {
        Err(IntegrationError::ContractDrift)
    }

    async fn replay_erasure(
        &self,
        _: &LeasedOperation,
        _: Uuid,
        _: &ErasureReplay,
        _: &str,
        _: &ErasureSubject,
    ) -> Result<(), IntegrationError> {
        Err(IntegrationError::ContractDrift)
    }
}

async fn fixture(store: &Store) -> (Uuid, LeasedOperation, Uuid, Uuid) {
    let workshop = Uuid::new_v4();
    let user = Uuid::new_v4();
    let operation_id = Uuid::new_v4();
    let database = Uuid::new_v4();
    let recovery = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(user)
        .bind(format!("lifecycle-{user}@example.test"))
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone,status) values($1,$2,'Lifecycle ordering','Europe/Paris','restricted')")
        .bind(workshop).bind(format!("lifecycle-{}", workshop.simple())).execute(store.pool()).await.unwrap();
    let payload = json!({"action":"delete","database_id":database,"recovery_point_id":recovery});
    sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,correlation_id,idempotency_key,state,attempt,leased_by,lease_expires_at) values($1,'tenant.lifecycle','tenant-lifecycle',$2,$3,$4,$5,'in_flight',1,'worker',now()+interval '5 minutes')")
        .bind(operation_id).bind(workshop).bind(&payload).bind(Uuid::new_v4()).bind(format!("lifecycle:{operation_id}")).execute(store.pool()).await.unwrap();
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
        .bind(database).bind(workshop).bind(format!("mb_{}", database.simple())).bind(format!("{}.example.test", database.simple())).execute(store.pool()).await.unwrap();
    sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,operation_id,kind,label,state,requested_by) values($1,$2,$3,$4,'backup','Final backup','queued',$5)")
        .bind(recovery).bind(workshop).bind(database).bind(operation_id).bind(user).execute(store.pool()).await.unwrap();
    sqlx::query("insert into control.workshop_deletions(workshop_id,previous_status,requested_by,operation_id,final_recovery_point_id,purge_after) values($1,'restricted',$2,$3,$4,now()+interval '35 days')")
        .bind(workshop).bind(user).bind(operation_id).bind(recovery).execute(store.pool()).await.unwrap();
    (
        workshop,
        LeasedOperation {
            id: operation_id,
            kind: "tenant.lifecycle".into(),
            workshop_id: Some(workshop),
            target_user_id: None,
            desired_epoch: None,
            payload,
            attempt: 1,
            max_attempts: 3,
            leased_by: "worker".into(),
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        },
        database,
        recovery,
    )
}

async fn restore_fixture(store: &Store) -> (Uuid, Uuid, LeasedOperation) {
    let user = Uuid::new_v4();
    let workshop = Uuid::new_v4();
    let database = Uuid::new_v4();
    let source = Uuid::new_v4();
    let safety = Uuid::new_v4();
    let operation_id = Uuid::new_v4();
    let request = Uuid::new_v4();
    let tombstone = Uuid::new_v4();
    let replay = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(user)
        .bind(format!("restore-{user}@example.test"))
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone,status) values($1,$2,'Restore ordering','Europe/Paris','restricted')").bind(workshop).bind(format!("restore-{}", workshop.simple())).execute(store.pool()).await.unwrap();
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)").bind(database).bind(workshop).bind(format!("mb_{}", database.simple())).bind(format!("{}.example.test", database.simple())).execute(store.pool()).await.unwrap();
    let payload = json!({"action":"restore","database_id":database,"recovery_point_id":source,"safety_recovery_point_id":safety,"erasure_replay_required":true});
    sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,correlation_id,idempotency_key,state,attempt,leased_by,lease_expires_at) values($1,'tenant.lifecycle','tenant-lifecycle',$2,$3,$4,$5,'in_flight',1,'worker',now()+interval '5 minutes')").bind(operation_id).bind(workshop).bind(&payload).bind(Uuid::new_v4()).bind(format!("restore:{operation_id}")).execute(store.pool()).await.unwrap();
    sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,kind,label,requested_by,state,storage_ref,ready_at,verification_state,verified_at,manifest_digest,format_version,storage_location) values($1,$2,$3,'backup','Source',$4,'ready','opaque/source',now(),'verified',now(),$5,'mb-workshop-recovery-v2','local')").bind(source).bind(workshop).bind(database).bind(user).bind("a".repeat(64)).execute(store.pool()).await.unwrap();
    sqlx::query("insert into control.workshop_recovery_points(id,workshop_id,database_id,operation_id,kind,label,requested_by,state) values($1,$2,$3,$4,'backup','Safety',$5,'queued')").bind(safety).bind(workshop).bind(database).bind(operation_id).bind(user).execute(store.pool()).await.unwrap();
    sqlx::query("insert into control.data_subject_requests(id,subject_user_id,request_type,status) values($1,$2,'erasure','executing')").bind(request).bind(user).execute(store.pool()).await.unwrap();
    sqlx::query("insert into control.erasure_tombstones(id,subject_key,subject_user_id,workshop_id,source_request_id,required_locations,state) values($1,$2,$3,$4,$5,array['odoo','paperless'],'pending')").bind(tombstone).bind(Uuid::new_v4()).bind(user).bind(workshop).bind(request).execute(store.pool()).await.unwrap();
    sqlx::query("insert into control.erasure_subject_lookups(tombstone_id,key_id,nonce,ciphertext) values($1,'lookup-1',$2,$3)").bind(tombstone).bind(vec![0_u8;12]).bind(vec![0_u8;17]).execute(store.pool()).await.unwrap();
    sqlx::query("insert into control.erasure_restore_replays(id,tombstone_id,recovery_point_id,operation_id,workshop_id,required_locations) values($1,$2,$3,$4,$5,array['odoo','paperless'])").bind(replay).bind(tombstone).bind(source).bind(operation_id).bind(workshop).execute(store.pool()).await.unwrap();
    (
        workshop,
        database,
        LeasedOperation {
            id: operation_id,
            kind: "tenant.lifecycle".into(),
            workshop_id: Some(workshop),
            target_user_id: None,
            desired_epoch: None,
            payload,
            attempt: 1,
            max_attempts: 3,
            leased_by: "worker".into(),
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        },
    )
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn restore_runs_real_maintenance_erasure_and_exit_path_with_failure_short_circuiting() {
    let url = std::env::var("CONTROL_TEST_DATABASE_URL").expect("disposable database URL");
    let store = Store::connect(&url).await.unwrap();
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator.run(store.pool()).await.unwrap();
    for (fault, expected) in [
        (RestoreFault::Maintenance, vec!["maintenance"]),
        (RestoreFault::Effect, vec!["maintenance", "restore_effect"]),
        (
            RestoreFault::Erasure,
            vec!["maintenance", "restore_effect", "decrypt", "erasure_odoo"],
        ),
        (
            RestoreFault::Exit,
            vec![
                "maintenance",
                "restore_effect",
                "decrypt",
                "erasure_odoo",
                "erasure_paperless",
                "exit",
            ],
        ),
    ] {
        let (workshop, database, operation) = restore_fixture(&store).await;
        let events = Arc::new(Mutex::new(Vec::new()));
        let result = control_worker::lifecycle::run(
            &store.worker_tenant_scope(),
            workshop,
            &operation,
            &RestoreEffects {
                store: store.clone(),
                database,
                events: events.clone(),
                fault,
                effect: Uuid::new_v4(),
            },
        )
        .await;
        assert!(result.is_err());
        assert_eq!(*events.lock().unwrap(), expected);
        let durable = sqlx::query_as::<_, (String, bool)>(
            "select state,last_restored_at is not null from control.odoo_databases where id=$1",
        )
        .bind(database)
        .fetch_one(store.pool())
        .await
        .unwrap();
        if matches!(fault, RestoreFault::Exit) {
            assert_eq!(durable, ("ready".into(), true));
            // Only leaving maintenance is left to do: nothing is restored twice.
            let events = Arc::new(Mutex::new(Vec::new()));
            control_worker::lifecycle::run(
                &store.worker_tenant_scope(),
                workshop,
                &operation,
                &RestoreEffects {
                    store: store.clone(),
                    database,
                    events: events.clone(),
                    fault: RestoreFault::None,
                    effect: Uuid::new_v4(),
                },
            )
            .await
            .unwrap();
            assert_eq!(*events.lock().unwrap(), ["maintenance", "exit"]);
        } else {
            assert_eq!(durable, ("restoring".into(), false));
            assert!(!events.lock().unwrap().contains(&"exit"));
        }
    }
    let (workshop, database, operation) = restore_fixture(&store).await;
    let events = Arc::new(Mutex::new(Vec::new()));
    control_worker::lifecycle::run(
        &store.worker_tenant_scope(),
        workshop,
        &operation,
        &RestoreEffects {
            store: store.clone(),
            database,
            events: events.clone(),
            fault: RestoreFault::None,
            effect: Uuid::new_v4(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        [
            "maintenance",
            "restore_effect",
            "decrypt",
            "erasure_odoo",
            "erasure_paperless",
            "exit"
        ]
    );
    let durable = sqlx::query_as::<_, (String, bool)>(
        "select state,last_restored_at is not null from control.odoo_databases where id=$1",
    )
    .bind(database)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(durable, ("ready".into(), true));
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn a_failed_restore_is_never_reported_as_done() {
    let url = std::env::var("CONTROL_TEST_DATABASE_URL").expect("disposable database URL");
    let store = Store::connect(&url).await.unwrap();
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator.run(store.pool()).await.unwrap();
    let run = async |fault, workshop, database, operation: &LeasedOperation| {
        let events = Arc::new(Mutex::new(Vec::new()));
        let result = control_worker::lifecycle::run(
            &store.worker_tenant_scope(),
            workshop,
            operation,
            &RestoreEffects {
                store: store.clone(),
                database,
                events: events.clone(),
                fault,
                effect: Uuid::new_v4(),
            },
        )
        .await;
        let events = events.lock().unwrap().clone();
        (result, events)
    };
    let restored_during = async |database, operation: Uuid| {
        sqlx::query_as::<_, (String, bool)>("select state,coalesce(last_restored_at>=(select created_at from control.operations where id=$2),false) from control.odoo_databases where id=$1")
            .bind(database)
            .bind(operation)
            .fetch_one(store.pool())
            .await
            .unwrap()
    };

    // The same outcome for a first restore and for a workshop restored before.
    for earlier_restore in [false, true] {
        let (workshop, database, operation) = restore_fixture(&store).await;
        if earlier_restore {
            sqlx::query("update control.odoo_databases set last_restored_at=now()-interval '1 day' where id=$1")
                .bind(database)
                .execute(store.pool())
                .await
                .unwrap();
        }
        for _ in 0..2 {
            let (result, events) = run(
                RestoreFault::AfterSafetyBackup,
                workshop,
                database,
                &operation,
            )
            .await;
            assert_eq!(result, Err(IntegrationError::UnknownOutcome));
            assert_eq!(events, ["maintenance", "restore_effect"]);
            assert_eq!(
                restored_during(database, operation.id).await,
                ("restoring".into(), false)
            );
        }
        let (result, events) = run(RestoreFault::None, workshop, database, &operation).await;
        assert_eq!(result, Ok(()));
        assert_eq!(events[..2], ["maintenance", "restore_effect"]);
        assert_eq!(
            restored_during(database, operation.id).await,
            ("ready".into(), true)
        );

        let (workshop, database, operation) = restore_fixture(&store).await;
        if earlier_restore {
            sqlx::query("update control.odoo_databases set last_restored_at=now()-interval '1 day' where id=$1")
                .bind(database)
                .execute(store.pool())
                .await
                .unwrap();
        }
        // An undone restore ends as a failure and opens the workshop again.
        for _ in 0..2 {
            let (result, events) = run(RestoreFault::Undone, workshop, database, &operation).await;
            assert_eq!(result, Err(IntegrationError::Rejected));
            assert_eq!(events, ["maintenance", "restore_effect", "exit"]);
            assert_eq!(
                restored_during(database, operation.id).await,
                ("ready".into(), false)
            );
        }
        let phase: String =
            sqlx::query_scalar("select progress_phase from control.operations where id=$1")
                .bind(operation.id)
                .fetch_one(store.pool())
                .await
                .unwrap();
        assert_eq!(phase, "restore_undone");

        // A later restore of the same workshop does not make this one succeed.
        sqlx::query("update control.odoo_databases set last_restored_at=now()+interval '1 minute' where id=$1")
            .bind(database)
            .execute(store.pool())
            .await
            .unwrap();
        let (result, _) = run(RestoreFault::Undone, workshop, database, &operation).await;
        assert_eq!(result, Err(IntegrationError::Rejected));
    }
}

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn lifecycle_run_orders_every_boundary_and_post_effect_faults_require_reconciliation() {
    let url = std::env::var("CONTROL_TEST_DATABASE_URL").expect("disposable database URL");
    let store = Store::connect(&url).await.unwrap();
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator.run(store.pool()).await.unwrap();

    for fault in [
        Fault::Tombstone,
        Fault::Effect,
        Fault::MalformedReceipt,
        Fault::ReceiptWrite,
        Fault::Finalize,
    ] {
        let (workshop, operation, database, recovery) = fixture(&store).await;
        let events = Arc::new(Mutex::new(Vec::new()));
        let result = control_worker::lifecycle::run(
            &store.worker_tenant_scope(),
            workshop,
            &operation,
            &RecordingEffects {
                store: store.clone(),
                events: events.clone(),
                fault,
                recovery,
                database,
            },
        )
        .await;
        assert!(matches!(result, Err(IntegrationError::UnknownOutcome)));
        let recorded = events.lock().unwrap().clone();
        assert_eq!(recorded.first(), Some(&"prepared_and_tombstone_committed"));
        assert_eq!(recorded.get(1), Some(&"tombstone"));
        if matches!(fault, Fault::Tombstone) {
            assert_eq!(recorded.len(), 2);
        } else {
            assert_eq!(recorded.get(2), Some(&"tombstone_confirmed"));
            assert_eq!(recorded.get(3), Some(&"effect"));
        }
        let durable: (String, String, String, String) = sqlx::query_as("select database.state,recovery.state,deletion.state,workshop.status from control.odoo_databases database join control.workshop_recovery_points recovery on recovery.database_id=database.id join control.workshop_deletions deletion on deletion.final_recovery_point_id=recovery.id join control.workshops workshop on workshop.id=database.workshop_id where database.id=$1 and recovery.id=$2")
            .bind(database).bind(recovery).fetch_one(store.pool()).await.unwrap();
        match fault {
            Fault::ReceiptWrite => assert_eq!(durable.1, "failed"),
            Fault::Finalize => {
                assert_eq!(
                    durable,
                    (
                        "failed".into(),
                        "ready".into(),
                        "quarantining".into(),
                        "deleting".into()
                    )
                );
                sqlx::query("update control.odoo_databases set state='snapshotting' where id=$1")
                    .bind(database)
                    .execute(store.pool())
                    .await
                    .unwrap();
                let replay_events = Arc::new(Mutex::new(Vec::new()));
                control_worker::lifecycle::run(
                    &store.worker_tenant_scope(),
                    workshop,
                    &operation,
                    &RecordingEffects {
                        store: store.clone(),
                        events: replay_events.clone(),
                        fault: Fault::None,
                        recovery,
                        database,
                    },
                )
                .await
                .unwrap();
                assert!(
                    replay_events.lock().unwrap().is_empty(),
                    "a verified receipt must resume at finalization without route or lifecycle I/O"
                );
            }
            Fault::Tombstone | Fault::Effect | Fault::MalformedReceipt => {
                assert_eq!(
                    durable,
                    (
                        "snapshotting".into(),
                        "creating".into(),
                        "quarantining".into(),
                        "deleting".into()
                    )
                );
            }
            Fault::None => unreachable!(),
        }
    }

    let (workshop, operation, database, recovery) = fixture(&store).await;
    let events = Arc::new(Mutex::new(Vec::new()));
    control_worker::lifecycle::run(
        &store.worker_tenant_scope(),
        workshop,
        &operation,
        &RecordingEffects {
            store: store.clone(),
            events: events.clone(),
            fault: Fault::None,
            recovery,
            database,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        [
            "prepared_and_tombstone_committed",
            "tombstone",
            "tombstone_confirmed",
            "effect"
        ]
    );
    let terminal: (String, String, String, String) = sqlx::query_as("select database.state,recovery.state,deletion.state,workshop.status from control.odoo_databases database join control.workshop_recovery_points recovery on recovery.database_id=database.id join control.workshop_deletions deletion on deletion.final_recovery_point_id=recovery.id join control.workshops workshop on workshop.id=database.workshop_id where database.id=$1 and recovery.id=$2")
        .bind(database).bind(recovery).fetch_one(store.pool()).await.unwrap();
    assert_eq!(
        terminal,
        (
            "suspended".into(),
            "ready".into(),
            "retained".into(),
            "deleted".into()
        )
    );
}
