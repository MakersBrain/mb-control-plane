use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use control_domain::IntegrationError;
use control_persistence::lifecycle::ErasureReplay;
use control_persistence::route_projection::CommittedRouteProjection;
use control_persistence::{LeasedOperation, Store};
use control_worker::lifecycle::{ErasureSubject, LifecycleEffects};
use control_worker::routes::{ConfirmedRouteApplication, RouteDriver};
use serde_json::{Value, json};
use uuid::Uuid;

const EMPTY_RENDERED_DIGEST: &str =
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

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
            "route_evidence":{
                "workshop_id":workshop,
                "route_generation":payload["route_generation"],
                "projection_digest":payload["route_projection_digest"],
                "disposition":"absent",
                "rendered_digest":EMPTY_RENDERED_DIGEST,
                "driver_operation_id":Uuid::new_v4(),
                "route_fence_token":7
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
            projection,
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

#[tokio::test]
#[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
async fn lifecycle_run_orders_every_boundary_and_post_effect_faults_require_reconciliation() {
    let url = std::env::var("CONTROL_TEST_DATABASE_URL").expect("disposable database URL");
    let store = Store::connect(&url).await.unwrap();
    let mut migrator = sqlx::migrate!("./migrations");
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
