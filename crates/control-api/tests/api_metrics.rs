use control_api::metrics::{HttpMetricRow, LIVE_BODY, render};
use control_domain::OperationKind;
use control_persistence::Store;
use control_persistence::api_metrics::{
    AdoptionMetric, IntegrationMetric, MetricsSnapshot, MetricsSnapshotStore,
    OperationLifecycleMetric, QueueMetric, WorkerMetric,
};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

struct Fixture {
    store: Store,
    admin: sqlx::PgPool,
    database_name: String,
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
        .expect("terminate metrics test database clients");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "drop database \"{}\"",
            self.database_name
        )))
        .execute(&self.admin)
        .await
        .expect("drop metrics test database");
    }
}

async fn fixture() -> Fixture {
    let admin_url =
        std::env::var("CONTROL_TEST_ADMIN_URL").expect("disposable PostgreSQL admin URL");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect PostgreSQL admin database");
    let database_name = format!("api_metrics_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "create database \"{database_name}\""
    )))
    .execute(&admin)
    .await
    .expect("create metrics test database");
    let slash = admin_url.rfind('/').expect("admin URL database path");
    let database_url = format!("{}{database_name}", &admin_url[..=slash]);
    let store = Store::connect(&database_url)
        .await
        .expect("connect metrics test database");
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
        .run(store.pool())
        .await
        .expect("migrate metrics test database");
    Fixture {
        store,
        admin,
        database_name,
    }
}

fn rendered_fixture() -> MetricsSnapshot {
    MetricsSnapshot {
        queues: vec![QueueMetric {
            queue: "privacy-operations".into(),
            depth: 2,
            in_flight: 3,
            dead_letters: 4,
            oldest_due_age_seconds: 5.5,
        }],
        operation_lifecycle: vec![OperationLifecycleMetric {
            kind: "privacy.data_subject_request".into(),
            admissions: 6,
            completions: 7,
            retries: 8,
            dead_letters: 9,
            expired_leases: 10,
        }],
        workers: vec![WorkerMetric {
            queue: "privacy-operations".into(),
            count: 11,
        }],
        adoptions: vec![AdoptionMetric {
            state: "ready".into(),
            count: 12,
        }],
        integrations: vec![IntegrationMetric {
            service: "odoo".into(),
            health: "ready".into(),
            count: 13,
        }],
        backup_age_seconds: None,
        rehearsal_age_seconds: Some(14.5),
        abandoned_operation_leases: 15,
    }
}

#[test]
fn render_preserves_labels_order_absence_and_metadata() {
    let body = render(
        &rendered_fixture(),
        false,
        &[
            HttpMetricRow {
                route: "/z".into(),
                status_class: 5,
                requests: 1,
                latency_micros: 250_000,
            },
            HttpMetricRow {
                route: "/a".into(),
                status_class: 2,
                requests: 2,
                latency_micros: 1_500_000,
            },
        ],
    );
    assert!(body.contains("mb_queue_depth{queue=\"privacy-operations\"} 2\n"));
    assert!(
        body.contains("mb_integration_instances{integration=\"rauthy\",health=\"failed\"} 1\n")
    );
    assert!(body.contains("mb_backup_freshness_seconds -1\n"));
    assert!(body.contains("mb_restore_rehearsal_age_seconds 14.5\n"));
    assert!(body.contains("mb_http_latency_seconds_sum{route=\"/a\",status_class=\"2xx\"} 1.5\n"));
    assert!(
        body.find("mb_http_requests_total{route=\"/a\"")
            < body.find("mb_http_requests_total{route=\"/z\"")
    );
    assert_eq!(
        body.lines()
            .filter(|line| *line == "# TYPE mb_operation_admissions_total counter")
            .count(),
        1
    );
    assert_eq!(
        LIVE_BODY,
        "# TYPE mb_application_live gauge\nmb_application_live 1\n"
    );
}

#[test]
fn render_projects_ready_identity_without_mutating_durable_integrations() {
    let body = render(&rendered_fixture(), true, &[]);
    assert!(body.contains("mb_integration_instances{integration=\"rauthy\",health=\"ready\"} 1\n"));
    assert!(body.contains("mb_integration_instances{integration=\"odoo\",health=\"ready\"} 13\n"));
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn snapshot_preserves_lifecycle_semantics_and_is_coherent_during_mutation() {
    let fixture = fixture().await;
    let kind = OperationKind::PrivacyDataSubjectRequest;
    let fixtures = [
        ("pending", 0_i32, None, None),
        ("succeeded", 3, None, None),
        ("dead_letter", 2, None, None),
        ("in_flight", 1, Some("metrics-active"), Some(600_i64)),
        ("in_flight", 4, Some("metrics-expired"), Some(-600_i64)),
    ];
    let mut operation_ids = Vec::with_capacity(fixtures.len());
    for (state, attempt, leased_by, lease_offset_seconds) in fixtures {
        let id = Uuid::new_v4();
        operation_ids.push(id);
        sqlx::query(
            "insert into control.operations(
               id,kind,queue,payload,correlation_id,idempotency_key,state,attempt,
               leased_by,lease_expires_at,finished_at
             ) values(
               $1,$2,$3,'{}',$4,$5,$6,$7,$8,
               case when $9::bigint is null then null else now()+($9*interval '1 second') end,
               case when $6 in ('succeeded','dead_letter') then now() else null end
             )",
        )
        .bind(id)
        .bind(kind.as_str())
        .bind(kind.queue())
        .bind(Uuid::new_v4())
        .bind(format!("metrics-test:{id}"))
        .bind(state)
        .bind(attempt)
        .bind(leased_by)
        .bind(lease_offset_seconds)
        .execute(fixture.store.pool())
        .await
        .expect("insert operation metrics fixture");
    }

    let snapshots = MetricsSnapshotStore::new(fixture.store.clone());
    let snapshot = snapshots
        .snapshot()
        .await
        .expect("durable metrics snapshot");
    let lifecycle = snapshot
        .operation_lifecycle
        .iter()
        .find(|metric| metric.kind == kind.as_str())
        .expect("operation lifecycle metric");
    assert_eq!(
        (
            lifecycle.admissions,
            lifecycle.completions,
            lifecycle.retries,
            lifecycle.dead_letters,
            lifecycle.expired_leases,
        ),
        (5, 1, 6, 1, 1)
    );
    let queue = snapshot
        .queues
        .iter()
        .find(|metric| metric.queue == kind.queue())
        .expect("known operation queue");
    assert_eq!(
        (queue.depth, queue.in_flight, queue.dead_letters),
        (1, 2, 1)
    );
    assert_eq!(snapshot.queues.len(), 9);
    assert_eq!(snapshot.workers.len(), 9);
    assert_eq!(snapshot.abandoned_operation_leases, 1);
    assert_eq!(snapshot.backup_age_seconds, None);
    assert_eq!(snapshot.rehearsal_age_seconds, None);

    sqlx::query("delete from control.operations where id = any($1)")
        .bind(&operation_ids)
        .execute(fixture.store.pool())
        .await
        .expect("clear lifecycle fixtures");
    let toggled_id = Uuid::new_v4();
    sqlx::query(
        "insert into control.operations(id,kind,queue,payload,correlation_id,idempotency_key)
         values($1,$2,$3,'{}',$4,$5)",
    )
    .bind(toggled_id)
    .bind(kind.as_str())
    .bind(kind.queue())
    .bind(Uuid::new_v4())
    .bind(format!("metrics-toggle:{toggled_id}"))
    .execute(fixture.store.pool())
    .await
    .expect("insert coherence fixture");
    let writer_store = fixture.store.clone();
    let writer = tokio::spawn(async move {
        for index in 0..200 {
            let in_flight = index % 2 == 0;
            sqlx::query(
                "update control.operations set state=$2,
                   leased_by=case when $2='in_flight' then 'metrics-writer' else null end,
                   lease_expires_at=case when $2='in_flight' then now()-interval '1 minute' else null end
                 where id=$1",
            )
            .bind(toggled_id)
            .bind(if in_flight { "in_flight" } else { "pending" })
            .execute(writer_store.pool())
            .await
            .expect("toggle coherence fixture");
            tokio::task::yield_now().await;
        }
    });
    for _ in 0..30 {
        let snapshot = snapshots.snapshot().await.expect("coherent snapshot");
        let queue = snapshot
            .queues
            .iter()
            .find(|metric| metric.queue == kind.queue())
            .expect("known queue during mutation");
        let lifecycle = snapshot
            .operation_lifecycle
            .iter()
            .find(|metric| metric.kind == kind.as_str())
            .expect("known kind during mutation");
        assert_eq!(queue.depth + queue.in_flight, 1);
        assert_eq!(
            lifecycle.expired_leases,
            snapshot.abandoned_operation_leases
        );
    }
    writer.await.expect("coherence writer task");
    drop(snapshots);
    fixture.cleanup().await;
}
