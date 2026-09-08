//! Coherent durable snapshot for internal Prometheus metrics.

use crate::{PersistenceError, Store};

/// One queue's durable operation counters.
#[derive(Debug, Clone, PartialEq)]
pub struct QueueMetric {
    /// Closed queue name.
    pub queue: String,
    /// Pending or reconciliation-waiting operations.
    pub depth: i64,
    /// Operations with a lease, including expired leases.
    pub in_flight: i64,
    /// Permanently failed operations.
    pub dead_letters: i64,
    /// Age in seconds of the oldest due operation.
    pub oldest_due_age_seconds: f64,
}

/// Durable operation lifecycle counters for one closed kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationLifecycleMetric {
    /// Closed operation kind.
    pub kind: String,
    /// Total admitted operations.
    pub admissions: i64,
    /// Successfully completed operations.
    pub completions: i64,
    /// Retry attempts after each operation's first attempt.
    pub retries: i64,
    /// Permanently failed operations.
    pub dead_letters: i64,
    /// In-flight operations whose leases have expired.
    pub expired_leases: i64,
}

/// Fresh worker count for one closed queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerMetric {
    /// Closed queue name.
    pub queue: String,
    /// Workers with a heartbeat in the last 30 seconds.
    pub count: i64,
}

/// Release-adoption count for one durable state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptionMetric {
    /// Durable adoption state.
    pub state: String,
    /// Number of adoptions in the state.
    pub count: i64,
}

/// Connected integration count for one service and health state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationMetric {
    /// Integration service name.
    pub service: String,
    /// Durable health state.
    pub health: String,
    /// Number of matching instances.
    pub count: i64,
}

/// One transactionally coherent durable metrics snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricsSnapshot {
    /// Queue counters, including all known queues with zero values.
    pub queues: Vec<QueueMetric>,
    /// Operation lifecycle counters by kind.
    pub operation_lifecycle: Vec<OperationLifecycleMetric>,
    /// Fresh worker counts, including all known queues with zero values.
    pub workers: Vec<WorkerMetric>,
    /// Release-adoption counts by state.
    pub adoptions: Vec<AdoptionMetric>,
    /// Integration instance counts by service and health.
    pub integrations: Vec<IntegrationMetric>,
    /// Seconds since the newest verified, ready backup, or absence.
    pub backup_age_seconds: Option<f64>,
    /// Seconds since the newest successful recovery rehearsal, or absence.
    pub rehearsal_age_seconds: Option<f64>,
    /// Total in-flight operations whose leases have expired.
    pub abandoned_operation_leases: i64,
}

/// Named read capability for the internal metrics endpoint.
#[derive(Clone)]
pub struct MetricsSnapshotStore {
    store: Store,
}

impl MetricsSnapshotStore {
    /// Constructs the metrics snapshot capability.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Reads every durable metric from one repeatable, read-only snapshot.
    pub async fn snapshot(&self) -> Result<MetricsSnapshot, PersistenceError> {
        let mut transaction = self.store.begin().await?;
        sqlx::query("set transaction isolation level repeatable read read only")
            .execute(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?;

        let queues = sqlx::query_as::<_, (String, i64, i64, i64, f64)>(
            "with known(queue) as (values ('tenant-provisioning'),('membership-provisioning'),('invoice-capture'),('inventory-capture'),('email-delivery'),('tenant-reconciliation'),('tenant-lifecycle'),('release-adoption'),('privacy-operations')) select known.queue,count(o.id) filter(where o.state in ('pending','awaiting_reconciliation')),count(o.id) filter(where o.state='in_flight'),count(o.id) filter(where o.state='dead_letter'),coalesce(extract(epoch from now()-min(o.next_attempt_at) filter(where o.state in ('pending','awaiting_reconciliation') and o.next_attempt_at<=now())),0)::float8 from known left join control.operations o on o.queue=known.queue group by known.queue order by known.queue",
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .into_iter()
        .map(|(queue, depth, in_flight, dead_letters, oldest_due_age_seconds)| QueueMetric {
            queue,
            depth,
            in_flight,
            dead_letters,
            oldest_due_age_seconds,
        })
        .collect();
        let operation_lifecycle = sqlx::query_as::<_, (String, i64, i64, i64, i64, i64)>(
            "select kind,count(*),count(*) filter(where state='succeeded'),coalesce(sum(greatest(attempt-1,0)),0),count(*) filter(where state='dead_letter'),count(*) filter(where state='in_flight' and lease_expires_at<now()) from control.operations group by kind order by kind",
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .into_iter()
        .map(|(kind, admissions, completions, retries, dead_letters, expired_leases)| {
            OperationLifecycleMetric {
                kind,
                admissions,
                completions,
                retries,
                dead_letters,
                expired_leases,
            }
        })
        .collect();
        let workers = sqlx::query_as::<_, (String, i64)>(
            "with known(queue) as (values ('tenant-provisioning'),('membership-provisioning'),('invoice-capture'),('inventory-capture'),('email-delivery'),('tenant-reconciliation'),('tenant-lifecycle'),('release-adoption'),('privacy-operations')) select known.queue,count(h.worker_id) filter(where h.shutdown_at is null and h.last_heartbeat_at>now()-interval '30 seconds') from known left join control.worker_heartbeats h on h.queue=known.queue group by known.queue order by known.queue",
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .into_iter()
        .map(|(queue, count)| WorkerMetric { queue, count })
        .collect();
        let adoptions = sqlx::query_as::<_, (String, i64)>(
            "select state,count(*) from control.tenant_release_adoptions group by state order by state",
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .into_iter()
        .map(|(state, count)| AdoptionMetric { state, count })
        .collect();
        let integrations = sqlx::query_as::<_, (String, String, i64)>(
            "select service,health,count(*) from control.service_instances group by service,health order by service,health",
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .into_iter()
        .map(|(service, health, count)| IntegrationMetric {
            service,
            health,
            count,
        })
        .collect();
        let backup_age_seconds = sqlx::query_scalar::<_, Option<f64>>(
            "select extract(epoch from now()-max(ready_at))::float8 from control.workshop_recovery_points where kind='backup' and state='ready' and verification_state='verified'",
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
        let rehearsal_age_seconds = sqlx::query_scalar::<_, Option<f64>>(
            "select extract(epoch from now()-max(finished_at))::float8 from control.workshop_recovery_rehearsals where state='succeeded'",
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
        let abandoned_operation_leases = sqlx::query_scalar::<_, i64>(
            "select count(*) from control.operations where state='in_flight' and lease_expires_at<now()",
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;

        transaction.commit().await.map_err(PersistenceError::from)?;
        Ok(MetricsSnapshot {
            queues,
            operation_lifecycle,
            workers,
            adoptions,
            integrations,
            backup_age_seconds,
            rehearsal_age_seconds,
            abandoned_operation_leases,
        })
    }
}
