//! Administrative PostgreSQL workflows used by the deployment driver.
//!
//! These operations intentionally remain separate from tenant-scoped application
//! queries: creating, replacing, and dropping tenant databases require the
//! deployment driver's administrative database role.

use sqlx::{AssertSqlSafe, PgPool, Row as _};
use thiserror::Error;
use uuid::Uuid;

use crate::{PersistenceError, Store};

/// A failure from an administrative deployment-driver database workflow.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum DriverPostgresError {
    /// A database or role identifier was outside PostgreSQL's safe identifier subset.
    #[error("PostgreSQL identifier is invalid")]
    InvalidIdentifier,
    /// A new role required a password, but none was supplied.
    #[error("database role password is missing")]
    MissingPassword,
    /// A generated role password was outside the deliberately narrow safe subset.
    #[error("generated database role password is invalid")]
    InvalidPassword,
    /// PostgreSQL rejected or could not complete the workflow.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// A conditional durable clear may have committed before its response was lost.
    #[error("PostgreSQL lifecycle recovery outcome is unknown")]
    OutcomeUnknown,
}

/// Opaque physical database identity authenticated by its composite durable key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysicalDatabaseIdentity {
    workshop_id: Uuid,
    database_id: Uuid,
    database_ref: String,
}

impl PhysicalDatabaseIdentity {
    /// Owning workshop authenticated by the lookup.
    #[must_use]
    pub const fn workshop_id(&self) -> Uuid {
        self.workshop_id
    }

    /// Durable database UUID authenticated by the lookup.
    #[must_use]
    pub const fn database_id(&self) -> Uuid {
        self.database_id
    }

    /// Validated physical PostgreSQL identifier read from durable state.
    #[must_use]
    pub fn database_ref(&self) -> &str {
        &self.database_ref
    }
}

/// Resolves a physical identity only from the exact workshop/database durable row.
///
/// # Errors
///
/// Returns a persistence failure or rejects an unsafe stored identifier.
pub async fn physical_database_identity(
    store: &Store,
    workshop_id: Uuid,
    database_id: Uuid,
) -> Result<Option<PhysicalDatabaseIdentity>, DriverPostgresError> {
    let database_ref: Option<String> = sqlx::query_scalar(
        "select database_ref from control.odoo_databases
          where workshop_id=$1 and id=$2 and deleted_at is null",
    )
    .bind(workshop_id)
    .bind(database_id)
    .fetch_optional(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    database_ref
        .map(|database_ref| {
            if !safe_identifier(&database_ref) {
                return Err(DriverPostgresError::InvalidIdentifier);
            }
            Ok(PhysicalDatabaseIdentity {
                workshop_id,
                database_id,
                database_ref,
            })
        })
        .transpose()
}

/// ```compile_fail
/// use control_persistence::driver_postgres::PhysicalDatabaseIdentity;
/// # use uuid::Uuid;
/// let _forged = PhysicalDatabaseIdentity {
///     workshop_id: Uuid::nil(), database_id: Uuid::nil(), database_ref: "forged".into()
/// };
/// ```
pub struct PhysicalDatabaseIdentityCannotBeForged;

/// Composite database identity left by an interrupted lifecycle operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterruptedConnectionLimit {
    /// Physical database identity.
    pub database_id: Uuid,
    /// Owning workshop identity.
    pub workshop_id: Uuid,
    /// Validated physical PostgreSQL name.
    pub database_ref: String,
    /// Exact connection limit to restore.
    pub prior_limit: i32,
}

/// Discovers at most 100 interrupted lifecycle connection-limit restorations.
///
/// The query excludes every workshop with an active lifecycle driver operation
/// and always returns composite workshop/database identity.
///
/// # Errors
///
/// Returns a classified persistence failure.
pub async fn interrupted_connection_limits(
    pool: &PgPool,
) -> Result<Vec<InterruptedConnectionLimit>, DriverPostgresError> {
    let rows = sqlx::query(
        "select d.id,d.workshop_id,d.database_ref,d.connection_limit_before_lifecycle
           from control.odoo_databases d
          where d.connection_limit_before_lifecycle is not null
            and not exists (
              select 1 from control.deployment_driver_operations o
               where o.workshop_id=d.workshop_id and o.action='lifecycle'
                 and o.state='in_progress'
            )
          order by d.workshop_id,d.id
          limit 100",
    )
    .fetch_all(pool)
    .await
    .map_err(PersistenceError::from)?;
    rows.into_iter()
        .map(|row| {
            let database_ref: String = row.get("database_ref");
            if !safe_identifier(&database_ref) {
                return Err(DriverPostgresError::InvalidIdentifier);
            }
            Ok(InterruptedConnectionLimit {
                database_id: row.get("id"),
                workshop_id: row.get("workshop_id"),
                database_ref,
                prior_limit: row.get("connection_limit_before_lifecycle"),
            })
        })
        .collect()
}

/// Clears the exact composite recovery marker after the host effect succeeds.
///
/// A concurrent lifecycle operation or changed prior limit makes this a safe
/// no-op rather than clearing newer authority.
///
/// # Errors
///
/// Returns a deterministic persistence error or ambiguous mutation outcome.
pub async fn finish_connection_limit_recovery(
    pool: &PgPool,
    recovery: &InterruptedConnectionLimit,
) -> Result<bool, DriverPostgresError> {
    let result = sqlx::query(
        "update control.odoo_databases database
            set connection_limit_before_lifecycle=null
          where database.id=$1 and database.workshop_id=$2
            and database.connection_limit_before_lifecycle=$3
            and not exists(
                select 1 from control.deployment_driver_operations operation
                 where operation.workshop_id=database.workshop_id
                   and operation.action='lifecycle' and operation.state='in_progress')",
    )
    .bind(recovery.database_id)
    .bind(recovery.workshop_id)
    .bind(recovery.prior_limit)
    .execute(pool)
    .await
    .map_err(|error| match error {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            DriverPostgresError::Persistence(PersistenceError::from(error))
        }
        _ => DriverPostgresError::OutcomeUnknown,
    })?;
    Ok(result.rows_affected() == 1)
}

/// Returns whether a value is in the bounded identifier subset used for
/// deployment-managed PostgreSQL databases and roles.
pub fn safe_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Sets a database connection limit after validating the physical identifier.
pub async fn set_database_connection_limit(
    pool: &PgPool,
    database: &str,
    limit: i32,
) -> Result<(), DriverPostgresError> {
    if !safe_identifier(database) || limit < -1 {
        return Err(DriverPostgresError::InvalidIdentifier);
    }
    sqlx::query(AssertSqlSafe(format!(
        "alter database \"{database}\" connection limit {limit}"
    )))
    .execute(pool)
    .await
    .map_err(PersistenceError::from)?;
    Ok(())
}

/// Terminates sessions connected to a validated physical database.
pub async fn terminate_database_sessions_on_pool(
    pool: &PgPool,
    database: &str,
) -> Result<(), DriverPostgresError> {
    if !safe_identifier(database) {
        return Err(DriverPostgresError::InvalidIdentifier);
    }
    sqlx::query(
        "select pg_terminate_backend(pid) from pg_stat_activity
          where datname=$1 and pid<>pg_backend_pid()",
    )
    .bind(database)
    .execute(pool)
    .await
    .map_err(PersistenceError::from)?;
    Ok(())
}

/// Lists active slots for the shared Odoo runtime in durable order.
pub async fn active_runtime_slots(pool: &PgPool) -> Result<Vec<String>, DriverPostgresError> {
    Ok(sqlx::query_scalar(
        "select slot from control.runtime_release_slots
          where runtime_key='shared-odoo' and state='active' order by slot",
    )
    .fetch_all(pool)
    .await
    .map_err(PersistenceError::from)?)
}

/// Reports whether a release-fleet run currently fences tenant provisioning.
pub async fn release_fleet_provisioning_fenced(pool: &PgPool) -> Result<bool, DriverPostgresError> {
    Ok(sqlx::query_scalar(
        "select exists(
             select 1 from control.release_fleet_runs
              where state in ('preflighting','preparing','paused','activating')
         )",
    )
    .fetch_one(pool)
    .await
    .map_err(PersistenceError::from)?)
}

/// Checks that a workshop-scoped control operation lease is still current.
pub async fn control_operation_lease_current(
    pool: &PgPool,
    operation_id: Uuid,
    workshop_id: Uuid,
    attempt: i32,
    owner: &str,
) -> Result<bool, DriverPostgresError> {
    Ok(sqlx::query_scalar(
        "select exists(
             select 1 from control.operations
              where id=$1 and workshop_id=$2 and state='in_flight'
                and attempt=$3 and leased_by=$4 and lease_expires_at>now()
         )",
    )
    .bind(operation_id)
    .bind(workshop_id)
    .bind(attempt)
    .bind(owner)
    .fetch_one(pool)
    .await
    .map_err(PersistenceError::from)?)
}

/// Finalizes an initial release reconciliation under its exact execution
/// authority.
pub async fn finish_initial_release_reconciliation(
    pool: &PgPool,
    reconciliation_id: Uuid,
    instance_owner: Uuid,
    execution_token: Uuid,
    outcome: &str,
    response: Option<&serde_json::Value>,
) -> Result<bool, DriverPostgresError> {
    Ok(
        sqlx::query_scalar("select control.finish_initial_release_reconciliation($1,$2,$3,$4,$5)")
            .bind(reconciliation_id)
            .bind(instance_owner)
            .bind(execution_token)
            .bind(outcome)
            .bind(response)
            .fetch_one(pool)
            .await
            .map_err(PersistenceError::from)?,
    )
}

/// Inputs for recovery maintenance-exit finalization.
pub struct MaintenanceExitFinishRequest<'a> {
    /// Effect run being finalized.
    pub effect_run_id: Uuid,
    /// Process instance holding the effect lease.
    pub instance_owner: Uuid,
    /// Per-attempt execution token.
    pub execution_token: Uuid,
    /// Resource lease token fencing the mutation.
    pub resource_lease_token: Uuid,
    /// Route fence token.
    pub fence_token: i64,
    /// Durable outcome vocabulary value.
    pub outcome: &'a str,
    /// Canonical rendered projection digest, when available.
    pub rendered_digest: Option<&'a str>,
    /// Structured maintenance evidence, when available.
    pub evidence: Option<&'a serde_json::Value>,
}

/// Finalizes a recovery maintenance exit under its exact effect lease.
pub async fn finish_workshop_route_maintenance_exit(
    pool: &PgPool,
    request: &MaintenanceExitFinishRequest<'_>,
) -> Result<bool, DriverPostgresError> {
    Ok(sqlx::query_scalar(
        "select control.finish_workshop_route_maintenance_exit($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(request.effect_run_id)
    .bind(request.instance_owner)
    .bind(request.execution_token)
    .bind(request.resource_lease_token)
    .bind(request.fence_token)
    .bind(request.outcome)
    .bind(request.rendered_digest)
    .bind(request.evidence)
    .bind(Option::<&str>::None)
    .fetch_one(pool)
    .await
    .map_err(PersistenceError::from)?)
}

/// Begins recovery route maintenance under its exact effect lease.
pub async fn begin_workshop_route_maintenance(
    pool: &PgPool,
    effect_run_id: Uuid,
    instance_owner: Uuid,
    execution_token: Uuid,
    resource_lease_token: Uuid,
    fence_token: i64,
) -> Result<bool, DriverPostgresError> {
    Ok(
        sqlx::query_scalar("select control.begin_workshop_route_maintenance($1,$2,$3,$4,$5)")
            .bind(effect_run_id)
            .bind(instance_owner)
            .bind(execution_token)
            .bind(resource_lease_token)
            .bind(fence_token)
            .fetch_one(pool)
            .await
            .map_err(PersistenceError::from)?,
    )
}

/// Inputs for renewing a recovery route effect lease.
pub struct RouteEffectRenewRequest<'a> {
    /// Effect run being renewed.
    pub effect_run_id: Uuid,
    /// Control operation owning the effect.
    pub control_operation_id: Uuid,
    /// Current control-operation attempt.
    pub control_operation_attempt: i32,
    /// Control-operation lease owner.
    pub control_operation_owner: &'a str,
    /// Process instance holding the effect lease.
    pub instance_owner: Uuid,
    /// Per-attempt execution token.
    pub execution_token: Uuid,
    /// Resource lease token fencing the effect.
    pub resource_lease_token: Uuid,
    /// Route fence token.
    pub fence_token: i64,
    /// Requested lease duration in seconds.
    pub lease_seconds: i32,
}

/// Renews a recovery route effect lease under all authority fences.
pub async fn renew_workshop_route_effect(
    pool: &PgPool,
    request: &RouteEffectRenewRequest<'_>,
) -> Result<bool, DriverPostgresError> {
    Ok(
        sqlx::query_scalar(
            "select control.renew_workshop_route_effect($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        )
        .bind(request.effect_run_id)
        .bind(request.control_operation_id)
        .bind(request.control_operation_attempt)
        .bind(request.control_operation_owner)
        .bind(request.instance_owner)
        .bind(request.execution_token)
        .bind(request.resource_lease_token)
        .bind(request.fence_token)
        .bind(request.lease_seconds)
        .fetch_one(pool)
        .await
        .map_err(PersistenceError::from)?,
    )
}

/// Inputs for recovery maintenance-entry finalization.
pub struct MaintenanceEntryFinishRequest<'a> {
    /// Effect run being finalized.
    pub effect_run_id: Uuid,
    /// Process instance holding the effect lease.
    pub instance_owner: Uuid,
    /// Per-attempt execution token.
    pub execution_token: Uuid,
    /// Resource lease token fencing the mutation.
    pub resource_lease_token: Uuid,
    /// Route fence token.
    pub fence_token: i64,
    /// Durable outcome vocabulary value.
    pub outcome: &'a str,
    /// Canonical rendered projection digest, when available.
    pub rendered_digest: Option<&'a str>,
    /// Structured maintenance evidence, when available.
    pub evidence: Option<&'a serde_json::Value>,
}

/// Finalizes a recovery maintenance entry under its exact effect lease.
pub async fn finish_workshop_route_maintenance_entry(
    pool: &PgPool,
    request: &MaintenanceEntryFinishRequest<'_>,
) -> Result<bool, DriverPostgresError> {
    Ok(sqlx::query_scalar(
        "select control.finish_workshop_route_maintenance_entry($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(request.effect_run_id)
    .bind(request.instance_owner)
    .bind(request.execution_token)
    .bind(request.resource_lease_token)
    .bind(request.fence_token)
    .bind(request.outcome)
    .bind(request.rendered_digest)
    .bind(request.evidence)
    .fetch_one(pool)
    .await
    .map_err(PersistenceError::from)?)
}

/// Loads a previously succeeded recovery-maintenance response for replay.
pub async fn succeeded_recovery_maintenance_response(
    pool: &PgPool,
    effect_run_id: Uuid,
    workshop_id: Uuid,
    control_operation_id: Uuid,
) -> Result<Option<serde_json::Value>, DriverPostgresError> {
    Ok(sqlx::query_scalar(
        "select response from control.workshop_route_effect_runs
          where id=$1 and kind='recovery-maintenance' and workshop_id=$2
            and control_operation_id=$3 and state='succeeded' and response is not null",
    )
    .bind(effect_run_id)
    .bind(workshop_id)
    .bind(control_operation_id)
    .fetch_optional(pool)
    .await
    .map_err(PersistenceError::from)?)
}

/// Existing idempotent driver-operation state returned by admission.
pub struct DriverOperationRecord {
    /// Original request digest.
    pub request_digest: String,
    /// Durable operation state.
    pub state: String,
    /// Stored response, when successful.
    pub response: Option<serde_json::Value>,
    /// Safe durable error class, when present.
    pub safe_error: Option<String>,
}

/// Inserts a driver operation or loads its existing idempotent record.
pub async fn admit_driver_operation(
    pool: &PgPool,
    workshop_id: Option<Uuid>,
    action: &str,
    idempotency_key: &str,
    request_digest: &str,
) -> Result<Option<DriverOperationRecord>, DriverPostgresError> {
    let inserted = sqlx::query(
        "insert into control.deployment_driver_operations(
             idempotency_key,workshop_id,action,request_digest)
         values($1,$2,$3,$4)
         on conflict on constraint deployment_driver_operations_scope_key do nothing",
    )
    .bind(idempotency_key)
    .bind(workshop_id)
    .bind(action)
    .bind(request_digest)
    .execute(pool)
    .await
    .map_err(PersistenceError::from)?
    .rows_affected();
    if inserted == 1 {
        return Ok(None);
    }
    let row = sqlx::query(
        "select request_digest,state,response,safe_error
           from control.deployment_driver_operations
          where workshop_id is not distinct from $1
            and action=$2 and idempotency_key=$3",
    )
    .bind(workshop_id)
    .bind(action)
    .bind(idempotency_key)
    .fetch_one(pool)
    .await
    .map_err(PersistenceError::from)?;
    Ok(Some(DriverOperationRecord {
        request_digest: row
            .try_get("request_digest")
            .map_err(PersistenceError::from)?,
        state: row.try_get("state").map_err(PersistenceError::from)?,
        response: row.try_get("response").map_err(PersistenceError::from)?,
        safe_error: row.try_get("safe_error").map_err(PersistenceError::from)?,
    }))
}

/// Finalizes an idempotent driver operation under its unique scope.
pub async fn finish_driver_operation(
    pool: &PgPool,
    workshop_id: Option<Uuid>,
    action: &str,
    idempotency_key: &str,
    state: &str,
    response: Option<&serde_json::Value>,
    safe_error: Option<&str>,
) -> Result<bool, DriverPostgresError> {
    Ok(sqlx::query(
        "update control.deployment_driver_operations
            set state=$4,response=$5,safe_error=$6,updated_at=now()
          where workshop_id is not distinct from $1
            and action=$2 and idempotency_key=$3 and state='in_progress'",
    )
    .bind(workshop_id)
    .bind(action)
    .bind(idempotency_key)
    .bind(state)
    .bind(response)
    .bind(safe_error)
    .execute(pool)
    .await
    .map_err(PersistenceError::from)?
    .rows_affected()
        == 1)
}

/// Row returned by fleet-release reconciliation admission.
pub struct FleetReconciliationAdmissionRecord {
    /// Durable admission outcome.
    pub outcome: String,
    /// Reconciliation identity, when acquired.
    pub reconciliation_id: Option<Uuid>,
    /// Driver-operation identity, when acquired.
    pub driver_operation_id: Option<Uuid>,
    /// Original release fence, when acquired.
    pub original_fence_token: Option<i64>,
    /// Activation identity payload, when acquired.
    pub activation_identity: Option<serde_json::Value>,
    /// Stored response, when replaying.
    pub stored_response: Option<serde_json::Value>,
}

/// Inputs for fleet-release reconciliation admission.
pub struct FleetReconciliationAdmissionRequest<'a> {
    /// Control operation identity.
    pub operation_id: Uuid,
    /// Control operation attempt.
    pub operation_attempt: i32,
    /// Control operation lease owner.
    pub operation_owner: &'a str,
    /// Idempotency key.
    pub idempotency_key: &'a str,
    /// Release target key.
    pub target_key: &'a str,
    /// Fleet run identity.
    pub fleet_run_id: Uuid,
    /// Request digest.
    pub request_digest: &'a str,
    /// Process instance identity.
    pub instance_owner: Uuid,
    /// Reconciliation execution token.
    pub execution_token: Uuid,
}

/// Admits or replays a fleet-release reconciliation through PostgreSQL.
pub async fn admit_fleet_release_reconciliation(
    pool: &PgPool,
    request: &FleetReconciliationAdmissionRequest<'_>,
) -> Result<FleetReconciliationAdmissionRecord, DriverPostgresError> {
    let row = sqlx::query_as::<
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
            $1,$2,$3,$4,$5,$6,$7,$8,$9,600)",
    )
    .bind(request.operation_id)
    .bind(request.operation_attempt)
    .bind(request.operation_owner)
    .bind(request.idempotency_key)
    .bind(request.target_key)
    .bind(request.fleet_run_id)
    .bind(request.request_digest)
    .bind(request.instance_owner)
    .bind(request.execution_token)
    .fetch_one(pool)
    .await
    .map_err(PersistenceError::from)?;
    Ok(FleetReconciliationAdmissionRecord {
        outcome: row.0,
        reconciliation_id: row.1,
        driver_operation_id: row.2,
        original_fence_token: row.3,
        activation_identity: row.4,
        stored_response: row.5,
    })
}

/// Row returned by recovery maintenance-exit claim.
pub struct MaintenanceExitClaimRecord {
    /// Durable claim outcome.
    pub outcome: String,
    /// Route fence token, when acquired.
    pub route_fence_token: Option<i64>,
    /// Durable reservation disposition.
    pub disposition: Option<String>,
    /// Route projection, when available.
    pub projection: Option<serde_json::Value>,
    /// Reservation generation, when acquired.
    pub generation: Option<i64>,
    /// Reservation projection digest, when acquired.
    pub projection_digest: Option<String>,
}

/// Inputs for claiming a recovery maintenance exit.
pub struct MaintenanceExitClaimRequest<'a> {
    /// Effect run identity.
    pub effect_run_id: Uuid,
    /// Control operation identity.
    pub control_operation_id: Uuid,
    /// Control operation attempt.
    pub control_operation_attempt: i32,
    /// Control operation lease owner.
    pub control_operation_owner: &'a str,
    /// Process instance identity.
    pub instance_owner: Uuid,
    /// Per-attempt execution token.
    pub execution_token: Uuid,
    /// Resource lease token.
    pub resource_lease_token: Uuid,
    /// Effect lease duration in seconds.
    pub lease_seconds: i32,
    /// Workshop scope.
    pub workshop_id: Uuid,
}

/// Claims a recovery maintenance exit and loads its reservation evidence.
pub async fn claim_recovery_maintenance_exit(
    pool: &PgPool,
    request: &MaintenanceExitClaimRequest<'_>,
) -> Result<MaintenanceExitClaimRecord, DriverPostgresError> {
    let row = sqlx::query_as::<
        _,
        (
            String,
            Option<i64>,
            Option<String>,
            Option<serde_json::Value>,
            Option<i64>,
            Option<String>,
        ),
    >(
        "with claimed as (
             select * from control.claim_workshop_route_maintenance_exit(
                 $1,$2,$3,$4,$5,$6,$7,$8))
         select claimed.outcome,claimed.route_fence_token,claimed.disposition,
                claimed.projection,reservation.generation,reservation.projection_digest
           from claimed
           left join control.workshop_route_effect_reservations reservation
             on reservation.effect_run_id=$1 and reservation.workshop_id=$9",
    )
    .bind(request.effect_run_id)
    .bind(request.control_operation_id)
    .bind(request.control_operation_attempt)
    .bind(request.control_operation_owner)
    .bind(request.instance_owner)
    .bind(request.execution_token)
    .bind(request.resource_lease_token)
    .bind(request.lease_seconds)
    .bind(request.workshop_id)
    .fetch_one(pool)
    .await
    .map_err(PersistenceError::from)?;
    Ok(MaintenanceExitClaimRecord {
        outcome: row.0,
        route_fence_token: row.1,
        disposition: row.2,
        projection: row.3,
        generation: row.4,
        projection_digest: row.5,
    })
}

/// Row returned by recovery maintenance admission.
pub struct RecoveryMaintenanceAdmissionRecord {
    /// Durable admission outcome.
    pub outcome: String,
    /// Effect-run identity, when acquired.
    pub effect_run_id: Option<Uuid>,
    /// Route fence token, when acquired.
    pub route_fence_token: Option<i64>,
    /// Route projection, when available.
    pub projection: Option<serde_json::Value>,
    /// Stored response, when replaying.
    pub stored_response: Option<serde_json::Value>,
    /// Reservation generation, when acquired.
    pub generation: Option<i64>,
    /// Reservation projection digest, when acquired.
    pub projection_digest: Option<String>,
    /// Reservation disposition, when acquired.
    pub disposition: Option<String>,
    /// Maintenance evidence, when acquired.
    pub maintenance_evidence: Option<serde_json::Value>,
}

/// Inputs for route-maintenance entry admission.
pub struct RecoveryMaintenanceAdmissionRequest<'a> {
    /// Control operation identity.
    pub operation_id: Uuid,
    /// Control operation attempt.
    pub operation_attempt: i32,
    /// Control operation lease owner.
    pub operation_owner: &'a str,
    /// Workshop scope.
    pub workshop_id: Uuid,
    /// Idempotency key.
    pub idempotency_key: &'a str,
    /// Request digest.
    pub request_digest: &'a str,
    /// Process instance identity.
    pub instance_owner: Uuid,
    /// Per-attempt execution token.
    pub execution_token: Uuid,
    /// Resource lease token.
    pub resource_lease_token: Uuid,
    /// Effect lease duration in seconds.
    pub lease_seconds: i32,
}

/// Admits route maintenance and loads its reservation evidence.
pub async fn admit_recovery_maintenance(
    pool: &PgPool,
    request: &RecoveryMaintenanceAdmissionRequest<'_>,
) -> Result<RecoveryMaintenanceAdmissionRecord, DriverPostgresError> {
    let row = sqlx::query_as::<
        _,
        (
            String,
            Option<Uuid>,
            Option<i64>,
            Option<serde_json::Value>,
            Option<serde_json::Value>,
            Option<i64>,
            Option<String>,
            Option<String>,
            Option<serde_json::Value>,
        ),
    >(
        "with admitted as (
             select * from control.admit_workshop_route_maintenance(
                 $1,$2,$3,$4,'restore',$5,$6,$7,$8,$9,$10))
         select admitted.outcome,admitted.effect_run_id,admitted.route_fence_token,
                admitted.projection,admitted.stored_response,
                reservation.generation,reservation.projection_digest,reservation.disposition,
                reservation.maintenance_evidence
           from admitted
           left join control.workshop_route_effect_reservations reservation
             on reservation.effect_run_id=admitted.effect_run_id
            and reservation.workshop_id=$4",
    )
    .bind(request.operation_id)
    .bind(request.operation_attempt)
    .bind(request.operation_owner)
    .bind(request.workshop_id)
    .bind(request.idempotency_key)
    .bind(request.request_digest)
    .bind(request.instance_owner)
    .bind(request.execution_token)
    .bind(request.resource_lease_token)
    .bind(request.lease_seconds)
    .fetch_one(pool)
    .await
    .map_err(PersistenceError::from)?;
    Ok(RecoveryMaintenanceAdmissionRecord {
        outcome: row.0,
        effect_run_id: row.1,
        route_fence_token: row.2,
        projection: row.3,
        stored_response: row.4,
        generation: row.5,
        projection_digest: row.6,
        disposition: row.7,
        maintenance_evidence: row.8,
    })
}

/// Ensures that a login role and its owned database exist.
///
/// The return value is `true` only when this call created the role. Existing
/// roles do not require the caller to retain or resupply their password.
pub async fn ensure_database(
    store: &Store,
    database: &str,
    role: &str,
    password: Option<&str>,
) -> Result<bool, DriverPostgresError> {
    ensure_database_on_pool(store.pool(), database, role, password).await
}

/// Ensures a login role and owned database through an administrative pool.
pub async fn ensure_database_on_pool(
    pool: &PgPool,
    database: &str,
    role: &str,
    password: Option<&str>,
) -> Result<bool, DriverPostgresError> {
    validate_database_and_owner(database, role)?;
    let role_exists: bool =
        sqlx::query_scalar("select exists(select 1 from pg_roles where rolname=$1)")
            .bind(role)
            .fetch_one(pool)
            .await
            .map_err(PersistenceError::from)?;
    let role_created = !role_exists;
    if role_created {
        let password = password.ok_or(DriverPostgresError::MissingPassword)?;
        if !password.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(DriverPostgresError::InvalidPassword);
        }
        sqlx::query(AssertSqlSafe(format!(
            "create role \"{role}\" login password '{password}'"
        )))
        .execute(pool)
        .await
        .map_err(PersistenceError::from)?;
    }

    let database_exists: bool =
        sqlx::query_scalar("select exists(select 1 from pg_database where datname=$1)")
            .bind(database)
            .fetch_one(pool)
            .await
            .map_err(PersistenceError::from)?;
    if !database_exists {
        sqlx::query(AssertSqlSafe(format!(
            "create database \"{database}\" owner \"{role}\""
        )))
        .execute(pool)
        .await
        .map_err(PersistenceError::from)?;
    }
    Ok(role_created)
}

/// Replaces a database and assigns it to the supplied owner.
pub async fn replace_database(
    store: &Store,
    database: &str,
    owner: &str,
) -> Result<(), DriverPostgresError> {
    replace_database_on_pool(store.pool(), database, owner).await
}

/// Replaces a database through an administrative pool.
pub async fn replace_database_on_pool(
    pool: &PgPool,
    database: &str,
    owner: &str,
) -> Result<(), DriverPostgresError> {
    validate_database_and_owner(database, owner)?;
    terminate_database_sessions_on_pool(pool, database).await?;
    let exists: bool =
        sqlx::query_scalar("select exists(select 1 from pg_database where datname=$1)")
            .bind(database)
            .fetch_one(pool)
            .await
            .map_err(PersistenceError::from)?;
    if exists {
        sqlx::query(AssertSqlSafe(format!("drop database \"{database}\"")))
            .execute(pool)
            .await
            .map_err(PersistenceError::from)?;
    }
    sqlx::query(AssertSqlSafe(format!(
        "create database \"{database}\" owner \"{owner}\""
    )))
    .execute(pool)
    .await
    .map_err(PersistenceError::from)?;
    Ok(())
}

/// Drops a database if it exists after terminating its other sessions.
pub async fn drop_database(store: &Store, database: &str) -> Result<(), DriverPostgresError> {
    drop_database_on_pool(store.pool(), database).await
}

/// Drops a database through an administrative pool.
pub async fn drop_database_on_pool(
    pool: &PgPool,
    database: &str,
) -> Result<(), DriverPostgresError> {
    if !safe_identifier(database) {
        return Err(DriverPostgresError::InvalidIdentifier);
    }
    terminate_database_sessions_on_pool(pool, database).await?;
    sqlx::query(AssertSqlSafe(format!(
        "drop database if exists \"{database}\""
    )))
    .execute(pool)
    .await
    .map_err(PersistenceError::from)?;
    Ok(())
}

fn validate_database_and_owner(database: &str, owner: &str) -> Result<(), DriverPostgresError> {
    if !safe_identifier(database) || !safe_identifier(owner) {
        return Err(DriverPostgresError::InvalidIdentifier);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{DriverPostgresError, safe_identifier, validate_database_and_owner};

    #[test]
    fn administrative_identifiers_are_closed_and_postgres_bounded() {
        assert!(safe_identifier("odoo_0123456789"));
        assert!(safe_identifier(&"a".repeat(63)));
        for rejected in ["", "Odoo", "odoo-db", "odoo.db", "odoo db"] {
            assert!(!safe_identifier(rejected), "accepted {rejected:?}");
        }
        assert!(!safe_identifier(&"a".repeat(64)));
    }

    #[test]
    fn database_and_owner_are_validated_before_the_workflow() {
        assert_eq!(
            validate_database_and_owner("valid_db", "invalid-owner"),
            Err(DriverPostgresError::InvalidIdentifier)
        );
        assert_eq!(validate_database_and_owner("valid_db", "odoo"), Ok(()));
    }
}
