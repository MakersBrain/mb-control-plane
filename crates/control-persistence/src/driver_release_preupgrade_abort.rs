//! Exact pre-upgrade abort certification and prior-runtime database access restoration.
use crate::driver_release_route_recovery::ClaimLease;
use crate::{PersistenceError, Store};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

/// Certifies the irreversible preparation ledger never crossed backup completion.
pub async fn certify(
    store: &Store,
    operation: Uuid,
    attempt: i32,
    owner: &str,
) -> Result<Option<Value>, PersistenceError> {
    sqlx::query_scalar("select control.certify_release_preupgrade_abort($1,$2,$3)")
        .bind(operation)
        .bind(attempt)
        .bind(owner)
        .fetch_one(store.pool())
        .await
        .map_err(Into::into)
}

/// Restores only database CONNECT privileges, retaining exact recovery authority throughout.
pub async fn restore_database_access(
    store: &Store,
    postgres: &PgPool,
    lease: &ClaimLease<'_>,
) -> Result<Value, PersistenceError> {
    let r = &lease.request;
    let mut authority = store.begin().await?;
    let context: Option<Value> = sqlx::query_scalar(
        "select control.lock_release_preupgrade_abort_context($1,$2,$3,$4,$5,$6)",
    )
    .bind(r.driver_operation_id)
    .bind(r.control_operation_attempt)
    .bind(r.control_operation_owner)
    .bind(r.reconciliation_owner)
    .bind(r.reconciliation_token)
    .bind(lease.claim_fence)
    .fetch_one(&mut *authority)
    .await?;
    let context = context.ok_or_else(|| {
        PersistenceError::from(sqlx::Error::Protocol("abort authority lost".into()))
    })?;
    let field = |name: &str| {
        context["runtime"][name]
            .as_str()
            .filter(|s| crate::driver_postgres::safe_identifier(s))
            .ok_or_else(|| {
                PersistenceError::from(sqlx::Error::Protocol(
                    "abort runtime identity invalid".into(),
                ))
            })
    };
    let prior = field("prior_runtime_role")?;
    let failed = field("failed_runtime_role")?;
    let tenants = context["tenants"].as_array().ok_or_else(|| {
        PersistenceError::from(sqlx::Error::Protocol("abort snapshot invalid".into()))
    })?;
    authority
        .commit()
        .await
        .map_err(|_| PersistenceError::AmbiguousCommit)?;
    let mut tx = postgres.begin().await?;
    for tenant in tenants {
        let database = tenant["database_ref"]
            .as_str()
            .filter(|s| crate::driver_postgres::safe_identifier(s))
            .ok_or_else(|| {
                PersistenceError::from(sqlx::Error::Protocol(
                    "abort database identity invalid".into(),
                ))
            })?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "alter database \"{database}\" owner to postgres"
        )))
        .execute(&mut *tx)
        .await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "revoke connect on database \"{database}\" from public,odoo,\"{failed}\""
        )))
        .execute(&mut *tx)
        .await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "grant connect on database \"{database}\" to \"{prior}\""
        )))
        .execute(&mut *tx)
        .await?;
        let valid:bool=sqlx::query_scalar("select has_database_privilege($1,$2,'CONNECT') and ($1=$3 or not has_database_privilege($3,$2,'CONNECT'))")
            .bind(prior).bind(database).bind(failed).fetch_one(&mut *tx).await?;
        if !valid {
            return Err(PersistenceError::from(sqlx::Error::Protocol(
                "abort database privileges invalid".into(),
            )));
        }
    }
    tx.commit()
        .await
        .map_err(|_| PersistenceError::AmbiguousCommit)?;
    Ok(context)
}

/// Records exact runtime restoration and independently verifies prior database privileges.
pub async fn record_runtime_restored(
    store: &Store,
    lease: &ClaimLease<'_>,
    observation: &Value,
) -> Result<(), PersistenceError> {
    let r = &lease.request;
    let recorded: bool = sqlx::query_scalar(
        "select control.record_release_preupgrade_abort_runtime($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(r.driver_operation_id)
    .bind(r.control_operation_attempt)
    .bind(r.control_operation_owner)
    .bind(r.reconciliation_owner)
    .bind(r.reconciliation_token)
    .bind(lease.claim_fence)
    .bind(observation)
    .fetch_one(store.pool())
    .await?;
    if !recorded {
        return Err(PersistenceError::from(sqlx::Error::Protocol(
            "abort runtime proof rejected".into(),
        )));
    }
    Ok(())
}

/// Finishes using the decision digest computed from the real persisted observation.
pub async fn finish_certified(
    store: &Store,
    lease: &ClaimLease<'_>,
) -> Result<crate::driver_release_route_recovery::FinishRow, PersistenceError> {
    let r = &lease.request;
    sqlx::query_as("select outcome,stored_response from control.finish_certified_release_preupgrade_abort($1,$2,$3,$4,$5,$6)")
        .bind(r.driver_operation_id).bind(r.control_operation_attempt).bind(r.control_operation_owner)
        .bind(r.reconciliation_owner).bind(r.reconciliation_token).bind(lease.claim_fence)
        .fetch_one(store.pool()).await.map_err(Into::into)
}
