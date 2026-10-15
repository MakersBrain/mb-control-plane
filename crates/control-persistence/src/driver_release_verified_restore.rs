//! Fenced full verified-backup restore, separate from backup-free pre-upgrade abort.
use crate::driver_release_route_recovery::ClaimLease;
use crate::{PersistenceError, Store};
use serde_json::Value;
use sqlx::{Connection, PgPool};
use uuid::Uuid;

/// Admits only the exact failed upgrade with a verified prior snapshot for every tenant.
pub async fn certify(
    store: &Store,
    operation: Uuid,
    attempt: i32,
    owner: &str,
) -> Result<Option<Value>, PersistenceError> {
    sqlx::query_scalar("select control.certify_release_verified_restore($1,$2,$3)")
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
        "select control.lock_release_verified_restore_access_context($1,$2,$3,$4,$5,$6)",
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
        let options = postgres
            .connect_options()
            .as_ref()
            .clone()
            .database(database);
        let mut tenant = sqlx::PgConnection::connect_with(&options).await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "grant usage,create on schema public to \"{prior}\""
        )))
        .execute(&mut tenant)
        .await?;
        let schema:bool=sqlx::query_scalar("select has_schema_privilege($1,'public','USAGE') and has_schema_privilege($1,'public','CREATE')").bind(prior).fetch_one(&mut tenant).await?;
        if !schema {
            return Err(PersistenceError::from(sqlx::Error::Protocol(
                "restored schema privileges invalid".into(),
            )));
        }
        tenant.close().await?;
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
        "select control.record_release_verified_restore_runtime($1,$2,$3,$4,$5,$6,$7)",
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
    sqlx::query_as("select outcome,stored_response from control.finish_certified_release_verified_restore($1,$2,$3,$4,$5,$6)")
        .bind(r.driver_operation_id).bind(r.control_operation_attempt).bind(r.control_operation_owner)
        .bind(r.reconciliation_owner).bind(r.reconciliation_token).bind(lease.claim_fence)
        .fetch_one(store.pool()).await.map_err(Into::into)
}

/// Exact fenced admission; the caller retains the host guard and renews the claim.
pub struct AdmittedRestore<'a> {
    store: &'a Store,
    driver: Uuid,
    attempt: i32,
    owner: String,
    reconciler: Uuid,
    token: Uuid,
    fence: i64,
    workshop: Uuid,
    receipt: Value,
}

/// Locks the exact recovery claim and binds one immutable backup before external restore.
pub async fn begin_database_restore<'a>(
    store: &'a Store,
    lease: &ClaimLease<'_>,
    workshop: Uuid,
    recovery: Uuid,
) -> Result<AdmittedRestore<'a>, PersistenceError> {
    let r = &lease.request;
    let mut transaction = store.begin().await?;
    let context: Option<Value> = sqlx::query_scalar(
        "select control.lock_release_verified_restore_context($1,$2,$3,$4,$5,$6)",
    )
    .bind(r.driver_operation_id)
    .bind(r.control_operation_attempt)
    .bind(r.control_operation_owner)
    .bind(r.reconciliation_owner)
    .bind(r.reconciliation_token)
    .bind(lease.claim_fence)
    .fetch_one(&mut *transaction)
    .await?;
    let tenant = context
        .as_ref()
        .and_then(|v| v["tenants"].as_array())
        .and_then(|items| {
            items.iter().find(|item| {
                item["workshop_id"] == workshop.to_string()
                    && item["recovery_point_id"] == recovery.to_string()
            })
        })
        .ok_or_else(|| {
            PersistenceError::from(sqlx::Error::Protocol(
                "verified restore authority or backup identity lost".into(),
            ))
        })?;
    let mut receipt = tenant.clone();
    receipt["snapshot_restored"] = Value::Bool(true);
    receipt["manifest_verified"] = Value::Bool(true);
    // Do not hold the upstream operation row across external I/O: its worker
    // must renew that row while the restore runs. The receipt rechecks the fence.
    transaction
        .commit()
        .await
        .map_err(|_| PersistenceError::AmbiguousCommit)?;
    Ok(AdmittedRestore {
        store,
        driver: r.driver_operation_id,
        attempt: r.control_operation_attempt,
        owner: r.control_operation_owner.into(),
        reconciler: r.reconciliation_owner,
        token: r.reconciliation_token,
        fence: lease.claim_fence,
        workshop,
        receipt,
    })
}

/// Records successful restore only if the exact admission fence remains live.
pub async fn record_database_restored(
    admitted: AdmittedRestore<'_>,
) -> Result<(), PersistenceError> {
    let recorded: bool = sqlx::query_scalar(
        "select control.record_release_verified_restore_tenant($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(admitted.driver)
    .bind(admitted.attempt)
    .bind(&admitted.owner)
    .bind(admitted.reconciler)
    .bind(admitted.token)
    .bind(admitted.fence)
    .bind(admitted.workshop)
    .bind(&admitted.receipt)
    .fetch_one(admitted.store.pool())
    .await?;
    if !recorded {
        return Err(PersistenceError::from(sqlx::Error::Protocol(
            "verified restore receipt rejected".into(),
        )));
    }
    Ok(())
}
