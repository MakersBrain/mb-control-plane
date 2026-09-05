//! Read-only PostgreSQL observation for deployment-driver executor quiescence.
//!
//! This capability deliberately cannot terminate a backend. It reports whether
//! an exact application identity still owns database work so the driver can
//! keep ambiguous release recovery quarantined.

use crate::{PersistenceError, Store};

/// Returns whether any PostgreSQL backend exists for an exact release-job
/// `application_name`.
pub async fn release_job_is_active(
    store: &Store,
    application_name: &str,
) -> Result<bool, PersistenceError> {
    let count = sqlx::query_scalar::<_, i64>(
        "select count(*) from pg_catalog.pg_stat_activity where application_name=$1",
    )
    .bind(application_name)
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    Ok(count != 0)
}

/// Returns whether the exact deployment-driver process still has non-idle SQL
/// work. Idle pooled connections are intentionally excluded.
pub async fn driver_process_is_active(
    store: &Store,
    application_name: &str,
) -> Result<bool, PersistenceError> {
    let count = sqlx::query_scalar::<_, i64>(
        "select count(*) from pg_catalog.pg_stat_activity
          where application_name=$1 and backend_type='client backend'
            and state is distinct from 'idle'",
    )
    .bind(application_name)
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    Ok(count != 0)
}
