//! Read-only PostgreSQL executor-quiescence observations.

use sqlx::PgPool;
use thiserror::Error;

use crate::PersistenceError;

/// Bounded executor-observation error.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ExecutorObservationError {
    /// Application name is absent or exceeds PostgreSQL's bound.
    #[error("executor identity is invalid")]
    InvalidRequest,
    /// PostgreSQL returned an impossible negative backend count.
    #[error("executor observation outcome is invalid")]
    InvalidOutcome,
    /// PostgreSQL observation failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Counts all PostgreSQL backends for an exact release executor identity.
pub async fn release_executor_count(
    pool: &PgPool,
    application_name: &str,
) -> Result<i64, ExecutorObservationError> {
    validate(application_name)?;
    let count = sqlx::query_scalar(
        "select count(*) from pg_catalog.pg_stat_activity where application_name=$1",
    )
    .bind(application_name)
    .fetch_one(pool)
    .await
    .map_err(|e| ExecutorObservationError::Persistence(PersistenceError::from(e)))?;
    validate_count(count)
}
/// Counts non-idle client backends for the original driver identity.
pub async fn active_driver_count(
    pool: &PgPool,
    application_name: &str,
) -> Result<i64, ExecutorObservationError> {
    validate(application_name)?;
    let count = sqlx::query_scalar("select count(*) from pg_catalog.pg_stat_activity where application_name=$1 and backend_type='client backend' and state is distinct from 'idle'").bind(application_name).fetch_one(pool).await.map_err(|e| ExecutorObservationError::Persistence(PersistenceError::from(e)))?;
    validate_count(count)
}
fn validate(v: &str) -> Result<(), ExecutorObservationError> {
    if !v.trim().is_empty() && v.len() <= 63 && v.bytes().all(|byte| byte.is_ascii_graphic()) {
        Ok(())
    } else {
        Err(ExecutorObservationError::InvalidRequest)
    }
}
fn validate_count(value: i64) -> Result<i64, ExecutorObservationError> {
    if value >= 0 {
        Ok(value)
    } else {
        Err(ExecutorObservationError::InvalidOutcome)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn application_name_is_bounded() {
        assert_eq!(validate("mb-release-v1-abc"), Ok(()));
        assert_eq!(
            validate(&"x".repeat(64)),
            Err(ExecutorObservationError::InvalidRequest)
        );
        assert_eq!(validate_count(0), Ok(0));
        assert_eq!(
            validate_count(-1),
            Err(ExecutorObservationError::InvalidOutcome)
        );
    }
}
