//! Durable webshop-onboarding reconciliation transitions.

use serde_json::Value;
use thiserror::Error;

use super::{LeasedOperation, PersistenceError, Store, lock_current_operation_lease};

/// Failure while recording a terminal onboarding reconciliation attempt.
#[derive(Debug, Error)]
pub enum OnboardingFailureError {
    /// PostgreSQL rejected or failed the request.
    #[error("onboarding persistence request failed")]
    Persistence(#[from] PersistenceError),
    /// The exact worker attempt no longer owns an unexpired lease.
    #[error("onboarding operation lease was lost")]
    LeaseLost,
    /// The durable onboarding row did not match the leased operation.
    #[error("onboarding record does not match the leased operation")]
    RecordMismatch,
}

/// Returns whether the leased operation still names a current onboarding row.
pub async fn is_current(
    store: &Store,
    operation: &LeasedOperation,
) -> Result<bool, PersistenceError> {
    let Some(workshop_id) = operation.workshop_id else {
        return Ok(false);
    };
    sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.webshop_onboarding
          where workshop_id=$1 and operation_id=$2 and state in ('in_progress','action_required','ready','completed'))",
    )
    .bind(workshop_id)
    .bind(operation.id)
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)
}

/// Records one successful provider observation.
pub async fn record_observation(
    store: &Store,
    operation: &LeasedOperation,
    readiness: &Value,
    issues: &Value,
    launch_ready: bool,
) -> Result<bool, PersistenceError> {
    let Some(workshop_id) = operation.workshop_id else {
        return Ok(false);
    };
    let mut transaction = store.begin().await?;
    let changed = sqlx::query(
        "update control.webshop_onboarding
            set observation=$3,odoo_issues=$4,
                state=case when state='completed' and $5 then 'completed'
                           when $5 then 'ready' else 'action_required' end,
                completed_at=case when state='completed' and $5 then completed_at else null end,
                last_error_class=null,last_checked_at=now(),updated_at=now(),version=version+1
          where workshop_id=$1 and operation_id=$2",
    )
    .bind(workshop_id)
    .bind(operation.id)
    .bind(readiness)
    .bind(issues)
    .bind(launch_ready)
    .execute(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?
    .rows_affected();
    if changed != 1 {
        return Ok(false);
    }
    transaction
        .commit()
        .await
        .map_err(PersistenceError::ambiguous_commit)?;
    Ok(true)
}

/// Records a bounded terminal onboarding failure while the exact lease is held.
pub async fn record_failure(
    store: &Store,
    operation: &LeasedOperation,
) -> Result<(), OnboardingFailureError> {
    let Some(workshop_id) = operation.workshop_id else {
        return Err(OnboardingFailureError::RecordMismatch);
    };
    let mut transaction = store.begin().await?;
    if !lock_current_operation_lease(&mut transaction, operation).await? {
        return Err(OnboardingFailureError::LeaseLost);
    }
    let changed = sqlx::query(
        "update control.webshop_onboarding
            set state=case when state='completed' then 'completed' else 'action_required' end,
                last_error_class='readiness_unavailable',
                updated_at=now(),version=version+1
          where workshop_id=$1 and operation_id=$2",
    )
    .bind(workshop_id)
    .bind(operation.id)
    .execute(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?
    .rows_affected();
    if changed != 1 {
        return Err(OnboardingFailureError::RecordMismatch);
    }
    transaction
        .commit()
        .await
        .map_err(PersistenceError::ambiguous_commit)?;
    Ok(())
}
