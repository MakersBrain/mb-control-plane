//! Durable service-runtime facts used by deployment-driver orchestration.

use serde_json::Value;
use uuid::Uuid;

use crate::{PersistenceError, Store};

/// Persists the fully constructed runtime specification for one Paperless
/// service instance. Returns `false` when the expected tenant service row is
/// absent, allowing orchestration to fail closed.
pub async fn persist_paperless_runtime_spec(
    store: &Store,
    workshop_id: Uuid,
    runtime_spec: &Value,
) -> Result<bool, PersistenceError> {
    let changed = sqlx::query(
        "update control.service_instances set runtime_spec=$2
          where workshop_id=$1 and service='paperless'",
    )
    .bind(workshop_id)
    .bind(runtime_spec)
    .execute(store.pool())
    .await
    .map_err(PersistenceError::from)?
    .rows_affected();
    Ok(changed == 1)
}
