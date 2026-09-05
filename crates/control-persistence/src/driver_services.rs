//! Durable service-runtime facts used by deployment-driver orchestration.

use serde_json::Value;
use uuid::Uuid;

use crate::{PersistenceError, Store};

/// Active paired Odoo release artifacts selected by durable release state.
pub struct ActiveOdooArtifacts {
    /// Frozen release manifest; the driver validates its signed contract.
    pub manifest: Value,
    /// Odoo runtime subject digest recorded on the active slot.
    pub runtime_subject_digest: String,
    /// Extension bundle subject digest recorded on the active slot.
    pub extension_subject_digest: String,
    /// Extension volume mounted by Odoo lifecycle jobs.
    pub extension_volume: String,
}

/// Loads the sole active paired Odoo runtime slot, if one exists.
pub async fn active_odoo_artifacts(
    store: &Store,
) -> Result<Option<ActiveOdooArtifacts>, PersistenceError> {
    let row = sqlx::query_as::<_, (Value, String, String, String)>(
        "select r.manifest,s.odoo_subject_digest,s.extension_subject_digest,s.extension_volume
         from control.application_releases r
         join control.runtime_release_slots s on s.release_id=r.id
         where r.status='active' and s.runtime_key='shared-odoo' and s.state='active'",
    )
    .fetch_optional(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    Ok(row.map(
        |(manifest, runtime_subject_digest, extension_subject_digest, extension_volume)| {
            ActiveOdooArtifacts {
                manifest,
                runtime_subject_digest,
                extension_subject_digest,
                extension_volume,
            }
        },
    ))
}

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
