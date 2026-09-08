use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

use control_odoo_client::{OdooClient, PrivacyExportCommand};
use control_paperless_client::PaperlessClient;

use super::{DriverError, DriverState, payload_uuid};

type ProcessorService = (String, String, String, Option<String>);

struct PrivacyExportSnapshot {
    subject: (Uuid, String),
    services: Vec<ProcessorService>,
}

async fn snapshot_then_effects<S, T, Snapshot, Effects, EffectsFuture>(
    snapshot: Snapshot,
    effects: Effects,
) -> Result<T, DriverError>
where
    Snapshot: Future<Output = Result<S, DriverError>>,
    Effects: FnOnce(S) -> EffectsFuture,
    EffectsFuture: Future<Output = Result<T, DriverError>>,
{
    effects(snapshot.await?).await
}

async fn load_export_snapshot(
    state: &DriverState,
    workshop: Uuid,
    request_id: Uuid,
) -> Result<PrivacyExportSnapshot, DriverError> {
    let subject = sqlx::query_as::<_, (Uuid, String)>(
        "select r.subject_user_id,i.subject
           from control.data_subject_requests r
           join control.external_identities i on i.user_id=r.subject_user_id
          where r.id=$1 and r.status='executing'
            and r.request_type in ('access','portability')
            and (coalesce(jsonb_array_length(r.scope->'workshop_ids'),0)=0
                 or coalesce(r.scope->'workshop_ids','[]'::jsonb) ? $2)
          order by i.linked_at,i.id limit 1",
    )
    .bind(request_id)
    .bind(workshop.to_string())
    .fetch_optional(&state.persistence.ledger)
    .await
    .map_err(DriverError::internal)?
    .ok_or_else(|| {
        DriverError(
            StatusCode::FORBIDDEN,
            "privacy export is not authorized".into(),
        )
    })?;
    let mut tx = state
        .persistence
        .tenant_ledger
        .begin(workshop)
        .await
        .map_err(DriverError::internal)?;
    let membership_exists = sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.memberships
         where workshop_id=$1 and user_id=$2)",
    )
    .bind(workshop)
    .bind(subject.0)
    .fetch_one(&mut *tx)
    .await
    .map_err(DriverError::internal)?;
    if !membership_exists {
        return Err(DriverError(
            StatusCode::FORBIDDEN,
            "privacy export is not authorized".into(),
        ));
    }
    let services = sqlx::query_as::<_, ProcessorService>(
        "select si.service,si.base_url,si.secret_ref,
                case when si.service='odoo' then od.database_ref else null end
           from control.service_instances si
           left join control.odoo_databases od on od.workshop_id=si.workshop_id
             and od.kind='primary' and od.deleted_at is null and si.service='odoo'
          where si.workshop_id=$1 and si.service in ('odoo','paperless')
          order by si.service",
    )
    .bind(workshop)
    .fetch_all(&mut *tx)
    .await
    .map_err(DriverError::internal)?;
    tx.commit().await.map_err(DriverError::internal)?;
    Ok(PrivacyExportSnapshot { subject, services })
}

async fn export_snapshot(
    state: &DriverState,
    workshop: Uuid,
    request_id: Uuid,
    snapshot: PrivacyExportSnapshot,
) -> Result<Json<Value>, DriverError> {
    let PrivacyExportSnapshot { subject, services } = snapshot;
    let mut odoo = None;
    let mut paperless = None;
    for (service, base_url, secret_ref, database_ref) in services {
        if secret_ref != format!("docker/{workshop}/{service}") {
            return Err(DriverError::bad(
                "processor secret reference is not tenant-scoped",
            ));
        }
        let secret_root = if service == "paperless" {
            &state.config.paperless_client_secret_root
        } else {
            &state.config.secret_root
        };
        let token = std::fs::read_to_string(
            secret_root
                .join("docker")
                .join(workshop.to_string())
                .join(&service),
        )
        .map_err(DriverError::internal)?;
        let token = token.trim();
        if token.is_empty() {
            return Err(DriverError::internal("processor credential is empty"));
        }
        match service.as_str() {
            "odoo" => {
                let client = OdooClient::new(
                    &base_url,
                    token,
                    database_ref.as_deref(),
                    Duration::from_secs(120),
                )
                .map_err(DriverError::internal)?;
                odoo = Some(
                    client
                        .export_personal_data(&PrivacyExportCommand {
                            workshop_id: workshop,
                            user_id: subject.0,
                        })
                        .await
                        .map_err(DriverError::integration)?,
                );
            }
            "paperless" => {
                let client = PaperlessClient::new(
                    &base_url,
                    token,
                    Duration::from_secs(120),
                    std::sync::Arc::new(
                        control_api::trace_context::current_extraction_trace_context,
                    ),
                )
                .map_err(DriverError::internal)?;
                paperless = Some(
                    client
                        .export_personal_data(&subject.1, workshop, subject.0)
                        .await
                        .map_err(DriverError::integration)?,
                );
            }
            _ => return Err(DriverError::bad("unsupported processor service")),
        }
    }
    let odoo = odoo.ok_or_else(|| {
        DriverError(
            StatusCode::NOT_FOUND,
            "Odoo processor service not found".into(),
        )
    })?;
    let result = json!({
        "format":"mb-processor-subject-export-v1",
        "request_id":request_id,"workshop_id":workshop,"user_id":subject.0,
        "odoo":odoo,"paperless":paperless
    });
    if serde_json::to_vec(&result)
        .map_err(DriverError::internal)?
        .len()
        > control_privacy_crypto::MAX_EXPORT_BYTES - 1024 * 1024
    {
        return Err(DriverError(
            StatusCode::PAYLOAD_TOO_LARGE,
            "processor export exceeds the secure export limit".into(),
        ));
    }
    Ok(Json(result))
}

#[tracing::instrument(
    name = "driver.privacy.export",
    skip_all,
    fields(scope.kind = "tenant")
)]
pub(super) async fn export(
    State(state): State<Arc<DriverState>>,
    Path(workshop): Path<Uuid>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, DriverError> {
    if !headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            control_driver::application::bearer_matches(value, &state.config.privacy_token_digest)
        })
    {
        return Err(DriverError(StatusCode::UNAUTHORIZED, "unauthorized".into()));
    }
    let request_id = payload_uuid(&payload, "request_id")?;
    snapshot_then_effects(
        load_export_snapshot(&state, workshop, request_id),
        |snapshot| export_snapshot(&state, workshop, request_id, snapshot),
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[tokio::test]
    async fn snapshot_completion_precedes_processor_effects() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let snapshot_events = events.clone();
        let effect_events = events.clone();
        snapshot_then_effects(
            async move {
                snapshot_events.lock().unwrap().push("snapshot_committed");
                Ok(41)
            },
            move |value| async move {
                effect_events.lock().unwrap().push("processor_effect");
                Ok(value + 1)
            },
        )
        .await
        .unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            ["snapshot_committed", "processor_effect"]
        );
    }

    #[tokio::test]
    async fn snapshot_failure_prevents_processor_effects() {
        let effects = Arc::new(Mutex::new(Vec::new()));
        let recorded = effects.clone();
        let result = snapshot_then_effects(
            async { Err::<(), _>(DriverError::internal("snapshot failed")) },
            move |()| async move {
                recorded.lock().unwrap().push("processor_effect");
                Ok(())
            },
        )
        .await;
        assert!(result.is_err());
        assert!(effects.lock().unwrap().is_empty());
    }
}
