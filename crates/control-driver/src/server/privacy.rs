use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

use control_domain::odoo_client::{OdooClient, PrivacyExportCommand};
use control_domain::paperless_client::PaperlessClient;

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
    use control_persistence::driver_privacy_export::{ExportSnapshotError, load_export_snapshot};
    let snapshot = load_export_snapshot(
        &state.persistence.store,
        &state.persistence.tenant_ledger,
        workshop,
        request_id,
    )
    .await
    .map_err(|error| match error {
        ExportSnapshotError::NotAuthorized => DriverError(
            StatusCode::FORBIDDEN,
            "privacy export is not authorized".into(),
        ),
        ExportSnapshotError::Persistence(error) => DriverError::internal(error),
    })?;
    Ok(PrivacyExportSnapshot {
        subject: (snapshot.subject_user_id, snapshot.subject),
        services: snapshot
            .services
            .into_iter()
            .map(|service| {
                (
                    service.service,
                    service.base_url,
                    service.secret_ref,
                    service.database_ref,
                )
            })
            .collect(),
    })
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
                    std::sync::Arc::new(crate::trace_context::current_extraction_trace_context),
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
        > control_persistence::privacy_crypto::MAX_EXPORT_BYTES - 1024 * 1024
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
            crate::application::bearer_matches(value, &state.config.privacy_token_digest)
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
