//! Workshop database-recovery application workflows.

use axum::http::StatusCode;
use control_domain::{WorkshopPermission, WorkshopRole};
use control_persistence::W3cTraceContext;
use control_persistence::api_recovery::{
    CreateRecoveryPointCommand, DatabaseProjection, DuplicateDatabaseCommand, RecoveryAuthority,
    RecoveryPersistence, RecoveryPersistenceError, RecoveryPointKind, RestoreDatabaseCommand,
    backup_is_downloadable,
};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;
use url::Url;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::contracts::{
    DatabaseResponse, DuplicateDatabaseResponse, PrimaryDatabaseResponse, RecoveryPointResponse,
};
use crate::timestamp::{TimestampError, format_api_timestamp};

const MAX_BACKUP_DOWNLOAD_RESPONSE_BYTES: usize = 8 * 1024;

/// Authorization evidence inserted by workshop route middleware.
#[derive(Clone, Copy)]
pub struct RecoveryScope {
    /// Authorized workshop.
    pub workshop_id: Uuid,
    /// Authenticated principal.
    pub principal_id: Uuid,
    /// Role observed by middleware.
    pub role: WorkshopRole,
    /// Role epoch observed by middleware.
    pub authority_epoch: i32,
    /// Permission required by the selected route.
    pub permission: WorkshopPermission,
}

/// Request body for scheduling a non-routable database duplicate.
#[derive(Deserialize, ToSchema)]
pub struct DuplicateBody {
    /// Human-readable duplicate label.
    pub label: String,
    /// Exact current workshop slug.
    pub confirmation: String,
}

/// Request body for scheduling a snapshot or portable backup.
#[derive(Deserialize, ToSchema)]
pub struct RecoveryPointBody {
    /// Optional human-readable label; route-specific defaults apply when omitted.
    pub label: Option<String>,
}

/// Request body for restoring the primary database from a recovery point.
#[derive(Deserialize, ToSchema)]
pub struct RestoreBody {
    /// Exact recovery point selected for restore.
    pub recovery_point_id: Uuid,
    /// Exact current workshop slug.
    pub confirmation: String,
}

/// Validated duplication input whose fields cannot be substituted by callers.
pub struct ValidatedDuplicate {
    scope: RecoveryScope,
    label: String,
    confirmation: String,
}

/// Restore input that passed authorization, step-up, and confirmation preflight.
pub struct ValidatedRestore {
    scope: RecoveryScope,
    recovery_point_id: Uuid,
    confirmation: String,
}

/// Exact HTTP mutation result, including durable replay responses.
pub struct RecoveryReply {
    /// Exact response status.
    pub status: StatusCode,
    /// Exact persisted response body.
    pub body: Value,
}

/// Validated deployment-driver capability used for backup downloads.
///
/// This type intentionally has no `Debug` implementation because it retains
/// the sensitive driver authorization header.
///
/// ```compile_fail
/// fn assert_debug<T: std::fmt::Debug>() {}
/// assert_debug::<control_api::recovery::BackupDownloadDriver>();
/// ```
#[derive(Clone)]
pub struct BackupDownloadDriver {
    client: reqwest::Client,
    base_url: Url,
    authorization: HeaderValue,
}

impl BackupDownloadDriver {
    /// Validates and constructs the credential-bearing driver capability.
    pub fn try_new(
        client: reqwest::Client,
        base_url: &Url,
        authorization: &HeaderValue,
    ) -> Result<Self, RecoveryError> {
        if !matches!(base_url.scheme(), "http" | "https")
            || base_url.host_str().is_none()
            || !base_url.username().is_empty()
            || base_url.password().is_some()
            || base_url.path() != "/"
            || base_url.query().is_some()
            || base_url.fragment().is_some()
            || authorization.as_bytes().is_empty()
        {
            return Err(RecoveryError::DriverConfiguration);
        }
        let mut authorization = authorization.clone();
        authorization.set_sensitive(true);
        Ok(Self {
            client,
            base_url: base_url.clone(),
            authorization,
        })
    }

    async fn download(
        &self,
        workshop_id: Uuid,
        recovery_point_id: Uuid,
        trace_context: W3cTraceContext,
    ) -> Result<Value, RecoveryError> {
        let endpoint = self
            .base_url
            .join(&format!("v1/tenants/{workshop_id}/download"))
            .map_err(|_| RecoveryError::DriverConfiguration)?;
        let request = attach_trace_context(
            self.client
                .post(endpoint)
                .header(AUTHORIZATION, self.authorization.clone())
                .header("idempotency-key", Uuid::new_v4().to_string())
                .json(&serde_json::json!({"recovery_point_id": recovery_point_id})),
            trace_context,
        );
        let mut response = request
            .send()
            .await
            .map_err(RecoveryError::DriverTransport)?;
        let status = response.status();
        if !status.is_success() {
            return Err(RecoveryError::DriverRefused);
        }
        if response
            .content_length()
            .is_some_and(|size| size > MAX_BACKUP_DOWNLOAD_RESPONSE_BYTES as u64)
        {
            return Err(RecoveryError::DriverResponseTooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(RecoveryError::DriverTransport)?
        {
            if body.len().saturating_add(chunk.len()) > MAX_BACKUP_DOWNLOAD_RESPONSE_BYTES {
                return Err(RecoveryError::DriverResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(RecoveryError::DriverDecode)
    }
}

fn attach_trace_context(
    mut request: reqwest::RequestBuilder,
    context: W3cTraceContext,
) -> reqwest::RequestBuilder {
    let mut trace_parent_injected = false;
    if let Some(trace_parent) = context.trace_parent {
        match HeaderValue::from_str(&trace_parent) {
            Ok(mut value) => {
                value.set_sensitive(true);
                request = request.header("traceparent", value);
                trace_parent_injected = true;
            }
            Err(_) => tracing::warn!(
                error_class = "outbound_trace_parent_invalid",
                "outbound trace context was not injected"
            ),
        }
    }
    if trace_parent_injected && let Some(trace_state) = context.trace_state {
        match HeaderValue::from_str(&trace_state) {
            Ok(mut value) => {
                value.set_sensitive(true);
                request = request.header("tracestate", value);
            }
            Err(_) => tracing::warn!(
                error_class = "outbound_trace_state_invalid",
                "outbound trace state was not injected"
            ),
        }
    }
    tracing::trace!(
        trace_parent_injected,
        "outbound HTTP trace context prepared"
    );
    request
}

/// Bounded application failure for recovery routes.
#[derive(Debug, Error)]
pub enum RecoveryError {
    /// Route authority does not authorize database management.
    #[error("recovery route is forbidden")]
    Forbidden,
    /// Current workshop or membership does not exist.
    #[error("recovery resource was not found")]
    NotFound,
    /// Recent strong authentication is required.
    #[error("recovery request requires step-up authentication")]
    Precondition(&'static str),
    /// Request validation failed.
    #[error("recovery request validation failed")]
    Validation(&'static str),
    /// Current lifecycle state conflicts with duplication.
    #[error("recovery operation conflicts with durable state")]
    Conflict(&'static str),
    /// Stored authority data violates the closed contract.
    #[error("stored recovery authority is invalid")]
    ContractDrift,
    /// Command admission or completion failed.
    #[error(transparent)]
    Command(#[from] control_persistence::api_commands::CommandError),
    /// Durable persistence failed.
    #[error(transparent)]
    Persistence(#[from] control_persistence::PersistenceError),
    /// A persisted timestamp is outside the supported wire representation.
    #[error(transparent)]
    Timestamp(#[from] TimestampError),
    /// Startup transport inputs violate the closed driver contract.
    #[error("backup download driver configuration is invalid")]
    DriverConfiguration,
    /// The deployment-driver request or response transport failed.
    #[error("backup download driver transport failed")]
    DriverTransport(#[source] reqwest::Error),
    /// The deployment driver returned a success body above the bounded limit.
    #[error("backup download driver response is too large")]
    DriverResponseTooLarge,
    /// The deployment driver returned malformed JSON for a successful request.
    #[error("backup download driver response is invalid")]
    DriverDecode(#[source] serde_json::Error),
    /// The deployment driver returned a structured non-success response.
    #[error("deployment driver refused backup download")]
    DriverRefused,
}

/// Loads and renders the database overview for an authorized workshop route.
pub async fn database_overview(
    persistence: &RecoveryPersistence,
    scope: RecoveryScope,
) -> Result<DatabaseResponse, RecoveryError> {
    if scope.permission != WorkshopPermission::ViewWorkshop
        || !scope.role.allows(WorkshopPermission::ViewWorkshop)
    {
        return Err(RecoveryError::Forbidden);
    }
    let projection = persistence
        .database_projection(persistence_authority(scope))
        .await
        .map_err(map_persistence_error)?;
    Ok(render_database(projection)?)
}

fn render_database(projection: DatabaseProjection) -> Result<DatabaseResponse, TimestampError> {
    let can_manage = projection.current_role.can_manage_database();
    Ok(DatabaseResponse {
        can_manage,
        primary: projection
            .primary
            .map(|row| {
                Ok(PrimaryDatabaseResponse {
                    id: row.id,
                    public_hostname: row.public_hostname,
                    state: row.state,
                    created_at: format_api_timestamp(row.created_at)?,
                    last_restored_at: row.last_restored_at.map(format_api_timestamp).transpose()?,
                })
            })
            .transpose()?,
        duplicates: projection
            .duplicates
            .into_iter()
            .map(|row| {
                Ok(DuplicateDatabaseResponse {
                    id: row.id,
                    label: row.label,
                    state: row.state,
                    routable: false,
                    created_at: format_api_timestamp(row.created_at)?,
                })
            })
            .collect::<Result<_, TimestampError>>()?,
        recovery_points: projection
            .recovery_points
            .into_iter()
            .map(|row| {
                let downloadable = backup_is_downloadable(
                    &row.kind,
                    &row.state,
                    &row.verification_state,
                    row.archive_object_key_present,
                );
                Ok(RecoveryPointResponse {
                    id: row.id,
                    kind: row.kind,
                    label: row.label,
                    state: row.state,
                    size_bytes: row.size_bytes,
                    created_at: format_api_timestamp(row.created_at)?,
                    ready_at: row.ready_at.map(format_api_timestamp).transpose()?,
                    operation_id: row.operation_id,
                    operation_state: row.operation_state,
                    component_scope: row.component_scope,
                    format_version: row.format_version,
                    storage_location: row.storage_location,
                    verified_at: row.verified_at.map(format_api_timestamp).transpose()?,
                    expires_at: row.expires_at.map(format_api_timestamp).transpose()?,
                    progress_percent: row.progress_percent,
                    progress_phase: row.progress_phase,
                    progress_message: row.progress_message,
                    progress_updated_at: row
                        .progress_updated_at
                        .map(format_api_timestamp)
                        .transpose()?,
                    archive_size_bytes: row.archive_size_bytes,
                    downloadable,
                })
            })
            .collect::<Result<_, TimestampError>>()?,
    })
}

fn persistence_authority(scope: RecoveryScope) -> RecoveryAuthority {
    RecoveryAuthority {
        workshop_id: scope.workshop_id,
        principal_id: scope.principal_id,
        role: scope.role,
        authority_epoch: scope.authority_epoch,
    }
}

/// Revalidates archive readiness, then obtains one driver download response.
pub async fn download_backup(
    persistence: &RecoveryPersistence,
    driver: &BackupDownloadDriver,
    scope: RecoveryScope,
    recovery_point_id: Uuid,
    trace_context: W3cTraceContext,
) -> Result<Value, RecoveryError> {
    if scope.permission != WorkshopPermission::ManageDatabase
        || !scope.role.allows(WorkshopPermission::ManageDatabase)
    {
        return Err(RecoveryError::Forbidden);
    }
    let readiness = persistence
        .backup_download_readiness(persistence_authority(scope), recovery_point_id)
        .await
        .map_err(map_persistence_error)?;
    if !readiness.is_some_and(|readiness| {
        backup_is_downloadable(
            &readiness.kind,
            &readiness.state,
            &readiness.verification_state,
            readiness.archive_object_key_present,
        )
    }) {
        return Err(RecoveryError::Conflict(
            "backup archive is not ready for download",
        ));
    }
    driver
        .download(scope.workshop_id, recovery_point_id, trace_context)
        .await
}

/// Schedules or replays one local recovery snapshot.
pub async fn create_snapshot(
    persistence: &RecoveryPersistence,
    scope: RecoveryScope,
    body: RecoveryPointBody,
    idempotency_key: &str,
    recovery_point_id: Uuid,
    correlation_id: Uuid,
    trace_context: W3cTraceContext,
) -> Result<RecoveryReply, RecoveryError> {
    create_recovery_point(
        persistence,
        scope,
        body,
        RecoveryPointKind::Snapshot,
        idempotency_key,
        recovery_point_id,
        correlation_id,
        trace_context,
    )
    .await
}

/// Schedules or replays one portable recovery backup.
pub async fn create_backup(
    persistence: &RecoveryPersistence,
    scope: RecoveryScope,
    body: RecoveryPointBody,
    idempotency_key: &str,
    recovery_point_id: Uuid,
    correlation_id: Uuid,
    trace_context: W3cTraceContext,
) -> Result<RecoveryReply, RecoveryError> {
    create_recovery_point(
        persistence,
        scope,
        body,
        RecoveryPointKind::Backup,
        idempotency_key,
        recovery_point_id,
        correlation_id,
        trace_context,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "the command boundary retains exact identities"
)]
async fn create_recovery_point(
    persistence: &RecoveryPersistence,
    scope: RecoveryScope,
    body: RecoveryPointBody,
    kind: RecoveryPointKind,
    idempotency_key: &str,
    recovery_point_id: Uuid,
    correlation_id: Uuid,
    trace_context: W3cTraceContext,
) -> Result<RecoveryReply, RecoveryError> {
    if scope.permission != WorkshopPermission::ManageDatabase
        || !scope.role.allows(WorkshopPermission::ManageDatabase)
    {
        return Err(RecoveryError::Forbidden);
    }
    let fallback = match kind {
        RecoveryPointKind::Snapshot => "Manual snapshot",
        RecoveryPointKind::Backup => "Portable backup",
    };
    let label = recovery_point_label(body.label, fallback)?;
    let outcome = persistence
        .create_recovery_point(CreateRecoveryPointCommand {
            authority: persistence_authority(scope),
            kind,
            label: &label,
            idempotency_key,
            recovery_point_id,
            correlation_id,
            trace_context,
        })
        .await
        .map_err(map_persistence_error)?;
    let status = StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED);
    Ok(RecoveryReply {
        status,
        body: outcome.body,
    })
}

fn recovery_point_label(
    label: Option<String>,
    fallback: &'static str,
) -> Result<String, RecoveryError> {
    let label = label.unwrap_or_else(|| fallback.to_owned());
    let label = label.trim();
    if label.is_empty() || label.len() > 120 {
        return Err(RecoveryError::Validation(
            "label must contain 1 to 120 characters",
        ));
    }
    Ok(label.to_owned())
}

/// Validates authorization, step-up, and exact confirmation before the
/// idempotency header is inspected.
pub async fn validate_restore(
    persistence: &RecoveryPersistence,
    scope: RecoveryScope,
    recent_strong_authentication: bool,
    body: RestoreBody,
) -> Result<ValidatedRestore, RecoveryError> {
    if scope.permission != WorkshopPermission::ManageDatabase
        || !scope.role.allows(WorkshopPermission::ManageDatabase)
    {
        return Err(RecoveryError::Forbidden);
    }
    if !recent_strong_authentication {
        return Err(RecoveryError::Precondition(
            "recent multi-factor or phishing-resistant authentication is required",
        ));
    }
    if !persistence
        .confirmation_matches(scope.workshop_id, &body.confirmation)
        .await?
    {
        return Err(RecoveryError::Validation(
            "confirmation must exactly match the workshop slug",
        ));
    }
    Ok(ValidatedRestore {
        scope,
        recovery_point_id: body.recovery_point_id,
        confirmation: body.confirmation,
    })
}

/// Schedules or replays one validated primary-database restore.
pub async fn restore_database(
    persistence: &RecoveryPersistence,
    restore: ValidatedRestore,
    idempotency_key: &str,
    safety_recovery_point_id: Uuid,
    correlation_id: Uuid,
    trace_context: W3cTraceContext,
) -> Result<RecoveryReply, RecoveryError> {
    let outcome = persistence
        .restore_database(RestoreDatabaseCommand {
            authority: persistence_authority(restore.scope),
            recovery_point_id: restore.recovery_point_id,
            confirmation: &restore.confirmation,
            idempotency_key,
            safety_recovery_point_id,
            correlation_id,
            trace_context,
        })
        .await
        .map_err(map_persistence_error)?;
    let status = StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::ACCEPTED);
    Ok(RecoveryReply {
        status,
        body: outcome.body,
    })
}

fn map_persistence_error(error: RecoveryPersistenceError) -> RecoveryError {
    match error {
        RecoveryPersistenceError::NotFound => RecoveryError::NotFound,
        RecoveryPersistenceError::Forbidden => RecoveryError::Forbidden,
        RecoveryPersistenceError::ContractDrift => RecoveryError::ContractDrift,
        RecoveryPersistenceError::Conflict(message) => RecoveryError::Conflict(message),
        RecoveryPersistenceError::Validation(message) => RecoveryError::Validation(message),
        RecoveryPersistenceError::Command(error) => RecoveryError::Command(error),
        RecoveryPersistenceError::Persistence(error) => RecoveryError::Persistence(error),
    }
}

/// Validates authorization, step-up, exact confirmation, and label semantics
/// before idempotency headers are inspected.
pub async fn validate_duplicate(
    persistence: &RecoveryPersistence,
    scope: RecoveryScope,
    recent_strong_authentication: bool,
    body: DuplicateBody,
) -> Result<ValidatedDuplicate, RecoveryError> {
    if scope.permission != WorkshopPermission::ManageDatabase
        || !scope.role.allows(WorkshopPermission::ManageDatabase)
    {
        return Err(RecoveryError::Forbidden);
    }
    if !recent_strong_authentication {
        return Err(RecoveryError::Precondition(
            "recent multi-factor or phishing-resistant authentication is required",
        ));
    }
    if !persistence
        .confirmation_matches(scope.workshop_id, &body.confirmation)
        .await?
    {
        return Err(RecoveryError::Validation(
            "confirmation must exactly match the workshop slug",
        ));
    }
    let label = body.label.trim();
    if label.is_empty() || label.len() > 120 {
        return Err(RecoveryError::Validation(
            "label must contain 1 to 120 characters",
        ));
    }
    Ok(ValidatedDuplicate {
        scope,
        label: label.to_owned(),
        confirmation: body.confirmation,
    })
}

/// Schedules or replays one validated non-routable database duplicate.
pub async fn duplicate_database(
    persistence: &RecoveryPersistence,
    duplicate: ValidatedDuplicate,
    idempotency_key: &str,
    duplicate_id: Uuid,
    correlation_id: Uuid,
    trace_context: W3cTraceContext,
) -> Result<RecoveryReply, RecoveryError> {
    let outcome = persistence
        .duplicate_database(DuplicateDatabaseCommand {
            authority: persistence_authority(duplicate.scope),
            label: &duplicate.label,
            confirmation: &duplicate.confirmation,
            idempotency_key,
            duplicate_id,
            correlation_id,
            trace_context,
        })
        .await
        .map_err(map_persistence_error)?;
    let status = StatusCode::from_u16(outcome.status).map_err(|_| RecoveryError::ContractDrift)?;
    Ok(RecoveryReply {
        status,
        body: outcome.body,
    })
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    use super::*;

    #[test]
    fn recovery_point_labels_default_trim_and_reject_invalid_values() {
        assert_eq!(
            recovery_point_label(None, "Manual snapshot").unwrap(),
            "Manual snapshot"
        );
        assert_eq!(
            recovery_point_label(Some("  Month end  ".into()), "Portable backup").unwrap(),
            "Month end"
        );
        for invalid in [String::new(), " ".into(), "x".repeat(121)] {
            assert!(matches!(
                recovery_point_label(Some(invalid), "Portable backup"),
                Err(RecoveryError::Validation(
                    "label must contain 1 to 120 characters"
                ))
            ));
        }
    }

    async fn mock_driver(response: String) -> (Url, oneshot::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock deployment driver");
        let address = listener.local_addr().expect("mock driver address");
        let (request_sender, request_receiver) = oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept driver request");
            let mut request = Vec::new();
            loop {
                let mut buffer = [0_u8; 2_048];
                let count = stream.read(&mut buffer).await.expect("read driver request");
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..count]);
                let Some(header_end) = request
                    .windows(4)
                    .position(|window| window == b"\r\n\r\n")
                    .map(|index| index + 4)
                else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&request[..header_end]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or_default();
                if request.len() >= header_end + content_length {
                    break;
                }
            }
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write driver response");
            let _ = request_sender.send(String::from_utf8(request).expect("UTF-8 driver request"));
        });
        (
            Url::parse(&format!("http://{address}/")).expect("parse mock driver URL"),
            request_receiver,
        )
    }

    fn response(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn driver(url: &Url) -> BackupDownloadDriver {
        BackupDownloadDriver::try_new(
            reqwest::Client::new(),
            url,
            &HeaderValue::from_static("Bearer download-test"),
        )
        .expect("construct mock driver")
    }

    #[test]
    fn driver_construction_validates_base_url_and_protects_authorization() {
        let authorization = HeaderValue::from_static("Bearer download-test");
        let valid = BackupDownloadDriver::try_new(
            reqwest::Client::new(),
            &Url::parse("https://driver.example.test/").unwrap(),
            &authorization,
        )
        .expect("construct validated driver");
        assert!(!authorization.is_sensitive());
        assert!(valid.authorization.is_sensitive());
        for invalid in [
            "ftp://driver.example.test/",
            "https://driver.example.test/prefix/",
            "https://user@driver.example.test/",
            "https://driver.example.test/?query=value",
            "https://driver.example.test/#fragment",
        ] {
            assert!(matches!(
                BackupDownloadDriver::try_new(
                    reqwest::Client::new(),
                    &Url::parse(invalid).unwrap(),
                    &authorization,
                ),
                Err(RecoveryError::DriverConfiguration)
            ));
        }
        assert!(matches!(
            BackupDownloadDriver::try_new(
                reqwest::Client::new(),
                &Url::parse("https://driver.example.test/").unwrap(),
                &HeaderValue::from_static(""),
            ),
            Err(RecoveryError::DriverConfiguration)
        ));
    }

    #[test]
    fn trace_injection_is_narrow_sensitive_and_parent_gated() {
        let request = attach_trace_context(
            reqwest::Client::new().get("https://driver.example.test/"),
            W3cTraceContext {
                trace_parent: Some(
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into(),
                ),
                trace_state: Some("vendor=value".into()),
            },
        )
        .build()
        .expect("build traced request");
        assert!(request.headers()["traceparent"].is_sensitive());
        assert!(request.headers()["tracestate"].is_sensitive());

        let without_parent = attach_trace_context(
            reqwest::Client::new().get("https://driver.example.test/"),
            W3cTraceContext {
                trace_parent: None,
                trace_state: Some("vendor=value".into()),
            },
        )
        .build()
        .expect("build parentless request");
        assert!(!without_parent.headers().contains_key("tracestate"));

        let malformed = attach_trace_context(
            reqwest::Client::new().get("https://driver.example.test/"),
            W3cTraceContext {
                trace_parent: Some("invalid\ntraceparent".into()),
                trace_state: Some("vendor=value".into()),
            },
        )
        .build()
        .expect("build malformed-trace request");
        assert!(!malformed.headers().contains_key("traceparent"));
        assert!(!malformed.headers().contains_key("tracestate"));
    }

    #[tokio::test]
    async fn driver_request_preserves_exact_auth_idempotency_and_wire_shape() {
        let workshop = Uuid::new_v4();
        let recovery_point = Uuid::new_v4();
        let body = r#"{"download_url":"https://download.example.test/archive"}"#;
        let (url, request) = mock_driver(response("200 OK", body)).await;
        let result = driver(&url)
            .download(workshop, recovery_point, W3cTraceContext::default())
            .await
            .expect("download response");
        assert_eq!(result, serde_json::from_str::<Value>(body).unwrap());
        let request = request.await.expect("capture driver request");
        let lower_request = request.to_ascii_lowercase();
        assert!(lower_request.starts_with(&format!(
            "post /v1/tenants/{workshop}/download http/1.1\r\n"
        )));
        assert!(lower_request.contains("authorization: bearer download-test\r\n"));
        let idempotency_key = lower_request
            .lines()
            .find_map(|line| line.strip_prefix("idempotency-key: "))
            .expect("driver idempotency header");
        Uuid::parse_str(idempotency_key).expect("UUID driver idempotency key");
        assert!(request.contains(&format!(r#"{{"recovery_point_id":"{recovery_point}"}}"#)));
    }

    #[tokio::test]
    async fn non_success_status_precedes_body_decoding() {
        let (url, request) = mock_driver(response("503 Service Unavailable", "not-json")).await;
        assert!(matches!(
            driver(&url)
                .download(Uuid::new_v4(), Uuid::new_v4(), W3cTraceContext::default())
                .await,
            Err(RecoveryError::DriverRefused)
        ));
        request.await.expect("capture refused driver request");
    }

    #[tokio::test]
    async fn malformed_success_is_a_bounded_decode_error() {
        let (url, request) = mock_driver(response("200 OK", "not-json")).await;
        assert!(matches!(
            driver(&url)
                .download(Uuid::new_v4(), Uuid::new_v4(), W3cTraceContext::default())
                .await,
            Err(RecoveryError::DriverDecode(_))
        ));
        request.await.expect("capture malformed driver request");
    }

    #[tokio::test]
    async fn announced_success_body_above_limit_is_rejected_before_reading() {
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            MAX_BACKUP_DOWNLOAD_RESPONSE_BYTES + 1
        );
        let (url, request) = mock_driver(response).await;
        assert!(matches!(
            driver(&url)
                .download(Uuid::new_v4(), Uuid::new_v4(), W3cTraceContext::default())
                .await,
            Err(RecoveryError::DriverResponseTooLarge)
        ));
        request.await.expect("capture oversized driver request");
    }

    #[tokio::test]
    async fn chunked_success_body_above_limit_is_rejected_while_streaming() {
        let body = "x".repeat(MAX_BACKUP_DOWNLOAD_RESPONSE_BYTES + 1);
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
            body.len()
        );
        let (url, request) = mock_driver(response).await;
        assert!(matches!(
            driver(&url)
                .download(Uuid::new_v4(), Uuid::new_v4(), W3cTraceContext::default())
                .await,
            Err(RecoveryError::DriverResponseTooLarge)
        ));
        request.await.expect("capture oversized driver request");
    }
}
