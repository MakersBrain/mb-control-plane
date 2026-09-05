//! Webshop email-domain wire contracts, validation, and safe projection.

use std::collections::BTreeMap;

use axum::http::StatusCode;
use control_domain::{OperationKind, WorkshopPermission, WorkshopRole};
use control_persistence::api_commands::{
    CommandAdmission, CommandError, CommandResult, CommandTransaction as _, NewCommand,
};
use control_persistence::api_email_domains::{
    ApiEmailDomainRecord, CreateEmailDomain, CreateEmailDomainError, EmailDomainAudit,
    ScopeValidation,
};
use control_persistence::{NewOperation, PersistenceError, Store, TenantStore, W3cTraceContext};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::timestamp::{TimestampError, format_api_timestamp};

/// Least-capability application state for email-domain handlers.
#[derive(Clone)]
pub struct EmailDomainsState {
    tenant_store: TenantStore,
    tenant_domain: String,
}

impl EmailDomainsState {
    /// Constructs the handler state from reviewed tenant capabilities.
    #[must_use]
    pub fn new(tenant_store: TenantStore, tenant_domain: String) -> Self {
        Self {
            tenant_store,
            tenant_domain,
        }
    }
}

/// Authorization evidence inserted by workshop route middleware.
#[derive(Clone, Copy, Debug)]
pub struct EmailDomainsScope {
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

/// Successful status and JSON body returned by a mutation handler.
pub struct EmailDomainsReply {
    /// Exact HTTP response status, including replayed statuses.
    pub status: StatusCode,
    /// Exact response body persisted for replay.
    pub body: Value,
}

/// Bounded application failures from email-domain handlers.
#[derive(Debug, Error)]
pub enum EmailDomainsError {
    /// Route authorization evidence does not authorize this handler.
    #[error("email-domain route is forbidden")]
    Forbidden,
    /// Current membership no longer exists.
    #[error("email-domain membership was not found")]
    NotFound,
    /// Current membership no longer matches the admitted role or epoch.
    #[error("email-domain authority is stale")]
    StaleAuthority,
    /// The webshop capability is not currently enabled.
    #[error("webshop capability is not enabled")]
    WebshopDisabled,
    /// The normalized sending domain is already claimed.
    #[error("email domain is already claimed")]
    AlreadyClaimed,
    /// Untrusted input failed validation.
    #[error("email-domain request validation failed")]
    Validation(&'static str),
    /// Durable command admission or replay failed.
    #[error(transparent)]
    Command(#[from] CommandError),
    /// A tenant persistence capability failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// A public timestamp was outside the supported representation.
    #[error(transparent)]
    Timestamp(#[from] TimestampError),
    /// A typed response could not be serialized.
    #[error("email-domain response serialization failed")]
    Serialization(#[from] serde_json::Error),
    /// A closed persistence or command contract returned impossible data.
    #[error("email-domain application contract drift")]
    ContractDrift,
}

/// Request body for creating a sending domain.
#[derive(Deserialize, ToSchema)]
pub struct EmailDomainCreateBody {
    /// Candidate sending domain.
    pub domain_name: String,
    /// Sender local part placed before `@`.
    #[serde(default = "default_sender")]
    pub sender_local_part: String,
}

fn default_sender() -> String {
    "bonjour".into()
}

/// One allowlisted DNS record returned to an API caller.
#[derive(Serialize, ToSchema)]
pub struct EmailDnsRecordResponse {
    name: Option<String>,
    value: Option<String>,
}

/// One allowlisted provider-verification result.
#[derive(Serialize, ToSchema)]
pub struct EmailDomainVerificationResponse {
    status: String,
}

/// Public webshop email-domain state.
#[derive(Serialize, ToSchema)]
pub struct EmailDomainResponse {
    id: Uuid,
    domain_name: String,
    sender_local_part: String,
    state: String,
    desired_state: String,
    provider_status: Option<String>,
    dns_records: BTreeMap<String, EmailDnsRecordResponse>,
    verification: BTreeMap<String, EmailDomainVerificationResponse>,
    test_delivered_at: Option<String>,
    last_health_checked_at: Option<String>,
    last_error_class: Option<String>,
    operation_id: Option<Uuid>,
    version: i64,
    can_manage: bool,
}

fn optional_string(value: Option<&Value>, maximum: usize) -> Option<String> {
    value
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= maximum)
        .map(ToOwned::to_owned)
}

fn dns_records(value: Value) -> BTreeMap<String, EmailDnsRecordResponse> {
    value
        .as_object()
        .into_iter()
        .flatten()
        .take(32)
        .filter_map(|(kind, candidate)| {
            if kind.is_empty() || kind.len() > 64 {
                return None;
            }
            let candidate = candidate.as_object()?;
            let name = optional_string(candidate.get("name"), 253);
            let value = optional_string(candidate.get("value"), 4096);
            if name.is_none() && value.is_none() {
                return None;
            }
            Some((kind.clone(), EmailDnsRecordResponse { name, value }))
        })
        .collect()
}

fn verification(value: Value) -> BTreeMap<String, EmailDomainVerificationResponse> {
    value
        .as_object()
        .into_iter()
        .flatten()
        .take(32)
        .filter_map(|(kind, candidate)| {
            if kind.is_empty() || kind.len() > 64 {
                return None;
            }
            let status = optional_string(candidate.as_object()?.get("status"), 64)?;
            Some((kind.clone(), EmailDomainVerificationResponse { status }))
        })
        .collect()
}

/// Normalizes and validates an untrusted sender local part.
pub fn normalize_sender_local_part(value: &str) -> Result<String, &'static str> {
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty()
        || value.len() > 64
        || !value.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b'+' | b'-') && index > 0
        })
    {
        return Err("sender local part is invalid");
    }
    Ok(value)
}

/// Projects a persistence record into its bounded public representation.
pub fn render_email_domain(
    row: ApiEmailDomainRecord,
    can_manage: bool,
) -> Result<EmailDomainResponse, TimestampError> {
    Ok(EmailDomainResponse {
        id: row.id,
        domain_name: row.domain_name,
        sender_local_part: row.sender_local_part,
        state: row.state,
        desired_state: row.desired_state,
        provider_status: row.provider_status,
        dns_records: dns_records(row.dns_records),
        verification: verification(row.verification),
        test_delivered_at: row
            .test_delivered_at
            .map(format_api_timestamp)
            .transpose()?,
        last_health_checked_at: row
            .last_health_checked_at
            .map(format_api_timestamp)
            .transpose()?,
        last_error_class: row.last_error_class,
        operation_id: row.operation_id,
        version: row.version,
        can_manage,
    })
}

fn authorize(
    scope: EmailDomainsScope,
    required: WorkshopPermission,
) -> Result<(), EmailDomainsError> {
    if scope.permission == required && scope.role.allows(required) {
        Ok(())
    } else {
        Err(EmailDomainsError::Forbidden)
    }
}

async fn revalidate(
    transaction: &mut control_persistence::WorkshopTransaction<'_>,
    scope: EmailDomainsScope,
) -> Result<(), EmailDomainsError> {
    match control_persistence::api_email_domains::revalidate_scope(
        transaction,
        scope.workshop_id,
        scope.principal_id,
        scope.role,
        scope.authority_epoch,
        scope.permission,
    )
    .await?
    {
        ScopeValidation::Current => Ok(()),
        ScopeValidation::NotFound => Err(EmailDomainsError::NotFound),
        ScopeValidation::Stale => Err(EmailDomainsError::StaleAuthority),
        ScopeValidation::ContractDrift => Err(EmailDomainsError::ContractDrift),
    }
}

enum AdmissionPath {
    New(Uuid),
    Existing(EmailDomainsReply),
}

fn admission_path(admission: CommandAdmission) -> AdmissionPath {
    match admission {
        CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        } => AdmissionPath::Existing(EmailDomainsReply {
            status: StatusCode::from_u16(response_status).unwrap_or(StatusCode::ACCEPTED),
            body: response_body.unwrap_or_else(|| json!({"replayed":true})),
        }),
        CommandAdmission::InProgress {
            command_id,
            operation_id,
        } => AdmissionPath::Existing(EmailDomainsReply {
            status: StatusCode::ACCEPTED,
            body: json!({
                "command_id":command_id,"operation_id":operation_id,"in_progress":true
            }),
        }),
        CommandAdmission::New { command_id } => AdmissionPath::New(command_id),
    }
}

/// Lists visible email domains for an authorized workshop.
pub async fn list(
    state: &EmailDomainsState,
    scope: EmailDomainsScope,
) -> Result<Vec<EmailDomainResponse>, EmailDomainsError> {
    authorize(scope, WorkshopPermission::ViewWorkshop)?;
    let mut transaction = state
        .tenant_store
        .begin_repeatable_read(scope.workshop_id)
        .await?;
    revalidate(&mut transaction, scope).await?;
    let rows =
        control_persistence::api_email_domains::list(&mut transaction, scope.workshop_id).await?;
    transaction.commit().await?;
    rows.into_iter()
        .map(|row| render_email_domain(row, scope.role.can_manage_modules()).map_err(Into::into))
        .collect()
}

/// Creates and queues one email domain in an atomic replayable command.
pub async fn create(
    state: &EmailDomainsState,
    scope: EmailDomainsScope,
    idempotency_key: &str,
    body: EmailDomainCreateBody,
    trace_context: W3cTraceContext,
) -> Result<EmailDomainsReply, EmailDomainsError> {
    authorize(scope, WorkshopPermission::ManageModules)?;
    let domain = crate::domains::normalize_custom_hostname(&body.domain_name, &state.tenant_domain)
        .map_err(EmailDomainsError::Validation)?;
    let sender = normalize_sender_local_part(&body.sender_local_part)
        .map_err(EmailDomainsError::Validation)?;
    let semantic = json!({"domain_name":domain,"sender_local_part":sender});
    let command_scope = format!("workshop:{}:webshop-email-domains", scope.workshop_id);
    let mut transaction = state.tenant_store.begin(scope.workshop_id).await?;
    revalidate(&mut transaction, scope).await?;
    let admission = transaction
        .admit_command(NewCommand {
            actor_user_id: scope.principal_id,
            scope: &command_scope,
            command_kind: "webshop-email-domain.create",
            idempotency_key,
            semantic_request: &semantic,
            expected_version: None,
        })
        .await?;
    let command_id = match admission_path(admission) {
        AdmissionPath::Existing(reply) => {
            transaction.commit().await?;
            return Ok(reply);
        }
        AdmissionPath::New(command_id) => command_id,
    };
    if !control_persistence::api_email_domains::webshop_enabled(&mut transaction, scope.workshop_id)
        .await?
    {
        return Err(EmailDomainsError::WebshopDisabled);
    }
    let id = Uuid::new_v4();
    control_persistence::api_email_domains::create(
        &mut transaction,
        CreateEmailDomain {
            id,
            workshop_id: scope.workshop_id,
            domain_name: &domain,
            sender_local_part: &sender,
            created_by: scope.principal_id,
        },
    )
    .await
    .map_err(|error| match error {
        CreateEmailDomainError::AlreadyClaimed => EmailDomainsError::AlreadyClaimed,
        CreateEmailDomainError::Persistence(error) => error.into(),
    })?;
    let correlation_id = Uuid::new_v4();
    let payload = json!({"email_domain_id":id,"reason":"created"});
    let operation_key = format!("command:{command_id}");
    let operation_id = Store::enqueue(
        &mut transaction,
        NewOperation {
            kind: OperationKind::WebshopEmailDomainReconcile,
            workshop_id: Some(scope.workshop_id),
            target_user_id: None,
            desired_epoch: None,
            payload: &payload,
            requested_by: Some(scope.principal_id),
            correlation_id,
            idempotency_key: &operation_key,
        },
        trace_context,
    )
    .await?;
    let row = control_persistence::api_email_domains::attach_operation(
        &mut transaction,
        scope.workshop_id,
        id,
        operation_id,
    )
    .await?;
    let public = serde_json::to_value(render_email_domain(row, true)?)?;
    let target_id = id.to_string();
    control_persistence::api_email_domains::record_command_audit(
        &mut transaction,
        EmailDomainAudit {
            actor_user_id: scope.principal_id,
            workshop_id: scope.workshop_id,
            action: "webshop-email-domain.create",
            target_id: &target_id,
            correlation_id: Uuid::new_v4(),
            command_id,
        },
    )
    .await?;
    transaction
        .complete_command(
            command_id,
            CommandResult {
                operation_id: Some(operation_id),
                response_status: StatusCode::ACCEPTED.as_u16(),
                response_body: Some(&public),
                result_ref: None,
            },
        )
        .await?;
    transaction.commit().await?;
    Ok(EmailDomainsReply {
        status: StatusCode::ACCEPTED,
        body: public,
    })
}

/// Queues a manual provider-status reconciliation.
pub async fn check(
    state: &EmailDomainsState,
    scope: EmailDomainsScope,
    domain_id: Uuid,
    idempotency_key: &str,
    trace_context: W3cTraceContext,
) -> Result<EmailDomainsReply, EmailDomainsError> {
    queue(
        state,
        scope,
        domain_id,
        idempotency_key,
        "manual-check",
        false,
        trace_context,
    )
    .await
}

/// Queues an email-domain disconnection.
pub async fn disconnect(
    state: &EmailDomainsState,
    scope: EmailDomainsScope,
    domain_id: Uuid,
    idempotency_key: &str,
    trace_context: W3cTraceContext,
) -> Result<EmailDomainsReply, EmailDomainsError> {
    queue(
        state,
        scope,
        domain_id,
        idempotency_key,
        "disconnect",
        true,
        trace_context,
    )
    .await
}

async fn queue(
    state: &EmailDomainsState,
    scope: EmailDomainsScope,
    domain_id: Uuid,
    idempotency_key: &str,
    reason: &'static str,
    disconnect: bool,
    trace_context: W3cTraceContext,
) -> Result<EmailDomainsReply, EmailDomainsError> {
    authorize(scope, WorkshopPermission::ManageModules)?;
    let semantic = json!({"email_domain_id":domain_id,"reason":reason});
    let command_scope = format!(
        "workshop:{}:webshop-email-domain:{domain_id}",
        scope.workshop_id
    );
    let command_kind = if disconnect {
        "webshop-email-domain.disconnect"
    } else {
        "webshop-email-domain.check"
    };
    let mut transaction = state.tenant_store.begin(scope.workshop_id).await?;
    revalidate(&mut transaction, scope).await?;
    let admission = transaction
        .admit_command(NewCommand {
            actor_user_id: scope.principal_id,
            scope: &command_scope,
            command_kind,
            idempotency_key,
            semantic_request: &semantic,
            expected_version: None,
        })
        .await?;
    let command_id = match admission_path(admission) {
        AdmissionPath::Existing(reply) => {
            transaction.commit().await?;
            return Ok(reply);
        }
        AdmissionPath::New(command_id) => command_id,
    };
    if !control_persistence::api_email_domains::webshop_enabled(&mut transaction, scope.workshop_id)
        .await?
    {
        return Err(EmailDomainsError::WebshopDisabled);
    }
    control_persistence::api_email_domains::lock_connected(
        &mut transaction,
        scope.workshop_id,
        domain_id,
    )
    .await?
    .ok_or(EmailDomainsError::NotFound)?;
    let correlation_id = Uuid::new_v4();
    let payload = json!({"email_domain_id":domain_id,"reason":reason});
    let operation_key = format!("command:{command_id}");
    let operation_id = Store::enqueue(
        &mut transaction,
        NewOperation {
            kind: OperationKind::WebshopEmailDomainReconcile,
            workshop_id: Some(scope.workshop_id),
            target_user_id: None,
            desired_epoch: None,
            payload: &payload,
            requested_by: Some(scope.principal_id),
            correlation_id,
            idempotency_key: &operation_key,
        },
        trace_context,
    )
    .await?;
    control_persistence::api_email_domains::mark_queued(
        &mut transaction,
        scope.workshop_id,
        domain_id,
        operation_id,
        disconnect,
    )
    .await?;
    let public = json!({"command_id":command_id,"operation_id":operation_id});
    let target_id = domain_id.to_string();
    control_persistence::api_email_domains::record_command_audit(
        &mut transaction,
        EmailDomainAudit {
            actor_user_id: scope.principal_id,
            workshop_id: scope.workshop_id,
            action: command_kind,
            target_id: &target_id,
            correlation_id: Uuid::new_v4(),
            command_id,
        },
    )
    .await?;
    transaction
        .complete_command(
            command_id,
            CommandResult {
                operation_id: Some(operation_id),
                response_status: StatusCode::ACCEPTED.as_u16(),
                response_body: Some(&public),
                result_ref: None,
            },
        )
        .await?;
    transaction.commit().await?;
    Ok(EmailDomainsReply {
        status: StatusCode::ACCEPTED,
        body: public,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sender_local_part_is_normalized_and_bounded() {
        assert_eq!(normalize_sender_local_part("Bonjour").unwrap(), "bonjour");
        assert!(normalize_sender_local_part(".bad").is_err());
        assert!(normalize_sender_local_part("bad address").is_err());
    }

    #[test]
    fn provider_evidence_projection_excludes_unreviewed_fields() {
        let records = dns_records(json!({
            "spf_record":{"name":"example.test","value":"v=spf1","provider_id":"private"},
            "invalid":"not-an-object"
        }));
        let checks = verification(json!({
            "spf_record":{"status":"valid","error":"none","provider_debug":"private"}
        }));
        assert_eq!(
            serde_json::to_value(records).unwrap(),
            json!({"spf_record":{"name":"example.test","value":"v=spf1"}})
        );
        assert_eq!(
            serde_json::to_value(checks).unwrap(),
            json!({"spf_record":{"status":"valid"}})
        );
    }

    #[test]
    fn mutation_authority_requires_the_exact_route_permission() {
        let scope = EmailDomainsScope {
            workshop_id: Uuid::new_v4(),
            principal_id: Uuid::new_v4(),
            role: WorkshopRole::Owner,
            authority_epoch: 4,
            permission: WorkshopPermission::ViewWorkshop,
        };
        assert!(matches!(
            authorize(scope, WorkshopPermission::ManageModules),
            Err(EmailDomainsError::Forbidden)
        ));
        assert!(
            authorize(
                EmailDomainsScope {
                    permission: WorkshopPermission::ManageModules,
                    ..scope
                },
                WorkshopPermission::ManageModules
            )
            .is_ok()
        );
    }

    #[test]
    fn completed_command_selects_replay_path_before_new_command_preconditions() {
        let command_id = Uuid::new_v4();
        let operation_id = Uuid::new_v4();
        let expected = json!({"command_id":command_id,"operation_id":operation_id});
        let path = admission_path(CommandAdmission::Replay {
            command_id,
            operation_id: Some(operation_id),
            response_status: StatusCode::ACCEPTED.as_u16(),
            response_body: Some(expected.clone()),
            result_ref: None,
        });
        let AdmissionPath::Existing(reply) = path else {
            panic!("completed command was treated as a new command");
        };
        assert_eq!(reply.status, StatusCode::ACCEPTED);
        assert_eq!(reply.body, expected);
    }
}
