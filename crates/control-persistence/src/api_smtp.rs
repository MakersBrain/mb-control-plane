//! Tenant-scoped persistence capabilities for webshop SMTP API workflows.

use std::str::FromStr;

use control_domain::{WorkshopPermission, WorkshopRole};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

use crate::api_commands::{CommandError, CommandResult, CommandTransaction as _};
use crate::service_instances::ServiceEndpoint;
use crate::{PersistenceError, WorkshopTransaction};

fn require_workshop_scope(
    transaction: &WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<(), PersistenceError> {
    if transaction.workshop_id() == workshop_id {
        Ok(())
    } else {
        Err(PersistenceError::Authorization)
    }
}

/// Result of revalidating SMTP route authorization inside a tenant transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeValidation {
    /// The exact role, epoch, and route permission remain current.
    Current,
    /// No active membership exists for the authenticated principal.
    NotFound,
    /// Membership exists but no longer matches the admitted authority.
    Stale,
    /// Stored role data is outside the closed domain vocabulary.
    ContractDrift,
}

/// Result of locking the webshop module and loading its Odoo service reference.
pub enum SmtpPreflight {
    /// The webshop module is not enabled.
    WebshopDisabled,
    /// The workshop has no configured Odoo service instance.
    ServiceUnavailable,
    /// The mutation may invoke this endpoint after committing its preflight transaction.
    Ready(ServiceEndpoint),
}

/// Closed SMTP command kinds bound into prepared completion capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmtpCommandKind {
    /// Replace the current SMTP configuration.
    Configure,
    /// Restore platform-managed delivery.
    Reset,
}

impl SmtpCommandKind {
    fn command_kind(self) -> &'static str {
        match self {
            Self::Configure => "webshop-smtp.configure",
            Self::Reset => "webshop-smtp.reset",
        }
    }
}

/// Opaque proof that one exact SMTP command remains admitted.
///
/// Fields are private so callers cannot relabel a command, move it between
/// workshops, or complete an arbitrary command UUID.
pub struct PreparedSmtpCommand {
    command_id: Uuid,
    actor_user_id: Uuid,
    workshop_id: Uuid,
    scope: String,
    kind: SmtpCommandKind,
    reconciliation: bool,
}

impl PreparedSmtpCommand {
    /// Returns whether this capability resumes an uncertain prior attempt.
    #[must_use]
    pub fn requires_reconciliation(&self) -> bool {
        self.reconciliation
    }
}

/// Failure while binding or finalizing an exact SMTP command.
#[derive(Debug, Error)]
pub enum SmtpCommandError {
    /// The requested command identity did not match an admitted SMTP command.
    #[error("SMTP command binding is invalid")]
    InvalidBinding,
    /// Durable command completion failed.
    #[error(transparent)]
    Command(#[from] CommandError),
    /// PostgreSQL rejected or failed the request.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Revalidates exact workshop authority while retaining a shared membership lock.
pub async fn revalidate_scope(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    principal_id: Uuid,
    role: WorkshopRole,
    authority_epoch: i32,
    permission: WorkshopPermission,
) -> Result<ScopeValidation, PersistenceError> {
    require_workshop_scope(transaction, workshop_id)?;
    let current = sqlx::query_as::<_, (String, i32)>(
        "select role,authority_epoch from control.memberships
          where workshop_id=$1 and user_id=$2 and status='active'
          for share",
    )
    .bind(workshop_id)
    .bind(principal_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    let Some((current_role, current_epoch)) = current else {
        return Ok(ScopeValidation::NotFound);
    };
    let Ok(current_role) = WorkshopRole::from_str(&current_role) else {
        return Ok(ScopeValidation::ContractDrift);
    };
    if current_role == role && current_epoch == authority_epoch && current_role.allows(permission) {
        Ok(ScopeValidation::Current)
    } else {
        Ok(ScopeValidation::Stale)
    }
}

/// Locks the webshop capability and loads the scoped Odoo endpoint.
///
/// The caller must commit or roll back the transaction before using the returned
/// endpoint for network I/O.
pub async fn preflight(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<SmtpPreflight, PersistenceError> {
    require_workshop_scope(transaction, workshop_id)?;
    let state = sqlx::query_scalar::<_, String>(
        "select state from control.workshop_modules
          where workshop_id=$1 and module_key='webshop'
          for share",
    )
    .bind(workshop_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    if state.as_deref() != Some("enabled") {
        return Ok(SmtpPreflight::WebshopDisabled);
    }
    Ok(
        match crate::service_instances::find_scoped(transaction, "odoo").await? {
            Some(endpoint) => SmtpPreflight::Ready(endpoint),
            None => SmtpPreflight::ServiceUnavailable,
        },
    )
}

/// Loads the scoped Odoo service without imposing a new module precondition.
///
/// This is reserved for reconciliation of a command whose provider outcome is
/// already uncertain; refusing the lookup after a concurrent module
/// restriction would strand the durable command indefinitely.
pub async fn reconciliation_endpoint(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<ServiceEndpoint, PersistenceError> {
    require_workshop_scope(transaction, workshop_id)?;
    crate::service_instances::find_scoped(transaction, "odoo")
        .await?
        .ok_or(PersistenceError::NotFound)
}

/// Binds an admitted database row into an opaque, exact completion capability.
pub async fn bind_prepared_command(
    transaction: &mut WorkshopTransaction<'_>,
    command_id: Uuid,
    actor_user_id: Uuid,
    workshop_id: Uuid,
    kind: SmtpCommandKind,
    reconciliation: bool,
) -> Result<PreparedSmtpCommand, SmtpCommandError> {
    require_workshop_scope(transaction, workshop_id)?;
    let scope = format!("workshop:{workshop_id}:webshop-smtp");
    let matched = sqlx::query_scalar::<_, bool>(
        "select exists(
           select 1 from control.commands
            where id=$1 and actor_user_id=$2 and scope=$3 and command_kind=$4
              and state='admitted'
         )",
    )
    .bind(command_id)
    .bind(actor_user_id)
    .bind(&scope)
    .bind(kind.command_kind())
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    if !matched {
        return Err(SmtpCommandError::InvalidBinding);
    }
    Ok(PreparedSmtpCommand {
        command_id,
        actor_user_id,
        workshop_id,
        scope,
        kind,
        reconciliation,
    })
}

/// Atomically audits and completes the exact prepared SMTP command.
pub async fn complete_prepared_command(
    transaction: &mut WorkshopTransaction<'_>,
    prepared: PreparedSmtpCommand,
    response_status: u16,
    response_body: &Value,
) -> Result<(), SmtpCommandError> {
    require_workshop_scope(transaction, prepared.workshop_id)?;
    let inserted = sqlx::query(
        "insert into control.audit_events(
           id,actor_audit_subject_id,workshop_id,action,target_type,target_id,
           correlation_id,outcome,detail
         )
         select $1,(select audit_subject_id from control.users where id=$2),$3,$4,
                'webshop-smtp',$5,$6,'succeeded',jsonb_build_object(
                    'command_id',$7,
                    'request_digest',encode(command.request_digest,'hex'),
                    'result_class','succeeded'
                )
           from control.commands command
          where command.id=$7 and command.actor_user_id=$2
            and command.scope=$8 and command.command_kind=$4
            and command.state='admitted'",
    )
    .bind(Uuid::new_v4())
    .bind(prepared.actor_user_id)
    .bind(prepared.workshop_id)
    .bind(prepared.kind.command_kind())
    .bind(prepared.workshop_id.to_string())
    .bind(Uuid::new_v4())
    .bind(prepared.command_id)
    .bind(&prepared.scope)
    .execute(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?
    .rows_affected();
    if inserted != 1 {
        return Err(SmtpCommandError::InvalidBinding);
    }
    transaction
        .complete_command(
            prepared.command_id,
            CommandResult {
                operation_id: None,
                response_status,
                response_body: Some(response_body),
                result_ref: None,
            },
        )
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use super::*;

    #[test]
    fn smtp_preflight_requires_a_tenant_transaction_capability() {
        fn invoke<'borrow, 'connection>(
            transaction: &'borrow mut WorkshopTransaction<'connection>,
            workshop_id: Uuid,
        ) -> impl Future<Output = Result<SmtpPreflight, PersistenceError>> + 'borrow {
            preflight(transaction, workshop_id)
        }

        let _compiler_checked_capability = invoke;
    }
}
