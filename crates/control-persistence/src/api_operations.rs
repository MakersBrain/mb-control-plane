//! Durable operation-detail visibility and projection.

use control_domain::WorkshopRole;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api_commands::{
    CommandAdmission, CommandError, CommandResult, CommandTransaction, NewCommand,
};
use crate::{PersistenceError, Store};

/// Named persistence capability for authenticated operation-detail reads.
#[derive(Clone)]
pub struct OperationPersistence {
    store: Store,
}

/// Scope discovered before any platform-authority bootstrap is attempted.
#[derive(Clone)]
pub struct OperationScope {
    /// Owning workshop, or `None` for a platform-scoped operation.
    pub workshop_id: Option<Uuid>,
    /// Durable operation kind used to select the retry permission.
    pub kind: String,
}

/// Workshop permission required by the exact operation kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationRetryPermission {
    /// Tenant lifecycle operations require database authority.
    ManageDatabase,
    /// Every other workshop operation requires member-management authority.
    ManageMembers,
}

/// Inputs for one replayable operation retry.
pub struct RetryOperationCommand<'a> {
    /// Operation observed before platform bootstrap.
    pub operation_id: Uuid,
    /// Exact kind observed before permission selection.
    pub observed_kind: &'a str,
    /// Exact scope observed before platform bootstrap.
    pub observed_workshop_id: Option<Uuid>,
    /// Authenticated actor.
    pub principal_id: Uuid,
    /// Whether a platform role was observed after scope discovery.
    pub operator_observed: bool,
    /// Workshop permission selected from the observed kind.
    pub permission: OperationRetryPermission,
    /// Validated HTTP idempotency key.
    pub idempotency_key: &'a str,
    /// Audit correlation identifier.
    pub correlation_id: Uuid,
}

/// Exact durable retry response, including replay and in-progress outcomes.
pub struct RetryOperationOutcome {
    /// Stored or newly selected HTTP status.
    pub status: u16,
    /// Stable response body.
    pub body: Value,
    /// Whether the result was newly completed, replayed, or remains in progress.
    pub disposition: RetryOperationDisposition,
}

/// Durable command disposition for retry response validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryOperationDisposition {
    /// This invocation completed the retry.
    Completed,
    /// A prior completed retry was replayed.
    Replay,
    /// The matching command has not completed.
    InProgress,
}

/// Complete durable operation detail after visibility has been revalidated.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OperationDetailRow {
    /// Operation identifier.
    pub id: Uuid,
    /// Durable operation kind.
    pub kind: String,
    /// Durable operation state.
    pub state: String,
    /// Optional workshop scope.
    pub workshop_id: Option<Uuid>,
    /// Current attempt number.
    pub attempt: i32,
    /// Maximum attempt count.
    pub max_attempts: i32,
    /// Bounded failure class.
    pub failure_class: Option<String>,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Completion timestamp.
    pub finished_at: Option<OffsetDateTime>,
    /// Durable progress percentage.
    pub progress_percent: i16,
    /// Bounded progress phase.
    pub progress_phase: Option<String>,
    /// Bounded progress message.
    pub progress_message: Option<String>,
    /// Last progress update timestamp.
    pub progress_updated_at: Option<OffsetDateTime>,
    /// Requesting user, required for platform-scoped operation visibility.
    pub requested_by: Option<Uuid>,
}

/// Closed failures from operation-detail persistence.
#[derive(Debug, thiserror::Error)]
pub enum OperationWorkflowError {
    /// The operation is absent or not visible to the authenticated principal.
    #[error("operation was not found")]
    NotFound,
    /// The operation exists, but the current workshop role cannot retry it.
    #[error("operation retry is forbidden")]
    Forbidden,
    /// The operation is not currently retryable.
    #[error("only dead-letter operations can be retried")]
    Conflict,
    /// Durable operation or membership data violates its closed contract.
    #[error("operation persistence contract drift")]
    ContractDrift,
    /// PostgreSQL failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// Replayable command admission or completion failed.
    #[error(transparent)]
    Command(#[from] CommandError),
}

impl OperationPersistence {
    /// Constructs the capability from the platform store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Discovers whether an existing operation is workshop- or platform-scoped.
    pub async fn scope(
        &self,
        operation_id: Uuid,
    ) -> Result<OperationScope, OperationWorkflowError> {
        sqlx::query_as::<_, (Option<Uuid>, String)>(
            "select workshop_id,kind from control.operations where id=$1",
        )
        .bind(operation_id)
        .fetch_optional(self.store.pool())
        .await
        .map_err(PersistenceError::from)?
        .map(|(workshop_id, kind)| OperationScope { workshop_id, kind })
        .ok_or(OperationWorkflowError::NotFound)
    }

    /// Re-reads one operation and validates its current durable visibility in
    /// the same transaction as the returned projection.
    pub async fn operation(
        &self,
        operation_id: Uuid,
        principal_id: Uuid,
        operator_observed: bool,
    ) -> Result<OperationDetailRow, OperationWorkflowError> {
        let mut transaction = self.store.begin().await?;
        let row = sqlx::query_as::<_, OperationDetailRow>(
            "select id,kind,state,workshop_id,attempt,max_attempts,failure_class,
               created_at,finished_at,progress_percent,progress_phase,progress_message,
               progress_updated_at,requested_by
             from control.operations where id=$1 for share",
        )
        .bind(operation_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(OperationWorkflowError::NotFound)?;

        if let Some(workshop_id) = row.workshop_id {
            let current_operator = if operator_observed {
                sqlx::query_scalar::<_, String>(
                    "select role from control.platform_role_assignments
                     where user_id=$1 and revoked_at is null order by role limit 1 for share",
                )
                .bind(principal_id)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(PersistenceError::from)?
                .is_some()
            } else {
                false
            };
            if !current_operator {
                let role = sqlx::query_scalar::<_, String>(
                    "select role from control.memberships
                     where workshop_id=$1 and user_id=$2 and status='active' for share",
                )
                .bind(workshop_id)
                .bind(principal_id)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(PersistenceError::from)?
                .ok_or(OperationWorkflowError::NotFound)?;
                role.parse::<WorkshopRole>()
                    .map_err(|_| OperationWorkflowError::ContractDrift)?;
            }
        } else {
            match row.requested_by {
                Some(requested_by) if requested_by == principal_id => {}
                Some(_) => return Err(OperationWorkflowError::NotFound),
                None if row.kind == "odoo.release.adopt" => {
                    // System preflights have no requester. Their bounded progress
                    // is platform-visible, with durable authority rechecked here.
                    let system_preflight: bool = sqlx::query_scalar(
                        "select coalesce(queue='release-adoption' and payload->>'phase'='preflight',false) from control.operations where id=$1",
                    ).bind(operation_id).fetch_one(&mut *transaction).await.map_err(PersistenceError::from)?;
                    if !system_preflight {
                        return Err(OperationWorkflowError::NotFound);
                    }
                    let current_role = if operator_observed {
                        sqlx::query_scalar::<_, String>(
                            "select role from control.platform_role_assignments where user_id=$1 and revoked_at is null order by role limit 1 for share",
                        ).bind(principal_id).fetch_optional(&mut *transaction).await.map_err(PersistenceError::from)?
                    } else {
                        None
                    };
                    if current_role.is_none() {
                        return Err(OperationWorkflowError::NotFound);
                    }
                }
                None => return Err(OperationWorkflowError::ContractDrift),
            }
        }

        transaction.commit().await.map_err(PersistenceError::from)?;
        Ok(row)
    }

    /// Revalidates durable authority and atomically retries one dead-letter operation.
    pub async fn retry_operation(
        &self,
        command: RetryOperationCommand<'_>,
    ) -> Result<RetryOperationOutcome, OperationWorkflowError> {
        let mut transaction = self.store.begin().await?;
        let current = sqlx::query_as::<_, (Option<Uuid>, String, Value)>(
            "select workshop_id,kind,payload from control.operations where id=$1 for update",
        )
        .bind(command.operation_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(OperationWorkflowError::NotFound)?;
        if current.0 != command.observed_workshop_id || current.1 != command.observed_kind {
            return Err(OperationWorkflowError::ContractDrift);
        }
        let required_permission = if current.1 == "tenant.lifecycle" {
            OperationRetryPermission::ManageDatabase
        } else {
            OperationRetryPermission::ManageMembers
        };
        if command.permission != required_permission {
            return Err(OperationWorkflowError::ContractDrift);
        }

        let current_platform_roles = if command.operator_observed {
            sqlx::query_scalar::<_, String>(
                "select role from control.platform_role_assignments
                 where user_id=$1 and revoked_at is null order by role for share",
            )
            .bind(command.principal_id)
            .fetch_all(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?
        } else {
            Vec::new()
        };
        if current_platform_roles.is_empty() {
            let Some(workshop_id) = current.0 else {
                return Err(OperationWorkflowError::NotFound);
            };
            let role = sqlx::query_scalar::<_, String>(
                "select role from control.memberships
                 where workshop_id=$1 and user_id=$2 and status='active' for share",
            )
            .bind(workshop_id)
            .bind(command.principal_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?
            .ok_or(OperationWorkflowError::NotFound)?
            .parse::<WorkshopRole>()
            .map_err(|_| OperationWorkflowError::ContractDrift)?;
            let allowed = match command.permission {
                OperationRetryPermission::ManageDatabase => role.can_manage_database(),
                OperationRetryPermission::ManageMembers => role.can_manage_members(),
            };
            if !allowed {
                return Err(OperationWorkflowError::Forbidden);
            }
        }

        let release_preflight = current.1 == "odoo.release.adopt"
            && current.0.is_none()
            && current.2["phase"] == "preflight";
        if release_preflight
            && !current_platform_roles
                .iter()
                .any(|role| matches!(role.as_str(), "technical_admin" | "release_operator"))
        {
            return Err(OperationWorkflowError::Forbidden);
        }

        let semantic = json!({"operation_id": command.operation_id});
        let command_scope = current.0.map_or_else(
            || "platform:operations".to_owned(),
            |workshop_id| format!("workshop:{workshop_id}:operations"),
        );
        let command_id = match transaction
            .admit_command(NewCommand {
                actor_user_id: command.principal_id,
                scope: &command_scope,
                command_kind: "operation.retry",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                let body = response_body.ok_or(OperationWorkflowError::ContractDrift)?;
                transaction.commit().await.map_err(PersistenceError::from)?;
                return Ok(RetryOperationOutcome {
                    status: response_status,
                    body,
                    disposition: RetryOperationDisposition::Replay,
                });
            }
            CommandAdmission::InProgress { command_id, .. } => {
                transaction.commit().await.map_err(PersistenceError::from)?;
                return Ok(RetryOperationOutcome {
                    status: 202,
                    body: json!({"command_id": command_id, "in_progress": true}),
                    disposition: RetryOperationDisposition::InProgress,
                });
            }
        };

        // A retry retains the original operation, payload, checkpoint and driver
        // idempotency identity. Only a failed latest preflight with no rollout
        // may restore the release's readiness state.
        let retry_release = if release_preflight {
            let release_id = current.2["release_id"]
                .as_str()
                .ok_or(OperationWorkflowError::ContractDrift)?;
            let status: Option<String> = sqlx::query_scalar(
                "select status from control.application_releases where id=$1 for update",
            )
            .bind(release_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?;
            if status.as_deref() != Some("failed") {
                return Err(OperationWorkflowError::Conflict);
            }
            let latest: Option<Uuid> = sqlx::query_scalar("select id from control.operations where kind='odoo.release.adopt' and queue='release-adoption' and workshop_id is null and payload->>'phase'='preflight' and payload->>'release_id'=$1 order by created_at desc,id desc limit 1")
                .bind(release_id).fetch_optional(&mut *transaction).await.map_err(PersistenceError::from)?;
            let rollout: bool = sqlx::query_scalar("select exists(select 1 from control.release_fleet_runs where release_id=$1) or exists(select 1 from control.runtime_release_slots where release_id=$1 and state='active')")
                .bind(release_id).fetch_one(&mut *transaction).await.map_err(PersistenceError::from)?;
            if latest != Some(command.operation_id) || rollout {
                return Err(OperationWorkflowError::Conflict);
            }
            Some(release_id)
        } else {
            None
        };

        let certified_abort = current.1 == "odoo.release.adopt"
            && current.2["phase"] == "adopt"
            && sqlx::query_scalar::<_, bool>(
                "select control.worker_release_preupgrade_abort_eligible($1)",
            )
            .bind(command.operation_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?;
        if certified_abort
            && !current_platform_roles
                .iter()
                .any(|role| matches!(role.as_str(), "technical_admin" | "release_operator"))
        {
            return Err(OperationWorkflowError::Forbidden);
        }
        let retry_state = if certified_abort {
            "awaiting_reconciliation"
        } else {
            "pending"
        };
        let changed = sqlx::query(
            "update control.operations set state=$2,
               attempt=case when $3 then attempt else 0 end,
               max_attempts=case when $3 then greatest(max_attempts,attempt+1) else max_attempts end,
               next_attempt_at=now(),failure_class=null,finished_at=null
             where id=$1 and state='dead_letter'",
        )
        .bind(command.operation_id)
        .bind(retry_state)
        .bind(certified_abort)
        .execute(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected();
        if changed != 1 {
            return Err(OperationWorkflowError::Conflict);
        }
        if let Some(release_id) = retry_release {
            let restored=sqlx::query("update control.application_releases set status='preflighting',version=version+1 where id=$1 and status='failed'")
                .bind(release_id).execute(&mut *transaction).await.map_err(PersistenceError::from)?.rows_affected();
            if restored != 1 {
                return Err(OperationWorkflowError::Conflict);
            }
        }
        let audit = sqlx::query(
            "insert into control.audit_events(
               id,actor_audit_subject_id,workshop_id,action,target_type,target_id,
               correlation_id,outcome,detail)
             select $1,(select audit_subject_id from control.users where id=$2),$3,
                    'operation.retry','operation',$4,$5,'accepted',jsonb_build_object(
                      'command_id',$6,'request_digest',encode(c.request_digest,'hex'),
                      'result_class','accepted')
             from control.commands c where c.id=$6",
        )
        .bind(Uuid::new_v4())
        .bind(command.principal_id)
        .bind(current.0)
        .bind(command.operation_id.to_string())
        .bind(command.correlation_id)
        .bind(command_id)
        .execute(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected();
        if audit != 1 {
            return Err(OperationWorkflowError::ContractDrift);
        }
        let body = json!({"id": command.operation_id, "state": retry_state});
        transaction
            .complete_command(
                command_id,
                CommandResult {
                    operation_id: Some(command.operation_id),
                    response_status: 202,
                    response_body: Some(&body),
                    result_ref: None,
                },
            )
            .await?;
        transaction.commit().await.map_err(PersistenceError::from)?;
        Ok(RetryOperationOutcome {
            status: 202,
            body,
            disposition: RetryOperationDisposition::Completed,
        })
    }
}
