//! PostgreSQL workflows used by workshop and membership API routes.

use control_domain::{OperationKind, WorkshopPermission, WorkshopRole};
use serde_json::Value;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api_commands::{
    CommandAdmission, CommandError, CommandResult, CommandTransaction, NewCommand,
};
use crate::{
    NewOperation, PersistenceError, Store, TenantStore, W3cTraceContext, WorkshopTransaction,
};

/// Persistence capability for workshop API routes.
#[derive(Clone)]
pub struct WorkshopPersistence {
    store: Store,
    tenant_store: TenantStore,
}

/// Durable authority observation that every named workflow revalidates under lock.
#[derive(Clone, Copy)]
pub struct AuthorityClaim {
    /// Workshop identifier.
    workshop_id: Uuid,
    /// Authenticated principal.
    principal_id: Uuid,
    /// Role observed by route authorization.
    role: WorkshopRole,
    /// Epoch observed by route authorization.
    authority_epoch: i32,
}

impl AuthorityClaim {
    /// Exact workshop bound into this durable authority observation.
    #[must_use]
    pub fn workshop_id(&self) -> Uuid {
        self.workshop_id
    }
    /// Exact principal bound into this durable authority observation.
    #[must_use]
    pub fn principal_id(&self) -> Uuid {
        self.principal_id
    }
    /// Exact role bound into this durable authority observation.
    #[must_use]
    pub fn role(&self) -> WorkshopRole {
        self.role
    }
    /// Exact epoch bound into this durable authority observation.
    #[must_use]
    pub fn authority_epoch(&self) -> i32 {
        self.authority_epoch
    }
}

/// Exact replayable persistence outcome.
pub struct WorkflowOutcome {
    /// Stored HTTP status.
    pub status: u16,
    /// Stored HTTP response body.
    pub body: Option<Value>,
}

/// Validated workshop-creation inputs prepared by the application layer.
pub struct CreateWorkshopInput<'a> {
    /// Authenticated creator.
    pub actor: Uuid,
    /// Validated tenant slug.
    pub slug: &'a str,
    /// Validated display name.
    pub display_name: &'a str,
    /// Optional ISO country code.
    pub country_code: &'a Option<String>,
    /// IANA time zone.
    pub time_zone: &'a str,
    /// Derived primary public hostname.
    pub public_hostname: &'a str,
    /// Derived document-service hostname.
    pub paperless_hostname: &'a str,
    /// Stable request identity.
    pub idempotency_key: &'a str,
    /// Propagated trace context.
    pub trace: W3cTraceContext,
}

/// Verified invitation identity and capability inputs.
pub struct AcceptInvitationInput<'a> {
    /// Verified invitation identifier.
    pub invitation_id: Uuid,
    /// Verified token generation.
    pub generation: i32,
    /// Verified identity issuer.
    pub issuer: &'a str,
    /// Verified identity subject.
    pub subject: &'a str,
    /// Verified normalized email.
    pub email: &'a str,
    /// Stable request identity.
    pub idempotency_key: &'a str,
    /// Propagated trace context.
    pub trace: W3cTraceContext,
}

/// Exact observed authority, catalog contract, and command inputs for enabling
/// one workshop module.
pub struct EnableModuleInput<'a> {
    /// Workshop selected by the authenticated route.
    pub workshop_id: Uuid,
    /// Authenticated principal.
    pub principal_id: Uuid,
    /// Role observed by route authorization.
    pub role: WorkshopRole,
    /// Authority epoch observed by route authorization.
    pub authority_epoch: i32,
    /// Stable capability key.
    pub module_key: &'a str,
    /// Catalog-owned dependency keys in their canonical order.
    pub dependencies: &'a [&'a str],
    /// Catalog-owned Odoo implementation modules.
    pub odoo_modules: &'a [&'a str],
    /// Catalog-owned separately provisioned service.
    pub service: Option<&'a str>,
    /// Exact optimistic version from If-Match.
    pub expected_version: i64,
    /// Stable request identity.
    pub idempotency_key: &'a str,
    /// Correlation identifier for operation and audit evidence.
    pub correlation_id: Uuid,
    /// Propagated trace context.
    pub trace: W3cTraceContext,
}

/// Closed persistence outcomes for module-enable admission.
pub enum EnableModuleOutcome {
    /// A previously completed command was loaded for strict application decoding.
    Replay {
        /// Stored HTTP status.
        status: u16,
        /// Stored response body.
        body: Option<Value>,
    },
    /// The exact command is already being processed.
    InProgress {
        /// Durable command identifier.
        command_id: Uuid,
        /// Durable operation identifier, when already attached.
        operation_id: Option<Uuid>,
        /// Version used to construct the stable response ETag.
        version: i64,
    },
    /// The module was already enabled and no operation was created.
    Enabled {
        /// Unchanged module version.
        version: i64,
    },
    /// A new module-enable operation was admitted atomically.
    Requested {
        /// Durable operation identifier.
        operation_id: Uuid,
        /// New module version.
        version: i64,
    },
}

/// Closed failures from complete workshop transactions.
#[derive(Debug, thiserror::Error)]
pub enum WorkshopWorkflowError {
    /// Resource was not found.
    #[error("workshop resource was not found")]
    NotFound,
    /// Durable authority is stale or insufficient.
    #[error("workshop authority is stale")]
    Forbidden,
    /// Stored role violates the domain contract.
    #[error("stored workshop role is invalid")]
    ContractDrift,
    /// Durable state conflicts with the request.
    #[error("workshop workflow conflicts")]
    Conflict(&'static str),
    /// Optimistic version is stale.
    #[error("workshop version is stale")]
    PreconditionFailed,
    /// Command admission failed.
    #[error(transparent)]
    Command(#[from] CommandError),
    /// PostgreSQL failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

fn stored_outcome(admission: CommandAdmission, fallback: u16) -> WorkflowOutcome {
    match admission {
        CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        } => WorkflowOutcome {
            status: response_status,
            body: response_body,
        },
        CommandAdmission::InProgress {
            command_id,
            operation_id,
        } => WorkflowOutcome {
            status: fallback,
            body: Some(
                serde_json::json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true}),
            ),
        },
        CommandAdmission::New { .. } => WorkflowOutcome {
            status: 500,
            body: None,
        },
    }
}

impl WorkshopPersistence {
    /// Constructs the capability from platform and tenant stores.
    #[must_use]
    pub fn new(store: Store, tenant_store: TenantStore) -> Self {
        Self {
            store,
            tenant_store,
        }
    }

    async fn begin_platform(
        &self,
    ) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, PersistenceError> {
        self.store.begin().await
    }

    async fn commit_platform(
        transaction: sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<(), PersistenceError> {
        transaction.commit().await.map_err(PersistenceError::from)
    }

    async fn begin_workshop(
        &self,
        workshop: Uuid,
    ) -> Result<WorkshopTransaction<'_>, PersistenceError> {
        self.tenant_store.begin(workshop).await
    }

    /// Validates an exact middleware observation and returns an opaque durable claim.
    pub async fn authorize(
        &self,
        workshop_id: Uuid,
        principal_id: Uuid,
        expected_role: WorkshopRole,
        expected_epoch: i32,
        permission: WorkshopPermission,
    ) -> Result<AuthorityClaim, WorkshopWorkflowError> {
        let mut tx = self.begin_workshop(workshop_id).await?;
        let authority = authority_matches(
            &mut tx,
            workshop_id,
            principal_id,
            expected_role,
            expected_epoch,
            permission,
        )
        .await?;
        tx.commit().await?;
        match authority {
            AuthorityMatch::Missing => return Err(WorkshopWorkflowError::NotFound),
            AuthorityMatch::InvalidRole => return Err(WorkshopWorkflowError::ContractDrift),
            AuthorityMatch::Stale => return Err(WorkshopWorkflowError::Forbidden),
            AuthorityMatch::Current => {}
        }
        Ok(AuthorityClaim {
            workshop_id,
            principal_id,
            role: expected_role,
            authority_epoch: expected_epoch,
        })
    }

    /// Preserves the fleet gate that precedes workshop body validation.
    pub async fn ensure_creation_available(&self) -> Result<(), WorkshopWorkflowError> {
        if self.creation_is_fenced().await? {
            Err(WorkshopWorkflowError::Conflict(
                "new workshops are held until the active fleet release finishes",
            ))
        } else {
            Ok(())
        }
    }

    /// Atomically creates or replays one workshop and provisioning operation.
    pub async fn create_workshop(
        &self,
        input: CreateWorkshopInput<'_>,
    ) -> Result<WorkflowOutcome, WorkshopWorkflowError> {
        let workshop_id = Uuid::new_v4();
        let database_id = Uuid::new_v4();
        let database_ref = control_domain::opaque_database_ref(database_id);
        let operation_id = Uuid::new_v4();
        let correlation_id = Uuid::new_v4();
        let semantic = serde_json::json!({"slug":input.slug,"display_name":input.display_name,"country_code":input.country_code,"time_zone":input.time_zone});
        let mut tx = self.begin_platform().await?;
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: input.actor,
                scope: "platform:workshops",
                command_kind: "workshop.create",
                idempotency_key: input.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            replay => {
                Self::commit_platform(tx).await?;
                return Ok(stored_outcome(replay, 202));
            }
        };
        // Preserve completed command replay before checking today's release state.
        // Hold the selected release until tenant admission commits so activation
        // cannot disappear between the prerequisite and durable provisioning work.
        let active_release: Option<String> = sqlx::query_scalar(
            "select id from control.application_releases where status='active' for share",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if active_release.is_none() {
            return Err(WorkshopWorkflowError::Conflict(
                "No release is deployed yet. A platform administrator must deploy a release from Platform > Releases before you can create a workshop.",
            ));
        }
        if insert_workshop(
            &mut tx,
            workshop_id,
            input.slug,
            input.display_name,
            input.country_code,
            input.time_zone,
        )
        .await?
        .is_none()
        {
            return Err(WorkshopWorkflowError::Conflict(
                "workshop slug already exists",
            ));
        }
        if insert_initial_owner(&mut tx, command_id, workshop_id, input.actor).await? != 1 {
            return Err(WorkshopWorkflowError::ContractDrift);
        }
        insert_primary_database(
            &mut tx,
            database_id,
            workshop_id,
            &database_ref,
            input.public_hostname,
        )
        .await?;
        insert_provision_operation(&mut tx, operation_id, workshop_id, input.actor,
            &serde_json::json!({"generation":1,"database_id":database_id,"database_ref":database_ref,"public_hostname":input.public_hostname,"paperless_hostname":input.paperless_hostname,"paperless_enabled":false}),
            correlation_id, &format!("command:{command_id}"), input.trace.trace_parent, input.trace.trace_state).await?;
        audit_command(
            &mut tx,
            Some(input.actor),
            Some(workshop_id),
            "workshop.create",
            "workshop",
            &workshop_id.to_string(),
            correlation_id,
            command_id,
        )
        .await?;
        let response = serde_json::json!({"id":workshop_id,"operation_id":operation_id});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: Some(operation_id),
                response_status: 202,
                response_body: Some(&response),
                result_ref: None,
            },
        )
        .await?;
        Self::commit_platform(tx).await?;
        Ok(WorkflowOutcome {
            status: 202,
            body: Some(response),
        })
    }

    /// Atomically updates or replays one non-owner membership role.
    pub async fn update_member(
        &self,
        claim: AuthorityClaim,
        user_id: Uuid,
        role: WorkshopRole,
        expected_version: i64,
        idempotency_key: &str,
        trace: W3cTraceContext,
    ) -> Result<WorkflowOutcome, WorkshopWorkflowError> {
        let correlation_id = Uuid::new_v4();
        let mut tx = self.begin_workshop(claim.workshop_id).await?;
        require_claim(&mut tx, claim, WorkshopPermission::ManageMembers).await?;
        let semantic =
            serde_json::json!({"workshop_id":claim.workshop_id,"user_id":user_id,"role":role});
        let scope = format!("workshop:{}:member:{user_id}", claim.workshop_id);
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: claim.principal_id,
                scope: &scope,
                command_kind: "member.role.update",
                idempotency_key,
                semantic_request: &semantic,
                expected_version: Some(expected_version),
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            replay => {
                tx.commit().await?;
                return Ok(stored_outcome(replay, 202));
            }
        };
        let Some((epoch, version)) = update_member_role(
            &mut tx,
            claim.workshop_id,
            user_id,
            role.as_str(),
            expected_version,
        )
        .await?
        else {
            return match active_member_role_version(&mut tx, claim.workshop_id, user_id).await? {
                None => Err(WorkshopWorkflowError::NotFound),
                Some((role, _)) if role == "owner" => Err(WorkshopWorkflowError::Forbidden),
                Some(_) => Err(WorkshopWorkflowError::PreconditionFailed),
            };
        };
        seed_targets(&mut tx, claim.workshop_id, user_id, epoch).await?;
        let operation_id = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: control_domain::OperationKind::MembershipReconcile,
                workshop_id: Some(claim.workshop_id),
                target_user_id: Some(user_id),
                desired_epoch: Some(epoch),
                payload: &serde_json::json!({"active":true,"role":role}),
                requested_by: Some(claim.principal_id),
                correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            trace,
        )
        .await?;
        audit_command(
            &mut tx,
            Some(claim.principal_id),
            Some(claim.workshop_id),
            "member.role.update",
            "membership",
            &user_id.to_string(),
            correlation_id,
            command_id,
        )
        .await?;
        let response = serde_json::json!({"user_id":user_id,"role":role,"authority_epoch":epoch,"version":version,"operation_id":operation_id});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: Some(operation_id),
                response_status: 202,
                response_body: Some(&response),
                result_ref: None,
            },
        )
        .await?;
        tx.commit().await?;
        Ok(WorkflowOutcome {
            status: 200,
            body: Some(response),
        })
    }

    /// Atomically removes or replays one non-owner membership.
    pub async fn remove_member(
        &self,
        claim: AuthorityClaim,
        user_id: Uuid,
        expected_version: i64,
        idempotency_key: &str,
        trace: W3cTraceContext,
    ) -> Result<WorkflowOutcome, WorkshopWorkflowError> {
        let correlation_id = Uuid::new_v4();
        let mut tx = self.begin_workshop(claim.workshop_id).await?;
        require_claim(&mut tx, claim, WorkshopPermission::ManageMembers).await?;
        let semantic =
            serde_json::json!({"workshop_id":claim.workshop_id,"user_id":user_id,"active":false});
        let scope = format!("workshop:{}:member:{user_id}", claim.workshop_id);
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: claim.principal_id,
                scope: &scope,
                command_kind: "member.remove",
                idempotency_key,
                semantic_request: &semantic,
                expected_version: Some(expected_version),
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            replay => {
                tx.commit().await?;
                return Ok(stored_outcome(replay, 202));
            }
        };
        let Some((epoch, version)) =
            remove_member(&mut tx, claim.workshop_id, user_id, expected_version).await?
        else {
            return match active_member_role_version(&mut tx, claim.workshop_id, user_id).await? {
                None => Err(WorkshopWorkflowError::NotFound),
                Some((role, _)) if role == "owner" => Err(WorkshopWorkflowError::Conflict(
                    "owner must be transferred before removal",
                )),
                Some(_) => Err(WorkshopWorkflowError::PreconditionFailed),
            };
        };
        seed_targets(&mut tx, claim.workshop_id, user_id, epoch).await?;
        let operation_id = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: control_domain::OperationKind::MembershipReconcile,
                workshop_id: Some(claim.workshop_id),
                target_user_id: Some(user_id),
                desired_epoch: Some(epoch),
                payload: &serde_json::json!({"active":false}),
                requested_by: Some(claim.principal_id),
                correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            trace,
        )
        .await?;
        audit_command(
            &mut tx,
            Some(claim.principal_id),
            Some(claim.workshop_id),
            "member.remove",
            "membership",
            &user_id.to_string(),
            correlation_id,
            command_id,
        )
        .await?;
        let response = serde_json::json!({"operation_id":operation_id,"version":version});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: Some(operation_id),
                response_status: 202,
                response_body: Some(&response),
                result_ref: None,
            },
        )
        .await?;
        tx.commit().await?;
        Ok(WorkflowOutcome {
            status: 202,
            body: Some(response),
        })
    }

    /// Atomically creates or replays one invitation and delivery operation.
    #[expect(
        clippy::too_many_arguments,
        reason = "complete invitation identity is explicit"
    )]
    pub async fn invite(
        &self,
        claim: AuthorityClaim,
        email: &str,
        role: WorkshopRole,
        locale: &str,
        signing_key_id: &str,
        idempotency_key: &str,
        trace: W3cTraceContext,
    ) -> Result<WorkflowOutcome, WorkshopWorkflowError> {
        let invitation_id = Uuid::new_v4();
        let outbox_id = Uuid::new_v4();
        let correlation_id = Uuid::new_v4();
        let issued_at = OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .map_err(|_| WorkshopWorkflowError::ContractDrift)?;
        let expires_at = issued_at + time::Duration::days(7);
        let mut tx = self.begin_workshop(claim.workshop_id).await?;
        require_claim(&mut tx, claim, WorkshopPermission::ManageMembers).await?;
        let semantic = serde_json::json!({"workshop_id":claim.workshop_id,"email":email,"role":role,"locale":locale});
        let scope = format!("workshop:{}", claim.workshop_id);
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: claim.principal_id,
                scope: &scope,
                command_kind: "invitation.create",
                idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            replay => {
                tx.commit().await?;
                return Ok(stored_outcome(replay, 202));
            }
        };
        if pending_invitation(&mut tx, claim.workshop_id, email)
            .await?
            .is_some()
        {
            return Err(WorkshopWorkflowError::Conflict(
                "a pending invitation already exists",
            ));
        }
        insert_invitation(
            &mut tx,
            invitation_id,
            claim.workshop_id,
            email,
            role.as_str(),
            locale,
            claim.principal_id,
            idempotency_key,
            expires_at,
        )
        .await?;
        insert_invitation_outbox(&mut tx, outbox_id, email,
            &serde_json::json!({"invitation_id":invitation_id,"workshop_id":claim.workshop_id,"role":role,"locale":locale,"idempotency_key":idempotency_key}),
            invitation_id, 1, issued_at, expires_at, signing_key_id, claim.workshop_id).await?;
        let operation_id = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: control_domain::OperationKind::EmailDelivery,
                workshop_id: Some(claim.workshop_id),
                target_user_id: None,
                desired_epoch: None,
                payload: &serde_json::json!({"outbox_id":outbox_id}),
                requested_by: Some(claim.principal_id),
                correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            trace,
        )
        .await?;
        audit_command(
            &mut tx,
            Some(claim.principal_id),
            Some(claim.workshop_id),
            "invitation.create",
            "invitation",
            &invitation_id.to_string(),
            correlation_id,
            command_id,
        )
        .await?;
        let response = serde_json::json!({"id":invitation_id,"email":email,"role":role,"expires_at":expires_at});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: Some(operation_id),
                response_status: 202,
                response_body: Some(&response),
                result_ref: None,
            },
        )
        .await?;
        tx.commit().await?;
        Ok(WorkflowOutcome {
            status: 202,
            body: Some(response),
        })
    }

    /// Atomically resends or replays an invitation after opaque-ID authorization.
    pub async fn resend_invitation(
        &self,
        actor: Uuid,
        invitation_id: Uuid,
        signing_key_id: &str,
        idempotency_key: &str,
        trace: W3cTraceContext,
    ) -> Result<WorkflowOutcome, WorkshopWorkflowError> {
        let invitation = self
            .managed_invitation(invitation_id, actor)
            .await?
            .ok_or(WorkshopWorkflowError::NotFound)?;
        let issued_at = OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .map_err(|_| WorkshopWorkflowError::ContractDrift)?;
        let expires_at = issued_at + time::Duration::days(7);
        let outbox_id = Uuid::new_v4();
        let correlation_id = Uuid::new_v4();
        let mut tx = self.begin_workshop(invitation.workshop_id).await?;
        let claim = current_claim(
            &mut tx,
            invitation.workshop_id,
            actor,
            WorkshopPermission::ManageMembers,
        )
        .await?;
        let semantic = serde_json::json!({"invitation_id":invitation_id});
        let scope = format!("workshop:{}", claim.workshop_id);
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: actor,
                scope: &scope,
                command_kind: "invitation.resend",
                idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            replay => {
                tx.commit().await?;
                return Ok(stored_outcome(replay, 202));
            }
        };
        let generation = advance_invitation(
            &mut tx,
            invitation_id,
            issued_at,
            expires_at,
            claim.workshop_id,
        )
        .await?
        .ok_or(WorkshopWorkflowError::NotFound)?;
        insert_invitation_outbox(&mut tx, outbox_id, &invitation.email, &serde_json::json!({"invitation_id":invitation_id,"workshop_id":claim.workshop_id,"role":invitation.role,"locale":invitation.locale}), invitation_id, generation, issued_at, expires_at, signing_key_id, claim.workshop_id).await?;
        let operation_id = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: control_domain::OperationKind::EmailDelivery,
                workshop_id: Some(claim.workshop_id),
                target_user_id: None,
                desired_epoch: None,
                payload: &serde_json::json!({"outbox_id":outbox_id}),
                requested_by: Some(actor),
                correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            trace,
        )
        .await?;
        audit_command(
            &mut tx,
            Some(actor),
            Some(claim.workshop_id),
            "invitation.resend",
            "invitation",
            &invitation_id.to_string(),
            correlation_id,
            command_id,
        )
        .await?;
        let response =
            serde_json::json!({"id":invitation_id,"resent":true,"generation":generation});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: Some(operation_id),
                response_status: 202,
                response_body: Some(&response),
                result_ref: None,
            },
        )
        .await?;
        tx.commit().await?;
        Ok(WorkflowOutcome {
            status: 202,
            body: Some(response),
        })
    }

    /// Atomically revokes or replays an invitation after opaque-ID authorization.
    pub async fn revoke_invitation(
        &self,
        actor: Uuid,
        invitation_id: Uuid,
        idempotency_key: &str,
    ) -> Result<WorkflowOutcome, WorkshopWorkflowError> {
        let workshop = self
            .managed_invitation_workshop(invitation_id, actor)
            .await?
            .ok_or(WorkshopWorkflowError::NotFound)?;
        let mut tx = self.begin_workshop(workshop).await?;
        current_claim(&mut tx, workshop, actor, WorkshopPermission::ManageMembers).await?;
        let semantic = serde_json::json!({"invitation_id":invitation_id});
        let scope = format!("workshop:{workshop}");
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: actor,
                scope: &scope,
                command_kind: "invitation.revoke",
                idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status, ..
            } => {
                tx.commit().await?;
                return Ok(WorkflowOutcome {
                    status: response_status,
                    body: None,
                });
            }
            CommandAdmission::InProgress { .. } => {
                tx.commit().await?;
                return Ok(WorkflowOutcome {
                    status: 202,
                    body: None,
                });
            }
        };
        if revoke_invitation(&mut tx, invitation_id, workshop).await? != 1 {
            return Err(WorkshopWorkflowError::NotFound);
        }
        let correlation_id = Uuid::new_v4();
        audit_command(
            &mut tx,
            Some(actor),
            Some(workshop),
            "invitation.revoke",
            "invitation",
            &invitation_id.to_string(),
            correlation_id,
            command_id,
        )
        .await?;
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: None,
                response_status: 204,
                response_body: None,
                result_ref: Some("invitation:revoked"),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(WorkflowOutcome {
            status: 204,
            body: None,
        })
    }

    /// Atomically accepts or replays one verified invitation capability.
    pub async fn accept_invitation(
        &self,
        input: AcceptInvitationInput<'_>,
    ) -> Result<WorkflowOutcome, WorkshopWorkflowError> {
        let correlation_id = Uuid::new_v4();
        let mut tx = self.begin_platform().await?;
        let invitation = lock_live_invitation(&mut tx, input.invitation_id, input.generation)
            .await?
            .ok_or(WorkshopWorkflowError::NotFound)?;
        if invitation.2 != input.email {
            return Err(WorkshopWorkflowError::Forbidden);
        }
        let user_id = match linked_user(&mut tx, input.issuer, input.subject).await? {
            Some(user) => user,
            None => create_linked_user(&mut tx, input.email, input.issuer, input.subject).await?,
        };
        let semantic = serde_json::json!({"invitation_id":invitation.0,"generation":input.generation,"issuer":input.issuer,"subject":input.subject});
        let scope = format!("workshop:{}", invitation.1);
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: user_id,
                scope: &scope,
                command_kind: "invitation.accept",
                idempotency_key: input.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            replay => {
                Self::commit_platform(tx).await?;
                return Ok(stored_outcome(replay, 202));
            }
        };
        let accepted =
            accept_invitation(&mut tx, invitation.0, input.generation, user_id, command_id).await?;
        if accepted.0 != invitation.1 {
            return Err(WorkshopWorkflowError::ContractDrift);
        }
        seed_targets(&mut tx, invitation.1, user_id, accepted.1).await?;
        let operation_id = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: control_domain::OperationKind::MembershipReconcile,
                workshop_id: Some(invitation.1),
                target_user_id: Some(user_id),
                desired_epoch: Some(accepted.1),
                payload: &serde_json::json!({"active":true}),
                requested_by: Some(user_id),
                correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            input.trace,
        )
        .await?;
        audit_command(
            &mut tx,
            Some(user_id),
            Some(invitation.1),
            "invitation.accept",
            "invitation",
            &invitation.0.to_string(),
            correlation_id,
            command_id,
        )
        .await?;
        let response = serde_json::json!({"workshop_id":invitation.1,"user_id":user_id,"operation_id":operation_id});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: Some(operation_id),
                response_status: 202,
                response_body: Some(&response),
                result_ref: None,
            },
        )
        .await?;
        Self::commit_platform(tx).await?;
        Ok(WorkflowOutcome {
            status: 202,
            body: Some(response),
        })
    }

    /// Atomically creates or replays one version-fenced ownership transfer.
    pub async fn create_ownership_transfer(
        &self,
        claim: AuthorityClaim,
        to_user_id: Uuid,
        expected_version: i64,
        idempotency_key: &str,
    ) -> Result<WorkflowOutcome, WorkshopWorkflowError> {
        let transfer_id = Uuid::new_v4();
        let mut tx = self.begin_workshop(claim.workshop_id).await?;
        require_claim(&mut tx, claim, WorkshopPermission::TransferOwnership).await?;
        lock_transfer_recipient(&mut tx, claim.workshop_id, to_user_id)
            .await?
            .ok_or(WorkshopWorkflowError::NotFound)?;
        let semantic = serde_json::json!({"workshop_id":claim.workshop_id,"to_user_id":to_user_id});
        let scope = format!("workshop:{}:ownership", claim.workshop_id);
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: claim.principal_id,
                scope: &scope,
                command_kind: "ownership.transfer.create",
                idempotency_key,
                semantic_request: &semantic,
                expected_version: Some(expected_version),
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                tx.commit().await?;
                return Ok(WorkflowOutcome {
                    status: response_status,
                    body: response_body,
                });
            }
            CommandAdmission::InProgress { .. } => {
                tx.commit().await?;
                return Ok(WorkflowOutcome {
                    status: 202,
                    body: Some(serde_json::json!({"in_progress":true})),
                });
            }
        };
        if advance_workshop_version(&mut tx, claim.workshop_id, expected_version).await? != 1 {
            return Err(WorkshopWorkflowError::PreconditionFailed);
        }
        insert_ownership_transfer(
            &mut tx,
            transfer_id,
            claim.workshop_id,
            claim.principal_id,
            to_user_id,
            &format!("command:{command_id}"),
        )
        .await?;
        let correlation_id = Uuid::new_v4();
        audit_command(
            &mut tx,
            Some(claim.principal_id),
            Some(claim.workshop_id),
            "ownership.transfer.create",
            "ownership_transfer",
            &transfer_id.to_string(),
            correlation_id,
            command_id,
        )
        .await?;
        let response = serde_json::json!({"id":transfer_id,"expires_in_seconds":172800,"version":expected_version+1});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: None,
                response_status: 202,
                response_body: Some(&response),
                result_ref: None,
            },
        )
        .await?;
        tx.commit().await?;
        Ok(WorkflowOutcome {
            status: 202,
            body: Some(response),
        })
    }

    /// Discovers the immutable workshop and recipient for an opaque transfer.
    pub async fn prepare_ownership_acceptance(
        &self,
        actor: Uuid,
        transfer_id: Uuid,
    ) -> Result<Uuid, WorkshopWorkflowError> {
        let (workshop, recipient) = self
            .ownership_transfer_recipient(transfer_id)
            .await?
            .ok_or(WorkshopWorkflowError::NotFound)?;
        if recipient != actor {
            return Err(WorkshopWorkflowError::Forbidden);
        }
        Ok(workshop)
    }

    /// Atomically accepts or replays an exact previously discovered ownership transfer.
    pub async fn accept_ownership_transfer(
        &self,
        actor: Uuid,
        transfer_id: Uuid,
        discovered_workshop: Uuid,
        expected_version: i64,
        idempotency_key: &str,
        trace: W3cTraceContext,
    ) -> Result<WorkflowOutcome, WorkshopWorkflowError> {
        let correlation_id = Uuid::new_v4();
        let mut tx = self.begin_workshop(discovered_workshop).await?;
        let row = lock_ownership_transfer(&mut tx, transfer_id, discovered_workshop)
            .await?
            .ok_or(WorkshopWorkflowError::NotFound)?;
        if row.2 != actor || row.0 != discovered_workshop {
            return Err(WorkshopWorkflowError::Forbidden);
        }
        let semantic = serde_json::json!({"ownership_transfer_id":transfer_id,"workshop_id":row.0});
        let scope = format!("workshop:{}:ownership", row.0);
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: actor,
                scope: &scope,
                command_kind: "ownership.transfer.accept",
                idempotency_key,
                semantic_request: &semantic,
                expected_version: Some(expected_version),
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            replay => {
                tx.commit().await?;
                return Ok(stored_outcome(replay, 202));
            }
        };
        if row.3.is_some() || row.4.is_some() || row.5 <= OffsetDateTime::now_utc() {
            return Err(WorkshopWorkflowError::NotFound);
        }
        if advance_workshop_version(&mut tx, row.0, expected_version).await? != 1 {
            return Err(WorkshopWorkflowError::PreconditionFailed);
        }
        if transfer_membership_roles(&mut tx, row.0, row.1, row.2).await? != 2 {
            return Err(WorkshopWorkflowError::Conflict(
                "ownership transfer members are not both active",
            ));
        }
        mark_transfer_accepted(&mut tx, transfer_id, row.0).await?;
        let mut operation_ids = Vec::with_capacity(2);
        for user in [row.1, row.2] {
            let epoch = membership_epoch(&mut tx, row.0, user).await?;
            seed_targets(&mut tx, row.0, user, epoch).await?;
            operation_ids.push(
                Store::enqueue(
                    &mut tx,
                    NewOperation {
                        kind: control_domain::OperationKind::MembershipReconcile,
                        workshop_id: Some(row.0),
                        target_user_id: Some(user),
                        desired_epoch: Some(epoch),
                        payload: &serde_json::json!({"active":true}),
                        requested_by: Some(actor),
                        correlation_id,
                        idempotency_key: &format!("command:{command_id}:{user}"),
                    },
                    trace.clone(),
                )
                .await?,
            );
        }
        audit_command(
            &mut tx,
            Some(actor),
            Some(row.0),
            "ownership.transfer.accept",
            "ownership_transfer",
            &transfer_id.to_string(),
            correlation_id,
            command_id,
        )
        .await?;
        let response = serde_json::json!({"id":transfer_id,"accepted":true,"version":expected_version+1,"operation_ids":operation_ids});
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: operation_ids.first().copied(),
                response_status: 200,
                response_body: Some(&response),
                result_ref: None,
            },
        )
        .await?;
        tx.commit().await?;
        Ok(WorkflowOutcome {
            status: 200,
            body: Some(response),
        })
    }

    /// Returns workshops visible to one authenticated user.
    pub async fn workshops(&self, user: Uuid) -> Result<Vec<WorkshopSummaryRow>, PersistenceError> {
        sqlx::query_as::<_, WorkshopSummaryRow>(
            "select w.id,w.slug,w.display_name,w.status,w.plan,w.version,m.role,m.authority_epoch,
                    (select o.id from control.operations o
                     where o.workshop_id=w.id and o.kind='tenant.provision'
                       and w.status='provisioning'
                     order by o.created_at desc limit 1) provisioning_operation_id
             from control.workshops w join control.memberships m on m.workshop_id=w.id
             where m.user_id=$1 and m.status='active' and w.status<>'deleted'
             order by w.display_name,w.id",
        )
        .bind(user)
        .fetch_all(self.store.pool())
        .await
        .map_err(Into::into)
    }

    /// Returns whether a release upgrade currently fences workshop creation.
    async fn creation_is_fenced(&self) -> Result<bool, PersistenceError> {
        sqlx::query_scalar(
            "select exists(select 1 from control.application_releases where status='upgrading')",
        )
        .fetch_one(self.store.pool())
        .await
        .map_err(Into::into)
    }

    /// Loads one tenant-scoped workshop summary.
    pub async fn workshop(
        &self,
        claim: AuthorityClaim,
    ) -> Result<WorkshopRow, WorkshopWorkflowError> {
        let id = claim.workshop_id;
        let mut tx = self.tenant_store.begin(id).await?;
        require_claim(&mut tx, claim, WorkshopPermission::ViewWorkshop).await?;
        let row = sqlx::query_as(
            "select w.slug,w.display_name,w.status,w.plan,w.version,
                    (select o.id from control.operations o
                     where o.workshop_id=w.id and o.kind='tenant.provision'
                       and w.status='provisioning'
                     order by o.created_at desc limit 1) provisioning_operation_id
             from control.workshops w where w.id=$1",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        tx.commit().await?;
        Ok(row)
    }

    /// Loads a repeatable-read module projection after revalidating the exact
    /// middleware role and authority epoch inside the tenant transaction.
    pub async fn modules(
        &self,
        claim: AuthorityClaim,
    ) -> Result<WorkshopModulesSnapshot, WorkshopWorkflowError> {
        let workshop = claim.workshop_id;
        let mut tx = self.tenant_store.begin_repeatable_read(workshop).await?;
        require_claim(&mut tx, claim, WorkshopPermission::ViewWorkshop).await?;
        let entitlement_limits = sqlx::query_scalar::<_, Value>(
            "select limits from control.entitlements
             where workshop_id=$1 and status='active'
               and (expires_at is null or expires_at>now())",
        )
        .bind(workshop)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        let active_release = sqlx::query_as::<_, (String, i32)>(
            "select release_id,registry_version from control.tenant_release_adoptions
             where workshop_id=$1 and state='active' order by activated_at desc,id limit 1",
        )
        .bind(workshop)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        let release_capabilities = if let Some((_, registry_version)) = &active_release {
            sqlx::query_scalar::<_, String>(
                "select capability_key from control.capability_registry_entries
                 where registry_version=$1",
            )
            .bind(registry_version)
            .fetch_all(&mut *tx)
            .await
            .map_err(PersistenceError::from)?
        } else {
            Vec::new()
        };
        let modules = sqlx::query_as::<_, WorkshopModuleRow>(
            "select wm.module_key,wm.state,wm.operation_id,o.state as operation_state,
                    o.failure_class,wm.version
             from control.workshop_modules wm
             left join control.operations o on o.id=wm.operation_id
             where wm.workshop_id=$1",
        )
        .bind(workshop)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        tx.commit().await?;
        Ok(WorkshopModulesSnapshot {
            entitlement_limits,
            application_release_id: active_release.as_ref().map(|release| release.0.clone()),
            registry_version: active_release.map(|release| release.1),
            release_capabilities,
            modules,
        })
    }

    /// Atomically validates and admits one module-enable command in a coherent
    /// tenant snapshot.
    pub async fn enable_module(
        &self,
        input: EnableModuleInput<'_>,
    ) -> Result<EnableModuleOutcome, WorkshopWorkflowError> {
        let mut tx = self.tenant_store.begin(input.workshop_id).await?;
        sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind(input.workshop_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(PersistenceError::from)?;
        match authority_matches(
            &mut tx,
            input.workshop_id,
            input.principal_id,
            input.role,
            input.authority_epoch,
            WorkshopPermission::ManageModules,
        )
        .await?
        {
            AuthorityMatch::Current => {}
            AuthorityMatch::Missing => return Err(WorkshopWorkflowError::NotFound),
            AuthorityMatch::InvalidRole => return Err(WorkshopWorkflowError::ContractDrift),
            AuthorityMatch::Stale => return Err(WorkshopWorkflowError::Forbidden),
        }
        let activation = sqlx::query_as::<
            _,
            (i64, String, i32, Vec<String>, Vec<String>, Option<String>),
        >(
            "select e.version,a.release_id,a.registry_version,c.dependencies,c.odoo_modules,c.service
             from control.entitlements e
             join control.tenant_release_adoptions a
               on a.workshop_id=e.workshop_id and a.state='active'
             join control.capability_registry_entries c
               on c.registry_version=a.registry_version and c.capability_key=$2
             where e.workshop_id=$1 and e.status='active'
               and (e.expires_at is null or e.expires_at>now())
               and (coalesce(e.limits->'capabilities','[]'::jsonb) ? $2
                    or coalesce(e.limits->'capabilities','[]'::jsonb) ? '*')
             order by a.activated_at desc,a.id
             limit 1
             for share of e,a",
        )
        .bind(input.workshop_id)
        .bind(input.module_key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(WorkshopWorkflowError::Forbidden)?;
        if activation.3.as_slice() != input.dependencies
            || activation.4.as_slice() != input.odoo_modules
            || activation.5.as_deref() != input.service
        {
            return Err(WorkshopWorkflowError::Conflict(
                "active release capability registry does not match this control release",
            ));
        }
        if !input.dependencies.is_empty() {
            let enabled = sqlx::query_scalar::<_, String>(
                "select module_key from control.workshop_modules
                 where workshop_id=$1 and state='enabled' and module_key = any($2)
                 for share",
            )
            .bind(input.workshop_id)
            .bind(input.dependencies)
            .fetch_all(&mut *tx)
            .await
            .map_err(PersistenceError::from)?
            .into_iter()
            .collect::<std::collections::HashSet<_>>();
            if let Some(missing) = input
                .dependencies
                .iter()
                .find(|dependency| !enabled.contains(**dependency))
            {
                return Err(WorkshopWorkflowError::Conflict(match *missing {
                    "documents" => "enable Documents first",
                    "invoice-capture" => "enable Invoice capture first",
                    _ => "enable the required module first",
                }));
            }
        }
        let resolved_implementation = serde_json::json!({
            "odoo_modules": activation.4,
            "service": activation.5,
        });
        let payload = serde_json::json!({
            "module_key": input.module_key,
            "registry_version": activation.2,
            "application_release_id": activation.1,
            "entitlement_version": activation.0,
            "resolved_implementation": resolved_implementation,
        });
        let command_scope = format!(
            "workshop:{}:capability:{}",
            input.workshop_id, input.module_key
        );
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: input.principal_id,
                scope: &command_scope,
                command_kind: "capability.enable",
                idempotency_key: input.idempotency_key,
                semantic_request: &payload,
                expected_version: Some(input.expected_version),
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                response_status,
                response_body,
                ..
            } => {
                tx.commit().await?;
                return Ok(EnableModuleOutcome::Replay {
                    status: response_status,
                    body: response_body,
                });
            }
            CommandAdmission::InProgress {
                command_id,
                operation_id,
            } => {
                tx.commit().await?;
                return Ok(EnableModuleOutcome::InProgress {
                    command_id,
                    operation_id,
                    version: input.expected_version,
                });
            }
        };
        let lifecycle_active = sqlx::query_scalar::<_, bool>(
            "select
               exists(select 1 from control.operations where workshop_id=$1 and kind='tenant.lifecycle' and state in ('pending','in_flight','awaiting_reconciliation'))
               or exists(select 1 from control.application_releases where status='upgrading')",
        )
        .bind(input.workshop_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if lifecycle_active {
            return Err(WorkshopWorkflowError::Conflict(
                "another database operation is already running",
            ));
        }
        let current = sqlx::query_as::<_, (String, i64)>(
            "select state,version from control.workshop_modules
             where workshop_id=$1 and module_key=$2 for update",
        )
        .bind(input.workshop_id)
        .bind(input.module_key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        if current.as_ref().map_or(1, |row| row.1) != input.expected_version {
            return Err(WorkshopWorkflowError::PreconditionFailed);
        }
        if current.as_ref().is_some_and(|row| row.0 == "enabled") {
            let response = serde_json::json!({
                "state": "enabled",
                "version": input.expected_version,
            });
            tx.complete_command(
                command_id,
                CommandResult {
                    operation_id: None,
                    response_status: 200,
                    response_body: Some(&response),
                    result_ref: None,
                },
            )
            .await?;
            tx.commit().await?;
            return Ok(EnableModuleOutcome::Enabled {
                version: input.expected_version,
            });
        }
        let operation_id = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: OperationKind::ModuleEnable,
                workshop_id: Some(input.workshop_id),
                target_user_id: None,
                desired_epoch: None,
                payload: &payload,
                requested_by: Some(input.principal_id),
                correlation_id: input.correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            input.trace,
        )
        .await?;
        let changed = sqlx::query(
            "insert into control.workshop_modules(workshop_id,module_key,state,operation_id,requested_by,version,registry_version,application_release_id,entitlement_version,resolved_implementation)
             values($1,$2,'requested',$3,$4,2,$6,$7,$8,$9)
             on conflict(workshop_id,module_key) do update set
               state='requested',operation_id=excluded.operation_id,requested_by=excluded.requested_by,
               requested_at=now(),enabled_at=null,version=control.workshop_modules.version+1,
               registry_version=excluded.registry_version,application_release_id=excluded.application_release_id,
               entitlement_version=excluded.entitlement_version,resolved_implementation=excluded.resolved_implementation
             where control.workshop_modules.version=$5",
        )
        .bind(input.workshop_id)
        .bind(input.module_key)
        .bind(operation_id)
        .bind(input.principal_id)
        .bind(input.expected_version)
        .bind(activation.2)
        .bind(&activation.1)
        .bind(activation.0)
        .bind(&resolved_implementation)
        .execute(&mut *tx)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected();
        if changed != 1 {
            return Err(WorkshopWorkflowError::PreconditionFailed);
        }
        let version = input.expected_version + 1;
        audit_command(
            &mut tx,
            Some(input.principal_id),
            Some(input.workshop_id),
            "module.enable",
            "workshop_module",
            input.module_key,
            input.correlation_id,
            command_id,
        )
        .await?;
        let response = serde_json::json!({
            "operation_id": operation_id,
            "version": version,
            "state": "requested",
        });
        tx.complete_command(
            command_id,
            CommandResult {
                operation_id: Some(operation_id),
                response_status: 202,
                response_body: Some(&response),
                result_ref: None,
            },
        )
        .await?;
        tx.commit().await?;
        Ok(EnableModuleOutcome::Requested {
            operation_id,
            version,
        })
    }

    /// Loads the tenant-scoped service and public-route projection atomically.
    pub async fn integrations(
        &self,
        claim: AuthorityClaim,
    ) -> Result<WorkshopIntegrationsSnapshot, WorkshopWorkflowError> {
        let workshop = claim.workshop_id;
        let mut tx = self.tenant_store.begin(workshop).await?;
        require_claim(&mut tx, claim, WorkshopPermission::ViewWorkshop).await?;
        let (workshop_slug, primary_hostname) = sqlx::query_as(
            "select w.slug,d.public_hostname from control.workshops w
             left join control.odoo_databases d on d.workshop_id=w.id and d.kind='primary'
               and d.deleted_at is null
             where w.id=$1",
        )
        .bind(workshop)
        .fetch_one(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        let integrations = sqlx::query_as::<_, WorkshopIntegrationRow>(
            "select service,base_url,health,desired_epoch,applied_epoch,safe_error_class
             from control.service_instances where workshop_id=$1 order by service",
        )
        .bind(workshop)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        tx.commit().await?;
        Ok(WorkshopIntegrationsSnapshot {
            workshop_slug,
            primary_hostname,
            integrations,
        })
    }

    /// Loads tenant-scoped workshop members and their reconciliation projection.
    pub async fn members(
        &self,
        claim: AuthorityClaim,
    ) -> Result<Vec<MemberRow>, WorkshopWorkflowError> {
        let id = claim.workshop_id;
        let mut tx = self.tenant_store.begin(id).await?;
        require_claim(&mut tx, claim, WorkshopPermission::ViewWorkshop).await?;
        let rows = sqlx::query_as::<_, MemberRow>(
            "select u.id,u.email,u.display_name,m.role,m.status,m.authority_epoch,m.version,
               coalesce(jsonb_object_agg(t.target,jsonb_build_object('state',t.state,'desired_epoch',t.desired_epoch,'applied_epoch',t.applied_epoch,'error',t.safe_error_class,'observed_at',t.observed_at)) filter(where t.target is not null),'{}') as targets,
               latest.id as operation_id,latest.state as operation_state
             from control.memberships m join control.users u on u.id=m.user_id
             left join control.membership_targets t on t.workshop_id=m.workshop_id and t.user_id=m.user_id
             left join lateral (select id,state from control.operations where workshop_id=m.workshop_id and target_user_id=m.user_id and kind='membership.reconcile' order by created_at desc,id desc limit 1) latest on true
             where m.workshop_id=$1 group by u.id,u.email,u.display_name,m.role,m.status,m.authority_epoch,m.version,latest.id,latest.state order by u.email",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        tx.commit().await?;
        Ok(rows)
    }

    /// Loads live invitations in one tenant.
    pub async fn invitations(
        &self,
        claim: AuthorityClaim,
    ) -> Result<Vec<InvitationRow>, WorkshopWorkflowError> {
        let id = claim.workshop_id;
        let mut tx = self.tenant_store.begin(id).await?;
        require_claim(&mut tx, claim, WorkshopPermission::ManageMembers).await?;
        let rows = sqlx::query_as(
            "select id,email,role,locale,expires_at,sent_count,last_sent_at
             from control.invitations where workshop_id=$1 and accepted_at is null
             and revoked_at is null order by created_at desc",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        tx.commit().await?;
        Ok(rows)
    }

    /// Discovers a live invitation manageable by an authenticated user.
    async fn managed_invitation(
        &self,
        invitation: Uuid,
        user: Uuid,
    ) -> Result<Option<ManagedInvitationRow>, PersistenceError> {
        sqlx::query_as(
            "select workshop_id,email,role,locale
             from control.read_managed_invitation($1,$2) where expires_at>now()",
        )
        .bind(invitation)
        .bind(user)
        .fetch_optional(self.store.pool())
        .await
        .map_err(Into::into)
    }

    /// Discovers the workshop of an invitation manageable by a user.
    async fn managed_invitation_workshop(
        &self,
        invitation: Uuid,
        user: Uuid,
    ) -> Result<Option<Uuid>, PersistenceError> {
        sqlx::query_scalar("select workshop_id from control.read_managed_invitation($1,$2)")
            .bind(invitation)
            .bind(user)
            .fetch_optional(self.store.pool())
            .await
            .map_err(Into::into)
    }

    /// Loads public projection of an exact live invitation capability.
    pub async fn live_invitation_projection(
        &self,
        invitation: Uuid,
        generation: i32,
    ) -> Result<Option<LiveInvitationProjection>, PersistenceError> {
        sqlx::query_as(
            "select email,role,locale,workshop_display_name
             from control.lock_live_invitation($1,$2)",
        )
        .bind(invitation)
        .bind(generation)
        .fetch_optional(self.store.pool())
        .await
        .map_err(Into::into)
    }

    /// Loads one tenant-scoped member.
    pub async fn member(
        &self,
        claim: AuthorityClaim,
        user: Uuid,
    ) -> Result<Option<MemberDetailRow>, WorkshopWorkflowError> {
        let workshop = claim.workshop_id;
        let mut tx = self.tenant_store.begin(workshop).await?;
        require_claim(&mut tx, claim, WorkshopPermission::ViewWorkshop).await?;
        let row = sqlx::query_as(
            "select u.email,u.display_name,m.role,m.status,m.authority_epoch,m.version
             from control.memberships m join control.users u on u.id=m.user_id
             where m.workshop_id=$1 and m.user_id=$2",
        )
        .bind(workshop)
        .bind(user)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        tx.commit().await?;
        Ok(row)
    }

    /// Lists live ownership transfers visible to an actor.
    pub async fn ownership_transfers(
        &self,
        claim: AuthorityClaim,
    ) -> Result<Vec<OwnershipTransferRow>, WorkshopWorkflowError> {
        let workshop = claim.workshop_id;
        let actor = claim.principal_id;
        let mut tx = self.tenant_store.begin(workshop).await?;
        require_claim(&mut tx, claim, WorkshopPermission::ViewWorkshop).await?;
        let rows = sqlx::query_as(
            "select t.id,t.from_user_id,t.to_user_id,t.expires_at,w.version
             from control.ownership_transfers t join control.workshops w on w.id=t.workshop_id
             where t.workshop_id=$1 and t.accepted_at is null and t.revoked_at is null
             and t.expires_at>now() and (t.from_user_id=$2 or t.to_user_id=$2)
             order by t.created_at desc",
        )
        .bind(workshop)
        .bind(actor)
        .fetch_all(&mut *tx)
        .await
        .map_err(PersistenceError::from)?;
        tx.commit().await?;
        Ok(rows)
    }

    /// Discovers immutable tenant and recipient identity for an opaque transfer.
    async fn ownership_transfer_recipient(
        &self,
        transfer: Uuid,
    ) -> Result<Option<(Uuid, Uuid)>, PersistenceError> {
        sqlx::query_as("select workshop_id,to_user_id from control.ownership_transfers where id=$1")
            .bind(transfer)
            .fetch_optional(self.store.pool())
            .await
            .map_err(Into::into)
    }
}

/// Locks and returns the current membership authority for mutation revalidation.
async fn lock_authority(
    tx: &mut PgConnection,
    workshop: Uuid,
    user: Uuid,
) -> Result<Option<(String, i32)>, PersistenceError> {
    sqlx::query_as("select role,authority_epoch from control.memberships where workshop_id=$1 and user_id=$2 and status='active' for share")
        .bind(workshop).bind(user).fetch_optional(tx).await.map_err(Into::into)
}

/// Locks membership authority and checks the exact middleware observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthorityMatch {
    /// Exact role, epoch, and permission remain current.
    Current,
    /// Active membership disappeared.
    Missing,
    /// Stored role violates the domain contract.
    InvalidRole,
    /// Role, epoch, or permission no longer matches.
    Stale,
}

/// Locks membership authority and classifies the exact middleware observation.
async fn authority_matches(
    tx: &mut PgConnection,
    workshop: Uuid,
    user: Uuid,
    expected_role: WorkshopRole,
    expected_epoch: i32,
    permission: WorkshopPermission,
) -> Result<AuthorityMatch, PersistenceError> {
    let Some((stored_role, stored_epoch)) = lock_authority(tx, workshop, user).await? else {
        return Ok(AuthorityMatch::Missing);
    };
    let Ok(stored_role) = stored_role.parse::<WorkshopRole>() else {
        return Ok(AuthorityMatch::InvalidRole);
    };
    if stored_epoch == expected_epoch
        && stored_role == expected_role
        && stored_role.allows(permission)
    {
        Ok(AuthorityMatch::Current)
    } else {
        Ok(AuthorityMatch::Stale)
    }
}

async fn require_claim(
    tx: &mut PgConnection,
    claim: AuthorityClaim,
    permission: WorkshopPermission,
) -> Result<(), WorkshopWorkflowError> {
    match authority_matches(
        tx,
        claim.workshop_id,
        claim.principal_id,
        claim.role,
        claim.authority_epoch,
        permission,
    )
    .await?
    {
        AuthorityMatch::Current => Ok(()),
        AuthorityMatch::Missing => Err(WorkshopWorkflowError::NotFound),
        AuthorityMatch::InvalidRole => Err(WorkshopWorkflowError::ContractDrift),
        AuthorityMatch::Stale => Err(WorkshopWorkflowError::Forbidden),
    }
}

async fn current_claim(
    tx: &mut PgConnection,
    workshop_id: Uuid,
    principal_id: Uuid,
    permission: WorkshopPermission,
) -> Result<AuthorityClaim, WorkshopWorkflowError> {
    let Some((stored_role, authority_epoch)) =
        lock_authority(tx, workshop_id, principal_id).await?
    else {
        return Err(WorkshopWorkflowError::NotFound);
    };
    let role = stored_role
        .parse::<WorkshopRole>()
        .map_err(|_| WorkshopWorkflowError::ContractDrift)?;
    if !role.allows(permission) {
        return Err(WorkshopWorkflowError::Forbidden);
    }
    Ok(AuthorityClaim {
        workshop_id,
        principal_id,
        role,
        authority_epoch,
    })
}

/// Seeds every required membership reconciliation target at an exact epoch.
async fn seed_targets(
    tx: &mut PgConnection,
    workshop: Uuid,
    user: Uuid,
    epoch: i32,
) -> Result<(), PersistenceError> {
    sqlx::query("insert into control.membership_targets(workshop_id,user_id,target,desired_epoch)
        select $1,$2,target,$3 from unnest(array['rauthy','odoo']) target
        union all select $1,$2,'paperless',$3 where exists (
            select 1 from control.workshop_modules where workshop_id=$1 and module_key='documents' and state='enabled'
        ) on conflict(workshop_id,user_id,target) do update set desired_epoch=excluded.desired_epoch,state='pending',safe_error_class=null")
        .bind(workshop).bind(user).bind(epoch).execute(tx).await?;
    Ok(())
}

/// Records accepted-command audit evidence atomically with its mutation.
#[expect(
    clippy::too_many_arguments,
    reason = "the audit identity tuple is intentionally explicit"
)]
async fn audit_command(
    tx: &mut PgConnection,
    actor: Option<Uuid>,
    workshop: Option<Uuid>,
    action: &str,
    target_type: &str,
    target_id: &str,
    correlation: Uuid,
    command: Uuid,
) -> Result<(), PersistenceError> {
    sqlx::query("insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail)
        select $1,(select audit_subject_id from control.users where id=$2),$3,$4,$5,$6,$7,'accepted',jsonb_build_object('command_id',$8,'request_digest',encode(c.request_digest,'hex'),'result_class','accepted')
        from control.commands c where c.id=$8")
        .bind(Uuid::new_v4()).bind(actor).bind(workshop).bind(action).bind(target_type).bind(target_id).bind(correlation).bind(command).execute(tx).await?;
    Ok(())
}

/// One workshop visible to a user.
#[derive(sqlx::FromRow)]
pub struct WorkshopSummaryRow {
    /// Workshop identifier.
    pub id: Uuid,
    /// Stable slug.
    pub slug: String,
    /// Display name.
    pub display_name: String,
    /// Lifecycle state.
    pub status: String,
    /// Billing plan.
    pub plan: String,
    /// Optimistic version.
    pub version: i64,
    /// Current membership role.
    pub role: String,
    /// Current authority epoch.
    pub authority_epoch: i32,
    /// The operation building the workshop, until it is ready.
    pub provisioning_operation_id: Option<Uuid>,
}

/// Tenant-scoped workshop row.
#[derive(sqlx::FromRow)]
pub struct WorkshopRow {
    /// Stable slug.
    pub slug: String,
    /// Display name.
    pub display_name: String,
    /// Lifecycle state.
    pub status: String,
    /// Billing plan.
    pub plan: String,
    /// Optimistic version.
    pub version: i64,
    /// The operation building the workshop, until it is ready.
    pub provisioning_operation_id: Option<Uuid>,
}

/// One durable workshop-module state joined to its current operation projection.
#[derive(sqlx::FromRow)]
pub struct WorkshopModuleRow {
    /// Stable capability key.
    pub module_key: String,
    /// Durable module lifecycle state.
    pub state: String,
    /// Current operation identifier, when one is attached.
    pub operation_id: Option<Uuid>,
    /// Current operation state, when one is attached.
    pub operation_state: Option<String>,
    /// Safe operation failure class, when present.
    pub failure_class: Option<String>,
    /// Optimistic module version.
    pub version: i64,
}

/// Coherent tenant-bound inputs used to project the workshop module catalogue.
pub struct WorkshopModulesSnapshot {
    /// Active entitlement limits, when an unexpired entitlement exists.
    pub entitlement_limits: Option<Value>,
    /// Active application release identifier, when adopted.
    pub application_release_id: Option<String>,
    /// Registry version selected by the active release, when adopted.
    pub registry_version: Option<i32>,
    /// Capability keys implemented by the active release registry.
    pub release_capabilities: Vec<String>,
    /// Durable module states for this workshop.
    pub modules: Vec<WorkshopModuleRow>,
}

/// Tenant-scoped service projection and the routing inputs needed to expose it.
pub struct WorkshopIntegrationsSnapshot {
    /// Stable workshop slug used by the document-service hostname convention.
    pub workshop_slug: String,
    /// Public hostname of the current non-deleted primary database, when present.
    pub primary_hostname: Option<String>,
    /// Service instances ordered by their stable service name.
    pub integrations: Vec<WorkshopIntegrationRow>,
}

/// One tenant-scoped service instance.
#[derive(sqlx::FromRow)]
pub struct WorkshopIntegrationRow {
    /// Stable service name.
    pub service: String,
    /// Internal service base URL.
    pub base_url: String,
    /// Last projected health state.
    pub health: String,
    /// Desired reconciliation epoch.
    pub desired_epoch: i32,
    /// Applied reconciliation epoch.
    pub applied_epoch: i32,
    /// Safe error class exposed to the tenant.
    pub safe_error_class: Option<String>,
}

/// Tenant-scoped member projection.
#[derive(sqlx::FromRow)]
pub struct MemberRow {
    /// User identifier.
    pub id: Uuid,
    /// Normalized email.
    pub email: String,
    /// Optional display name.
    pub display_name: Option<String>,
    /// Membership role.
    pub role: String,
    /// Membership state.
    pub status: String,
    /// Authority epoch.
    pub authority_epoch: i32,
    /// Optimistic version.
    pub version: i64,
    /// Target reconciliation JSON.
    pub targets: Value,
    /// Latest operation identifier.
    pub operation_id: Option<Uuid>,
    /// Latest operation state.
    pub operation_state: Option<String>,
}

/// Live invitation row.
#[derive(sqlx::FromRow)]
pub struct InvitationRow {
    /// Invitation identifier.
    pub id: Uuid,
    /// Recipient email.
    pub email: String,
    /// Invited role.
    pub role: String,
    /// Email locale.
    pub locale: String,
    /// Capability expiry.
    pub expires_at: OffsetDateTime,
    /// Send count.
    pub sent_count: i32,
    /// Last send time.
    pub last_sent_at: OffsetDateTime,
}

/// Managed invitation discovery row.
#[derive(sqlx::FromRow)]
pub struct ManagedInvitationRow {
    /// Owning workshop.
    pub workshop_id: Uuid,
    /// Recipient email.
    pub email: String,
    /// Invited role.
    pub role: String,
    /// Email locale.
    pub locale: String,
}

/// Public live-invitation projection.
#[derive(sqlx::FromRow)]
pub struct LiveInvitationProjection {
    /// Recipient email.
    pub email: String,
    /// Invited role.
    pub role: String,
    /// Email locale.
    pub locale: String,
    /// Workshop display name.
    pub workshop_display_name: String,
}

/// Tenant-scoped member detail.
#[derive(sqlx::FromRow)]
pub struct MemberDetailRow {
    /// Normalized email.
    pub email: String,
    /// Optional display name.
    pub display_name: Option<String>,
    /// Membership role.
    pub role: String,
    /// Membership state.
    pub status: String,
    /// Authority epoch.
    pub authority_epoch: i32,
    /// Optimistic version.
    pub version: i64,
}

/// Visible ownership transfer.
#[derive(sqlx::FromRow)]
pub struct OwnershipTransferRow {
    /// Transfer identifier.
    pub id: Uuid,
    /// Current owner.
    pub from_user_id: Uuid,
    /// Intended owner.
    pub to_user_id: Uuid,
    /// Acceptance expiry.
    pub expires_at: OffsetDateTime,
    /// Workshop version.
    pub version: i64,
}

/// Inserts the base workshop row within the caller's platform transaction.
async fn insert_workshop(
    tx: &mut PgConnection,
    id: Uuid,
    slug: &str,
    display_name: &str,
    country_code: &Option<String>,
    time_zone: &str,
) -> Result<Option<Uuid>, WorkshopWorkflowError> {
    sqlx::query_scalar(
        "insert into control.workshops(id,slug,display_name,country_code,time_zone)
         values($1,$2,$3,$4,$5) on conflict(slug) do nothing returning id",
    )
    .bind(id)
    .bind(slug)
    .bind(display_name)
    .bind(country_code)
    .bind(time_zone)
    .fetch_optional(tx)
    .await
    .map_err(|error| WorkshopWorkflowError::Persistence(PersistenceError::from(error)))
}

/// Inserts the initial owner and returns its authority epoch.
async fn insert_initial_owner(
    tx: &mut PgConnection,
    command: Uuid,
    workshop: Uuid,
    user: Uuid,
) -> Result<i32, PersistenceError> {
    sqlx::query_scalar("select control.insert_initial_workshop_owner($1,$2,$3)")
        .bind(command)
        .bind(workshop)
        .bind(user)
        .fetch_one(tx)
        .await
        .map_err(Into::into)
}

/// Inserts the primary database projection.
async fn insert_primary_database(
    tx: &mut PgConnection,
    database: Uuid,
    workshop: Uuid,
    database_ref: &str,
    hostname: &str,
) -> Result<(), PersistenceError> {
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,routable) values($1,$2,'primary',$3,$4,'Primary database',true)")
        .bind(database).bind(workshop).bind(database_ref).bind(hostname).execute(tx).await?;
    Ok(())
}

/// Inserts the exact tenant-provision operation used by workshop creation.
#[expect(
    clippy::too_many_arguments,
    reason = "the durable operation schema is intentionally explicit"
)]
async fn insert_provision_operation(
    tx: &mut PgConnection,
    operation: Uuid,
    workshop: Uuid,
    user: Uuid,
    payload: &Value,
    correlation: Uuid,
    key: &str,
    trace_parent: Option<String>,
    trace_state: Option<String>,
) -> Result<(), PersistenceError> {
    sqlx::query("insert into control.operations(id,kind,queue,workshop_id,target_user_id,desired_epoch,payload,requested_by,correlation_id,idempotency_key,trace_parent,trace_state) values($1,'tenant.provision','tenant-provisioning',$2,$3,1,$4,$3,$5,$6,$7,$8)")
        .bind(operation).bind(workshop).bind(user).bind(payload).bind(correlation).bind(key).bind(trace_parent).bind(trace_state).execute(tx).await?;
    Ok(())
}

/// Tests for a pending invitation with the same normalized recipient.
async fn pending_invitation(
    tx: &mut PgConnection,
    workshop: Uuid,
    email: &str,
) -> Result<Option<Uuid>, PersistenceError> {
    sqlx::query_scalar("select id from control.invitations where workshop_id=$1 and email=$2 and accepted_at is null and revoked_at is null")
        .bind(workshop).bind(email).fetch_optional(tx).await.map_err(Into::into)
}

/// Inserts a new invitation.
#[expect(
    clippy::too_many_arguments,
    reason = "the invitation capability fields are explicit"
)]
async fn insert_invitation(
    tx: &mut PgConnection,
    invitation: Uuid,
    workshop: Uuid,
    email: &str,
    role: &str,
    locale: &str,
    actor: Uuid,
    key: &str,
    expires_at: OffsetDateTime,
) -> Result<(), PersistenceError> {
    sqlx::query("insert into control.invitations(id,workshop_id,email,role,locale,invited_by,idempotency_key,expires_at) values($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(invitation).bind(workshop).bind(email).bind(role).bind(locale).bind(actor).bind(key).bind(expires_at).execute(tx).await?;
    Ok(())
}

/// Inserts one invitation delivery into the transactional outbox.
#[expect(
    clippy::too_many_arguments,
    reason = "the signed invitation capability fields are explicit"
)]
async fn insert_invitation_outbox(
    tx: &mut PgConnection,
    outbox: Uuid,
    email: &str,
    payload: &Value,
    invitation: Uuid,
    generation: i32,
    issued_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    signing_key_id: &str,
    workshop: Uuid,
) -> Result<(), PersistenceError> {
    sqlx::query("insert into control.outbox(id,kind,recipient,template,payload,invitation_id,token_generation,capability_issued_at,capability_expires_at,signing_key_id,workshop_id) values($1,'invitation',$2,'workshop-invitation',$3,$4,$5,$6,$7,$8,$9)")
        .bind(outbox).bind(email).bind(payload).bind(invitation).bind(generation).bind(issued_at).bind(expires_at).bind(signing_key_id).bind(workshop).execute(tx).await?;
    Ok(())
}

/// Advances an exact live invitation generation.
async fn advance_invitation(
    tx: &mut PgConnection,
    invitation: Uuid,
    issued_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    workshop: Uuid,
) -> Result<Option<i32>, PersistenceError> {
    sqlx::query_scalar("update control.invitations set token_generation=token_generation+1,sent_count=sent_count+1,last_sent_at=$2,expires_at=$3 where id=$1 and workshop_id=$4 and accepted_at is null and revoked_at is null and expires_at>now() returning token_generation")
        .bind(invitation).bind(issued_at).bind(expires_at).bind(workshop).fetch_optional(tx).await.map_err(Into::into)
}

/// Revokes one exact pending invitation.
async fn revoke_invitation(
    tx: &mut PgConnection,
    invitation: Uuid,
    workshop: Uuid,
) -> Result<u64, PersistenceError> {
    Ok(sqlx::query("update control.invitations set revoked_at=now() where id=$1 and workshop_id=$2 and accepted_at is null and revoked_at is null")
        .bind(invitation).bind(workshop).execute(tx).await?.rows_affected())
}

/// Loads and locks a live invitation during acceptance.
async fn lock_live_invitation(
    tx: &mut PgConnection,
    invitation: Uuid,
    generation: i32,
) -> Result<Option<(Uuid, Uuid, String)>, PersistenceError> {
    sqlx::query_as(
        "select invitation_id,workshop_id,email from control.lock_live_invitation($1,$2)",
    )
    .bind(invitation)
    .bind(generation)
    .fetch_optional(tx)
    .await
    .map_err(Into::into)
}

/// Finds a live externally linked user.
async fn linked_user(
    tx: &mut PgConnection,
    issuer: &str,
    subject: &str,
) -> Result<Option<Uuid>, PersistenceError> {
    sqlx::query_scalar("select user_id from control.external_identities where issuer=$1 and subject=$2 and disabled_at is null")
        .bind(issuer).bind(subject).fetch_optional(tx).await.map_err(Into::into)
}

/// Upserts the invitation recipient user and links its external identity.
async fn create_linked_user(
    tx: &mut PgConnection,
    email: &str,
    issuer: &str,
    subject: &str,
) -> Result<Uuid, PersistenceError> {
    let id = sqlx::query_scalar("insert into control.users(id,email) values($1,$2) on conflict(email) do update set email=excluded.email returning id")
        .bind(Uuid::new_v4()).bind(email).fetch_one(&mut *tx).await?;
    sqlx::query("insert into control.external_identities(id,user_id,issuer,subject,email_at_link) values($1,$2,$3,$4,$5)")
        .bind(Uuid::new_v4()).bind(id).bind(issuer).bind(subject).bind(email).execute(tx).await?;
    Ok(id)
}

/// Accepts an invitation through the canonical database function.
async fn accept_invitation(
    tx: &mut PgConnection,
    invitation: Uuid,
    generation: i32,
    user: Uuid,
    command: Uuid,
) -> Result<(Uuid, i32), PersistenceError> {
    sqlx::query_as(
        "select workshop_id,authority_epoch from control.accept_invitation_membership($1,$2,$3,$4)",
    )
    .bind(invitation)
    .bind(generation)
    .bind(user)
    .bind(command)
    .fetch_one(tx)
    .await
    .map_err(Into::into)
}

/// Updates a non-owner member role with optimistic concurrency.
async fn update_member_role(
    tx: &mut PgConnection,
    workshop: Uuid,
    user: Uuid,
    role: &str,
    expected: i64,
) -> Result<Option<(i32, i64)>, PersistenceError> {
    sqlx::query_as("update control.memberships set role=$3,authority_epoch=authority_epoch+1,version=version+1 where workshop_id=$1 and user_id=$2 and status='active' and role<>'owner' and version=$4 returning authority_epoch,version")
        .bind(workshop).bind(user).bind(role).bind(expected).fetch_optional(tx).await.map_err(Into::into)
}

/// Revokes a non-owner member with optimistic concurrency.
async fn remove_member(
    tx: &mut PgConnection,
    workshop: Uuid,
    user: Uuid,
    expected: i64,
) -> Result<Option<(i32, i64)>, PersistenceError> {
    sqlx::query_as("update control.memberships set status='revoked',revoked_at=now(),authority_epoch=authority_epoch+1,version=version+1 where workshop_id=$1 and user_id=$2 and status='active' and role<>'owner' and version=$3 returning authority_epoch,version")
        .bind(workshop).bind(user).bind(expected).fetch_optional(tx).await.map_err(Into::into)
}

/// Loads active membership role and version after a failed mutation CAS.
async fn active_member_role_version(
    tx: &mut PgConnection,
    workshop: Uuid,
    user: Uuid,
) -> Result<Option<(String, i64)>, PersistenceError> {
    sqlx::query_as("select role,version from control.memberships where workshop_id=$1 and user_id=$2 and status='active'")
        .bind(workshop).bind(user).fetch_optional(tx).await.map_err(Into::into)
}

/// Locks a prospective ownership-transfer recipient membership.
async fn lock_transfer_recipient(
    tx: &mut PgConnection,
    workshop: Uuid,
    user: Uuid,
) -> Result<Option<i32>, PersistenceError> {
    sqlx::query_scalar("select authority_epoch from control.memberships where workshop_id=$1 and user_id=$2 and status='active' for share")
        .bind(workshop).bind(user).fetch_optional(tx).await.map_err(Into::into)
}

/// Advances workshop version with optimistic concurrency.
async fn advance_workshop_version(
    tx: &mut PgConnection,
    workshop: Uuid,
    expected: i64,
) -> Result<u64, PersistenceError> {
    Ok(
        sqlx::query("update control.workshops set version=version+1 where id=$1 and version=$2")
            .bind(workshop)
            .bind(expected)
            .execute(tx)
            .await?
            .rows_affected(),
    )
}

/// Inserts a pending ownership transfer.
async fn insert_ownership_transfer(
    tx: &mut PgConnection,
    transfer: Uuid,
    workshop: Uuid,
    from_user: Uuid,
    to_user: Uuid,
    key: &str,
) -> Result<(), PersistenceError> {
    sqlx::query("insert into control.ownership_transfers(id,workshop_id,from_user_id,to_user_id,idempotency_key,expires_at) values($1,$2,$3,$4,$5,now()+interval '48 hours')")
        .bind(transfer).bind(workshop).bind(from_user).bind(to_user).bind(key).execute(tx).await?;
    Ok(())
}

/// Locks one exact transfer within its previously discovered tenant.
async fn lock_ownership_transfer(
    tx: &mut PgConnection,
    transfer: Uuid,
    workshop: Uuid,
) -> Result<
    Option<(
        Uuid,
        Uuid,
        Uuid,
        Option<OffsetDateTime>,
        Option<OffsetDateTime>,
        OffsetDateTime,
        i64,
    )>,
    PersistenceError,
> {
    sqlx::query_as("select t.workshop_id,t.from_user_id,t.to_user_id,t.accepted_at,t.revoked_at,t.expires_at,w.version from control.ownership_transfers t join control.workshops w on w.id=t.workshop_id where t.id=$1 and t.workshop_id=$2 for update of t")
        .bind(transfer).bind(workshop).fetch_optional(tx).await.map_err(Into::into)
}

/// Atomically changes the two active ownership roles.
async fn transfer_membership_roles(
    tx: &mut PgConnection,
    workshop: Uuid,
    from_user: Uuid,
    to_user: Uuid,
) -> Result<u64, PersistenceError> {
    Ok(sqlx::query("update control.memberships set role=case when user_id=$2 then 'studio_manager' else 'owner' end,authority_epoch=authority_epoch+1,version=version+1 where workshop_id=$1 and user_id in($2,$3) and status='active'")
        .bind(workshop).bind(from_user).bind(to_user).execute(tx).await?.rows_affected())
}

/// Marks an exact transfer accepted.
async fn mark_transfer_accepted(
    tx: &mut PgConnection,
    transfer: Uuid,
    workshop: Uuid,
) -> Result<(), PersistenceError> {
    sqlx::query("update control.ownership_transfers set accepted_at=now() where id=$1 and workshop_id=$2 and accepted_at is null and revoked_at is null")
        .bind(transfer).bind(workshop).execute(tx).await?;
    Ok(())
}

/// Loads the current authority epoch for a membership.
async fn membership_epoch(
    tx: &mut PgConnection,
    workshop: Uuid,
    user: Uuid,
) -> Result<i32, PersistenceError> {
    sqlx::query_scalar(
        "select authority_epoch from control.memberships where workshop_id=$1 and user_id=$2",
    )
    .bind(workshop)
    .bind(user)
    .fetch_one(tx)
    .await
    .map_err(Into::into)
}
