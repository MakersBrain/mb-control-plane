//! Durable authentication lookup and verified identity-link workflows.
//!
//! The application layer receives this named capability instead of a pool or
//! SQL executor. Raw authentication SQL and disabled-identity semantics stay
//! inside the persistence boundary.

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::api_commands::{
    CommandAdmission, CommandError, CommandResult, CommandTransaction, NewCommand,
};
use crate::{PersistenceError, Store};

/// Durable identity details for one exact issuer and subject pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedIdentity {
    /// Stable control-plane user identifier.
    pub user_id: Uuid,
    /// Current normalized user email.
    pub email: String,
}

/// Current active workshop membership facts used by route authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveWorkshopMembership {
    role: String,
    authority_epoch: i32,
}

impl ActiveWorkshopMembership {
    /// Returns the exact durable role value.
    #[must_use]
    pub fn role(&self) -> &str {
        &self.role
    }

    /// Returns the current durable authority epoch.
    #[must_use]
    pub fn authority_epoch(&self) -> i32 {
        self.authority_epoch
    }
}

/// Named persistence capability for bearer authentication.
#[derive(Clone)]
pub struct AuthenticationStore {
    store: Store,
}

/// Durable current-identity projection and one-way platform bootstrap.
#[derive(Clone)]
pub struct CurrentIdentityStore {
    store: Store,
}

/// Named atomic persistence capability for linking a verified external identity.
#[derive(Clone)]
pub struct IdentityLinkStore {
    store: Store,
}

/// Exact verified claims and command metadata for one identity-link attempt.
pub struct IdentityLinkCommand<'a> {
    /// Exact verified token issuer.
    pub issuer: &'a str,
    /// Exact verified token subject.
    pub subject: &'a str,
    /// Normalized verified token email.
    pub email: &'a str,
    /// Validated caller key, or the stable default key.
    pub idempotency_key: &'a str,
    /// Whether an enabled local user may be created when none exists.
    pub allow_self_signup: bool,
    /// Correlation identifier stored with the accepted audit event.
    pub correlation_id: Uuid,
}

/// Exact durable identity-link result before application-layer wire validation.
pub enum IdentityLinkOutcome {
    /// A new or replayed command has a stored response.
    Completed {
        /// Exact stored response status.
        status: u16,
        /// Exact stored response body.
        body: Value,
    },
    /// A matching command has not completed.
    InProgress {
        /// Stable command identifier.
        command_id: Uuid,
        /// Associated operation identifier, when one exists.
        operation_id: Option<Uuid>,
    },
}

/// Closed failures from the atomic identity-link workflow.
#[derive(Debug, thiserror::Error)]
pub enum IdentityLinkWorkflowError {
    /// No enabled local identity may be linked to these verified claims.
    #[error("identity is not eligible for linking")]
    Unauthenticated,
    /// Durable state violated the identity-link contract.
    #[error("identity-link persistence contract drift")]
    ContractDrift,
    /// PostgreSQL failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// Replayable command admission or completion failed.
    #[error(transparent)]
    Command(#[from] CommandError),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredIdentityLinkResponse {
    user_id: Uuid,
    linked: bool,
}

fn identity_lock_key(namespace: &[u8], parts: &[&str]) -> i64 {
    let mut digest = Sha256::new();
    digest.update(namespace);
    for part in parts {
        digest.update(part.len().to_be_bytes());
        digest.update(part.as_bytes());
    }
    let digest = digest.finalize();
    let mut key = [0_u8; 8];
    key.copy_from_slice(&digest[..8]);
    i64::from_be_bytes(key)
}

impl AuthenticationStore {
    /// Creates an authentication capability from the application store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Looks up an enabled identity by its exact issuer and subject.
    ///
    /// Disabled users and disabled external identities deliberately project as
    /// absent so callers cannot distinguish account state from an unknown
    /// credential. Database failures are returned as bounded persistence
    /// errors.
    pub async fn enabled_identity(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<AuthenticatedIdentity>, PersistenceError> {
        let row = sqlx::query_as::<
            _,
            (
                Uuid,
                String,
                Option<time::OffsetDateTime>,
                Option<time::OffsetDateTime>,
            ),
        >(
            "select u.id,u.email,u.disabled_at,i.disabled_at
             from control.external_identities i join control.users u on u.id=i.user_id
             where i.issuer=$1 and i.subject=$2",
        )
        .bind(issuer)
        .bind(subject)
        .fetch_optional(self.store.pool())
        .await
        .map_err(PersistenceError::from)?;

        Ok(
            row.and_then(|(user_id, email, user_disabled, identity_disabled)| {
                (user_disabled.is_none() && identity_disabled.is_none())
                    .then_some(AuthenticatedIdentity { user_id, email })
            }),
        )
    }

    /// Projects the caller's exact active membership for one workshop.
    ///
    /// Absence deliberately covers unknown, inactive, and cross-workshop
    /// memberships so the HTTP boundary cannot disclose workshop existence.
    pub async fn active_workshop_membership(
        &self,
        principal_id: Uuid,
        workshop_id: Uuid,
    ) -> Result<Option<ActiveWorkshopMembership>, PersistenceError> {
        sqlx::query_as::<_, (String, i32)>(
            "select role,authority_epoch from control.memberships
             where workshop_id=$1 and user_id=$2 and status='active'",
        )
        .bind(workshop_id)
        .bind(principal_id)
        .fetch_optional(self.store.pool())
        .await
        .map(|row| {
            row.map(|(role, authority_epoch)| ActiveWorkshopMembership {
                role,
                authority_epoch,
            })
        })
        .map_err(PersistenceError::from)
    }
}

impl IdentityLinkStore {
    /// Creates the atomic identity-link capability from the platform store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Resolves or creates one enabled local user and atomically links the
    /// verified identity, command, audit event, and completed response.
    pub async fn link_identity(
        &self,
        command: IdentityLinkCommand<'_>,
    ) -> Result<IdentityLinkOutcome, IdentityLinkWorkflowError> {
        let mut transaction = self.store.begin().await?;

        // Issuer/subject and email locks close the two independent first-link
        // races without adding schema or exposing SQL locking to the API.
        let mut lock_keys = [
            identity_lock_key(
                b"identity.link.claims\0",
                &[command.issuer, command.subject],
            ),
            identity_lock_key(b"identity.link.email\0", &[command.email]),
        ];
        lock_keys.sort_unstable();
        for key in lock_keys {
            sqlx::query("select pg_advisory_xact_lock($1)")
                .bind(key)
                .execute(&mut *transaction)
                .await
                .map_err(PersistenceError::from)?;
        }

        let identity = sqlx::query_as::<
            _,
            (
                Uuid,
                Option<time::OffsetDateTime>,
                Option<time::OffsetDateTime>,
            ),
        >(
            "select i.user_id,i.disabled_at,u.disabled_at
               from control.external_identities i
               join control.users u on u.id=i.user_id
              where i.issuer=$1 and i.subject=$2
              for update of i,u",
        )
        .bind(command.issuer)
        .bind(command.subject)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;

        let (user_id, linked) = if let Some((user_id, identity_disabled, user_disabled)) = identity
        {
            if identity_disabled.is_some() || user_disabled.is_some() {
                return Err(IdentityLinkWorkflowError::Unauthenticated);
            }
            (user_id, false)
        } else {
            let user = sqlx::query_as::<_, (Uuid, Option<time::OffsetDateTime>, bool)>(
                "select u.id,u.disabled_at,
                        exists(select 1 from control.external_identities i where i.user_id=u.id)
                   from control.users u where u.email=$1 for update of u",
            )
            .bind(command.email)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?;
            let user_id = match user {
                Some((user_id, None, false)) => user_id,
                Some(_) => return Err(IdentityLinkWorkflowError::Unauthenticated),
                None if command.allow_self_signup => {
                    let user_id = Uuid::new_v4();
                    sqlx::query("insert into control.users(id,email) values($1,$2)")
                        .bind(user_id)
                        .bind(command.email)
                        .execute(&mut *transaction)
                        .await
                        .map_err(PersistenceError::from)?;
                    user_id
                }
                None => return Err(IdentityLinkWorkflowError::Unauthenticated),
            };
            (user_id, true)
        };

        let semantic = json!({
            "issuer": command.issuer,
            "subject": command.subject,
            "email": command.email,
        });
        let scope = format!("user:{user_id}");
        let command_id = match transaction
            .admit_command(NewCommand {
                actor_user_id: user_id,
                scope: &scope,
                command_kind: "identity.link",
                idempotency_key: command.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            CommandAdmission::Replay {
                operation_id,
                response_status,
                response_body,
                result_ref,
                ..
            } => {
                let body = response_body.ok_or(IdentityLinkWorkflowError::ContractDrift)?;
                let stored: StoredIdentityLinkResponse = serde_json::from_value(body.clone())
                    .map_err(|_| IdentityLinkWorkflowError::ContractDrift)?;
                if operation_id.is_some()
                    || result_ref.is_some()
                    || stored.user_id != user_id
                    || !matches!((response_status, stored.linked), (200, false) | (201, true))
                {
                    return Err(IdentityLinkWorkflowError::ContractDrift);
                }
                transaction
                    .commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(IdentityLinkOutcome::Completed {
                    status: response_status,
                    body,
                });
            }
            CommandAdmission::InProgress {
                command_id,
                operation_id,
            } => {
                if operation_id.is_some() {
                    return Err(IdentityLinkWorkflowError::ContractDrift);
                }
                transaction
                    .commit()
                    .await
                    .map_err(|_| PersistenceError::AmbiguousCommit)?;
                return Ok(IdentityLinkOutcome::InProgress {
                    command_id,
                    operation_id,
                });
            }
        };

        if linked {
            sqlx::query(
                "insert into control.external_identities(
                   id,user_id,issuer,subject,email_at_link)
                 values($1,$2,$3,$4,$5)",
            )
            .bind(Uuid::new_v4())
            .bind(user_id)
            .bind(command.issuer)
            .bind(command.subject)
            .bind(command.email)
            .execute(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?;
        }

        let audit = sqlx::query(
            "insert into control.audit_events(
               id,actor_audit_subject_id,workshop_id,action,target_type,target_id,
               correlation_id,outcome,detail)
             select $1,u.audit_subject_id,null,'identity.link','user',$2,$3,'accepted',
                    jsonb_build_object(
                      'command_id',$4,'request_digest',encode(c.request_digest,'hex'),
                      'result_class','accepted')
               from control.commands c
               join control.users u on u.id=$5
              where c.id=$4",
        )
        .bind(Uuid::new_v4())
        .bind(user_id.to_string())
        .bind(command.correlation_id)
        .bind(command_id)
        .bind(user_id)
        .execute(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected();
        if audit != 1 {
            return Err(IdentityLinkWorkflowError::ContractDrift);
        }

        let status = if linked { 201 } else { 200 };
        let body = json!({"user_id": user_id, "linked": linked});
        transaction
            .complete_command(
                command_id,
                CommandResult {
                    operation_id: None,
                    response_status: status,
                    response_body: Some(&body),
                    result_ref: None,
                },
            )
            .await?;
        transaction
            .commit()
            .await
            .map_err(|_| PersistenceError::AmbiguousCommit)?;
        Ok(IdentityLinkOutcome::Completed { status, body })
    }
}

impl CurrentIdentityStore {
    /// Creates the current-identity capability from the application store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Returns current platform roles, performing the one-time configured
    /// administrator bootstrap when this identity is eligible.
    pub async fn platform_roles(
        &self,
        user_id: Uuid,
        bootstrap_eligible: bool,
    ) -> Result<Vec<String>, PersistenceError> {
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments
              where user_id=$1 and revoked_at is null order by role",
        )
        .bind(user_id)
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)?;
        if !roles.is_empty() || !bootstrap_eligible {
            return Ok(roles);
        }

        let mut transaction = self.store.begin().await?;
        let bootstrapped = sqlx::query_scalar::<_, bool>(
            "select initial_admin_bootstrapped
               from control.platform_authority_state where singleton for update",
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
        if !bootstrapped {
            sqlx::query(
                "insert into control.platform_role_assignments(
                   id,user_id,role,granted_by,grant_reason_code)
                 values($1,$2,'technical_admin',$2,'initial_project_owner')",
            )
            .bind(Uuid::new_v4())
            .bind(user_id)
            .execute(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?;
            sqlx::query(
                "update control.platform_authority_state
                    set initial_admin_bootstrapped=true,bootstrapped_at=now() where singleton",
            )
            .execute(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?;
            sqlx::query(
                "insert into control.audit_events(
                   id,actor_audit_subject_id,workshop_id,action,target_type,target_id,
                   correlation_id,outcome)
                 values($1,(select audit_subject_id from control.users where id=$2),null,
                        'platform.authority.bootstrap','user',$3,$4,'accepted')",
            )
            .bind(Uuid::new_v4())
            .bind(user_id)
            .bind(user_id.to_string())
            .bind(Uuid::new_v4())
            .execute(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?;
        }
        transaction.commit().await.map_err(PersistenceError::from)?;

        sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments
              where user_id=$1 and revoked_at is null order by role",
        )
        .bind(user_id)
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)
    }
}
