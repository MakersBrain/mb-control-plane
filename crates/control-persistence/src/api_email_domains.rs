//! Tenant-scoped webshop email-domain API persistence workflows.

use std::str::FromStr;

use control_domain::{WorkshopPermission, WorkshopRole};
use serde_json::Value;
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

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

#[derive(sqlx::FromRow)]
struct ApiEmailDomainRow {
    id: Uuid,
    domain_name: String,
    sender_local_part: String,
    state: String,
    desired_state: String,
    provider_status: Option<String>,
    dns_records: Value,
    verification: Value,
    test_delivered_at: Option<OffsetDateTime>,
    last_health_checked_at: Option<OffsetDateTime>,
    last_error_class: Option<String>,
    operation_id: Option<Uuid>,
    version: i64,
}

/// Durable email-domain state projected to the HTTP application.
pub struct ApiEmailDomainRecord {
    /// Stable email-domain identifier.
    pub id: Uuid,
    /// Normalized sending domain.
    pub domain_name: String,
    /// Normalized sender local part.
    pub sender_local_part: String,
    /// Current reconciliation state.
    pub state: String,
    /// Requested terminal state.
    pub desired_state: String,
    /// Bounded provider status, when observed.
    pub provider_status: Option<String>,
    /// Provider DNS records awaiting safe HTTP projection.
    pub dns_records: Value,
    /// Provider verification results awaiting safe HTTP projection.
    pub verification: Value,
    /// Most recent successful test-delivery time.
    pub test_delivered_at: Option<OffsetDateTime>,
    /// Most recent health observation time.
    pub last_health_checked_at: Option<OffsetDateTime>,
    /// Privacy-safe failure class.
    pub last_error_class: Option<String>,
    /// Current reconciliation operation, when any.
    pub operation_id: Option<Uuid>,
    /// Optimistic-concurrency version.
    pub version: i64,
}

impl From<ApiEmailDomainRow> for ApiEmailDomainRecord {
    fn from(row: ApiEmailDomainRow) -> Self {
        Self {
            id: row.id,
            domain_name: row.domain_name,
            sender_local_part: row.sender_local_part,
            state: row.state,
            desired_state: row.desired_state,
            provider_status: row.provider_status,
            dns_records: row.dns_records,
            verification: row.verification,
            test_delivered_at: row.test_delivered_at,
            last_health_checked_at: row.last_health_checked_at,
            last_error_class: row.last_error_class,
            operation_id: row.operation_id,
            version: row.version,
        }
    }
}

/// Locks the webshop capability row and reports whether it is active.
///
/// The shared row lock prevents a concurrent restriction from committing
/// until the caller's email-domain mutation transaction has completed.
pub async fn webshop_enabled(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<bool, PersistenceError> {
    require_workshop_scope(transaction, workshop_id)?;
    sqlx::query_scalar::<_, String>(
        "select state from control.workshop_modules
          where workshop_id=$1 and module_key='webshop'
          for share",
    )
    .bind(workshop_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)
    .map(|state| state.as_deref() == Some("enabled"))
}

/// Lists every non-disconnected email domain in creation order.
pub async fn list(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<Vec<ApiEmailDomainRecord>, PersistenceError> {
    require_workshop_scope(transaction, workshop_id)?;
    sqlx::query_as::<_, ApiEmailDomainRow>(
        "select id,domain_name,sender_local_part,state,desired_state,provider_status,
                dns_records,verification,test_delivered_at,last_health_checked_at,
                last_error_class,operation_id,version
           from control.webshop_email_domains
          where workshop_id=$1 and state<>'disconnected'
          order by created_at",
    )
    .bind(workshop_id)
    .fetch_all(&mut **transaction)
    .await
    .map_err(PersistenceError::from)
    .map(|rows| rows.into_iter().map(Into::into).collect())
}

/// Input for creating a tenant-owned email domain.
pub struct CreateEmailDomain<'a> {
    /// Stable proposed identifier.
    pub id: Uuid,
    /// Owning workshop.
    pub workshop_id: Uuid,
    /// Normalized sending domain.
    pub domain_name: &'a str,
    /// Normalized sender local part.
    pub sender_local_part: &'a str,
    /// Authenticated creator.
    pub created_by: Uuid,
}

/// Bounded failure from creating an email-domain claim.
#[derive(Debug, Error)]
pub enum CreateEmailDomainError {
    /// The normalized domain is already claimed.
    #[error("email domain is already claimed")]
    AlreadyClaimed,
    /// PostgreSQL rejected or failed the request.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Result of revalidating authorization inside a mutation transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeValidation {
    /// The exact role, epoch, and requested permission remain current.
    Current,
    /// No active membership exists in this workshop.
    NotFound,
    /// Membership exists but no longer matches the admitted authority.
    Stale,
    /// Stored role data is outside the closed domain vocabulary.
    ContractDrift,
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

/// Creates an email-domain claim while preserving the distinct uniqueness outcome.
pub async fn create(
    transaction: &mut WorkshopTransaction<'_>,
    input: CreateEmailDomain<'_>,
) -> Result<(), CreateEmailDomainError> {
    require_workshop_scope(transaction, input.workshop_id)?;
    let result = sqlx::query("insert into control.webshop_email_domains(id,workshop_id,domain_name,sender_local_part,created_by) values($1,$2,$3,$4,$5)")
        .bind(input.id)
        .bind(input.workshop_id)
        .bind(input.domain_name)
        .bind(input.sender_local_part)
        .bind(input.created_by)
        .execute(&mut **transaction)
        .await;
    match result {
        Ok(_) => Ok(()),
        Err(error)
            if error.as_database_error().is_some_and(|error| {
                error.constraint() == Some("webshop_email_domains_domain_name_key")
            }) =>
        {
            Err(CreateEmailDomainError::AlreadyClaimed)
        }
        Err(error) => Err(PersistenceError::from(error).into()),
    }
}

/// Input for an accepted email-domain command audit event.
pub struct EmailDomainAudit<'a> {
    /// Authenticated actor.
    pub actor_user_id: Uuid,
    /// Authorized workshop.
    pub workshop_id: Uuid,
    /// Stable action name.
    pub action: &'a str,
    /// Stable target identifier.
    pub target_id: &'a str,
    /// Request correlation identifier.
    pub correlation_id: Uuid,
    /// Admitted command whose digest is recorded.
    pub command_id: Uuid,
}

/// Records an accepted command audit in the caller's atomic transaction.
pub async fn record_command_audit(
    transaction: &mut WorkshopTransaction<'_>,
    audit: EmailDomainAudit<'_>,
) -> Result<(), PersistenceError> {
    require_workshop_scope(transaction, audit.workshop_id)?;
    sqlx::query(
        "insert into control.audit_events(
           id,actor_audit_subject_id,workshop_id,action,target_type,target_id,
           correlation_id,outcome,detail
         )
         select $1,(select audit_subject_id from control.users where id=$2),$3,$4,
                'webshop-email-domain',$5,$6,'accepted',jsonb_build_object(
                    'command_id',$7,
                    'request_digest',encode(command.request_digest,'hex'),
                    'result_class','accepted'
                )
           from control.commands command where command.id=$7",
    )
    .bind(Uuid::new_v4())
    .bind(audit.actor_user_id)
    .bind(audit.workshop_id)
    .bind(audit.action)
    .bind(audit.target_id)
    .bind(audit.correlation_id)
    .bind(audit.command_id)
    .execute(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    Ok(())
}

/// Attaches the reconciliation operation and returns the created domain.
pub async fn attach_operation(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    domain_id: Uuid,
    operation_id: Uuid,
) -> Result<ApiEmailDomainRecord, PersistenceError> {
    require_workshop_scope(transaction, workshop_id)?;
    sqlx::query(
        "update control.webshop_email_domains set operation_id=$2 where id=$1 and workshop_id=$3",
    )
    .bind(domain_id)
    .bind(operation_id)
    .bind(workshop_id)
    .execute(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    find(transaction, workshop_id, domain_id).await
}

/// Locks a connected email domain before admitting another reconciliation.
pub async fn lock_connected(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    domain_id: Uuid,
) -> Result<Option<i64>, PersistenceError> {
    require_workshop_scope(transaction, workshop_id)?;
    sqlx::query_scalar("select version from control.webshop_email_domains where id=$1 and workshop_id=$2 and state<>'disconnected' for update")
        .bind(domain_id)
        .bind(workshop_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(PersistenceError::from)
}

/// Attaches a queued operation and records a requested disconnect atomically with its caller.
pub async fn mark_queued(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    domain_id: Uuid,
    operation_id: Uuid,
    disconnect: bool,
) -> Result<(), PersistenceError> {
    require_workshop_scope(transaction, workshop_id)?;
    sqlx::query("update control.webshop_email_domains set operation_id=$2,desired_state=case when $3 then 'disconnected' else desired_state end,state=case when $3 then 'disconnecting' else state end,updated_at=now(),version=version+1 where id=$1 and workshop_id=$4")
        .bind(domain_id)
        .bind(operation_id)
        .bind(disconnect)
        .bind(workshop_id)
        .execute(&mut **transaction)
        .await
        .map_err(PersistenceError::from)?;
    Ok(())
}

async fn find(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    domain_id: Uuid,
) -> Result<ApiEmailDomainRecord, PersistenceError> {
    require_workshop_scope(transaction, workshop_id)?;
    sqlx::query_as::<_, ApiEmailDomainRow>(
        "select id,domain_name,sender_local_part,state,desired_state,provider_status,
                dns_records,verification,test_delivered_at,last_health_checked_at,
                last_error_class,operation_id,version
           from control.webshop_email_domains
          where id=$1 and workshop_id=$2",
    )
    .bind(domain_id)
    .bind(workshop_id)
    .fetch_one(&mut **transaction)
    .await
    .map(Into::into)
    .map_err(PersistenceError::from)
}

/// Returns the domain identity bound into an original create operation.
///
/// Later checks and disconnects replace the domain row's current operation,
/// so replay identity is recovered from the immutable operation payload.
pub async fn create_replay_domain_id(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    operation_id: Uuid,
) -> Result<Option<Uuid>, PersistenceError> {
    require_workshop_scope(transaction, workshop_id)?;
    sqlx::query_scalar(
        "select (operation.payload->>'email_domain_id')::uuid
           from control.operations operation
          where operation.id=$2
            and operation.workshop_id=$1
            and operation.kind='webshop-email-domain.reconcile'
            and operation.payload->>'reason'='created'
            and exists(
                select 1 from control.webshop_email_domains domain
                 where domain.id=(operation.payload->>'email_domain_id')::uuid
                   and domain.workshop_id=$1
            )",
    )
    .bind(workshop_id)
    .bind(operation_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::api_commands::{CommandAdmission, CommandResult, CommandTransaction, NewCommand};
    use crate::{NewOperation, Store, W3cTraceContext};

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn email_domain_capabilities_enforce_tenant_scope_uniqueness_and_rollback() {
        let database_url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for disposable PostgreSQL");
        let store = Store::connect(&database_url).await.unwrap();
        let mut migrator = sqlx::migrate!("../../migrations");
        migrator.dangerous_set_table_name("public._sqlx_migrations");
        migrator.run(store.pool()).await.unwrap();
        let actor = Uuid::new_v4();
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(actor)
            .bind(format!("api-email-domain-{actor}@example.test"))
            .execute(store.pool())
            .await
            .unwrap();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        for workshop in [first, second] {
            sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'API email domain','Europe/Paris')")
                .bind(workshop)
                .bind(format!("api-email-domain-{}", workshop.simple()))
                .execute(store.pool())
                .await
                .unwrap();
            sqlx::query(
                "insert into control.memberships(workshop_id,user_id,role) values($1,$2,'owner')",
            )
            .bind(workshop)
            .bind(actor)
            .execute(store.pool())
            .await
            .unwrap();
        }
        let tenant_store = store.worker_tenant_scope();
        let rolled_back = Uuid::new_v4();
        let mut rollback = tenant_store.begin(second).await.unwrap();
        create(
            &mut rollback,
            CreateEmailDomain {
                id: rolled_back,
                workshop_id: second,
                domain_name: "rollback.example.test",
                sender_local_part: "bonjour",
                created_by: actor,
            },
        )
        .await
        .unwrap();
        rollback.rollback().await.unwrap();

        let mismatched_id = Uuid::new_v4();
        let mut mismatched_scope = tenant_store.begin(first).await.unwrap();
        assert!(matches!(
            create(
                &mut mismatched_scope,
                CreateEmailDomain {
                    id: mismatched_id,
                    workshop_id: second,
                    domain_name: "mismatched-scope.example.test",
                    sender_local_part: "bonjour",
                    created_by: actor,
                },
            )
            .await,
            Err(CreateEmailDomainError::Persistence(
                PersistenceError::Authorization
            ))
        ));
        mismatched_scope.commit().await.unwrap();
        let mismatched_count: i64 =
            sqlx::query_scalar("select count(*) from control.webshop_email_domains where id=$1")
                .bind(mismatched_id)
                .fetch_one(store.pool())
                .await
                .unwrap();
        assert_eq!(mismatched_count, 0);

        let domain_id = Uuid::new_v4();
        let claimed_domain = format!("claimed-{}.example.test", Uuid::new_v4().simple());
        let mut create_tx = tenant_store.begin(second).await.unwrap();
        create(
            &mut create_tx,
            CreateEmailDomain {
                id: domain_id,
                workshop_id: second,
                domain_name: &claimed_domain,
                sender_local_part: "bonjour",
                created_by: actor,
            },
        )
        .await
        .unwrap();
        create_tx.commit().await.unwrap();

        let mut attach = tenant_store.begin(second).await.unwrap();
        let operation_payload = json!({"email_domain_id":domain_id,"reason":"manual-check"});
        let operation_key = format!("api-email-domain-attach-{domain_id}");
        let operation_id = Store::enqueue(
            &mut attach,
            NewOperation {
                kind: control_domain::OperationKind::WebshopEmailDomainReconcile,
                workshop_id: Some(second),
                target_user_id: None,
                desired_epoch: None,
                payload: &operation_payload,
                requested_by: Some(actor),
                correlation_id: Uuid::new_v4(),
                idempotency_key: &operation_key,
            },
            W3cTraceContext::default(),
        )
        .await
        .unwrap();
        let attached = attach_operation(&mut attach, second, domain_id, operation_id)
            .await
            .unwrap();
        assert_eq!(attached.operation_id, Some(operation_id));
        mark_queued(&mut attach, second, domain_id, operation_id, true)
            .await
            .unwrap();
        attach.commit().await.unwrap();

        let command_key = format!("api-email-domain-replay-{domain_id}");
        let command_semantic = json!({"email_domain_id":domain_id,"reason":"disconnect"});
        let mut first_command = tenant_store.begin(second).await.unwrap();
        let command_id = match first_command
            .admit_command(NewCommand {
                actor_user_id: actor,
                scope: "api-email-domain-test",
                command_kind: "webshop-email-domain.disconnect",
                idempotency_key: &command_key,
                semantic_request: &command_semantic,
                expected_version: None,
            })
            .await
            .unwrap()
        {
            CommandAdmission::New { command_id } => command_id,
            other => panic!("unexpected first admission: {other:?}"),
        };
        let replay_body = json!({"operation_id":operation_id});
        first_command
            .complete_command(
                command_id,
                CommandResult {
                    operation_id: Some(operation_id),
                    response_status: 202,
                    response_body: Some(&replay_body),
                    result_ref: None,
                },
            )
            .await
            .unwrap();
        first_command.commit().await.unwrap();
        let mut replay_command = tenant_store.begin(second).await.unwrap();
        assert!(matches!(
            replay_command
                .admit_command(NewCommand {
                    actor_user_id: actor,
                    scope: "api-email-domain-test",
                    command_kind: "webshop-email-domain.disconnect",
                    idempotency_key: &command_key,
                    semantic_request: &command_semantic,
                    expected_version: None,
                })
                .await
                .unwrap(),
            CommandAdmission::Replay {
                operation_id: Some(id),
                response_status: 202,
                ..
            } if id == operation_id
        ));
        replay_command.commit().await.unwrap();

        let mut crossed = tenant_store.begin(first).await.unwrap();
        assert!(list(&mut crossed, first).await.unwrap().is_empty());
        assert!(
            lock_connected(&mut crossed, first, domain_id)
                .await
                .unwrap()
                .is_none()
        );
        crossed.commit().await.unwrap();

        let mut verify = tenant_store.begin(second).await.unwrap();
        let listed = list(&mut verify, second).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].state, "disconnecting");
        assert_eq!(listed[0].desired_state, "disconnected");
        assert_eq!(listed[0].operation_id, Some(operation_id));
        assert!(
            lock_connected(&mut verify, second, rolled_back)
                .await
                .unwrap()
                .is_none()
        );
        verify.commit().await.unwrap();

        let mut duplicate = tenant_store.begin(first).await.unwrap();
        let result = create(
            &mut duplicate,
            CreateEmailDomain {
                id: Uuid::new_v4(),
                workshop_id: first,
                domain_name: &claimed_domain,
                sender_local_part: "bonjour",
                created_by: actor,
            },
        )
        .await;
        assert!(matches!(
            result,
            Err(CreateEmailDomainError::AlreadyClaimed)
        ));
        duplicate.rollback().await.unwrap();

        let mut wrong_unique = tenant_store.begin(second).await.unwrap();
        let result = create(
            &mut wrong_unique,
            CreateEmailDomain {
                id: domain_id,
                workshop_id: second,
                domain_name: "different.example.test",
                sender_local_part: "bonjour",
                created_by: actor,
            },
        )
        .await;
        assert!(matches!(
            result,
            Err(CreateEmailDomainError::Persistence(
                PersistenceError::Constraint
            ))
        ));
        wrong_unique.rollback().await.unwrap();
    }
}
