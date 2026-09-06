//! Read capabilities for webshop custom-domain API routes.

use std::future::Future;

use control_domain::{OperationKind, WorkshopPermission, WorkshopRole};
use serde_json::{Value, json};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api_commands::{
    CommandAdmission, CommandError, CommandResult, CommandTransaction as _, NewCommand,
};
use crate::{
    NewOperation, PersistenceError, Store, TenantStore, W3cTraceContext, WorkshopTransaction,
};

/// Persistence-owned custom-domain workflow capability.
///
/// Raw tenant transactions and partial domain mutations are deliberately not
/// part of this module's public API.
///
/// ```compile_fail
/// use control_persistence::api_domains::webshop_enabled;
/// ```
#[derive(Clone)]
pub struct DomainPersistence {
    tenant_store: TenantStore,
}

/// Exact middleware authority revalidated within every mutation transaction.
#[derive(Clone, Copy)]
pub struct DomainScope {
    /// Authorized workshop.
    pub workshop_id: Uuid,
    /// Authenticated principal.
    pub principal_id: Uuid,
    /// Role observed by middleware.
    pub role: WorkshopRole,
    /// Authority epoch observed by middleware.
    pub authority_epoch: i32,
    /// Permission required by the route.
    pub permission: WorkshopPermission,
}

/// Exact durable HTTP result, including command replay.
pub struct DomainWorkflowOutcome {
    /// Stored response status.
    pub status: u16,
    /// Stored response body.
    pub body: Value,
}

/// Result of verification preflight after its transaction has committed.
pub enum VerifyDomainPreparation {
    /// No external observation is needed because the command already exists.
    Existing(DomainWorkflowOutcome),
    /// Stable challenge that may be observed without retaining database locks.
    Observe(PreparedDomainChallenge),
}

/// Opaque DNS challenge authority issued only after committed durable preflight.
///
/// The workshop, domain, and exact challenge are carried privately so callers
/// cannot relabel a preparation for another tenant or resource.
///
/// ```compile_fail
/// use control_persistence::api_domains::PreparedDomainChallenge;
/// let _ = PreparedDomainChallenge {
///     workshop_id: uuid::Uuid::nil(),
///     domain_id: uuid::Uuid::nil(),
///     verification_name: String::new(),
///     verification_value: String::new(),
/// };
/// ```
pub struct PreparedDomainChallenge {
    workshop_id: Uuid,
    domain_id: Uuid,
    verification_name: String,
    verification_value: String,
}

impl PreparedDomainChallenge {
    /// DNS record name that the observer must query.
    #[must_use]
    pub fn verification_name(&self) -> &str {
        &self.verification_name
    }

    /// Exact TXT value that the observer must compare.
    #[must_use]
    pub fn verification_value(&self) -> &str {
        &self.verification_value
    }

    /// Runs the supplied DNS capability and binds its result to this exact preparation.
    pub async fn observe_with<O: DomainOwnershipObserver>(
        self,
        observer: &O,
    ) -> Result<DomainObservationEvidence, O::Error> {
        let present = observer
            .ownership_txt_present(
                self.verification_name.clone(),
                self.verification_value.clone(),
            )
            .await?;
        Ok(DomainObservationEvidence {
            prepared: self,
            present,
        })
    }
}

/// Narrow DNS capability accepted when minting bound observation evidence.
pub trait DomainOwnershipObserver: Send + Sync {
    /// Closed error type selected by the application boundary.
    type Error;

    /// Returns whether the exact TXT ownership value is currently present.
    fn ownership_txt_present(
        &self,
        name: String,
        expected: String,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send;
}

/// Opaque observed evidence bound to an exact persistence-issued preparation.
///
/// ```compile_fail
/// use control_persistence::api_domains::DomainObservationEvidence;
/// let _ = DomainObservationEvidence { prepared: todo!(), present: true };
/// ```
pub struct DomainObservationEvidence {
    prepared: PreparedDomainChallenge,
    present: bool,
}

/// Closed failures from complete custom-domain transactions.
#[derive(Debug, Error)]
pub enum DomainWorkflowError {
    /// Current membership no longer exists.
    #[error("domain authority was not found")]
    NotFound,
    /// Current membership no longer matches the admitted authority.
    #[error("domain authority is stale")]
    Forbidden,
    /// The webshop capability is not enabled.
    #[error("webshop capability is disabled")]
    WebshopDisabled,
    /// A globally unique hostname is already owned.
    #[error("custom hostname is already claimed")]
    HostnameConflict,
    /// The optimistic version or DNS challenge is stale.
    #[error("custom-domain precondition failed")]
    PreconditionFailed(&'static str),
    /// A closed database or projection contract returned impossible data.
    #[error("custom-domain contract drift")]
    ContractDrift,
    /// Command admission or completion failed.
    #[error(transparent)]
    Command(#[from] CommandError),
    /// PostgreSQL failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Validated input for claiming a hostname.
pub struct CreateDomainInput<'a> {
    /// Exact authority to revalidate.
    pub scope: DomainScope,
    /// Normalized hostname.
    pub hostname: &'a str,
    /// DNS ownership record name.
    pub verification_name: &'a str,
    /// DNS ownership record value.
    pub verification_value: &'a str,
    /// Provider routing target.
    pub routing_target: &'a str,
    /// Stable idempotency key.
    pub idempotency_key: &'a str,
}

/// Inputs shared by domain mutations addressed by identifier.
pub struct DomainMutationInput<'a> {
    /// Exact authority to revalidate.
    pub scope: DomainScope,
    /// Target domain.
    pub domain_id: Uuid,
    /// Stable idempotency key.
    pub idempotency_key: &'a str,
    /// Optional optimistic version.
    pub expected_version: Option<i64>,
    /// Propagated trace context for any queued reconciliation.
    pub trace: W3cTraceContext,
}

/// Persisted custom-domain projection used by the HTTP API.
#[derive(Debug)]
pub struct ApiDomainRecord {
    /// Stable domain identifier.
    pub id: Uuid,
    /// Normalized custom hostname.
    pub hostname: String,
    /// Current lifecycle state.
    pub state: String,
    /// Desired lifecycle state.
    pub desired_state: String,
    /// DNS verification state.
    pub dns_state: String,
    /// Certificate provisioning state.
    pub certificate_state: String,
    /// Ownership verification record name.
    pub verification_name: String,
    /// Ownership verification record value.
    pub verification_value: String,
    /// Provider routing target.
    pub routing_target: String,
    /// Ownership verification time.
    pub ownership_verified_at: Option<OffsetDateTime>,
    /// Last provider health observation time.
    pub last_health_checked_at: Option<OffsetDateTime>,
    /// Safe provider failure class.
    pub last_error_class: Option<String>,
    /// Whether this is the canonical storefront hostname.
    pub canonical: bool,
    /// Redirect target used for a non-canonical hostname.
    pub redirect_target: Option<String>,
    /// Bounded provider edge-verification records.
    pub edge_verification_records: Value,
    /// Current reconciliation operation.
    pub operation_id: Option<Uuid>,
    /// Optimistic concurrency version.
    pub version: i64,
}

#[derive(sqlx::FromRow)]
struct ApiDomainRow {
    id: Uuid,
    hostname: String,
    state: String,
    desired_state: String,
    dns_state: String,
    certificate_state: String,
    verification_name: String,
    verification_value: String,
    routing_target: String,
    ownership_verified_at: Option<OffsetDateTime>,
    last_health_checked_at: Option<OffsetDateTime>,
    last_error_class: Option<String>,
    canonical: bool,
    redirect_target: Option<String>,
    edge_verification_records: Value,
    operation_id: Option<Uuid>,
    version: i64,
}

impl From<ApiDomainRow> for ApiDomainRecord {
    fn from(row: ApiDomainRow) -> Self {
        Self {
            id: row.id,
            hostname: row.hostname,
            state: row.state,
            desired_state: row.desired_state,
            dns_state: row.dns_state,
            certificate_state: row.certificate_state,
            verification_name: row.verification_name,
            verification_value: row.verification_value,
            routing_target: row.routing_target,
            ownership_verified_at: row.ownership_verified_at,
            last_health_checked_at: row.last_health_checked_at,
            last_error_class: row.last_error_class,
            canonical: row.canonical,
            redirect_target: row.redirect_target,
            edge_verification_records: row.edge_verification_records,
            operation_id: row.operation_id,
            version: row.version,
        }
    }
}

/// Coherent custom-domain listing for one workshop.
#[derive(Debug)]
pub struct ApiDomainList {
    /// Platform-provided default hostname.
    pub platform_hostname: String,
    /// Connected custom domains in presentation order.
    pub domains: Vec<ApiDomainRecord>,
}

fn stored_outcome(admission: CommandAdmission, fallback: u16) -> DomainWorkflowOutcome {
    match admission {
        CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        } => DomainWorkflowOutcome {
            status: response_status,
            body: response_body.unwrap_or_else(|| json!({"replayed":true})),
        },
        CommandAdmission::InProgress {
            command_id,
            operation_id,
        } => DomainWorkflowOutcome {
            status: 202,
            body: match operation_id {
                Some(operation_id) => {
                    json!({"command_id":command_id,"operation_id":operation_id,"in_progress":true})
                }
                None => json!({"command_id":command_id,"in_progress":true}),
            },
        },
        CommandAdmission::New { .. } => DomainWorkflowOutcome {
            status: fallback,
            body: json!({"replayed":true}),
        },
    }
}

impl DomainPersistence {
    /// Constructs the workflow capability from the tenant-scoped store.
    #[must_use]
    pub fn new(tenant_store: TenantStore) -> Self {
        Self { tenant_store }
    }

    /// Loads one coherent repeatable-read domain listing.
    pub async fn list(&self, scope: DomainScope) -> Result<ApiDomainList, DomainWorkflowError> {
        let mut transaction = self
            .tenant_store
            .begin_repeatable_read(scope.workshop_id)
            .await?;
        require_scope(&mut transaction, scope, WorkshopPermission::ViewWorkshop).await?;
        let listing = list(&mut transaction, scope.workshop_id).await?;
        transaction.commit().await?;
        Ok(listing)
    }

    /// Atomically claims a hostname after exact authority and webshop revalidation.
    pub async fn create(
        &self,
        input: CreateDomainInput<'_>,
    ) -> Result<DomainWorkflowOutcome, DomainWorkflowError> {
        let workshop = input.scope.workshop_id;
        let semantic = json!({"hostname":input.hostname});
        let command_scope = format!("workshop:{workshop}:webshop-domains");
        let mut transaction = self.tenant_store.begin(workshop).await?;
        require_scope(
            &mut transaction,
            input.scope,
            WorkshopPermission::ManageModules,
        )
        .await?;
        let command_id = match transaction
            .admit_command(NewCommand {
                actor_user_id: input.scope.principal_id,
                scope: &command_scope,
                command_kind: "webshop-domain.create",
                idempotency_key: input.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            existing => {
                transaction.commit().await?;
                return Ok(stored_outcome(existing, 200));
            }
        };
        require_webshop(&mut transaction, workshop).await?;
        let proposed_id = Uuid::new_v4();
        let (id, version) = match claim(
            &mut transaction,
            ClaimDomain {
                proposed_id,
                workshop_id: workshop,
                hostname: input.hostname,
                verification_name: input.verification_name,
                verification_value: input.verification_value,
                routing_target: input.routing_target,
                created_by: input.scope.principal_id,
            },
        )
        .await?
        {
            ClaimDomainOutcome::Claimed { id, version } => (id, version),
            ClaimDomainOutcome::Conflict => return Err(DomainWorkflowError::HostnameConflict),
            ClaimDomainOutcome::ContractDrift => return Err(DomainWorkflowError::ContractDrift),
        };
        let body = json!({
            "id":id,"hostname":input.hostname,"kind":"custom_domain",
            "state":"ownership_pending","desired_state":"active",
            "dns_state":"pending","certificate_state":"pending",
            "verification_name":input.verification_name,"verification_value":input.verification_value,
            "routing_name":input.hostname,"routing_target":input.routing_target,
            "canonical":false,"edge_verification_records":[],"operation_id":null,
            "version":version,"can_manage":true
        });
        audit_command(
            &mut transaction,
            input.scope.principal_id,
            workshop,
            "webshop-domain.create",
            id,
            command_id,
        )
        .await?;
        transaction
            .complete_command(
                command_id,
                CommandResult {
                    operation_id: None,
                    response_status: 201,
                    response_body: Some(&body),
                    result_ref: None,
                },
            )
            .await?;
        transaction.commit().await?;
        Ok(DomainWorkflowOutcome { status: 201, body })
    }

    /// Commits verification preflight before any external DNS observation.
    pub async fn prepare_verification(
        &self,
        input: &DomainMutationInput<'_>,
    ) -> Result<VerifyDomainPreparation, DomainWorkflowError> {
        let workshop = input.scope.workshop_id;
        let semantic = json!({"domain_id":input.domain_id});
        let command_scope = format!("workshop:{workshop}:webshop-domain:{}", input.domain_id);
        let mut transaction = self.tenant_store.begin(workshop).await?;
        require_scope(
            &mut transaction,
            input.scope,
            WorkshopPermission::ManageModules,
        )
        .await?;
        let existing = crate::api_commands::existing_command(
            &mut transaction,
            NewCommand {
                actor_user_id: input.scope.principal_id,
                scope: &command_scope,
                command_kind: "webshop-domain.verify-ownership",
                idempotency_key: input.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            },
        )
        .await?;
        if let Some(existing) = existing {
            transaction.commit().await?;
            return match existing {
                CommandAdmission::New { .. } => Err(DomainWorkflowError::ContractDrift),
                existing => Ok(VerifyDomainPreparation::Existing(stored_outcome(
                    existing, 200,
                ))),
            };
        }
        require_webshop(&mut transaction, workshop).await?;
        let challenge = ownership_challenge(&mut transaction, workshop, input.domain_id)
            .await?
            .ok_or(DomainWorkflowError::NotFound)?;
        transaction.commit().await?;
        Ok(VerifyDomainPreparation::Observe(challenge))
    }

    /// Atomically records exact DNS evidence and queues reconciliation when verified.
    pub async fn finish_verification(
        &self,
        input: DomainMutationInput<'_>,
        evidence: DomainObservationEvidence,
        render: impl FnOnce(ApiDomainRecord) -> Result<Value, ()>,
    ) -> Result<DomainWorkflowOutcome, DomainWorkflowError> {
        let workshop = input.scope.workshop_id;
        if evidence.prepared.workshop_id != workshop
            || evidence.prepared.domain_id != input.domain_id
        {
            return Err(DomainWorkflowError::PreconditionFailed(
                "The domain ownership challenge changed during verification",
            ));
        }
        let semantic = json!({"domain_id":input.domain_id});
        let command_scope = format!("workshop:{workshop}:webshop-domain:{}", input.domain_id);
        let mut transaction = self.tenant_store.begin(workshop).await?;
        require_scope(
            &mut transaction,
            input.scope,
            WorkshopPermission::ManageModules,
        )
        .await?;
        let command_id = match transaction
            .admit_command(NewCommand {
                actor_user_id: input.scope.principal_id,
                scope: &command_scope,
                command_kind: "webshop-domain.verify-ownership",
                idempotency_key: input.idempotency_key,
                semantic_request: &semantic,
                expected_version: None,
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            existing => {
                transaction.commit().await?;
                return Ok(stored_outcome(existing, 200));
            }
        };
        require_webshop(&mut transaction, workshop).await?;
        let mut row = record_ownership_observation(
            &mut transaction,
            workshop,
            input.domain_id,
            &evidence.prepared,
            evidence.present,
        )
        .await?
        .ok_or(DomainWorkflowError::PreconditionFailed(
            "The domain ownership challenge changed during verification",
        ))?;
        let operation_id = if evidence.present {
            let operation_id = Store::enqueue(
                &mut transaction,
                NewOperation {
                    kind: OperationKind::WebshopDomainReconcile,
                    workshop_id: Some(workshop),
                    target_user_id: None,
                    desired_epoch: None,
                    payload: &json!({"domain_id":input.domain_id}),
                    requested_by: Some(input.scope.principal_id),
                    correlation_id: Uuid::new_v4(),
                    idempotency_key: &format!("command:{command_id}"),
                },
                input.trace,
            )
            .await?;
            row =
                attach_operation(&mut transaction, workshop, input.domain_id, operation_id).await?;
            Some(operation_id)
        } else {
            None
        };
        let body = render(row).map_err(|()| DomainWorkflowError::ContractDrift)?;
        audit_command(
            &mut transaction,
            input.scope.principal_id,
            workshop,
            if evidence.present {
                "webshop-domain.ownership-verified"
            } else {
                "webshop-domain.ownership-pending"
            },
            input.domain_id,
            command_id,
        )
        .await?;
        transaction
            .complete_command(
                command_id,
                CommandResult {
                    operation_id,
                    response_status: 200,
                    response_body: Some(&body),
                    result_ref: None,
                },
            )
            .await?;
        transaction.commit().await?;
        Ok(DomainWorkflowOutcome { status: 200, body })
    }

    /// Atomically makes an active current domain canonical and queues reconciliation.
    pub async fn make_canonical(
        &self,
        input: DomainMutationInput<'_>,
        render: impl FnOnce(ApiDomainRecord) -> Result<Value, ()>,
    ) -> Result<DomainWorkflowOutcome, DomainWorkflowError> {
        self.finish_versioned(input, VersionedMutation::Canonical, render)
            .await
    }

    /// Atomically marks a connected current domain for disconnection and queues reconciliation.
    pub async fn disconnect(
        &self,
        input: DomainMutationInput<'_>,
        render: impl FnOnce(ApiDomainRecord) -> Result<Value, ()>,
    ) -> Result<DomainWorkflowOutcome, DomainWorkflowError> {
        self.finish_versioned(input, VersionedMutation::Disconnect, render)
            .await
    }

    async fn finish_versioned(
        &self,
        input: DomainMutationInput<'_>,
        mutation: VersionedMutation,
        render: impl FnOnce(ApiDomainRecord) -> Result<Value, ()>,
    ) -> Result<DomainWorkflowOutcome, DomainWorkflowError> {
        let workshop = input.scope.workshop_id;
        let version = input
            .expected_version
            .ok_or(DomainWorkflowError::ContractDrift)?;
        let semantic = json!({"domain_id":input.domain_id,"version":version});
        let command_scope = format!("workshop:{workshop}:webshop-domain:{}", input.domain_id);
        let command_kind = mutation.command_kind();
        let mut transaction = self.tenant_store.begin(workshop).await?;
        require_scope(
            &mut transaction,
            input.scope,
            WorkshopPermission::ManageModules,
        )
        .await?;
        let command_id = match transaction
            .admit_command(NewCommand {
                actor_user_id: input.scope.principal_id,
                scope: &command_scope,
                command_kind,
                idempotency_key: input.idempotency_key,
                semantic_request: &semantic,
                expected_version: Some(version),
            })
            .await?
        {
            CommandAdmission::New { command_id } => command_id,
            existing => {
                transaction.commit().await?;
                return Ok(stored_outcome(existing, 202));
            }
        };
        require_webshop(&mut transaction, workshop).await?;
        let row = match mutation {
            VersionedMutation::Canonical => {
                let hostname =
                    active_hostname(&mut transaction, workshop, input.domain_id, version)
                        .await?
                        .ok_or(DomainWorkflowError::PreconditionFailed(
                            "Only an active, current custom domain can become canonical",
                        ))?;
                let operation_id = Store::enqueue(
                    &mut transaction,
                    NewOperation {
                        kind: OperationKind::WebshopDomainReconcile,
                        workshop_id: Some(workshop),
                        target_user_id: None,
                        desired_epoch: None,
                        payload: &mutation.payload(input.domain_id, false),
                        requested_by: Some(input.scope.principal_id),
                        correlation_id: Uuid::new_v4(),
                        idempotency_key: &format!("command:{command_id}"),
                    },
                    input.trace,
                )
                .await?;
                make_canonical(
                    &mut transaction,
                    workshop,
                    input.domain_id,
                    &hostname,
                    operation_id,
                )
                .await?
            }
            VersionedMutation::Disconnect => {
                let was_canonical =
                    disconnect_state(&mut transaction, workshop, input.domain_id, version)
                        .await?
                        .ok_or(DomainWorkflowError::PreconditionFailed(
                            "Only a connected, current custom domain can be disconnected",
                        ))?;
                // Preserve the original payload's exact canonical-restoration decision.
                let operation_id = Store::enqueue(
                    &mut transaction,
                    NewOperation {
                        kind: OperationKind::WebshopDomainReconcile,
                        workshop_id: Some(workshop),
                        target_user_id: None,
                        desired_epoch: None,
                        payload: &mutation.payload(input.domain_id, was_canonical),
                        requested_by: Some(input.scope.principal_id),
                        correlation_id: Uuid::new_v4(),
                        idempotency_key: &format!("command:{command_id}"),
                    },
                    input.trace,
                )
                .await?;
                mark_disconnecting(
                    &mut transaction,
                    workshop,
                    input.domain_id,
                    operation_id,
                    was_canonical,
                )
                .await?
            }
        };
        let operation_id = row.operation_id.ok_or(DomainWorkflowError::ContractDrift)?;
        let body = render(row).map_err(|()| DomainWorkflowError::ContractDrift)?;
        audit_command(
            &mut transaction,
            input.scope.principal_id,
            workshop,
            mutation.command_kind(),
            input.domain_id,
            command_id,
        )
        .await?;
        transaction
            .complete_command(
                command_id,
                CommandResult {
                    operation_id: Some(operation_id),
                    response_status: 202,
                    response_body: Some(&body),
                    result_ref: None,
                },
            )
            .await?;
        transaction.commit().await?;
        Ok(DomainWorkflowOutcome { status: 202, body })
    }
}

#[derive(Clone, Copy)]
enum VersionedMutation {
    Canonical,
    Disconnect,
}

impl VersionedMutation {
    fn command_kind(self) -> &'static str {
        match self {
            Self::Canonical => "webshop-domain.make-canonical",
            Self::Disconnect => "webshop-domain.disconnect",
        }
    }

    fn payload(self, domain_id: Uuid, was_canonical: bool) -> Value {
        match self {
            Self::Canonical => json!({"domain_id":domain_id,"reason":"canonical_changed"}),
            Self::Disconnect => json!({
                "domain_id":domain_id,"reason":"disconnect",
                "restore_platform_canonical":was_canonical
            }),
        }
    }
}

async fn require_scope(
    transaction: &mut WorkshopTransaction<'_>,
    scope: DomainScope,
    permission: WorkshopPermission,
) -> Result<(), DomainWorkflowError> {
    if transaction.workshop_id() != scope.workshop_id {
        return Err(PersistenceError::Authorization.into());
    }
    let current = sqlx::query_as::<_, (String, i32)>(
        "select role,authority_epoch from control.memberships
          where workshop_id=$1 and user_id=$2 and status='active' for share",
    )
    .bind(scope.workshop_id)
    .bind(scope.principal_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    let Some((role, epoch)) = current else {
        return Err(DomainWorkflowError::NotFound);
    };
    let role = role
        .parse::<WorkshopRole>()
        .map_err(|_| DomainWorkflowError::ContractDrift)?;
    if scope.permission != permission
        || role != scope.role
        || epoch != scope.authority_epoch
        || !role.allows(permission)
    {
        return Err(DomainWorkflowError::Forbidden);
    }
    Ok(())
}

async fn require_webshop(
    transaction: &mut WorkshopTransaction<'_>,
    workshop: Uuid,
) -> Result<(), DomainWorkflowError> {
    if webshop_enabled(transaction, workshop).await? {
        Ok(())
    } else {
        Err(DomainWorkflowError::WebshopDisabled)
    }
}

async fn audit_command(
    transaction: &mut WorkshopTransaction<'_>,
    actor: Uuid,
    workshop: Uuid,
    action: &str,
    target_id: Uuid,
    command_id: Uuid,
) -> Result<(), PersistenceError> {
    sqlx::query(
        "insert into control.audit_events(
           id,actor_audit_subject_id,workshop_id,action,target_type,target_id,
           correlation_id,outcome,detail
         )
         select $1,(select audit_subject_id from control.users where id=$2),$3,$4,
                'webshop-domain',$5,$6,'accepted',jsonb_build_object(
                    'command_id',$7,
                    'request_digest',encode(c.request_digest,'hex'),
                    'result_class','accepted'
                )
         from control.commands c where c.id=$7",
    )
    .bind(Uuid::new_v4())
    .bind(actor)
    .bind(workshop)
    .bind(action)
    .bind(target_id.to_string())
    .bind(Uuid::new_v4())
    .bind(command_id)
    .execute(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    Ok(())
}

/// Locks the webshop capability row and reports whether it is enabled.
///
/// The shared row lock prevents a concurrent restriction from committing
/// until the caller's custom-domain mutation transaction has completed.
async fn webshop_enabled(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<bool, PersistenceError> {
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

/// Inputs for the globally unique hostname-claim workflow.
struct ClaimDomain<'a> {
    /// Proposed domain identity.
    pub proposed_id: Uuid,
    /// Tenant that owns the claim.
    pub workshop_id: Uuid,
    /// Normalized hostname.
    pub hostname: &'a str,
    /// DNS proof record name.
    pub verification_name: &'a str,
    /// DNS proof record value.
    pub verification_value: &'a str,
    /// Provider routing target.
    pub routing_target: &'a str,
    /// Authenticated creator.
    pub created_by: Uuid,
}

/// Durable hostname-claim outcome.
#[derive(Debug, PartialEq, Eq)]
enum ClaimDomainOutcome {
    /// A new or previously released hostname claim was acquired.
    Claimed {
        /// Stable claimed domain identity.
        id: Uuid,
        /// Current optimistic-concurrency version.
        version: i64,
    },
    /// Another tenant currently owns the hostname.
    Conflict,
    /// The database function returned an unsupported result.
    ContractDrift,
}

/// Atomically claims a globally unique custom hostname.
async fn claim(
    transaction: &mut WorkshopTransaction<'_>,
    input: ClaimDomain<'_>,
) -> Result<ClaimDomainOutcome, PersistenceError> {
    let (outcome, id, version) = sqlx::query_as::<_, (String, Option<Uuid>, Option<i64>)>(
        "select outcome,domain_id,domain_version
           from control.claim_webshop_domain($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(input.proposed_id)
    .bind(input.workshop_id)
    .bind(input.hostname)
    .bind(input.verification_name)
    .bind(input.verification_value)
    .bind(input.routing_target)
    .bind(input.created_by)
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    Ok(match (outcome.as_str(), id, version) {
        ("created" | "reclaimed", Some(id), Some(version)) => {
            ClaimDomainOutcome::Claimed { id, version }
        }
        ("conflict", _, _) => ClaimDomainOutcome::Conflict,
        _ => ClaimDomainOutcome::ContractDrift,
    })
}

/// Loads current ownership evidence without retaining a database lock.
async fn ownership_challenge(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    domain_id: Uuid,
) -> Result<Option<PreparedDomainChallenge>, PersistenceError> {
    sqlx::query_as::<_, (String, String)>(
        "select verification_name,verification_value from control.webshop_domains
          where id=$1 and workshop_id=$2 and desired_state='active'
            and state in ('ownership_pending','action_required')",
    )
    .bind(domain_id)
    .bind(workshop_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)
    .map(|row| {
        row.map(
            |(verification_name, verification_value)| PreparedDomainChallenge {
                workshop_id,
                domain_id,
                verification_name,
                verification_value,
            },
        )
    })
}

/// Records a DNS observation only if it matches the exact preflight challenge.
async fn record_ownership_observation(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    domain_id: Uuid,
    challenge: &PreparedDomainChallenge,
    present: bool,
) -> Result<Option<ApiDomainRecord>, PersistenceError> {
    sqlx::query_as::<_, ApiDomainRow>(
        "update control.webshop_domains
            set state=case when $5 then 'dns_pending' else 'ownership_pending' end,
                ownership_verified_at=case when $5 then coalesce(ownership_verified_at,now()) else ownership_verified_at end,
                last_health_checked_at=now(),
                last_error_class=case when $5 then null else 'ownership_txt_missing' end,
                version=version+1,updated_at=now()
          where id=$1 and workshop_id=$2 and verification_name=$3 and verification_value=$4
            and desired_state='active' and state in ('ownership_pending','action_required')
        returning id,hostname,state,desired_state,dns_state,certificate_state,
                  verification_name,verification_value,routing_target,ownership_verified_at,
                  last_health_checked_at,last_error_class,canonical,redirect_target,
                  edge_verification_records,operation_id,version",
    )
    .bind(domain_id)
    .bind(workshop_id)
    .bind(&challenge.verification_name)
    .bind(&challenge.verification_value)
    .bind(present)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)
    .map(|row| row.map(ApiDomainRecord::from))
}

/// Attaches the admitted reconciliation operation and reloads the domain.
async fn attach_operation(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    domain_id: Uuid,
    operation_id: Uuid,
) -> Result<ApiDomainRecord, PersistenceError> {
    let row = sqlx::query_as::<_, ApiDomainRow>(
        "update control.webshop_domains set operation_id=$3 where id=$1 and workshop_id=$2
         returning id,hostname,state,desired_state,dns_state,certificate_state,
                   verification_name,verification_value,routing_target,ownership_verified_at,
                   last_health_checked_at,last_error_class,canonical,redirect_target,
                   edge_verification_records,operation_id,version",
    )
    .bind(domain_id)
    .bind(workshop_id)
    .bind(operation_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    Ok(row.into())
}

/// Locks an active domain and returns its hostname when its version is current.
async fn active_hostname(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    domain_id: Uuid,
    version: i64,
) -> Result<Option<String>, PersistenceError> {
    sqlx::query_scalar(
        "select hostname from control.webshop_domains
          where id=$1 and workshop_id=$2 and state='active'
            and certificate_state='active' and version=$3 for update",
    )
    .bind(domain_id)
    .bind(workshop_id)
    .bind(version)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)
}

/// Makes one active domain canonical and returns its updated projection.
async fn make_canonical(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    domain_id: Uuid,
    hostname: &str,
    operation_id: Uuid,
) -> Result<ApiDomainRecord, PersistenceError> {
    sqlx::query("update control.webshop_domains set canonical=false,redirect_target=$2,updated_at=now(),version=version+1 where workshop_id=$1 and canonical and id<>$3 and state<>'disconnected'")
        .bind(workshop_id).bind(hostname).bind(domain_id).execute(&mut **transaction).await.map_err(PersistenceError::from)?;
    let row = sqlx::query_as::<_, ApiDomainRow>(
        "update control.webshop_domains set canonical=true,redirect_target=null,operation_id=$3,updated_at=now(),version=version+1 where id=$1 and workshop_id=$2
         returning id,hostname,state,desired_state,dns_state,certificate_state,
                   verification_name,verification_value,routing_target,ownership_verified_at,
                   last_health_checked_at,last_error_class,canonical,redirect_target,
                   edge_verification_records,operation_id,version",
    ).bind(domain_id).bind(workshop_id).bind(operation_id).fetch_one(&mut **transaction).await.map_err(PersistenceError::from)?;
    Ok(row.into())
}

/// Locks a current connected domain and reports whether it was canonical.
async fn disconnect_state(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    domain_id: Uuid,
    version: i64,
) -> Result<Option<bool>, PersistenceError> {
    sqlx::query_scalar("select canonical from control.webshop_domains where id=$1 and workshop_id=$2 and state<>'disconnected' and desired_state='active' and version=$3 for update")
        .bind(domain_id).bind(workshop_id).bind(version).fetch_optional(&mut **transaction).await.map_err(PersistenceError::from)
}

/// Marks a domain disconnecting and updates redirect projections atomically.
async fn mark_disconnecting(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    domain_id: Uuid,
    operation_id: Uuid,
    was_canonical: bool,
) -> Result<ApiDomainRecord, PersistenceError> {
    let platform_hostname = sqlx::query_scalar::<_, String>("select public_hostname from control.odoo_databases where workshop_id=$1 and kind='primary' and deleted_at is null")
        .bind(workshop_id).fetch_one(&mut **transaction).await.map_err(PersistenceError::from)?;
    sqlx::query("update control.webshop_domains set state='disconnecting',desired_state='disconnected',canonical=false,redirect_target=case when $4 then $5 else null end,operation_id=$3,last_error_class=null,updated_at=now(),version=version+1 where id=$1 and workshop_id=$2")
        .bind(domain_id).bind(workshop_id).bind(operation_id).bind(was_canonical).bind(&platform_hostname).execute(&mut **transaction).await.map_err(PersistenceError::from)?;
    if was_canonical {
        sqlx::query("update control.webshop_domains set redirect_target=$2,updated_at=now(),version=version+1 where workshop_id=$1 and desired_state='active' and id<>$3")
            .bind(workshop_id).bind(&platform_hostname).bind(domain_id).execute(&mut **transaction).await.map_err(PersistenceError::from)?;
    }
    let row = sqlx::query_as::<_, ApiDomainRow>("select id,hostname,state,desired_state,dns_state,certificate_state,verification_name,verification_value,routing_target,ownership_verified_at,last_health_checked_at,last_error_class,canonical,redirect_target,edge_verification_records,operation_id,version from control.webshop_domains where id=$1 and workshop_id=$2")
        .bind(domain_id).bind(workshop_id).fetch_one(&mut **transaction).await.map_err(PersistenceError::from)?;
    Ok(row.into())
}

/// Loads the platform hostname and all connected custom domains.
async fn list(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<ApiDomainList, PersistenceError> {
    let platform_hostname = sqlx::query_scalar::<_, String>(
        "select public_hostname from control.odoo_databases
          where workshop_id=$1 and kind='primary' and deleted_at is null",
    )
    .bind(workshop_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    let domains = sqlx::query_as::<_, ApiDomainRow>(
        "select id,hostname,state,desired_state,dns_state,certificate_state,
                verification_name,verification_value,routing_target,ownership_verified_at,
                last_health_checked_at,last_error_class,canonical,redirect_target,
                edge_verification_records,operation_id,version
           from control.webshop_domains
          where workshop_id=$1 and state<>'disconnected'
          order by canonical desc,hostname",
    )
    .bind(workshop_id)
    .fetch_all(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?
    .into_iter()
    .map(ApiDomainRecord::from)
    .collect();
    Ok(ApiDomainList {
        platform_hostname,
        domains,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use super::*;
    use crate::Store;
    use crate::api_commands::{CommandAdmission, CommandResult, CommandTransaction, NewCommand};

    struct RecordingObserver(Arc<Mutex<Vec<(String, String)>>>);

    impl DomainOwnershipObserver for RecordingObserver {
        type Error = std::convert::Infallible;

        async fn ownership_txt_present(
            &self,
            name: String,
            expected: String,
        ) -> Result<bool, Self::Error> {
            self.0.lock().unwrap().push((name, expected));
            Ok(true)
        }
    }

    #[tokio::test]
    async fn observed_evidence_retains_exact_prepared_authority() {
        let workshop_id = Uuid::new_v4();
        let domain_id = Uuid::new_v4();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let evidence = PreparedDomainChallenge {
            workshop_id,
            domain_id,
            verification_name: "_mb-challenge.shop.example.test".into(),
            verification_value: "mb-verification=proof".into(),
        }
        .observe_with(&RecordingObserver(calls.clone()))
        .await
        .unwrap();
        assert_eq!(evidence.prepared.workshop_id, workshop_id);
        assert_eq!(evidence.prepared.domain_id, domain_id);
        assert!(evidence.present);
        assert_eq!(
            *calls.lock().unwrap(),
            [(
                "_mb-challenge.shop.example.test".into(),
                "mb-verification=proof".into()
            )]
        );
    }

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn domain_capabilities_reject_cross_workshop_and_replay_commands() {
        let database_url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for disposable PostgreSQL");
        let store = Store::connect(&database_url).await.unwrap();
        let mut migrator = sqlx::migrate!("../../migrations");
        migrator.dangerous_set_table_name("public._sqlx_migrations");
        migrator.run(store.pool()).await.unwrap();
        let actor = Uuid::new_v4();
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(actor)
            .bind(format!("api-domain-{actor}@example.test"))
            .execute(store.pool())
            .await
            .unwrap();
        let registry_version: i32 = sqlx::query_scalar(
            "insert into control.capability_registry_versions(version,source_digest)
             values((select coalesce(max(version),0)+1 from control.capability_registry_versions),$1)
             returning version",
        )
        .bind(format!("sha256:{0}{0}", actor.simple()))
        .fetch_one(store.pool())
        .await
        .unwrap();
        sqlx::query(
            "insert into control.capability_registry_entries(
               registry_version,capability_key,odoo_modules,minimum_release,enforcement_adapter
             ) values($1,'webshop',array['website_sale'],'test','odoo_modules')",
        )
        .bind(registry_version)
        .execute(store.pool())
        .await
        .unwrap();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        for workshop_id in [first, second] {
            sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'API domain','Europe/Paris')")
                .bind(workshop_id)
                .bind(format!("api-domain-{}", workshop_id.simple()))
                .execute(store.pool())
                .await
                .unwrap();
            sqlx::query(
                "insert into control.memberships(workshop_id,user_id,role) values($1,$2,'owner')",
            )
            .bind(workshop_id)
            .bind(actor)
            .execute(store.pool())
            .await
            .unwrap();
        }
        sqlx::query(
            "insert into control.workshop_modules(
               workshop_id,module_key,state,requested_by,enabled_at,registry_version
             ) values($1,'webshop','enabled',$2,now(),$3)",
        )
        .bind(second)
        .bind(actor)
        .bind(registry_version)
        .execute(store.pool())
        .await
        .unwrap();
        let domain_id = Uuid::new_v4();
        sqlx::query("insert into control.webshop_domains(id,workshop_id,hostname,verification_name,verification_value,routing_target,created_by) values($1,$2,$3,$4,$5,'shops.example.test',$6)")
            .bind(domain_id)
            .bind(second)
            .bind(format!("{}.example.test", domain_id.simple()))
            .bind(format!("_mb-challenge.{}.example.test", domain_id.simple()))
            .bind(format!("mb-verification={}", domain_id.simple()))
            .bind(actor)
            .execute(store.pool())
            .await
            .unwrap();

        let tenant_store = store.worker_tenant_scope();
        let mut capability_guard = tenant_store.begin(second).await.unwrap();
        assert!(
            webshop_enabled(&mut capability_guard, second)
                .await
                .unwrap()
        );
        let mut concurrent_restriction = tenant_store.begin(second).await.unwrap();
        sqlx::query("set local lock_timeout='100ms'")
            .execute(&mut *concurrent_restriction)
            .await
            .unwrap();
        let restriction_error = sqlx::query(
            "update control.workshop_modules set state='restricted'
              where workshop_id=$1 and module_key='webshop'",
        )
        .bind(second)
        .execute(&mut *concurrent_restriction)
        .await
        .unwrap_err();
        assert_eq!(
            restriction_error
                .as_database_error()
                .and_then(|error| error.code().map(|code| code.into_owned()))
                .as_deref(),
            Some("55P03")
        );
        drop(concurrent_restriction);
        capability_guard.commit().await.unwrap();

        let mut crossed = tenant_store.begin(first).await.unwrap();
        assert!(
            ownership_challenge(&mut crossed, first, domain_id)
                .await
                .unwrap()
                .is_none()
        );
        crossed.commit().await.unwrap();

        let mut stale = tenant_store.begin(second).await.unwrap();
        assert!(
            disconnect_state(&mut stale, second, domain_id, 2)
                .await
                .unwrap()
                .is_none()
        );
        stale.commit().await.unwrap();

        let key = format!("api-domain-replay:{domain_id}");
        let semantic = json!({"domain_id":domain_id});
        let mut first_command = tenant_store.begin(second).await.unwrap();
        let command_id = match first_command
            .admit_command(NewCommand {
                actor_user_id: actor,
                scope: "api-domain-test",
                command_kind: "webshop-domain.disconnect",
                idempotency_key: &key,
                semantic_request: &semantic,
                expected_version: Some(1),
            })
            .await
            .unwrap()
        {
            CommandAdmission::New { command_id } => command_id,
            other => panic!("unexpected first admission: {other:?}"),
        };
        let response = json!({"state":"accepted"});
        first_command
            .complete_command(
                command_id,
                CommandResult {
                    operation_id: None,
                    response_status: 202,
                    response_body: Some(&response),
                    result_ref: None,
                },
            )
            .await
            .unwrap();
        first_command.commit().await.unwrap();

        let mut replay = tenant_store.begin(second).await.unwrap();
        let admission = replay
            .admit_command(NewCommand {
                actor_user_id: actor,
                scope: "api-domain-test",
                command_kind: "webshop-domain.disconnect",
                idempotency_key: &key,
                semantic_request: &semantic,
                expected_version: Some(1),
            })
            .await
            .unwrap();
        assert!(matches!(
            admission,
            CommandAdmission::Replay {
                operation_id: None,
                response_status: 202,
                ..
            }
        ));
        replay.commit().await.unwrap();
    }
}
