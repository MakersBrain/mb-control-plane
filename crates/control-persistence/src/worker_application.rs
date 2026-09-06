//! Tenant-scoped persistence workflows for legacy worker application effects.
//!
//! Membership and entitlement integrations execute outside PostgreSQL
//! transactions. This module preserves that ordering by returning owned
//! snapshots and by recording each membership target observation separately.

use serde_json::{Value, json};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    LeasedOperation, NewOperation, PersistenceError, Store, TenantStore, W3cTraceContext,
    WorkshopTransaction, service_instances,
};
use control_domain::OperationKind;

/// A bounded failure from a worker-application persistence workflow.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum WorkerApplicationPersistenceError {
    /// A required durable record does not exist.
    #[error("worker application record was not found")]
    NotFound,
    /// Durable state or effect evidence disagrees with the worker protocol.
    #[error("worker application persistence contract drifted")]
    ContractDrift,
    /// Current entitlement or release state rejects module activation.
    #[error("worker application transition was rejected")]
    Rejected,
    /// The exact worker attempt no longer owns its operation lease.
    #[error("worker application outcome is unknown")]
    UnknownOutcome,
    /// PostgreSQL could not complete the workflow.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Pinned module facts supplied by a module-enable operation.
pub struct ModuleEnablePin<'a> {
    /// Capability registry version selected at request time.
    pub registry_version: i32,
    /// Application release selected at request time.
    pub application_release_id: &'a str,
    /// Entitlement version selected at request time.
    pub entitlement_version: i64,
    /// Resolved module implementation selected at request time.
    pub resolved_implementation: &'a Value,
}

/// Result of admitting a pinned module-enable operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleEnableAdmission {
    /// The exact pinned module is already enabled.
    AlreadyEnabled,
    /// The module is installing and external effects must run.
    EffectsRequired,
}

/// Pinned module facts loaded before a restriction effect.
pub struct ModuleRestrictionSnapshot {
    /// Whether the exact restriction was already completed with evidence.
    pub already_restricted: bool,
}

/// One periodic restriction admitted from current release or entitlement drift.
pub struct CapabilityRestrictionAdmission {
    /// Newly enqueued restriction operation.
    pub operation_id: Uuid,
    /// Privacy-safe restriction reason persisted with the module.
    pub reason: String,
}

/// Tenant and primary-database facts needed to enable Paperless.
pub struct PaperlessEnableSnapshot {
    /// Primary database identifier.
    pub database_id: Uuid,
    /// Workshop slug used to derive the Paperless hostname.
    pub workshop_slug: String,
    /// Driver-visible database reference.
    pub database_reference: String,
    /// Current public Odoo hostname.
    pub public_hostname: String,
    /// Current routable custom hostnames.
    pub custom_hostnames: Value,
}

/// Closed service names read by legacy worker application effects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerService {
    /// The tenant's Odoo service.
    Odoo,
    /// The tenant's Paperless service.
    Paperless,
}

impl WorkerService {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Odoo => "odoo",
            Self::Paperless => "paperless",
        }
    }
}

/// Closed membership reconciliation targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MembershipTarget {
    /// The Rauthy identity provider.
    Rauthy,
    /// The tenant's Odoo application.
    Odoo,
    /// The tenant's Paperless application.
    Paperless,
}

impl MembershipTarget {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Rauthy => "rauthy",
            Self::Odoo => "odoo",
            Self::Paperless => "paperless",
        }
    }
}

/// Durable outcome recorded after one membership integration effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MembershipTargetOutcome<'a> {
    /// The active membership is ready at the requested epoch.
    Ready,
    /// The inactive membership is disabled at the requested epoch.
    Disabled,
    /// The effect failed with a privacy-safe error class.
    Degraded(&'a str),
}

impl<'a> MembershipTargetOutcome<'a> {
    const fn durable_values(self) -> (&'static str, Option<&'a str>) {
        match self {
            Self::Ready => ("ready", None),
            Self::Disabled => ("disabled", None),
            Self::Degraded(error_class) => ("degraded", Some(error_class)),
        }
    }
}

/// Result of comparing a membership operation with current durable authority.
#[derive(Clone, PartialEq, Eq)]
pub enum MembershipReconciliation {
    /// The requested epoch is no longer current, so no effects are required.
    Superseded,
    /// Current durable membership and endpoint facts for external effects.
    Current(Box<MembershipSnapshot>),
}

/// Owned membership facts read before external reconciliation effects.
#[derive(Clone, PartialEq, Eq)]
pub struct MembershipSnapshot {
    /// Member email address.
    pub email: String,
    /// Optional member display name.
    pub display_name: Option<String>,
    /// External identity subject.
    pub subject: String,
    /// Current membership role.
    pub role: String,
    /// Whether the membership is active.
    pub active: bool,
    /// Odoo endpoint required for every current membership reconciliation.
    pub odoo_service: service_instances::ServiceEndpoint,
    /// Paperless endpoint when a Paperless target currently requires an effect.
    pub paperless_service: Option<service_instances::ServiceEndpoint>,
}

/// Owned entitlement facts read before the Odoo application effect.
#[derive(Clone, PartialEq)]
pub struct EntitlementSnapshot {
    /// Monotonic entitlement version.
    pub version: i64,
    /// Entitlement plan key.
    pub plan: String,
    /// Current entitlement status.
    pub status: String,
    /// Structured entitlement limits.
    pub limits: Value,
    /// Optional entitlement expiry.
    pub expires_at: Option<OffsetDateTime>,
    /// Entitlement signature forwarded to Odoo.
    pub signature: String,
    /// Odoo endpoint used for the application effect.
    pub odoo_service: service_instances::ServiceEndpoint,
}

/// Loads a required service through an already scoped workshop transaction.
///
/// # Errors
///
/// Returns [`WorkerApplicationPersistenceError::NotFound`] when the service is
/// absent, or a bounded persistence error when PostgreSQL cannot read it.
pub async fn required_scoped_service(
    transaction: &mut WorkshopTransaction<'_>,
    service: WorkerService,
) -> Result<service_instances::ServiceEndpoint, WorkerApplicationPersistenceError> {
    service_instances::find_scoped(transaction, service.as_str())
        .await?
        .ok_or(WorkerApplicationPersistenceError::NotFound)
}

/// Loads a required worker service through the platform store.
///
/// # Errors
///
/// Returns `NotFound` when the service is absent or a bounded persistence error.
pub async fn required_service(
    store: &Store,
    workshop_id: Uuid,
    service: WorkerService,
) -> Result<service_instances::ServiceEndpoint, WorkerApplicationPersistenceError> {
    service_instances::find(store, workshop_id, service.as_str())
        .await?
        .ok_or(WorkerApplicationPersistenceError::NotFound)
}

/// Loads current membership authority and all endpoints required by its effects.
///
/// The membership, target decision, and endpoints are read and committed in one
/// tenant-scoped transaction. A mismatched epoch returns `Superseded` without
/// reading service endpoints, preserving the legacy no-effect fast path.
///
/// # Errors
///
/// Returns [`WorkerApplicationPersistenceError::NotFound`] when the membership
/// or a required endpoint is absent, or a bounded persistence error when the
/// snapshot cannot be read or committed.
pub async fn load_membership_reconciliation(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    user_id: Uuid,
    desired_epoch: i32,
) -> Result<MembershipReconciliation, WorkerApplicationPersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    let row = sqlx::query_as::<_, (String, Option<String>, String, String, String, i32)>(
        "select u.email,u.display_name,i.subject,m.role,m.status,m.authority_epoch
           from control.users u
           join control.external_identities i on i.user_id=u.id
           join control.memberships m on m.user_id=u.id
          where u.id=$1 and m.workshop_id=$2",
    )
    .bind(user_id)
    .bind(workshop_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?
    .ok_or(WorkerApplicationPersistenceError::NotFound)?;

    if row.5 != desired_epoch {
        transaction.commit().await?;
        return Ok(MembershipReconciliation::Superseded);
    }

    let active = row.4 == "active";
    let odoo_service = required_scoped_service(&mut transaction, WorkerService::Odoo).await?;
    let has_paperless_target = sqlx::query_scalar::<_, bool>(
        "select exists(
            select 1 from control.membership_targets target
             where target.workshop_id=$1 and target.user_id=$2 and target.target='paperless'
               and (not $3 or exists(
                   select 1 from control.workshop_modules module
                    where module.workshop_id=target.workshop_id
                      and module.module_key='documents' and module.state='enabled'
               ))
         )",
    )
    .bind(workshop_id)
    .bind(user_id)
    .bind(active)
    .fetch_one(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    let paperless_service = if has_paperless_target {
        Some(required_scoped_service(&mut transaction, WorkerService::Paperless).await?)
    } else {
        None
    };
    transaction.commit().await?;

    Ok(MembershipReconciliation::Current(Box::new(
        MembershipSnapshot {
            email: row.0,
            display_name: row.1,
            subject: row.2,
            role: row.3,
            active,
            odoo_service,
            paperless_service,
        },
    )))
}

/// Records the observation from one external membership target effect.
///
/// Successful observations advance `applied_epoch`; degraded observations keep
/// the prior applied epoch and persist only the supplied privacy-safe class.
/// The conditional update makes a superseded target observation a no-op.
///
/// # Errors
///
/// Returns a bounded persistence error when the tenant-scoped update or commit
/// cannot complete.
pub async fn record_membership_target(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    user_id: Uuid,
    target: MembershipTarget,
    desired_epoch: i32,
    outcome: MembershipTargetOutcome<'_>,
) -> Result<(), WorkerApplicationPersistenceError> {
    let (state, error_class) = outcome.durable_values();
    let mut transaction = tenant_store.begin(workshop_id).await?;
    sqlx::query(
        "update control.membership_targets
            set applied_epoch=case when $5 is null then $4 else applied_epoch end,
                state=$6,safe_error_class=$5,observed_at=now()
          where workshop_id=$1 and user_id=$2 and target=$3 and desired_epoch=$4",
    )
    .bind(workshop_id)
    .bind(user_id)
    .bind(target.as_str())
    .bind(desired_epoch)
    .bind(error_class)
    .bind(state)
    .execute(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    transaction.commit().await?;
    Ok(())
}

/// Loads current entitlement data and its Odoo endpoint in one transaction.
///
/// # Errors
///
/// Returns [`WorkerApplicationPersistenceError::NotFound`] when the entitlement
/// or Odoo endpoint is absent, or a bounded persistence error when the snapshot
/// cannot be read or committed.
pub async fn load_entitlement_application(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
) -> Result<EntitlementSnapshot, WorkerApplicationPersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    let row = sqlx::query_as::<_, (i64, String, String, Value, Option<OffsetDateTime>, String)>(
        "select version,plan,status,limits,expires_at,signature
           from control.entitlements where workshop_id=$1",
    )
    .bind(workshop_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?
    .ok_or(WorkerApplicationPersistenceError::NotFound)?;
    let odoo_service = required_scoped_service(&mut transaction, WorkerService::Odoo).await?;
    transaction.commit().await?;
    Ok(EntitlementSnapshot {
        version: row.0,
        plan: row.1,
        status: row.2,
        limits: row.3,
        expires_at: row.4,
        signature: row.5,
        odoo_service,
    })
}

/// Validates the durable pin and moves an entitled module into `installing`.
///
/// # Errors
///
/// Returns `NotFound`, `Rejected`, or `ContractDrift` for the corresponding
/// durable decision, and `Persistence` when PostgreSQL cannot complete a step.
pub async fn admit_module_enable(
    store: &Store,
    workshop_id: Uuid,
    module_key: &str,
    operation_id: Uuid,
    pin: ModuleEnablePin<'_>,
) -> Result<ModuleEnableAdmission, WorkerApplicationPersistenceError> {
    let pinned = sqlx::query_as::<
        _,
        (
            i32,
            Option<String>,
            Option<i64>,
            Value,
            String,
            Option<Uuid>,
        ),
    >(
        "select registry_version,application_release_id,entitlement_version,
                resolved_implementation,state,operation_id
           from control.workshop_modules where workshop_id=$1 and module_key=$2",
    )
    .bind(workshop_id)
    .bind(module_key)
    .fetch_optional(store.pool())
    .await
    .map_err(PersistenceError::from)?
    .ok_or(WorkerApplicationPersistenceError::NotFound)?;
    if pinned.0 != pin.registry_version
        || pinned.1.as_deref() != Some(pin.application_release_id)
        || pinned.2 != Some(pin.entitlement_version)
        || pinned.3 != *pin.resolved_implementation
        || pinned.5 != Some(operation_id)
    {
        return Err(WorkerApplicationPersistenceError::ContractDrift);
    }
    if pinned.4 == "enabled" {
        return Ok(ModuleEnableAdmission::AlreadyEnabled);
    }
    let entitled = sqlx::query_scalar::<_, bool>(
        "select exists(
           select 1 from control.entitlements entitlement
           join control.tenant_release_adoptions adoption
             on adoption.workshop_id=entitlement.workshop_id
          where entitlement.workshop_id=$1 and entitlement.version=$3
            and entitlement.status='active'
            and (entitlement.expires_at is null or entitlement.expires_at>now())
            and (coalesce(entitlement.limits->'capabilities','[]'::jsonb) ? $2
                 or coalesce(entitlement.limits->'capabilities','[]'::jsonb) ? '*')
            and adoption.release_id=$4 and adoption.registry_version=$5
            and adoption.state='active')",
    )
    .bind(workshop_id)
    .bind(module_key)
    .bind(pin.entitlement_version)
    .bind(pin.application_release_id)
    .bind(pin.registry_version)
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    if !entitled {
        return Err(WorkerApplicationPersistenceError::Rejected);
    }
    if pinned.4 == "requested" {
        sqlx::query(
            "update control.workshop_modules set state='installing',version=version+1
              where workshop_id=$1 and module_key=$2 and operation_id=$3 and state='requested'",
        )
        .bind(workshop_id)
        .bind(module_key)
        .bind(operation_id)
        .execute(store.pool())
        .await
        .map_err(PersistenceError::from)?;
    } else if pinned.4 != "installing" {
        return Err(WorkerApplicationPersistenceError::ContractDrift);
    }
    Ok(ModuleEnableAdmission::EffectsRequired)
}

/// Loads and validates the durable pin for a module-restriction effect.
///
/// # Errors
///
/// Returns `NotFound` or `ContractDrift` when the durable module does not match
/// the operation, and `Persistence` when PostgreSQL cannot read it.
pub async fn load_module_restriction(
    store: &Store,
    operation: &LeasedOperation,
    workshop_id: Uuid,
    module_key: &str,
    reason: &str,
) -> Result<ModuleRestrictionSnapshot, WorkerApplicationPersistenceError> {
    let pinned = sqlx::query_as::<
        _,
        (
            String,
            Option<Uuid>,
            i32,
            Option<String>,
            Option<i64>,
            Value,
            Option<String>,
            Option<Value>,
        ),
    >(
        "select state,operation_id,registry_version,application_release_id,
                entitlement_version,resolved_implementation,restriction_reason,
                restriction_evidence
           from control.workshop_modules where workshop_id=$1 and module_key=$2",
    )
    .bind(workshop_id)
    .bind(module_key)
    .fetch_optional(store.pool())
    .await
    .map_err(PersistenceError::from)?
    .ok_or(WorkerApplicationPersistenceError::NotFound)?;
    if pinned.1 != Some(operation.id)
        || operation
            .payload
            .get("registry_version")
            .and_then(Value::as_i64)
            != Some(i64::from(pinned.2))
        || operation
            .payload
            .get("application_release_id")
            .and_then(Value::as_str)
            != pinned.3.as_deref()
        || operation
            .payload
            .get("entitlement_version")
            .and_then(Value::as_i64)
            != pinned.4
        || operation.payload.get("resolved_implementation") != Some(&pinned.5)
    {
        return Err(WorkerApplicationPersistenceError::ContractDrift);
    }
    if pinned.0 == "restricted" {
        if pinned.6.as_deref() == Some(reason)
            && pinned
                .7
                .as_ref()
                .is_some_and(|evidence| evidence != &json!({}))
        {
            return Ok(ModuleRestrictionSnapshot {
                already_restricted: true,
            });
        }
        return Err(WorkerApplicationPersistenceError::ContractDrift);
    }
    if pinned.0 != "restricting" {
        return Err(WorkerApplicationPersistenceError::ContractDrift);
    }
    Ok(ModuleRestrictionSnapshot {
        already_restricted: false,
    })
}

async fn lock_tenant_operation(
    transaction: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
) -> Result<(), WorkerApplicationPersistenceError> {
    let current = sqlx::query_scalar::<_, Uuid>(
        "select id from control.operations
          where id=$1 and workshop_id=$2 and state='in_flight' and attempt=$3
            and leased_by=$4 and lease_expires_at>now() for update",
    )
    .bind(operation.id)
    .bind(transaction.workshop_id())
    .bind(operation.attempt)
    .bind(&operation.leased_by)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    current
        .map(|_| ())
        .ok_or(WorkerApplicationPersistenceError::UnknownOutcome)
}

/// Verifies that a Paperless restriction still owns the exact module state.
///
/// # Errors
///
/// Returns `ContractDrift` when ownership changed or a bounded persistence error.
pub async fn verify_paperless_restriction(
    transaction: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
    module_key: &str,
    reason: &str,
) -> Result<(), WorkerApplicationPersistenceError> {
    let owned = sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.workshop_modules
          where workshop_id=$1 and module_key=$2 and operation_id=$3
            and state='restricting' and restriction_reason=$4)",
    )
    .bind(transaction.workshop_id())
    .bind(module_key)
    .bind(operation.id)
    .bind(reason)
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    if owned {
        Ok(())
    } else {
        Err(WorkerApplicationPersistenceError::ContractDrift)
    }
}

/// Commits successful module restriction evidence under the exact worker lease.
///
/// # Errors
///
/// Returns `UnknownOutcome` on lease loss, `ContractDrift` on a stale module
/// transition, or a bounded persistence error.
pub async fn complete_module_restriction(
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
    workshop_id: Uuid,
    module_key: &str,
    evidence: &Value,
) -> Result<(), WorkerApplicationPersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    lock_tenant_operation(&mut transaction, operation).await?;
    let changed = sqlx::query(
        "update control.workshop_modules
            set state='restricted',restriction_evidence=$4,restricted_at=now(),version=version+1
          where workshop_id=$1 and module_key=$2 and operation_id=$3 and state='restricting'",
    )
    .bind(workshop_id)
    .bind(module_key)
    .bind(operation.id)
    .bind(evidence)
    .execute(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?
    .rows_affected();
    if changed != 1 {
        return Err(WorkerApplicationPersistenceError::ContractDrift);
    }
    transaction.commit().await?;
    Ok(())
}

/// Commits successful module activation under the exact worker lease.
///
/// # Errors
///
/// Returns `UnknownOutcome` on lease loss, `ContractDrift` on a stale module
/// transition, or a bounded persistence error.
pub async fn complete_module_enable(
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
    workshop_id: Uuid,
    module_key: &str,
) -> Result<(), WorkerApplicationPersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    lock_tenant_operation(&mut transaction, operation).await?;
    let changed = sqlx::query(
        "update control.workshop_modules set state='enabled',enabled_at=now(),version=version+1
          where workshop_id=$1 and module_key=$2 and operation_id=$3 and state='installing'",
    )
    .bind(workshop_id)
    .bind(module_key)
    .bind(operation.id)
    .execute(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?
    .rows_affected();
    if changed != 1 {
        return Err(WorkerApplicationPersistenceError::ContractDrift);
    }
    transaction.commit().await?;
    Ok(())
}

/// Reactivates suspended carrier credentials after a shipping module effect.
///
/// # Errors
///
/// Returns a bounded persistence error when PostgreSQL cannot update the rows.
pub async fn reactivate_shipping_carrier(
    store: &Store,
    workshop_id: Uuid,
    provider: &str,
) -> Result<(), WorkerApplicationPersistenceError> {
    sqlx::query(
        "update control.carrier_secrets set state='active',deleted_at=null
          where workshop_id=$1 and provider=$2 and state='suspended'",
    )
    .bind(workshop_id)
    .bind(provider)
    .execute(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    Ok(())
}

/// Admits at most one enabled module whose release or entitlement has drifted.
///
/// Selection, operation enqueue, and the `restricting` transition commit in one
/// transaction. `Ok(None)` means no currently eligible module was found.
///
/// # Errors
///
/// Returns `ContractDrift` if the locked module cannot be transitioned, or a
/// bounded persistence error when PostgreSQL cannot complete the transaction.
pub async fn admit_capability_restriction(
    store: &Store,
    trace_context: W3cTraceContext,
) -> Result<Option<CapabilityRestrictionAdmission>, WorkerApplicationPersistenceError> {
    let mut transaction = store.begin().await?;
    let row = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            i64,
            Uuid,
            i32,
            Option<String>,
            Option<i64>,
            Value,
            String,
        ),
    >(
        "select module.workshop_id,module.module_key,module.version,module.requested_by,
                module.registry_version,module.application_release_id,module.entitlement_version,
                module.resolved_implementation,
                case when not exists(
                    select 1 from control.tenant_release_adoptions adoption
                     where adoption.workshop_id=module.workshop_id and adoption.state='active'
                       and adoption.release_id=module.application_release_id
                       and adoption.registry_version=module.registry_version
                ) then 'release_drift' else 'entitlement_inactive' end
           from control.workshop_modules module
          where module.state='enabled' and (
            not exists(
              select 1 from control.tenant_release_adoptions adoption
               where adoption.workshop_id=module.workshop_id and adoption.state='active'
                 and adoption.release_id=module.application_release_id
                 and adoption.registry_version=module.registry_version
            ) or not exists(
              select 1 from control.entitlements entitlement
               where entitlement.workshop_id=module.workshop_id
                 and entitlement.version=module.entitlement_version
                 and entitlement.status='active'
                 and (entitlement.expires_at is null or entitlement.expires_at>now())
                 and (coalesce(entitlement.limits->'capabilities','[]'::jsonb) ? module.module_key
                      or coalesce(entitlement.limits->'capabilities','[]'::jsonb) ? '*')
            )
          ) order by module.workshop_id,module.module_key
          for update of module skip locked limit 1",
    )
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    let Some((
        workshop_id,
        module_key,
        version,
        requested_by,
        registry_version,
        release_id,
        entitlement_version,
        resolved_implementation,
        reason,
    )) = row
    else {
        transaction.commit().await.map_err(PersistenceError::from)?;
        return Ok(None);
    };
    let payload = json!({
        "module_key": module_key,
        "reason": reason,
        "registry_version": registry_version,
        "application_release_id": release_id,
        "entitlement_version": entitlement_version,
        "resolved_implementation": resolved_implementation,
    });
    let idempotency_key = format!("module-restrict:{workshop_id}:{module_key}:{version}:{reason}");
    let operation_id = Store::enqueue(
        &mut transaction,
        NewOperation {
            kind: OperationKind::ModuleRestrict,
            workshop_id: Some(workshop_id),
            target_user_id: None,
            desired_epoch: None,
            payload: &payload,
            requested_by: Some(requested_by),
            correlation_id: Uuid::new_v4(),
            idempotency_key: &idempotency_key,
        },
        trace_context,
    )
    .await?;
    let changed = sqlx::query(
        "update control.workshop_modules
            set state='restricting',operation_id=$4,restriction_reason=$3,
                restriction_evidence=null,restricted_at=null,version=version+1
          where workshop_id=$1 and module_key=$2 and state='enabled' and version=$5",
    )
    .bind(workshop_id)
    .bind(&module_key)
    .bind(&reason)
    .bind(operation_id)
    .bind(version)
    .execute(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?
    .rows_affected();
    if changed != 1 {
        return Err(WorkerApplicationPersistenceError::ContractDrift);
    }
    transaction.commit().await.map_err(PersistenceError::from)?;
    Ok(Some(CapabilityRestrictionAdmission {
        operation_id,
        reason,
    }))
}

/// Marks an owned module activation terminally failed under its exact lease.
///
/// Already-failed state is idempotent. Any other non-activating state is
/// contract drift.
///
/// # Errors
///
/// Returns `UnknownOutcome` on lease loss or a racing activation transition,
/// `ContractDrift` for an invalid durable state, or a persistence error.
pub async fn mark_module_activation_failed(
    store: &Store,
    operation: &LeasedOperation,
    workshop_id: Uuid,
    module_key: &str,
) -> Result<(), WorkerApplicationPersistenceError> {
    let mut transaction = store.begin().await?;
    if !crate::lock_current_operation_lease(&mut transaction, operation).await? {
        return Err(WorkerApplicationPersistenceError::UnknownOutcome);
    }
    let state = sqlx::query_scalar::<_, String>(
        "select state from control.workshop_modules
          where workshop_id=$1 and module_key=$2 and operation_id=$3 for update",
    )
    .bind(workshop_id)
    .bind(module_key)
    .bind(operation.id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?
    .ok_or(WorkerApplicationPersistenceError::ContractDrift)?;
    if matches!(state.as_str(), "requested" | "installing") {
        let changed = sqlx::query(
            "update control.workshop_modules set state='failed',version=version+1
              where workshop_id=$1 and module_key=$2 and operation_id=$3
                and state in ('requested','installing')",
        )
        .bind(workshop_id)
        .bind(module_key)
        .bind(operation.id)
        .execute(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected();
        if changed != 1 {
            return Err(WorkerApplicationPersistenceError::UnknownOutcome);
        }
    } else if state != "failed" {
        return Err(WorkerApplicationPersistenceError::ContractDrift);
    }
    transaction.commit().await.map_err(PersistenceError::from)?;
    Ok(())
}

/// Loads the coherent tenant snapshot used before the Paperless driver effect.
///
/// # Errors
///
/// Returns `NotFound` when no routable primary database exists, or a bounded
/// persistence error when the repeatable-read snapshot cannot be completed.
pub async fn load_paperless_enable_snapshot(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
) -> Result<PaperlessEnableSnapshot, WorkerApplicationPersistenceError> {
    let mut transaction = tenant_store.begin_repeatable_read(workshop_id).await?;
    let tenant = sqlx::query_as::<_, (Uuid, String, String, String)>(
        "select database.id,workshop.slug,database.database_ref,database.public_hostname
           from control.workshops workshop
           join control.odoo_databases database on database.workshop_id=workshop.id
          where workshop.id=$1 and workshop.status<>'deleted' and database.kind='primary'
            and database.deleted_at is null and database.public_hostname is not null",
    )
    .bind(workshop_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?
    .ok_or(WorkerApplicationPersistenceError::NotFound)?;
    let custom_hostnames =
        crate::route_projection::routable_custom_hostnames(&mut transaction).await?;
    transaction.commit().await?;
    Ok(PaperlessEnableSnapshot {
        database_id: tenant.0,
        workshop_slug: tenant.1,
        database_reference: tenant.2,
        public_hostname: tenant.3,
        custom_hostnames,
    })
}

/// Upserts one driver-reported service inside a caller-owned route transaction.
///
/// # Errors
///
/// Returns `ContractDrift` when required response fields are absent, or a
/// bounded persistence error when PostgreSQL rejects the upsert.
pub async fn upsert_driver_service(
    transaction: &mut WorkshopTransaction<'_>,
    service_name: WorkerService,
    service: &Value,
    response: &Value,
) -> Result<Uuid, WorkerApplicationPersistenceError> {
    let base_url = service
        .get("base_url")
        .and_then(Value::as_str)
        .ok_or(WorkerApplicationPersistenceError::ContractDrift)?;
    let secret_reference = service
        .get("secret_ref")
        .and_then(Value::as_str)
        .ok_or(WorkerApplicationPersistenceError::ContractDrift)?;
    sqlx::query_scalar::<_, Uuid>(
        "insert into control.service_instances(
             id,workshop_id,service,base_url,secret_ref,release_id,health,applied_epoch)
         values($1,$2,$3,$4,$5,$6,'ready',1)
         on conflict(workshop_id,service) do update set
             base_url=excluded.base_url,secret_ref=excluded.secret_ref,
             release_id=excluded.release_id,health='ready',last_observed_at=now()
         returning id",
    )
    .bind(Uuid::new_v4())
    .bind(transaction.workshop_id())
    .bind(service_name.as_str())
    .bind(base_url)
    .bind(secret_reference)
    .bind(response.get("release_id").and_then(Value::as_str))
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)
    .map_err(Into::into)
}

/// Verifies Paperless installation ownership and records its driver service.
///
/// The caller must have already locked route authority in this transaction.
///
/// # Errors
///
/// Returns `ContractDrift` when the module is no longer installing or the
/// response is malformed, or a bounded persistence error.
pub async fn record_enabling_paperless_service(
    transaction: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
    paperless: &Value,
    response: &Value,
) -> Result<Uuid, WorkerApplicationPersistenceError> {
    let enabling = sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.workshop_modules
          where workshop_id=$1 and module_key='documents' and operation_id=$2
            and state='installing')",
    )
    .bind(transaction.workshop_id())
    .bind(operation.id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    if !enabling {
        return Err(WorkerApplicationPersistenceError::ContractDrift);
    }
    upsert_driver_service(transaction, WorkerService::Paperless, paperless, response).await
}

/// Records and validates the database and active-release facts from provisioning.
///
/// The caller keeps the transaction open for route materialization, preserving
/// the original atomicity between service convergence and route projection.
///
/// # Errors
///
/// Returns `ContractDrift` for malformed or mismatched driver evidence, or a
/// bounded persistence error.
pub async fn record_provisioned_database(
    transaction: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
    expected_database_reference: &str,
    expected_public_hostname: &str,
    response: &Value,
    odoo_service_id: Uuid,
) -> Result<(), WorkerApplicationPersistenceError> {
    let database = response
        .get("odoo")
        .and_then(|odoo| odoo.get("database"))
        .ok_or(WorkerApplicationPersistenceError::ContractDrift)?;
    if database.get("database_ref").and_then(Value::as_str) != Some(expected_database_reference)
        || database.get("public_hostname").and_then(Value::as_str) != Some(expected_public_hostname)
        || expected_public_hostname == expected_database_reference
    {
        return Err(WorkerApplicationPersistenceError::ContractDrift);
    }
    let workshop_id = transaction.workshop_id();
    let changed = sqlx::query(
        "update control.odoo_databases set service_instance_id=$2,state='ready'
          where workshop_id=$1 and kind='primary' and database_ref=$3 and public_hostname=$4",
    )
    .bind(workshop_id)
    .bind(odoo_service_id)
    .bind(expected_database_reference)
    .bind(expected_public_hostname)
    .execute(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?
    .rows_affected();
    if changed != 1 {
        return Err(WorkerApplicationPersistenceError::ContractDrift);
    }
    let release_id = response
        .get("release_id")
        .and_then(Value::as_str)
        .ok_or(WorkerApplicationPersistenceError::ContractDrift)?;
    let database_id = sqlx::query_scalar::<_, Uuid>(
        "select id from control.odoo_databases
          where workshop_id=$1 and kind='primary' and database_ref=$2",
    )
    .bind(workshop_id)
    .bind(expected_database_reference)
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    sqlx::query(
        "insert into control.tenant_release_adoptions(
             id,workshop_id,database_id,release_id,registry_version,state,operation_id,
             target_schema_epoch,started_at,verified_at,activated_at,evidence)
         select $1,$2,$3,release.id,
                (release.manifest->>'capability_registry_version')::integer,
                'active',$4,release.schema_epoch,now(),now(),now(),
                jsonb_build_object('source','tenant_provisioning','release_id',release.id,
                  'registry_version',(release.manifest->>'capability_registry_version')::integer)
           from control.application_releases release
           join control.capability_registry_versions registry
             on registry.version=(release.manifest->>'capability_registry_version')::integer
            and registry.active
          where release.id=$5 and release.status='active'
         on conflict(workshop_id,database_id,release_id) do nothing",
    )
    .bind(Uuid::new_v4())
    .bind(workshop_id)
    .bind(database_id)
    .bind(operation.id)
    .bind(release_id)
    .execute(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    let adoption_recorded = sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.tenant_release_adoptions
          where workshop_id=$1 and database_id=$2 and release_id=$3 and state='active')",
    )
    .bind(workshop_id)
    .bind(database_id)
    .bind(release_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    if !adoption_recorded {
        return Err(WorkerApplicationPersistenceError::ContractDrift);
    }
    Ok(())
}

async fn seed_initial_membership_targets(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    user_id: Uuid,
    authority_epoch: i32,
) -> Result<(), WorkerApplicationPersistenceError> {
    sqlx::query(
        "insert into control.membership_targets(workshop_id,user_id,target,desired_epoch)
         select $1,$2,target,$3 from unnest(array['rauthy','odoo']) target
         union all
         select $1,$2,'paperless',$3 where exists (
             select 1 from control.workshop_modules
              where workshop_id=$1 and module_key='documents' and state='enabled'
         )
         on conflict(workshop_id,user_id,target) do update set
             desired_epoch=excluded.desired_epoch,state='pending',safe_error_class=null",
    )
    .bind(workshop_id)
    .bind(user_id)
    .bind(authority_epoch)
    .execute(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    Ok(())
}

fn provision_owner_idempotency_key(workshop_id: Uuid, authority_epoch: i32) -> String {
    format!("provision-owner:{workshop_id}:{authority_epoch}")
}

fn paperless_member_idempotency_key(
    workshop_id: Uuid,
    user_id: Uuid,
    authority_epoch: i32,
) -> String {
    format!("documents-enable:{workshop_id}:{user_id}:{authority_epoch}")
}

/// Finalizes provisioning and admits the initial owner reconciliation atomically.
///
/// This phase must run only after the converged route effect succeeds. It locks
/// the exact operation lease, advances `provisioning` to `trial`, seeds the
/// owner's current targets, enqueues reconciliation, and commits them together.
/// Replaying while already in `trial` is supported.
///
/// # Errors
///
/// Returns `UnknownOutcome` on lease loss, `NotFound` when the workshop vanished,
/// `ContractDrift` for invalid workshop or owner state, or a persistence error.
pub async fn finalize_provisioning(
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
    workshop_id: Uuid,
    trace_context: W3cTraceContext,
) -> Result<Uuid, WorkerApplicationPersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    lock_tenant_operation(&mut transaction, operation).await?;
    let status = sqlx::query_scalar::<_, String>(
        "select status from control.workshops where id=$1 for update",
    )
    .bind(workshop_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?
    .ok_or(WorkerApplicationPersistenceError::NotFound)?;
    if status == "provisioning" {
        sqlx::query(
            "update control.workshops set status='trial',version=version+1
              where id=$1 and status='provisioning'",
        )
        .bind(workshop_id)
        .execute(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
    } else if status != "trial" {
        return Err(WorkerApplicationPersistenceError::ContractDrift);
    }
    let (owner_id, authority_epoch) = sqlx::query_as::<_, (Uuid, i32)>(
        "select user_id,authority_epoch from control.memberships
          where workshop_id=$1 and role='owner' and status='active'",
    )
    .bind(workshop_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?
    .ok_or(WorkerApplicationPersistenceError::ContractDrift)?;
    seed_initial_membership_targets(&mut transaction, workshop_id, owner_id, authority_epoch)
        .await?;
    let payload = json!({"active": true});
    let idempotency_key = provision_owner_idempotency_key(workshop_id, authority_epoch);
    let operation_id = Store::enqueue(
        transaction.as_transaction(),
        NewOperation {
            kind: OperationKind::MembershipReconcile,
            workshop_id: Some(workshop_id),
            target_user_id: Some(owner_id),
            desired_epoch: Some(authority_epoch),
            payload: &payload,
            requested_by: Some(owner_id),
            correlation_id: Uuid::new_v4(),
            idempotency_key: &idempotency_key,
        },
        trace_context,
    )
    .await?;
    transaction.commit().await?;
    Ok(operation_id)
}

/// Seeds Paperless targets and admits member reconciliations after route success.
///
/// This phase locks the exact operation lease, then updates every current
/// membership target and conditionally enqueues its reconciliation in one
/// tenant transaction. Existing system-authored idempotency keys are replayed
/// without issuing a second enqueue.
///
/// # Errors
///
/// Returns `UnknownOutcome` on lease loss or a bounded persistence error when
/// the batch cannot be completed atomically.
pub async fn enqueue_paperless_member_reconciliations(
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
    workshop_id: Uuid,
    trace_context: W3cTraceContext,
) -> Result<usize, WorkerApplicationPersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    lock_tenant_operation(&mut transaction, operation).await?;
    let members = sqlx::query_as::<_, (Uuid, i32)>(
        "select user_id,authority_epoch from control.memberships where workshop_id=$1",
    )
    .bind(workshop_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    let mut admitted = 0;
    for (user_id, authority_epoch) in members {
        sqlx::query(
            "insert into control.membership_targets(workshop_id,user_id,target,desired_epoch)
             values($1,$2,'paperless',$3)
             on conflict(workshop_id,user_id,target) do update set
                 desired_epoch=excluded.desired_epoch,state='pending',safe_error_class=null",
        )
        .bind(workshop_id)
        .bind(user_id)
        .bind(authority_epoch)
        .execute(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
        let idempotency_key =
            paperless_member_idempotency_key(workshop_id, user_id, authority_epoch);
        let exists = sqlx::query_scalar::<_, bool>(
            "select exists(select 1 from control.operations
              where kind='membership.reconcile' and requested_by is null
                and idempotency_key=$1)",
        )
        .bind(&idempotency_key)
        .fetch_one(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
        if exists {
            continue;
        }
        let payload = json!({"active": true});
        Store::enqueue(
            transaction.as_transaction(),
            NewOperation {
                kind: OperationKind::MembershipReconcile,
                workshop_id: Some(workshop_id),
                target_user_id: Some(user_id),
                desired_epoch: Some(authority_epoch),
                payload: &payload,
                requested_by: None,
                correlation_id: Uuid::new_v4(),
                idempotency_key: &idempotency_key,
            },
            trace_context.clone(),
        )
        .await?;
        admitted += 1;
    }
    transaction.commit().await?;
    Ok(admitted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_target_outcome_advances_without_an_error_class() {
        assert_eq!(
            MembershipTargetOutcome::Ready.durable_values(),
            ("ready", None)
        );
    }

    #[test]
    fn disabled_target_outcome_advances_without_an_error_class() {
        assert_eq!(
            MembershipTargetOutcome::Disabled.durable_values(),
            ("disabled", None)
        );
    }

    #[test]
    fn degraded_target_outcome_preserves_the_safe_error_class() {
        assert_eq!(
            MembershipTargetOutcome::Degraded("unavailable").durable_values(),
            ("degraded", Some("unavailable"))
        );
    }

    #[test]
    fn provision_owner_key_preserves_the_legacy_identity() {
        let workshop_id = Uuid::nil();

        assert_eq!(
            provision_owner_idempotency_key(workshop_id, 7),
            "provision-owner:00000000-0000-0000-0000-000000000000:7"
        );
    }

    #[test]
    fn paperless_member_key_preserves_the_legacy_identity() {
        let workshop_id = Uuid::nil();
        let user_id = Uuid::from_u128(1);

        assert_eq!(
            paperless_member_idempotency_key(workshop_id, user_id, 9),
            "documents-enable:00000000-0000-0000-0000-000000000000:\
             00000000-0000-0000-0000-000000000001:9"
                .replace(char::is_whitespace, "")
        );
    }
}
