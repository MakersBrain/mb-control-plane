//! Tenant-scoped persistence capabilities for carrier-secret API workflows.

use std::str::FromStr;

use control_domain::{WorkshopPermission, WorkshopRole};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::api_commands::{CommandError, CommandResult, CommandTransaction as _, request_digest};
use crate::service_instances::ServiceEndpoint;
use crate::{PersistenceError, Store, WorkshopTransaction};

/// Computes the non-reversible digest used in durable command semantics.
pub fn credential_digest(credentials: &Value) -> Result<String, serde_json::Error> {
    Ok(format!(
        "sha256:{:x}",
        Sha256::digest(serde_json::to_vec(credentials)?)
    ))
}

/// Public carrier-secret metadata row.
pub struct CarrierSecretRow {
    /// Stable credential identifier.
    pub id: Uuid,
    /// Opaque runtime-secret reference.
    pub secret_ref: String,
    /// Closed carrier provider.
    pub provider: String,
    /// Provider environment.
    pub environment: String,
    /// Odoo company identifier.
    pub company_id: i64,
    /// Odoo carrier identifier.
    pub carrier_id: i64,
    /// Monotonic metadata version.
    pub version: i64,
    /// Lifecycle state.
    pub state: String,
}

/// Exact existing binding locked during mutation preflight.
#[derive(Clone)]
pub struct ExistingCarrierSecret {
    /// Stable credential identifier.
    pub id: Uuid,
    /// Monotonic metadata version.
    pub version: i64,
    /// Active physical secret reference.
    pub secret_ref: String,
    /// Stale physical reference awaiting deletion.
    pub cleanup_pending_ref: Option<String>,
    /// Lifecycle state.
    pub state: String,
    /// Provider name.
    pub provider: String,
    /// Provider environment.
    pub environment: String,
    /// Odoo company identifier.
    pub company_id: i64,
    /// Odoo carrier identifier.
    pub carrier_id: i64,
}

/// Result of durable scope revalidation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeValidation {
    /// Exact authority remains current.
    Current,
    /// Membership no longer exists.
    NotFound,
    /// Role or epoch changed.
    Stale,
    /// Stored role is outside the closed vocabulary.
    ContractDrift,
}

/// Bounded carrier-secret persistence failure.
#[derive(Debug, Error)]
pub enum CarrierPersistenceError {
    /// The opaque authority does not match the exact row or command.
    #[error("carrier-secret prepared authority is invalid")]
    InvalidBinding,
    /// Durable command admission or completion failed.
    #[error(transparent)]
    Command(#[from] CommandError),
    /// PostgreSQL rejected the bounded persistence request.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Closed carrier mutation kind.
#[derive(Clone, Copy)]
pub enum CarrierMutationKind {
    /// Create or rotate a credential.
    Upsert,
    /// Delete a credential.
    Delete,
}

impl CarrierMutationKind {
    fn command_kind(self) -> &'static str {
        match self {
            Self::Upsert => "carrier-secret.upsert",
            Self::Delete => "carrier-secret.delete",
        }
    }
}

/// Complete identity used to bind an admitted carrier command.
pub struct PreparedCarrierBinding<'a> {
    /// Durable command id.
    pub command_id: Uuid,
    /// Authenticated actor.
    pub actor: Uuid,
    /// Closed mutation kind.
    pub kind: CarrierMutationKind,
    /// Exact admitted semantics.
    pub semantic: &'a Value,
    /// Whether this resumes an admitted command.
    pub reconciliation: bool,
    /// Stable logical id.
    pub secret_id: Uuid,
    /// Stable physical id.
    pub storage_id: Uuid,
    /// Prior row, when rotating or deleting.
    pub existing: Option<&'a ExistingCarrierSecret>,
}

/// Opaque authority to finalize one exact admitted carrier mutation.
///
/// Private identity fields prevent callers from moving a command between
/// workshops, actors, resource scopes, or mutation kinds.
pub struct PreparedCarrierMutation {
    command_id: Uuid,
    actor: Uuid,
    workshop: Uuid,
    kind: &'static str,
    scope: String,
    request_digest: [u8; 32],
    reconciliation: bool,
    secret_id: Uuid,
    storage_id: Uuid,
    existing_version: Option<i64>,
    existing_reference: Option<String>,
    existing_state: Option<String>,
    existing_provider: Option<String>,
    existing_environment: Option<String>,
    existing_company_id: Option<i64>,
    existing_carrier_id: Option<i64>,
}

impl PreparedCarrierMutation {
    /// Returns the rollout-compatible deployment-driver idempotency key.
    #[must_use]
    pub fn driver_idempotency_key(&self) -> String {
        format!("carrier-secret:{}", self.command_id)
    }

    /// Returns whether this command resumes a prior uncertain attempt.
    #[must_use]
    pub fn requires_reconciliation(&self) -> bool {
        self.reconciliation
    }

    /// Verifies that completion still carries the exact admitted semantics.
    pub fn matches_semantic_request(&self, semantic: &Value) -> bool {
        request_digest(semantic).is_ok_and(|digest| digest == self.request_digest)
    }

    /// Verifies exact logical, physical, and prior-row completion identity.
    pub fn matches_upsert(
        &self,
        secret_id: Uuid,
        secret_ref: &str,
        existing: Option<&ExistingCarrierSecret>,
    ) -> bool {
        secret_id == self.secret_id
            && secret_ref == format!("docker/{}/carrier/{}", self.workshop, self.storage_id)
            && existing.map(|row| (row.version, row.secret_ref.as_str()))
                == self
                    .existing_version
                    .zip(self.existing_reference.as_deref())
    }

    /// Verifies the exact row captured for an admitted deletion.
    pub fn matches_delete(&self, existing: &ExistingCarrierSecret) -> bool {
        existing.id == self.secret_id
            && self.existing_version == Some(existing.version)
            && self.existing_reference.as_deref() == Some(existing.secret_ref.as_str())
            && self.existing_state.as_deref() == Some(existing.state.as_str())
            && self.existing_provider.as_deref() == Some(existing.provider.as_str())
            && self.existing_environment.as_deref() == Some(existing.environment.as_str())
            && self.existing_company_id == Some(existing.company_id)
            && self.existing_carrier_id == Some(existing.carrier_id)
    }
}

/// Narrow unscoped reader used only after tenant-bridge authentication.
#[derive(Clone)]
pub struct CarrierSecretResolver {
    store: Store,
}

impl CarrierSecretResolver {
    /// Constructs an exact carrier-reference resolver.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Resolves an exact reference constrained by carrier and module lifecycle.
    pub async fn resolve_reference(
        &self,
        query: &ResolveReference,
    ) -> Result<Option<String>, PersistenceError> {
        sqlx::query_scalar::<_, String>(
            "select cs.secret_ref from control.carrier_secrets cs
              join control.workshop_modules wm
                on wm.workshop_id=cs.workshop_id and wm.module_key=$6
             where cs.workshop_id=$1 and cs.company_id=$2 and cs.carrier_id=$3
               and cs.secret_ref=$4 and cs.environment=$5 and cs.provider=$7
               and cs.state=any($8) and wm.state=any($9)",
        )
        .bind(query.workshop_id)
        .bind(query.company_id)
        .bind(query.carrier_id)
        .bind(&query.secret_ref)
        .bind(&query.environment)
        .bind(query.module)
        .bind(&query.provider)
        .bind(query.secret_states)
        .bind(query.module_states)
        .fetch_optional(self.store.pool())
        .await
        .map_err(PersistenceError::from)
    }
}

/// Exact, validated carrier-reference lookup constraints.
pub struct ResolveReference {
    /// Workshop authenticated by the tenant bridge.
    workshop_id: Uuid,
    /// Odoo company identifier.
    company_id: i64,
    /// Odoo delivery-carrier identifier.
    carrier_id: i64,
    /// Exact opaque runtime-secret reference.
    secret_ref: String,
    /// Exact provider environment.
    environment: String,
    /// Required provider module.
    module: &'static str,
    /// Exact provider name.
    provider: String,
    /// Permitted credential lifecycle states.
    secret_states: &'static [&'static str],
    /// Permitted module lifecycle states.
    module_states: &'static [&'static str],
}

impl ResolveReference {
    /// Constructs closed lifecycle constraints from an authenticated request.
    pub fn new(
        workshop_id: Uuid,
        company_id: i64,
        carrier_id: i64,
        secret_ref: String,
        environment: String,
        purpose: &str,
        provider: String,
    ) -> Option<Self> {
        let module = match provider.as_str() {
            "boxtal" => "shipping-boxtal",
            "sendcloud" => "shipping-sendcloud",
            _ => return None,
        };
        let (secret_states, module_states) = match purpose {
            "provider_operation" => (&["active"][..], &["enabled"][..]),
            "cancellation"
            | "document_recovery"
            | "reconciliation"
            | "tracking_lookup"
            | "webhook_verification"
            | "webhook_processing" => (&["active"][..], &["enabled", "restricted"][..]),
            "webhook_suspension" => (&["active"][..], &["restricting"][..]),
            "webhook_reactivation" => (&["suspended"][..], &["installing"][..]),
            _ => return None,
        };
        if workshop_id.is_nil()
            || company_id <= 0
            || carrier_id <= 0
            || !matches!(environment.as_str(), "test" | "production")
        {
            return None;
        }
        Some(Self {
            workshop_id,
            company_id,
            carrier_id,
            secret_ref,
            environment,
            module,
            provider,
            secret_states,
            module_states,
        })
    }
}

/// Exact logical and physical binding written by one prepared upsert.
pub struct CarrierBinding<'a> {
    /// Stable logical carrier-secret identifier.
    pub secret_id: Uuid,
    /// Exact opaque runtime-secret reference returned by storage.
    pub secret_ref: &'a str,
    /// Closed provider identifier.
    pub provider: &'a str,
    /// Exact provider environment.
    pub environment: &'a str,
    /// Odoo company identifier.
    pub company_id: i64,
    /// Odoo delivery-carrier identifier.
    pub carrier_id: i64,
}

fn require_workshop(
    transaction: &WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<(), PersistenceError> {
    if transaction.workshop_id() == workshop_id {
        Ok(())
    } else {
        Err(PersistenceError::Authorization)
    }
}

/// Revalidates exact workshop authority while retaining a shared membership lock.
pub async fn revalidate_scope(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    actor: Uuid,
    role: WorkshopRole,
    epoch: i32,
    permission: WorkshopPermission,
) -> Result<ScopeValidation, PersistenceError> {
    require_workshop(transaction, workshop_id)?;
    let row = sqlx::query_as::<_, (String, i32)>(
        "select role,authority_epoch from control.memberships
          where workshop_id=$1 and user_id=$2 and status='active' for share",
    )
    .bind(workshop_id)
    .bind(actor)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    let Some((role_value, current_epoch)) = row else {
        return Ok(ScopeValidation::NotFound);
    };
    let Ok(current_role) = WorkshopRole::from_str(&role_value) else {
        return Ok(ScopeValidation::ContractDrift);
    };
    if current_role == role && current_epoch == epoch && current_role.allows(permission) {
        Ok(ScopeValidation::Current)
    } else {
        Ok(ScopeValidation::Stale)
    }
}

/// Lists non-deleted carrier-secret metadata in one tenant transaction.
pub async fn list(
    transaction: &mut WorkshopTransaction<'_>,
) -> Result<Vec<CarrierSecretRow>, PersistenceError> {
    sqlx::query_as::<_, (Uuid, String, String, String, i64, i64, i64, String)>(
        "select id,secret_ref,provider,environment,company_id,carrier_id,version,state
           from control.carrier_secrets where workshop_id=$1 and state<>'deleted'
           order by provider,environment,carrier_id",
    )
    .bind(transaction.workshop_id())
    .fetch_all(&mut **transaction)
    .await
    .map(|rows| {
        rows.into_iter()
            .map(|row| CarrierSecretRow {
                id: row.0,
                secret_ref: row.1,
                provider: row.2,
                environment: row.3,
                company_id: row.4,
                carrier_id: row.5,
                version: row.6,
                state: row.7,
            })
            .collect()
    })
    .map_err(PersistenceError::from)
}

/// Loads the workshop Odoo endpoint after durable authority revalidation.
pub async fn odoo_endpoint(
    transaction: &mut WorkshopTransaction<'_>,
) -> Result<Option<ServiceEndpoint>, PersistenceError> {
    crate::service_instances::find_scoped(transaction, "odoo").await
}

/// Locks and checks an exact shipping provider module.
pub async fn module_enabled(
    transaction: &mut WorkshopTransaction<'_>,
    module: &str,
) -> Result<bool, PersistenceError> {
    sqlx::query_scalar::<_, String>(
        "select state from control.workshop_modules
          where workshop_id=$1 and module_key=$2 for share",
    )
    .bind(transaction.workshop_id())
    .bind(module)
    .fetch_optional(&mut **transaction)
    .await
    .map(|state| state.as_deref() == Some("enabled"))
    .map_err(PersistenceError::from)
}

/// Locks an exact carrier binding selected by its immutable logical identity.
pub async fn existing_by_identity(
    transaction: &mut WorkshopTransaction<'_>,
    provider: &str,
    environment: &str,
    company_id: i64,
    carrier_id: i64,
) -> Result<Option<ExistingCarrierSecret>, PersistenceError> {
    let row = sqlx::query_as::<_, (Uuid, i64, String, Option<String>, String, String, String, i64, i64)>(
        "select id,version,secret_ref,cleanup_pending_ref,state,provider,environment,company_id,carrier_id
           from control.carrier_secrets where workshop_id=$1 and provider=$2
            and environment=$3 and company_id=$4 and carrier_id=$5 for update",
    ).bind(transaction.workshop_id()).bind(provider).bind(environment).bind(company_id).bind(carrier_id)
     .fetch_optional(&mut **transaction).await.map_err(PersistenceError::from)?;
    Ok(row.map(existing_from_row))
}

/// Locks an exact carrier binding selected by public identifier.
pub async fn existing_by_id(
    transaction: &mut WorkshopTransaction<'_>,
    secret_id: Uuid,
) -> Result<Option<ExistingCarrierSecret>, PersistenceError> {
    let row = sqlx::query_as::<_, (Uuid, i64, String, Option<String>, String, String, String, i64, i64)>(
        "select id,version,secret_ref,cleanup_pending_ref,state,provider,environment,company_id,carrier_id
           from control.carrier_secrets where workshop_id=$1 and id=$2 for update",
    ).bind(transaction.workshop_id()).bind(secret_id).fetch_optional(&mut **transaction).await.map_err(PersistenceError::from)?;
    Ok(row.map(existing_from_row))
}

fn existing_from_row(
    row: (
        Uuid,
        i64,
        String,
        Option<String>,
        String,
        String,
        String,
        i64,
        i64,
    ),
) -> ExistingCarrierSecret {
    ExistingCarrierSecret {
        id: row.0,
        version: row.1,
        secret_ref: row.2,
        cleanup_pending_ref: row.3,
        state: row.4,
        provider: row.5,
        environment: row.6,
        company_id: row.7,
        carrier_id: row.8,
    }
}

/// Binds an admitted row into an opaque, exact completion capability.
pub async fn bind_prepared(
    transaction: &mut WorkshopTransaction<'_>,
    binding: PreparedCarrierBinding<'_>,
) -> Result<PreparedCarrierMutation, CarrierPersistenceError> {
    let digest = request_digest(binding.semantic)?;
    let kind = binding.kind.command_kind();
    let scope = match binding.kind {
        CarrierMutationKind::Upsert => {
            format!("workshop:{}:carrier-secrets", transaction.workshop_id())
        }
        CarrierMutationKind::Delete => format!(
            "workshop:{}:carrier-secret:{}",
            transaction.workshop_id(),
            binding.secret_id
        ),
    };
    let matched: bool = sqlx::query_scalar(
        "select exists(select 1 from control.commands where id=$1 and actor_user_id=$2
          and scope=$3 and command_kind=$4 and request_digest=$5 and state='admitted')",
    )
    .bind(binding.command_id)
    .bind(binding.actor)
    .bind(&scope)
    .bind(kind)
    .bind(digest.as_slice())
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    if !matched {
        return Err(CarrierPersistenceError::InvalidBinding);
    }
    Ok(PreparedCarrierMutation {
        command_id: binding.command_id,
        actor: binding.actor,
        workshop: transaction.workshop_id(),
        kind,
        scope,
        request_digest: digest,
        reconciliation: binding.reconciliation,
        secret_id: binding.secret_id,
        storage_id: binding.storage_id,
        existing_version: binding.existing.map(|row| row.version),
        existing_reference: binding.existing.map(|row| row.secret_ref.clone()),
        existing_state: binding.existing.map(|row| row.state.clone()),
        existing_provider: binding.existing.map(|row| row.provider.clone()),
        existing_environment: binding.existing.map(|row| row.environment.clone()),
        existing_company_id: binding.existing.map(|row| row.company_id),
        existing_carrier_id: binding.existing.map(|row| row.carrier_id),
    })
}

/// Atomically writes one exact binding and completes its durable command.
pub async fn finalize_upsert(
    transaction: &mut WorkshopTransaction<'_>,
    prepared: PreparedCarrierMutation,
    existing: Option<&ExistingCarrierSecret>,
    binding: CarrierBinding<'_>,
) -> Result<Value, CarrierPersistenceError> {
    validate_prepared(transaction, &prepared, "carrier-secret.upsert")?;
    let version = if let Some(old) = existing {
        if old.id != binding.secret_id
            || old.provider != binding.provider
            || old.environment != binding.environment
            || old.company_id != binding.company_id
            || old.carrier_id != binding.carrier_id
        {
            return Err(CarrierPersistenceError::InvalidBinding);
        }
        sqlx::query_scalar::<_, i64>(
            "update control.carrier_secrets set version=version+1,secret_ref=$2,
                    cleanup_pending_ref=$3,state='active',rotated_at=now(),deleted_at=null
              where id=$1 and workshop_id=$4 and version=$5 and secret_ref=$6
                and provider=$7 and environment=$8 and company_id=$9 and carrier_id=$10
              returning version",
        )
        .bind(binding.secret_id)
        .bind(binding.secret_ref)
        .bind(&old.secret_ref)
        .bind(prepared.workshop)
        .bind(old.version)
        .bind(&old.secret_ref)
        .bind(binding.provider)
        .bind(binding.environment)
        .bind(binding.company_id)
        .bind(binding.carrier_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(CarrierPersistenceError::InvalidBinding)?
    } else {
        sqlx::query_scalar::<_, i64>(
            "insert into control.carrier_secrets(id,workshop_id,provider,environment,company_id,
               carrier_id,secret_ref,created_by) values($1,$2,$3,$4,$5,$6,$7,$8) returning version",
        )
        .bind(binding.secret_id)
        .bind(prepared.workshop)
        .bind(binding.provider)
        .bind(binding.environment)
        .bind(binding.company_id)
        .bind(binding.carrier_id)
        .bind(binding.secret_ref)
        .bind(prepared.actor)
        .fetch_one(&mut **transaction)
        .await
        .map_err(PersistenceError::from)?
    };
    let response = json!({"id":binding.secret_id,"secret_ref":binding.secret_ref,"provider":binding.provider,
        "environment":binding.environment,"company_id":binding.company_id,"carrier_id":binding.carrier_id,
        "version":version,"state":"active"});
    audit_and_complete(
        transaction,
        &prepared,
        if existing.is_some() {
            "carrier-secret.rotate"
        } else {
            "carrier-secret.create"
        },
        binding.secret_id,
        &response,
    )
    .await?;
    Ok(response)
}

/// Atomically tombstones one exact binding and completes its durable command.
pub async fn finalize_delete(
    transaction: &mut WorkshopTransaction<'_>,
    prepared: PreparedCarrierMutation,
    existing: &ExistingCarrierSecret,
) -> Result<Value, CarrierPersistenceError> {
    validate_prepared(transaction, &prepared, "carrier-secret.delete")?;
    if !prepared.matches_delete(existing) {
        return Err(CarrierPersistenceError::InvalidBinding);
    }
    if existing.state != "deleted" {
        let changed = sqlx::query(
            "update control.carrier_secrets set state='deleted',deleted_at=now(),version=version+1
              where id=$1 and workshop_id=$2 and version=$3 and secret_ref=$4 and provider=$5
                and environment=$6 and company_id=$7 and carrier_id=$8",
        )
        .bind(existing.id)
        .bind(prepared.workshop)
        .bind(existing.version)
        .bind(&existing.secret_ref)
        .bind(&existing.provider)
        .bind(&existing.environment)
        .bind(existing.company_id)
        .bind(existing.carrier_id)
        .execute(&mut **transaction)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected();
        if changed != 1 {
            return Err(CarrierPersistenceError::InvalidBinding);
        }
    }
    let response = json!({"id":existing.id,"deleted":true});
    audit_and_complete(
        transaction,
        &prepared,
        "carrier-secret.delete",
        existing.id,
        &response,
    )
    .await?;
    Ok(response)
}

fn validate_prepared(
    transaction: &WorkshopTransaction<'_>,
    prepared: &PreparedCarrierMutation,
    kind: &'static str,
) -> Result<(), CarrierPersistenceError> {
    if transaction.workshop_id() == prepared.workshop && prepared.kind == kind {
        Ok(())
    } else {
        Err(CarrierPersistenceError::InvalidBinding)
    }
}

async fn audit_and_complete(
    transaction: &mut WorkshopTransaction<'_>,
    prepared: &PreparedCarrierMutation,
    action: &str,
    target: Uuid,
    response: &Value,
) -> Result<(), CarrierPersistenceError> {
    let inserted = sqlx::query(
        "insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,
           target_type,target_id,correlation_id,outcome,detail)
         select $1,(select audit_subject_id from control.users where id=$2),$3,$4,
                'carrier-secret',$5,$6,'succeeded',jsonb_build_object('command_id',$7,
                'request_digest',encode(command.request_digest,'hex'),'result_class','succeeded')
           from control.commands command where command.id=$7 and command.actor_user_id=$2
            and command.scope=$8 and command.command_kind=$9 and command.state='admitted'",
    )
    .bind(Uuid::new_v4())
    .bind(prepared.actor)
    .bind(prepared.workshop)
    .bind(action)
    .bind(target.to_string())
    .bind(Uuid::new_v4())
    .bind(prepared.command_id)
    .bind(&prepared.scope)
    .bind(prepared.kind)
    .execute(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?
    .rows_affected();
    if inserted != 1 {
        return Err(CarrierPersistenceError::InvalidBinding);
    }
    transaction
        .complete_command(
            prepared.command_id,
            CommandResult {
                operation_id: None,
                response_status: 200,
                response_body: Some(response),
                result_ref: None,
            },
        )
        .await?;
    Ok(())
}

/// Clears a stale reference only when the exact cleanup ownership still matches.
pub async fn clear_cleanup(
    transaction: &mut WorkshopTransaction<'_>,
    id: Uuid,
    reference: &str,
) -> Result<bool, PersistenceError> {
    sqlx::query(
        "update control.carrier_secrets set cleanup_pending_ref=null
                 where id=$1 and workshop_id=$2 and cleanup_pending_ref=$3",
    )
    .bind(id)
    .bind(transaction.workshop_id())
    .bind(reference)
    .execute(&mut **transaction)
    .await
    .map(|result| result.rows_affected() == 1)
    .map_err(PersistenceError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_construction_is_closed_to_canonical_lifecycle_purposes() {
        let workshop = Uuid::new_v4();
        assert!(
            ResolveReference::new(
                workshop,
                1,
                2,
                "docker/ref".into(),
                "test".into(),
                "provider_operation",
                "boxtal".into()
            )
            .is_some()
        );
        assert!(
            ResolveReference::new(
                workshop,
                1,
                2,
                "docker/ref".into(),
                "test".into(),
                "deleted_export",
                "boxtal".into()
            )
            .is_none()
        );
        assert!(
            ResolveReference::new(
                workshop,
                1,
                2,
                "docker/ref".into(),
                "test".into(),
                "provider_operation",
                "unknown".into()
            )
            .is_none()
        );
    }
}
