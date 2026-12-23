//! Durable webshop custom-domain reconciliation transitions.

use control_domain::IntegrationError;
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

use super::route_projection::{self, CommittedRouteProjection};
use super::{LeasedOperation, PersistenceError, TenantStore};

/// Bounded failure while advancing durable custom-domain state.
#[derive(Debug, Error)]
pub enum DomainPersistenceError {
    /// PostgreSQL rejected or failed the request.
    #[error("custom-domain persistence request failed")]
    Persistence(#[from] PersistenceError),
    /// The exact operation attempt no longer owns route authority.
    #[error("custom-domain operation lease was lost")]
    LeaseLost,
    /// Durable state disagrees with the operation contract.
    #[error("custom-domain durable contract drift")]
    ContractDrift,
    /// The operation-owned domain was not found.
    #[error("custom-domain record was not found")]
    NotFound,
}

fn route_error(error: IntegrationError) -> DomainPersistenceError {
    match error {
        IntegrationError::UnknownOutcome => DomainPersistenceError::LeaseLost,
        IntegrationError::ContractDrift => DomainPersistenceError::ContractDrift,
        IntegrationError::NotFound => DomainPersistenceError::NotFound,
        IntegrationError::Unauthorized
        | IntegrationError::Rejected
        | IntegrationError::RateLimited { .. }
        | IntegrationError::Unavailable
        | IntegrationError::TooLarge => {
            DomainPersistenceError::Persistence(PersistenceError::Unavailable)
        }
    }
}

/// Requested custom-domain transition.
#[derive(Clone, Copy)]
pub enum DomainAction {
    /// Activate the custom hostname.
    Activate,
    /// Remove the custom hostname and restore the platform route.
    Disconnect,
}

/// Coherent domain and route inputs locked for one operation attempt.
pub struct DomainSnapshot {
    /// Durable domain identifier.
    pub id: Uuid,
    /// Exact hostname expected from the provider.
    pub hostname: String,
    /// Existing provider identifier.
    pub provider_ref: Option<String>,
    /// Requested transition.
    pub action: DomainAction,
    /// Committed route projection required before disconnect effects.
    pub route: Option<CommittedRouteProjection>,
}

/// Result of advancing the bounded provider-deletion state machine.
pub struct ProviderDeletionAdvance {
    /// Durable deletion state.
    pub state: ProviderDeletionState,
    /// Whether this exact attempt owns permission to dispatch deletion.
    pub dispatch_authorized: bool,
}

fn provider_deletion_advance(
    state: &str,
    dispatch_authorized: bool,
) -> Result<ProviderDeletionAdvance, DomainPersistenceError> {
    let state = ProviderDeletionState::parse(state)?;
    if dispatch_authorized && state != ProviderDeletionState::DeleteDispatched {
        return Err(DomainPersistenceError::ContractDrift);
    }
    Ok(ProviderDeletionAdvance {
        state,
        dispatch_authorized,
    })
}

/// Closed durable provider-deletion state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderDeletionState {
    /// A provider observation is required.
    ObservationRequired,
    /// The provider still exposes the hostname.
    ObservedPresent,
    /// A delete request was durably authorized and dispatched.
    DeleteDispatched,
    /// Provider absence was confirmed.
    AbsenceConfirmed,
    /// The bounded observation or dispatch budget was exhausted.
    BudgetExhausted,
}

impl ProviderDeletionState {
    fn parse(value: &str) -> Result<Self, DomainPersistenceError> {
        match value {
            "observation_required" => Ok(Self::ObservationRequired),
            "observed_present" => Ok(Self::ObservedPresent),
            "delete_dispatched" => Ok(Self::DeleteDispatched),
            "absence_confirmed" => Ok(Self::AbsenceConfirmed),
            "budget_exhausted" => Ok(Self::BudgetExhausted),
            _ => Err(DomainPersistenceError::ContractDrift),
        }
    }
}

/// Closed transition requested from the provider-deletion state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderDeletionAction {
    /// Start or resume deletion reconciliation.
    Begin,
    /// Record that the provider still exposes the hostname.
    ObservePresent,
    /// Record that the provider confirms absence.
    ObserveAbsent,
    /// Claim permission for one delete request.
    DispatchDelete,
}

impl ProviderDeletionAction {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Begin => "begin",
            Self::ObservePresent => "observe_present",
            Self::ObserveAbsent => "observe_absent",
            Self::DispatchDelete => "dispatch_delete",
        }
    }
}

/// Values persisted from one custom-hostname provider observation.
pub struct DomainObservation<'a> {
    /// Provider hostname identifier.
    pub provider_ref: &'a str,
    /// Derived durable domain state.
    pub next_state: &'a str,
    /// Whether provider DNS is ready.
    pub hostname_ready: bool,
    /// Derived certificate state.
    pub certificate_state: &'a str,
    /// Provider validation records.
    pub validation_records: Value,
    /// Bounded provider failure class.
    pub error_class: Option<&'a str>,
}

/// Loads and locks one operation-owned domain after locking route authority.
pub async fn load_snapshot(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    domain_id: Uuid,
    tenant_domain: &str,
) -> Result<DomainSnapshot, DomainPersistenceError> {
    let mut transaction = tenant_store.begin_repeatable_read(workshop_id).await?;
    route_projection::lock_authority(&mut transaction, operation)
        .await
        .map_err(route_error)?;
    let row = sqlx::query_as::<_, (String, Option<String>, Option<time::OffsetDateTime>, String)>("select hostname,provider_ref,ownership_verified_at,desired_state from control.webshop_domains where id=$1 and workshop_id=$2 and operation_id=$3 for update")
        .bind(domain_id).bind(workshop_id).bind(operation.id).fetch_optional(&mut *transaction).await.map_err(PersistenceError::from)?.ok_or(DomainPersistenceError::NotFound)?;
    let action = if row.3 == "disconnected" {
        DomainAction::Disconnect
    } else if row.2.is_some() && row.3 == "active" {
        DomainAction::Activate
    } else {
        return Err(DomainPersistenceError::ContractDrift);
    };
    let route = if matches!(action, DomainAction::Disconnect) {
        Some(
            route_projection::materialize(
                &mut transaction,
                operation,
                tenant_domain,
                operation
                    .payload
                    .get("restore_platform_canonical")
                    .and_then(Value::as_bool)
                    == Some(true),
            )
            .await
            .map_err(route_error)?,
        )
    } else {
        None
    };
    let route = match route {
        Some(route) => Some(route_projection::commit_projection(transaction, route).await?),
        None => {
            transaction.commit().await?;
            None
        }
    };
    Ok(DomainSnapshot {
        id: domain_id,
        hostname: row.0,
        provider_ref: row.1,
        action,
        route,
    })
}

/// Advances the bounded provider deletion state machine.
pub async fn advance_provider_deletion(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    snapshot: &DomainSnapshot,
    provider_ref: &str,
    action: ProviderDeletionAction,
) -> Result<ProviderDeletionAdvance, DomainPersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    let row = sqlx::query_as::<_, (String, i32, i32, bool)>("select deletion_state,observation_count,delete_dispatch_count,dispatch_authorized from control.advance_webshop_domain_provider_deletion($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(operation.id).bind(operation.attempt).bind(&operation.leased_by).bind(workshop_id).bind(snapshot.id).bind(provider_ref).bind(&snapshot.hostname).bind(action.as_str())
        .fetch_one(&mut *transaction).await.map_err(PersistenceError::from)?;
    transaction.commit().await?;
    provider_deletion_advance(&row.0, row.3)
}

/// Records a provider observation and optionally materializes its route.
pub async fn record_observation(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    snapshot: &DomainSnapshot,
    observation: DomainObservation<'_>,
    tenant_domain: &str,
) -> Result<Option<CommittedRouteProjection>, DomainPersistenceError> {
    let mut transaction = tenant_store.begin_repeatable_read(workshop_id).await?;
    route_projection::lock_authority(&mut transaction, operation)
        .await
        .map_err(route_error)?;
    let canonical = sqlx::query_scalar::<_, bool>("update control.webshop_domains set provider_ref=$4,state=$5,dns_state=case when $6 then 'verified' else 'pending' end,certificate_state=$7,edge_verification_records=$8,dns_observed_at=case when $6 then now() else dns_observed_at end,certificate_observed_at=case when $7='active' then now() else certificate_observed_at end,last_health_checked_at=now(),last_error_class=$9,updated_at=now(),version=version+1 where id=$1 and workshop_id=$2 and operation_id=$3 and desired_state='active' returning canonical")
        .bind(snapshot.id).bind(workshop_id).bind(operation.id).bind(observation.provider_ref).bind(observation.next_state).bind(observation.hostname_ready).bind(observation.certificate_state).bind(observation.validation_records).bind(observation.error_class)
        .fetch_optional(&mut *transaction).await.map_err(PersistenceError::from)?.ok_or(DomainPersistenceError::LeaseLost)?;
    let route = if observation.next_state == "testing" {
        Some(
            route_projection::materialize(&mut transaction, operation, tenant_domain, canonical)
                .await
                .map_err(route_error)?,
        )
    } else {
        None
    };
    match route {
        Some(route) => route_projection::commit_projection(transaction, route)
            .await
            .map(Some)
            .map_err(Into::into),
        None => {
            transaction.commit().await?;
            Ok(None)
        }
    }
}

/// Records an action-required outcome while the exact route authority is held.
pub async fn record_action_required(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    domain_id: Uuid,
    failure_class: &str,
) -> Result<(), DomainPersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    route_projection::lock_authority(&mut transaction, operation)
        .await
        .map_err(route_error)?;
    let changed = sqlx::query("update control.webshop_domains set state='action_required',last_error_class=$4,last_health_checked_at=now(),updated_at=now(),version=version+1 where id=$1 and workshop_id=$2 and operation_id=$3 and state<>'disconnected'")
        .bind(domain_id).bind(workshop_id).bind(operation.id).bind(failure_class).execute(&mut *transaction).await.map_err(PersistenceError::from)?.rows_affected();
    if changed != 1 {
        return Err(DomainPersistenceError::LeaseLost);
    }
    transaction.commit().await.map_err(Into::into)
}

/// Finalizes an activate or disconnect transition after external evidence.
pub async fn finalize(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    domain_id: Uuid,
    action: DomainAction,
) -> Result<(), DomainPersistenceError> {
    let mut transaction = tenant_store.begin(workshop_id).await?;
    route_projection::lock_authority(&mut transaction, operation)
        .await
        .map_err(route_error)?;
    let query = match action {
        DomainAction::Activate => {
            "update control.webshop_domains set state='active',last_error_class=null,last_health_checked_at=now(),updated_at=now(),version=version+1 where id=$1 and workshop_id=$2 and operation_id=$3 and state='testing'"
        }
        DomainAction::Disconnect => {
            "update control.webshop_domains set state='disconnected',disconnected_at=now(),provider_ref=null,certificate_state='pending',edge_verification_records='[]'::jsonb,redirect_target=null,last_error_class=null,last_health_checked_at=now(),updated_at=now(),version=version+1 where id=$1 and workshop_id=$2 and operation_id=$3 and desired_state='disconnected'"
        }
    };
    let changed = sqlx::query(query)
        .bind(domain_id)
        .bind(workshop_id)
        .bind(operation.id)
        .execute(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .rows_affected();
    if changed != 1 {
        return Err(DomainPersistenceError::LeaseLost);
    }
    transaction.commit().await.map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use serde_json::json;

    #[test]
    fn provider_deletion_state_is_closed_and_dispatch_authority_is_consistent() {
        assert!(matches!(
            provider_deletion_advance("delete_dispatched", true),
            Ok(ProviderDeletionAdvance {
                state: ProviderDeletionState::DeleteDispatched,
                dispatch_authorized: true
            })
        ));
        assert!(matches!(
            provider_deletion_advance("new_provider_state", false),
            Err(DomainPersistenceError::ContractDrift)
        ));
        assert!(matches!(
            provider_deletion_advance("observation_required", true),
            Err(DomainPersistenceError::ContractDrift)
        ));
    }

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn cross_workshop_domain_is_rejected_by_the_tenant_capability() {
        let database_url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for disposable PostgreSQL");
        let store = Store::connect(&database_url).await.unwrap();
        let mut migrator = sqlx::migrate!("../../migrations");
        migrator.dangerous_set_table_name("public._sqlx_migrations");
        migrator.run(store.pool()).await.unwrap();
        let user_id = Uuid::new_v4();
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(user_id)
            .bind(format!("domain-capability-{user_id}@example.test"))
            .execute(store.pool())
            .await
            .unwrap();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        for workshop_id in [first, second] {
            sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Domain capability','Europe/Paris')")
                .bind(workshop_id)
                .bind(format!("domain-capability-{}", workshop_id.simple()))
                .execute(store.pool())
                .await
                .unwrap();
        }
        let leased_operation_id = Uuid::new_v4();
        let foreign_operation_id = Uuid::new_v4();
        let foreign_domain_id = Uuid::new_v4();
        sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,correlation_id,idempotency_key,state,attempt,leased_by,lease_expires_at) values($1,'webshop-domain.reconcile','tenant-reconciliation',$2,$3,$4,$5,'in_flight',1,'domain-owner',now()+interval '10 minutes')")
            .bind(leased_operation_id).bind(first).bind(json!({"domain_id":foreign_domain_id})).bind(Uuid::new_v4()).bind(format!("domain-capability:{leased_operation_id}"))
            .execute(store.pool()).await.unwrap();
        sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,correlation_id,idempotency_key,state,attempt,leased_by,lease_expires_at) values($1,'webshop-domain.reconcile','tenant-reconciliation',$2,$3,$4,$5,'in_flight',1,'foreign-domain-owner',now()+interval '10 minutes')")
            .bind(foreign_operation_id).bind(second).bind(json!({"domain_id":foreign_domain_id})).bind(Uuid::new_v4()).bind(format!("domain-capability:{foreign_operation_id}"))
            .execute(store.pool()).await.unwrap();
        sqlx::query("insert into control.webshop_domains(id,workshop_id,hostname,verification_name,verification_value,routing_target,state,desired_state,ownership_verified_at,operation_id,created_by) values($1,$2,$3,$4,$5,'shops.example.test','dns_pending','active',now(),$6,$7)")
            .bind(foreign_domain_id).bind(second).bind(format!("{}.example.test", foreign_domain_id.simple())).bind(format!("_mb-challenge.{}.example.test", foreign_domain_id.simple())).bind(format!("mb-verification={}", &foreign_domain_id.simple().to_string()[..32])).bind(foreign_operation_id).bind(user_id)
            .execute(store.pool()).await.unwrap();
        let operation = LeasedOperation {
            id: leased_operation_id,
            kind: "webshop-domain.reconcile".into(),
            workshop_id: Some(first),
            target_user_id: None,
            desired_epoch: None,
            payload: json!({"domain_id":foreign_domain_id}),
            attempt: 1,
            max_attempts: 12,
            leased_by: "domain-owner".into(),
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        };
        let result = load_snapshot(
            &store.worker_tenant_scope(),
            first,
            &operation,
            foreign_domain_id,
            "example.test",
        )
        .await;
        assert!(matches!(result, Err(DomainPersistenceError::NotFound)));
    }
}
