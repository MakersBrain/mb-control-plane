//! Durable webshop dashboard and onboarding workflows used by the HTTP API.

use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PersistenceError, TenantStore, WorkshopTransaction};

/// Platform routing facts displayed by the webshop dashboard.
#[derive(Debug)]
pub struct WebshopRouteSnapshot {
    /// Stable workshop slug.
    pub workshop_slug: String,
    /// Public hostname of the primary Odoo database, when assigned.
    pub public_hostname: Option<String>,
    /// Current Odoo service health.
    pub service_health: String,
    /// Whether the webshop module is enabled.
    pub module_enabled: bool,
}

/// Persisted webshop-onboarding observation.
#[derive(Debug)]
pub struct WebshopOnboardingSnapshot {
    /// Persisted onboarding state.
    pub state: String,
    /// Odoo readiness observation.
    pub observation: Value,
    /// Bounded Odoo issue projection.
    pub odoo_issues: Value,
    /// Current reconciliation operation, when any.
    pub operation_id: Option<Uuid>,
    /// Current reconciliation operation state, when any.
    pub operation_state: Option<String>,
    /// Safe persisted failure class.
    pub last_error_class: Option<String>,
    /// Last observation time.
    pub last_checked_at: Option<OffsetDateTime>,
    /// Completion time.
    pub completed_at: Option<OffsetDateTime>,
    /// Optimistic concurrency version.
    pub version: i64,
}

/// One failed durable operation displayed by the dashboard.
#[derive(Debug)]
pub struct WebshopOperationIssue {
    /// Durable operation identifier.
    pub id: Uuid,
    /// Stable operation kind.
    pub kind: String,
    /// Safe persisted failure class.
    pub failure_class: Option<String>,
}

/// Aggregate attention state for one tenant-scoped resource family.
#[derive(Debug)]
pub struct WebshopAttentionSummary {
    /// Number of resources requiring attention.
    pub count: i64,
    /// One related reconciliation operation, when any.
    pub operation_id: Option<Uuid>,
    /// Safe aggregate failure class.
    pub failure_class: Option<String>,
}

/// Coherent durable input used to render the webshop dashboard.
#[derive(Debug)]
pub struct WebshopDashboardSnapshot {
    /// Platform routing and module facts.
    pub route: WebshopRouteSnapshot,
    /// Persisted onboarding row, when the workflow has started.
    pub onboarding: Option<WebshopOnboardingSnapshot>,
    /// Failed durable operations relevant to webshop readiness.
    pub operation_issues: Vec<WebshopOperationIssue>,
    /// Webshop domains requiring attention.
    pub domains: WebshopAttentionSummary,
    /// Sender domains requiring attention.
    pub email_domains: WebshopAttentionSummary,
    /// Transactional deliveries requiring attention.
    pub delivery_failures: i64,
}

/// Loads the complete durable webshop dashboard input.
pub async fn load_dashboard(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
) -> Result<Option<WebshopDashboardSnapshot>, PersistenceError> {
    // Every dashboard component must come from the same tenant-bound database
    // snapshot. In particular, do not move the apparently independent summary
    // reads back onto an unscoped pool: doing so can combine different committed
    // versions in one API response.
    let mut transaction = tenant_store.begin_repeatable_read(workshop_id).await?;
    let route = sqlx::query_as::<_, (String, Option<String>, String, bool)>(
        "select w.slug,d.public_hostname,coalesce(s.health,'failed'),
                exists(select 1 from control.workshop_modules m
                       where m.workshop_id=w.id and m.module_key='webshop' and m.state='enabled')
           from control.workshops w
           left join control.odoo_databases d on d.workshop_id=w.id and d.kind='primary' and d.deleted_at is null
           left join control.service_instances s on s.workshop_id=w.id and s.service='odoo'
          where w.id=$1",
    )
    .bind(workshop_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    let Some(route) = route else {
        transaction.commit().await?;
        return Ok(None);
    };
    let onboarding = sqlx::query_as::<
        _,
        (
            String,
            Value,
            Value,
            Option<Uuid>,
            Option<String>,
            Option<String>,
            Option<OffsetDateTime>,
            Option<OffsetDateTime>,
            i64,
        ),
    >(
        "select b.state,b.observation,b.odoo_issues,b.operation_id,o.state as operation_state,b.last_error_class,
                b.last_checked_at,b.completed_at,b.version
           from control.webshop_onboarding b
           left join control.operations o on o.id=b.operation_id
          where b.workshop_id=$1",
    )
    .bind(workshop_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?
    .map(|row| WebshopOnboardingSnapshot {
        state: row.0,
        observation: row.1,
        odoo_issues: row.2,
        operation_id: row.3,
        operation_state: row.4,
        last_error_class: row.5,
        last_checked_at: row.6,
        completed_at: row.7,
        version: row.8,
    });
    let operation_issues = sqlx::query_as::<_, (Uuid, String, Option<String>)>(
        "select id,kind,failure_class from control.operations
          where workshop_id=$1 and state='dead_letter'
            and kind in ('module.enable','module.restrict','webshop-domain.reconcile',
                         'webshop-email-domain.reconcile','webshop-onboarding.reconcile')
          order by created_at desc limit 25",
    )
    .bind(workshop_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?
    .into_iter()
    .map(|row| WebshopOperationIssue {
        id: row.0,
        kind: row.1,
        failure_class: row.2,
    })
    .collect();

    let domains = sqlx::query_as::<_, (i64, Option<Uuid>, Option<String>)>(
        "select count(*),(array_agg(operation_id) filter (where operation_id is not null))[1],max(last_error_class)
           from control.webshop_domains where workshop_id=$1 and state='action_required'",
    )
    .bind(workshop_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    let email_domains = sqlx::query_as::<_, (i64, Option<Uuid>, Option<String>)>(
        "select count(*),(array_agg(operation_id) filter (where operation_id is not null))[1],max(last_error_class)
           from control.webshop_email_domains where workshop_id=$1 and state='action_required'",
    )
    .bind(workshop_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    let delivery_failures = sqlx::query_scalar::<_, i64>(
        "select count(*) from control.outbox where workshop_id=$1
          and (state='dead_letter' or delivery_state in ('deferred','bounced','complained','suppressed'))",
    )
    .bind(workshop_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    transaction.commit().await?;

    Ok(Some(WebshopDashboardSnapshot {
        route: WebshopRouteSnapshot {
            workshop_slug: route.0,
            public_hostname: route.1,
            service_health: route.2,
            module_enabled: route.3,
        },
        onboarding,
        operation_issues,
        domains: WebshopAttentionSummary {
            count: domains.0,
            operation_id: domains.1,
            failure_class: domains.2,
        },
        email_domains: WebshopAttentionSummary {
            count: email_domains.0,
            operation_id: email_domains.1,
            failure_class: email_domains.2,
        },
        delivery_failures,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn dashboard_snapshot_is_tenant_scoped_and_missing_is_distinct() {
        let database_url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for disposable PostgreSQL");
        let store = Store::connect(&database_url).await.unwrap();
        let mut migrator = sqlx::migrate!("../../migrations");
        migrator.dangerous_set_table_name("public._sqlx_migrations");
        migrator.run(store.pool()).await.unwrap();

        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        for workshop_id in [first, second] {
            sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Dashboard snapshot','Europe/Paris')")
                .bind(workshop_id)
                .bind(format!("dashboard-snapshot-{}", workshop_id.simple()))
                .execute(store.pool())
                .await
                .unwrap();
        }

        let tenant_store = store.worker_tenant_scope();
        let snapshot = load_dashboard(&tenant_store, first)
            .await
            .unwrap()
            .expect("owned workshop snapshot");
        assert_eq!(
            snapshot.route.workshop_slug,
            format!("dashboard-snapshot-{}", first.simple())
        );
        assert!(snapshot.onboarding.is_none());

        let missing = load_dashboard(&tenant_store, Uuid::new_v4()).await;
        assert!(matches!(missing, Ok(None)));
    }
}

/// Returns whether the webshop module is currently enabled.
pub async fn webshop_enabled(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<bool, PersistenceError> {
    sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.workshop_modules
          where workshop_id=$1 and module_key='webshop' and state='enabled')",
    )
    .bind(workshop_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)
}

/// Creates the onboarding row when the workflow has not started yet.
pub async fn ensure_onboarding(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<(), PersistenceError> {
    sqlx::query(
        "insert into control.webshop_onboarding(workshop_id) values($1) on conflict do nothing",
    )
    .bind(workshop_id)
    .execute(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    Ok(())
}

/// Locks and returns the current onboarding version.
pub async fn lock_onboarding_version(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<i64, PersistenceError> {
    sqlx::query_scalar::<_, i64>(
        "select version from control.webshop_onboarding where workshop_id=$1 for update",
    )
    .bind(workshop_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)
}

/// Marks an admitted refresh operation as in progress.
pub async fn mark_refresh_started(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    operation_id: Uuid,
) -> Result<(), PersistenceError> {
    sqlx::query(
        "update control.webshop_onboarding
            set state=case when state='completed' then state else 'in_progress' end,
                operation_id=$2,last_error_class=null,started_at=coalesce(started_at,now()),
                updated_at=now(),version=version+1 where workshop_id=$1",
    )
    .bind(workshop_id)
    .bind(operation_id)
    .execute(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    Ok(())
}

/// Locked readiness evidence required to complete onboarding.
#[derive(Debug)]
pub struct WebshopCompletionReadiness {
    /// Persisted onboarding state.
    pub state: String,
    /// Odoo readiness observation.
    pub observation: Value,
    /// Bounded Odoo issues.
    pub odoo_issues: Value,
    /// Optimistic concurrency version.
    pub version: i64,
    /// Whether all platform dependencies are ready.
    pub platform_ready: bool,
    /// Number of durable blockers.
    pub blocking_count: i64,
}

/// Locks and loads all durable readiness evidence for completion.
pub async fn load_completion_readiness(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<Option<WebshopCompletionReadiness>, PersistenceError> {
    let current = sqlx::query_as::<_, (String, Value, Value, i64)>(
        "select state,observation,odoo_issues,version from control.webshop_onboarding
          where workshop_id=$1 for update",
    )
    .bind(workshop_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    let Some(current) = current else {
        return Ok(None);
    };
    let platform_ready = sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.workshop_modules where workshop_id=$1 and module_key='webshop' and state='enabled')
             and exists(select 1 from control.service_instances where workshop_id=$1 and service='odoo' and health='ready')
             and exists(select 1 from control.odoo_databases where workshop_id=$1 and kind='primary' and deleted_at is null and public_hostname is not null)",
    )
    .bind(workshop_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    let blocking_count = sqlx::query_scalar::<_, i64>(
        "select (select count(*) from control.operations where workshop_id=$1 and state='dead_letter'
                    and kind in ('module.enable','module.restrict','webshop-domain.reconcile','webshop-email-domain.reconcile','webshop-onboarding.reconcile'))
              + (select count(*) from control.webshop_domains where workshop_id=$1 and state='action_required')
              + (select count(*) from control.webshop_email_domains where workshop_id=$1 and state='action_required')
              + (select count(*) from control.outbox where workshop_id=$1 and (state='dead_letter' or delivery_state in ('deferred','bounced','complained','suppressed')))",
    )
    .bind(workshop_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    Ok(Some(WebshopCompletionReadiness {
        state: current.0,
        observation: current.1,
        odoo_issues: current.2,
        version: current.3,
        platform_ready,
        blocking_count,
    }))
}

/// Marks a ready onboarding workflow completed.
pub async fn mark_completed(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<(), PersistenceError> {
    sqlx::query("update control.webshop_onboarding set state='completed',completed_at=now(),updated_at=now(),version=version+1 where workshop_id=$1")
        .bind(workshop_id)
        .execute(&mut **transaction)
        .await
        .map_err(PersistenceError::from)?;
    Ok(())
}

/// Locked module state needed to admit webshop deactivation.
#[derive(Debug)]
pub struct WebshopDeactivationState {
    /// Current module state.
    pub state: String,
    /// Current operation, when any.
    pub operation_id: Option<Uuid>,
    /// Optimistic concurrency version.
    pub version: i64,
    /// Capability registry version.
    pub registry_version: i32,
    /// Selected application release.
    pub application_release_id: Option<String>,
    /// Entitlement version used for resolution.
    pub entitlement_version: Option<i64>,
    /// Resolved capability implementation.
    pub resolved_implementation: Value,
}

/// Locks the webshop module state for deactivation.
pub async fn load_deactivation_state(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<Option<WebshopDeactivationState>, PersistenceError> {
    sqlx::query_as::<
        _,
        (
            String,
            Option<Uuid>,
            i64,
            i32,
            Option<String>,
            Option<i64>,
            Value,
        ),
    >(
        "select state,operation_id,version,registry_version,application_release_id,
                entitlement_version,resolved_implementation
           from control.workshop_modules
          where workshop_id=$1 and module_key='webshop' for update",
    )
    .bind(workshop_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)
    .map(|row| {
        row.map(|row| WebshopDeactivationState {
            state: row.0,
            operation_id: row.1,
            version: row.2,
            registry_version: row.3,
            application_release_id: row.4,
            entitlement_version: row.5,
            resolved_implementation: row.6,
        })
    })
}

/// Transitions the expected enabled webshop module to restricting.
pub async fn mark_restricting(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    operation_id: Uuid,
    expected_version: i64,
) -> Result<bool, PersistenceError> {
    let changed = sqlx::query(
        "update control.workshop_modules
            set state='restricting',operation_id=$2,restriction_reason='merchant_deactivated',
                restriction_evidence=null,restricted_at=null,version=version+1
          where workshop_id=$1 and module_key='webshop' and state='enabled' and version=$3",
    )
    .bind(workshop_id)
    .bind(operation_id)
    .bind(expected_version)
    .execute(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?
    .rows_affected();
    Ok(changed == 1)
}
