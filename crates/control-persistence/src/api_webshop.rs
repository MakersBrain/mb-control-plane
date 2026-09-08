//! Durable webshop dashboard and onboarding workflows used by the HTTP API.

use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use control_domain::{OperationKind, WorkshopPermission, WorkshopRole};

use crate::api_commands::{
    CommandAdmission, CommandError, CommandResult, CommandTransaction, NewCommand,
};
use crate::{
    NewOperation, PersistenceError, Store, TenantStore, W3cTraceContext, WorkshopTransaction,
};

/// Exact middleware authority observed for a webshop mutation.
#[derive(Clone, Copy)]
pub struct WebshopAuthority {
    /// Workshop selected by the route.
    pub workshop_id: Uuid,
    /// Authenticated principal.
    pub principal_id: Uuid,
    /// Role observed by route authorization.
    pub role: WorkshopRole,
    /// Authority epoch observed by route authorization.
    pub authority_epoch: i32,
}

/// Durable inputs shared by webshop mutation workflows.
pub struct WebshopMutationInput<'a> {
    /// Exact route authority to revalidate transactionally.
    pub authority: WebshopAuthority,
    /// Optimistic concurrency version from `If-Match`.
    pub expected_version: i64,
    /// Validated idempotency key.
    pub idempotency_key: &'a str,
    /// Request correlation identifier.
    pub correlation_id: Uuid,
    /// Validated trace carrier persisted with asynchronous work.
    pub trace: W3cTraceContext,
}

/// Exact durable result of a webshop mutation.
#[derive(Debug)]
pub enum WebshopMutationOutcome {
    /// A completed command was replayed verbatim.
    Replay {
        /// Stored HTTP status.
        status: u16,
        /// Stored response body, when present.
        body: Option<Value>,
    },
    /// The same command is still executing.
    InProgress {
        /// Durable command identifier.
        command_id: Uuid,
        /// Related operation identifier, when already assigned.
        operation_id: Option<Uuid>,
    },
    /// A refresh operation was admitted.
    RefreshStarted {
        /// Newly admitted operation.
        operation_id: Uuid,
        /// Resulting onboarding version.
        version: i64,
    },
    /// Onboarding was synchronously completed.
    Completed {
        /// Resulting onboarding version.
        version: i64,
    },
    /// An already restricted module required no new operation.
    AlreadyRestricted {
        /// Existing restriction operation, when retained.
        operation_id: Option<Uuid>,
        /// Unchanged module version.
        version: i64,
    },
    /// A module-restriction operation was admitted.
    RestrictionStarted {
        /// Newly admitted operation.
        operation_id: Uuid,
        /// Resulting module version.
        version: i64,
    },
}

/// Bounded webshop mutation failure.
#[derive(Debug, thiserror::Error)]
pub enum WebshopWorkflowError {
    /// The exact current authority no longer exists.
    #[error("webshop authority was not found")]
    NotFound,
    /// The route authority is stale or insufficient.
    #[error("webshop action is forbidden")]
    Forbidden,
    /// Durable state conflicts with the requested transition.
    #[error("webshop action conflicts")]
    Conflict(&'static str),
    /// The optimistic concurrency precondition is stale.
    #[error("webshop precondition failed")]
    PreconditionFailed,
    /// Stored role data violates the closed role contract.
    #[error("stored webshop authority is invalid")]
    ContractDrift,
    /// Command admission failed.
    #[error(transparent)]
    Command(#[from] CommandError),
    /// PostgreSQL could not complete the workflow.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Complete tenant-scoped persistence capability for webshop mutations.
#[derive(Clone)]
pub struct WebshopPersistence {
    tenant_store: TenantStore,
}

impl WebshopPersistence {
    /// Constructs the least-capability webshop persistence boundary.
    #[must_use]
    pub fn new(tenant_store: TenantStore) -> Self {
        Self { tenant_store }
    }

    /// Loads the coherent dashboard snapshot for one tenant.
    pub async fn dashboard(
        &self,
        workshop_id: Uuid,
    ) -> Result<Option<WebshopDashboardSnapshot>, PersistenceError> {
        load_dashboard(&self.tenant_store, workshop_id).await
    }

    /// Atomically admits or replays an onboarding refresh.
    pub async fn refresh(
        &self,
        input: WebshopMutationInput<'_>,
    ) -> Result<WebshopMutationOutcome, WebshopWorkflowError> {
        let workshop = input.authority.workshop_id;
        let semantic = serde_json::json!({"workshop_id":workshop});
        let mut tx = self.tenant_store.begin(workshop).await?;
        lock_lifecycle(&mut tx, workshop).await?;
        require_authority(&mut tx, input.authority).await?;
        if !webshop_enabled(&mut tx, workshop).await? {
            return Err(WebshopWorkflowError::Conflict(
                "The webshop must be enabled first",
            ));
        }
        ensure_onboarding(&mut tx, workshop).await?;
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: input.authority.principal_id,
                scope: &format!("workshop:{workshop}:webshop-onboarding"),
                command_kind: "webshop-onboarding.refresh",
                idempotency_key: input.idempotency_key,
                semantic_request: &semantic,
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
                return Ok(WebshopMutationOutcome::Replay {
                    status: response_status,
                    body: response_body,
                });
            }
            CommandAdmission::InProgress {
                command_id,
                operation_id,
            } => {
                tx.commit().await?;
                return Ok(WebshopMutationOutcome::InProgress {
                    command_id,
                    operation_id,
                });
            }
        };
        let version = lock_onboarding_version(&mut tx, workshop).await?;
        if version != input.expected_version {
            return Err(WebshopWorkflowError::PreconditionFailed);
        }
        let operation_id = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: OperationKind::WebshopOnboardingReconcile,
                workshop_id: Some(workshop),
                target_user_id: None,
                desired_epoch: None,
                payload: &serde_json::json!({"version":version}),
                requested_by: Some(input.authority.principal_id),
                correlation_id: input.correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            input.trace,
        )
        .await?;
        mark_refresh_started(&mut tx, workshop, operation_id).await?;
        let next = version + 1;
        let response =
            serde_json::json!({"operation_id":operation_id,"state":"in_progress","version":next});
        audit_command(
            &mut tx,
            input.authority,
            "webshop-onboarding.refresh",
            "webshop-onboarding",
            &workshop.to_string(),
            input.correlation_id,
            command_id,
        )
        .await?;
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
        Ok(WebshopMutationOutcome::RefreshStarted {
            operation_id,
            version: next,
        })
    }

    /// Atomically completes ready webshop onboarding or replays its command.
    pub async fn complete(
        &self,
        input: WebshopMutationInput<'_>,
    ) -> Result<WebshopMutationOutcome, WebshopWorkflowError> {
        let workshop = input.authority.workshop_id;
        let semantic = serde_json::json!({"workshop_id":workshop,"complete":true});
        let mut tx = self.tenant_store.begin(workshop).await?;
        lock_lifecycle(&mut tx, workshop).await?;
        require_authority(&mut tx, input.authority).await?;
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: input.authority.principal_id,
                scope: &format!("workshop:{workshop}:webshop-onboarding"),
                command_kind: "webshop-onboarding.complete",
                idempotency_key: input.idempotency_key,
                semantic_request: &semantic,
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
                return Ok(WebshopMutationOutcome::Replay {
                    status: response_status,
                    body: response_body,
                });
            }
            CommandAdmission::InProgress {
                command_id,
                operation_id,
            } => {
                tx.commit().await?;
                return Ok(WebshopMutationOutcome::InProgress {
                    command_id,
                    operation_id,
                });
            }
        };
        let readiness = load_completion_readiness(&mut tx, workshop).await?.ok_or(
            WebshopWorkflowError::Conflict("Run the readiness check first"),
        )?;
        if readiness.version != input.expected_version {
            return Err(WebshopWorkflowError::PreconditionFailed);
        }
        if !completion_is_ready(&readiness) {
            return Err(WebshopWorkflowError::Conflict(
                "Resolve every readiness check and operational issue first",
            ));
        }
        mark_completed(&mut tx, workshop).await?;
        let next = readiness.version + 1;
        let response = serde_json::json!({"state":"completed","version":next});
        audit_command(
            &mut tx,
            input.authority,
            "webshop-onboarding.complete",
            "webshop-onboarding",
            &workshop.to_string(),
            input.correlation_id,
            command_id,
        )
        .await?;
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
        Ok(WebshopMutationOutcome::Completed { version: next })
    }

    /// Atomically admits or replays webshop module restriction.
    pub async fn deactivate(
        &self,
        input: WebshopMutationInput<'_>,
    ) -> Result<WebshopMutationOutcome, WebshopWorkflowError> {
        let workshop = input.authority.workshop_id;
        let semantic = serde_json::json!({"module_key":"webshop","reason":"merchant_deactivated"});
        let mut tx = self.tenant_store.begin(workshop).await?;
        require_authority(&mut tx, input.authority).await?;
        let command_id = match tx
            .admit_command(NewCommand {
                actor_user_id: input.authority.principal_id,
                scope: &format!("workshop:{workshop}:capability:webshop"),
                command_kind: "capability.deactivate",
                idempotency_key: input.idempotency_key,
                semantic_request: &semantic,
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
                return Ok(WebshopMutationOutcome::Replay {
                    status: response_status,
                    body: response_body,
                });
            }
            CommandAdmission::InProgress {
                command_id,
                operation_id,
            } => {
                tx.commit().await?;
                return Ok(WebshopMutationOutcome::InProgress {
                    command_id,
                    operation_id,
                });
            }
        };
        lock_lifecycle(&mut tx, workshop).await?;
        ensure_lifecycle_idle(&mut tx, workshop).await?;
        let current = load_deactivation_state(&mut tx, workshop).await?.ok_or(
            WebshopWorkflowError::Conflict("Enable the webshop before deactivating it"),
        )?;
        if current.version != input.expected_version {
            return Err(WebshopWorkflowError::PreconditionFailed);
        }
        if current.state == "restricted" {
            let response = serde_json::json!({"operation_id":current.operation_id,"version":input.expected_version,"state":"restricted"});
            tx.complete_command(
                command_id,
                CommandResult {
                    operation_id: current.operation_id,
                    response_status: 200,
                    response_body: Some(&response),
                    result_ref: None,
                },
            )
            .await?;
            tx.commit().await?;
            return Ok(WebshopMutationOutcome::AlreadyRestricted {
                operation_id: current.operation_id,
                version: input.expected_version,
            });
        }
        if current.state != "enabled" {
            return Err(WebshopWorkflowError::Conflict(
                "The webshop lifecycle is already changing",
            ));
        }
        let payload = serde_json::json!({
            "module_key":"webshop","reason":"merchant_deactivated",
            "registry_version":current.registry_version,"application_release_id":current.application_release_id,
            "entitlement_version":current.entitlement_version,"resolved_implementation":current.resolved_implementation
        });
        let operation_id = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: OperationKind::ModuleRestrict,
                workshop_id: Some(workshop),
                target_user_id: None,
                desired_epoch: None,
                payload: &payload,
                requested_by: Some(input.authority.principal_id),
                correlation_id: input.correlation_id,
                idempotency_key: &format!("command:{command_id}"),
            },
            input.trace,
        )
        .await?;
        if !mark_restricting(&mut tx, workshop, operation_id, input.expected_version).await? {
            return Err(WebshopWorkflowError::PreconditionFailed);
        }
        let next = input.expected_version + 1;
        let response =
            serde_json::json!({"operation_id":operation_id,"version":next,"state":"restricting"});
        audit_command(
            &mut tx,
            input.authority,
            "module.deactivate",
            "workshop_module",
            "webshop",
            input.correlation_id,
            command_id,
        )
        .await?;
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
        Ok(WebshopMutationOutcome::RestrictionStarted {
            operation_id,
            version: next,
        })
    }
}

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

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn webshop_mutations_are_serialized_atomic_and_replayable() {
        let database_url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for disposable PostgreSQL");
        let store = Store::connect(&database_url).await.unwrap();
        let mut migrator = sqlx::migrate!("../../migrations");
        migrator.dangerous_set_table_name("public._sqlx_migrations");
        migrator.run(store.pool()).await.unwrap();

        let actor = Uuid::new_v4();
        let workshop = Uuid::new_v4();
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(actor)
            .bind(format!("webshop-refresh-{}@example.test", actor.simple()))
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Webshop refresh','Europe/Paris')")
            .bind(workshop)
            .bind(format!("webshop-refresh-{}", workshop.simple()))
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("insert into control.memberships(workshop_id,user_id,role,status,authority_epoch) values($1,$2,'owner','active',3)")
            .bind(workshop)
            .bind(actor)
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("insert into control.capability_registry_versions(version,source_digest,active) values(1,$1,true) on conflict (version) do nothing")
            .bind(format!("sha256:{}", "1".repeat(64)))
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("insert into control.capability_registry_entries(registry_version,capability_key,odoo_modules,minimum_release,enforcement_adapter) values(1,'webshop',array['website_sale'],'test','odoo_modules') on conflict do nothing")
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("insert into control.workshop_modules(workshop_id,module_key,state,requested_by,enabled_at,registry_version) values($1,'webshop','enabled',$2,now(),1)")
            .bind(workshop)
            .bind(actor)
            .execute(store.pool())
            .await
            .unwrap();

        let persistence = WebshopPersistence::new(store.worker_tenant_scope());
        let authority = WebshopAuthority {
            workshop_id: workshop,
            principal_id: actor,
            role: WorkshopRole::Owner,
            authority_epoch: 3,
        };
        let input = || WebshopMutationInput {
            authority,
            expected_version: 1,
            idempotency_key: "webshop-refresh-atomic",
            correlation_id: Uuid::new_v4(),
            trace: W3cTraceContext {
                trace_parent: Some(
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into(),
                ),
                trace_state: Some("vendor=webshop-refresh".into()),
            },
        };

        let mut lifecycle_writer = store.begin().await.unwrap();
        sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind(workshop.to_string())
            .execute(&mut *lifecycle_writer)
            .await
            .unwrap();
        let blocked_persistence = persistence.clone();
        let mut blocked_refresh = tokio::spawn(async move {
            blocked_persistence
                .refresh(WebshopMutationInput {
                    authority,
                    expected_version: 1,
                    idempotency_key: "webshop-refresh-behind-lifecycle",
                    correlation_id: Uuid::new_v4(),
                    trace: W3cTraceContext::default(),
                })
                .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut blocked_refresh)
                .await
                .is_err(),
            "refresh must wait for the canonical lifecycle lock"
        );
        sqlx::query(
            "delete from control.workshop_modules where workshop_id=$1 and module_key='webshop'",
        )
        .bind(workshop)
        .execute(&mut *lifecycle_writer)
        .await
        .unwrap();
        lifecycle_writer.commit().await.unwrap();
        assert!(matches!(
            blocked_refresh.await.unwrap(),
            Err(WebshopWorkflowError::Conflict(
                "The webshop must be enabled first"
            ))
        ));
        let blocked_commands: i64 = sqlx::query_scalar(
            "select count(*) from control.commands where idempotency_key='webshop-refresh-behind-lifecycle'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(blocked_commands, 0);
        sqlx::query("insert into control.workshop_modules(workshop_id,module_key,state,requested_by,enabled_at,registry_version) values($1,'webshop','enabled',$2,now(),1)")
            .bind(workshop)
            .bind(actor)
            .execute(store.pool())
            .await
            .unwrap();

        let first = persistence.refresh(input()).await.unwrap();
        let (operation_id, version) = match first {
            WebshopMutationOutcome::RefreshStarted {
                operation_id,
                version,
            } => (operation_id, version),
            outcome => panic!("unexpected refresh outcome: {outcome:?}"),
        };
        assert_eq!(version, 2);
        let replay = persistence.refresh(input()).await.unwrap();
        assert!(matches!(
            replay,
            WebshopMutationOutcome::Replay {
                status: 202,
                body: Some(_)
            }
        ));
        let evidence = sqlx::query_as::<_, (String, i64, i64, i64, i64, Option<String>, Value, Option<Uuid>, Uuid, Option<String>, Option<String>, Vec<u8>, Value)>(
            "select b.state,b.version,
                    (select count(*) from control.operations where id=$2 and kind='webshop-onboarding.reconcile' and trace_state='vendor=webshop-refresh'),
                    (select count(*) from control.commands where idempotency_key='webshop-refresh-atomic' and response_status=202),
                    (select count(*) from control.audit_events where workshop_id=$1 and action='webshop-onboarding.refresh'),
                    c.result_ref,o.payload,o.requested_by,o.correlation_id,o.trace_parent,o.trace_state,
                    c.request_digest,c.response_body
               from control.webshop_onboarding b
               join control.operations o on o.id=$2
               join control.commands c on c.operation_id=o.id
              where b.workshop_id=$1",
        )
        .bind(workshop)
        .bind(operation_id)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(evidence.0, "in_progress");
        assert_eq!(evidence.1, 2);
        assert_eq!((evidence.2, evidence.3, evidence.4), (1, 1, 1));
        assert_eq!(evidence.5, None);
        assert_eq!(evidence.6, serde_json::json!({"version":1}));
        assert_eq!(evidence.7, Some(actor));
        assert_eq!(
            evidence.9.as_deref(),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        );
        assert_eq!(evidence.10.as_deref(), Some("vendor=webshop-refresh"));
        assert_eq!(
            evidence.11,
            crate::api_commands::request_digest(&serde_json::json!({"workshop_id":workshop}))
                .unwrap()
                .to_vec()
        );
        assert_eq!(
            evidence.12,
            serde_json::json!({"operation_id":operation_id,"state":"in_progress","version":2})
        );
        let audit_correlation: Uuid = sqlx::query_scalar(
            "select correlation_id from control.audit_events where workshop_id=$1 and action='webshop-onboarding.refresh'",
        )
        .bind(workshop)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(audit_correlation, evidence.8);

        sqlx::query(
            "update control.memberships set authority_epoch=4 where workshop_id=$1 and user_id=$2",
        )
        .bind(workshop)
        .bind(actor)
        .execute(store.pool())
        .await
        .unwrap();
        let stale = persistence
            .refresh(WebshopMutationInput {
                authority,
                expected_version: 2,
                idempotency_key: "webshop-refresh-stale-authority",
                correlation_id: Uuid::new_v4(),
                trace: W3cTraceContext::default(),
            })
            .await;
        assert!(matches!(stale, Err(WebshopWorkflowError::Forbidden)));
        let stale_commands: i64 = sqlx::query_scalar(
            "select count(*) from control.commands where idempotency_key='webshop-refresh-stale-authority'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(stale_commands, 0);

        sqlx::query(
            "update control.memberships set authority_epoch=3 where workshop_id=$1 and user_id=$2",
        )
        .bind(workshop)
        .bind(actor)
        .execute(store.pool())
        .await
        .unwrap();
        sqlx::query("update control.webshop_onboarding set state='ready',observation=$2,odoo_issues='[]',operation_id=null,last_error_class=null,completed_at=null,version=2 where workshop_id=$1")
            .bind(workshop)
            .bind(serde_json::json!({"launch_ready":true}))
            .execute(store.pool())
            .await
            .unwrap();
        let complete_input = |key: &'static str, expected_version| WebshopMutationInput {
            authority,
            expected_version,
            idempotency_key: key,
            correlation_id: Uuid::new_v4(),
            trace: W3cTraceContext::default(),
        };
        assert!(matches!(
            persistence
                .complete(complete_input("webshop-complete-not-ready", 2))
                .await,
            Err(WebshopWorkflowError::Conflict(
                "Resolve every readiness check and operational issue first"
            ))
        ));
        let service_id = Uuid::new_v4();
        sqlx::query("insert into control.service_instances(id,workshop_id,service,base_url,secret_ref,health,desired_epoch,applied_epoch) values($1,$2,'odoo','http://odoo.internal:8069','docker/test/odoo','ready',1,1)")
            .bind(service_id)
            .bind(workshop)
            .execute(store.pool())
            .await
            .unwrap();
        let database_id = Uuid::new_v4();
        sqlx::query("insert into control.odoo_databases(id,workshop_id,service_instance_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,$3,'primary',$4,$5,'Primary','ready',true)")
            .bind(database_id)
            .bind(workshop)
            .bind(service_id)
            .bind(format!("mb_{}", database_id.simple()))
            .bind(format!("{}.webshop.example.test", database_id.simple()))
            .execute(store.pool())
            .await
            .unwrap();
        let mut completion_writer = store.begin().await.unwrap();
        sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind(workshop.to_string())
            .execute(&mut *completion_writer)
            .await
            .unwrap();
        let blocked_persistence = persistence.clone();
        let mut blocked_complete = tokio::spawn(async move {
            blocked_persistence
                .complete(WebshopMutationInput {
                    authority,
                    expected_version: 2,
                    idempotency_key: "webshop-complete-behind-lifecycle",
                    correlation_id: Uuid::new_v4(),
                    trace: W3cTraceContext::default(),
                })
                .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut blocked_complete)
                .await
                .is_err(),
            "completion must wait for the canonical lifecycle lock"
        );
        sqlx::query("update control.webshop_onboarding set observation='{}' where workshop_id=$1")
            .bind(workshop)
            .execute(&mut *completion_writer)
            .await
            .unwrap();
        completion_writer.commit().await.unwrap();
        assert!(matches!(
            blocked_complete.await.unwrap(),
            Err(WebshopWorkflowError::Conflict(
                "Resolve every readiness check and operational issue first"
            ))
        ));
        let blocked_complete_commands: i64 = sqlx::query_scalar(
            "select count(*) from control.commands where idempotency_key='webshop-complete-behind-lifecycle'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(blocked_complete_commands, 0);
        sqlx::query("update control.webshop_onboarding set observation=$2 where workshop_id=$1")
            .bind(workshop)
            .bind(serde_json::json!({"launch_ready":true}))
            .execute(store.pool())
            .await
            .unwrap();
        assert!(matches!(
            persistence
                .complete(complete_input("webshop-complete-stale", 1))
                .await,
            Err(WebshopWorkflowError::PreconditionFailed)
        ));
        let completed = persistence
            .complete(complete_input("webshop-complete-happy", 2))
            .await
            .unwrap();
        assert!(matches!(
            completed,
            WebshopMutationOutcome::Completed { version: 3 }
        ));
        assert!(matches!(
            persistence
                .complete(complete_input("webshop-complete-happy", 2))
                .await
                .unwrap(),
            WebshopMutationOutcome::Replay {
                status: 200,
                body: Some(_)
            }
        ));
        let complete_evidence = sqlx::query_as::<_, (String, i64, i64, i64, Vec<u8>, Value, Option<String>)>(
            "select b.state,b.version,
                    (select count(*) from control.commands where idempotency_key='webshop-complete-happy' and response_status=200),
                    (select count(*) from control.audit_events where workshop_id=$1 and action='webshop-onboarding.complete'),
                    c.request_digest,c.response_body,c.result_ref
               from control.webshop_onboarding b
               join control.commands c on c.idempotency_key='webshop-complete-happy'
              where b.workshop_id=$1",
        )
        .bind(workshop)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(
            (complete_evidence.0.as_str(), complete_evidence.1),
            ("completed", 3)
        );
        assert_eq!((complete_evidence.2, complete_evidence.3), (1, 1));
        assert_eq!(
            complete_evidence.4,
            crate::api_commands::request_digest(
                &serde_json::json!({"workshop_id":workshop,"complete":true})
            )
            .unwrap()
            .to_vec()
        );
        assert_eq!(
            complete_evidence.5,
            serde_json::json!({"state":"completed","version":3})
        );
        assert_eq!(complete_evidence.6, None);

        sqlx::query("update control.webshop_onboarding set state='ready',completed_at=null,version=3 where workshop_id=$1")
            .bind(workshop)
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("alter table control.audit_events add constraint test_reject_webshop_complete check(action<>'webshop-onboarding.complete') not valid")
            .execute(store.pool())
            .await
            .unwrap();
        assert!(matches!(
            persistence
                .complete(complete_input("webshop-complete-rollback", 3))
                .await,
            Err(WebshopWorkflowError::Persistence(_))
        ));
        let complete_rollback = sqlx::query_as::<_, (String, i64, i64)>(
            "select state,version,(select count(*) from control.commands where idempotency_key='webshop-complete-rollback') from control.webshop_onboarding where workshop_id=$1",
        )
        .bind(workshop)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(complete_rollback, ("ready".into(), 3, 0));
        sqlx::query(
            "alter table control.audit_events drop constraint test_reject_webshop_complete",
        )
        .execute(store.pool())
        .await
        .unwrap();

        let deactivate_input = |key: &'static str, expected_version| WebshopMutationInput {
            authority,
            expected_version,
            idempotency_key: key,
            correlation_id: Uuid::new_v4(),
            trace: W3cTraceContext {
                trace_parent: Some(
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into(),
                ),
                trace_state: Some("vendor=webshop-deactivate".into()),
            },
        };
        let lifecycle_id = Uuid::new_v4();
        let mut lifecycle_writer = store.begin().await.unwrap();
        sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind(workshop.to_string())
            .execute(&mut *lifecycle_writer)
            .await
            .unwrap();
        let blocked_persistence = persistence.clone();
        let mut blocked_deactivate = tokio::spawn(async move {
            blocked_persistence
                .deactivate(WebshopMutationInput {
                    authority,
                    expected_version: 1,
                    idempotency_key: "webshop-deactivate-behind-lifecycle",
                    correlation_id: Uuid::new_v4(),
                    trace: W3cTraceContext::default(),
                })
                .await
        });
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                &mut blocked_deactivate
            )
            .await
            .is_err(),
            "deactivation must wait for the canonical lifecycle lock"
        );
        sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,requested_by,correlation_id,idempotency_key) values($1,'tenant.lifecycle','tenant-lifecycle',$2,'{}',$3,$4,$5)")
            .bind(lifecycle_id)
            .bind(workshop)
            .bind(actor)
            .bind(Uuid::new_v4())
            .bind(format!("lifecycle-{lifecycle_id}"))
            .execute(&mut *lifecycle_writer)
            .await
            .unwrap();
        lifecycle_writer.commit().await.unwrap();
        assert!(matches!(
            blocked_deactivate.await.unwrap(),
            Err(WebshopWorkflowError::Conflict(
                "another database operation is already running"
            ))
        ));
        let blocked_deactivate_commands: i64 = sqlx::query_scalar(
            "select count(*) from control.commands where idempotency_key='webshop-deactivate-behind-lifecycle'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(blocked_deactivate_commands, 0);
        sqlx::query("delete from control.operations where id=$1")
            .bind(lifecycle_id)
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query(
            "delete from control.workshop_modules where workshop_id=$1 and module_key='webshop'",
        )
        .bind(workshop)
        .execute(store.pool())
        .await
        .unwrap();
        assert!(matches!(
            persistence
                .deactivate(deactivate_input("webshop-deactivate-missing", 1))
                .await,
            Err(WebshopWorkflowError::Conflict(
                "Enable the webshop before deactivating it"
            ))
        ));
        sqlx::query("insert into control.workshop_modules(workshop_id,module_key,state,requested_by,registry_version) values($1,'webshop','requested',$2,1)")
            .bind(workshop)
            .bind(actor)
            .execute(store.pool())
            .await
            .unwrap();
        assert!(matches!(
            persistence
                .deactivate(deactivate_input("webshop-deactivate-wrong-state", 1))
                .await,
            Err(WebshopWorkflowError::Conflict(
                "The webshop lifecycle is already changing"
            ))
        ));
        sqlx::query(
            "delete from control.workshop_modules where workshop_id=$1 and module_key='webshop'",
        )
        .bind(workshop)
        .execute(store.pool())
        .await
        .unwrap();
        sqlx::query("insert into control.workshop_modules(workshop_id,module_key,state,requested_by,enabled_at,registry_version) values($1,'webshop','enabled',$2,now(),1)")
            .bind(workshop)
            .bind(actor)
            .execute(store.pool())
            .await
            .unwrap();
        assert!(matches!(
            persistence
                .deactivate(deactivate_input("webshop-deactivate-stale", 2))
                .await,
            Err(WebshopWorkflowError::PreconditionFailed)
        ));
        sqlx::query(
            "delete from control.workshop_modules where workshop_id=$1 and module_key='webshop'",
        )
        .bind(workshop)
        .execute(store.pool())
        .await
        .unwrap();
        sqlx::query("insert into control.workshop_modules(workshop_id,module_key,state,requested_by,registry_version,restriction_reason,restriction_evidence,restricted_at) values($1,'webshop','restricted',$2,1,'merchant_deactivated',$3,now())")
            .bind(workshop)
            .bind(actor)
            .bind(serde_json::json!({"fixture":true}))
            .execute(store.pool())
            .await
            .unwrap();
        assert!(matches!(
            persistence
                .deactivate(deactivate_input("webshop-deactivate-already", 1))
                .await
                .unwrap(),
            WebshopMutationOutcome::AlreadyRestricted {
                operation_id: None,
                version: 1
            }
        ));
        sqlx::query(
            "delete from control.workshop_modules where workshop_id=$1 and module_key='webshop'",
        )
        .bind(workshop)
        .execute(store.pool())
        .await
        .unwrap();
        sqlx::query("insert into control.workshop_modules(workshop_id,module_key,state,requested_by,enabled_at,registry_version) values($1,'webshop','enabled',$2,now(),1)")
            .bind(workshop)
            .bind(actor)
            .execute(store.pool())
            .await
            .unwrap();
        let restricted = persistence
            .deactivate(deactivate_input("webshop-deactivate-happy", 1))
            .await
            .unwrap();
        let restriction_operation = match restricted {
            WebshopMutationOutcome::RestrictionStarted {
                operation_id,
                version: 2,
            } => operation_id,
            outcome => panic!("unexpected deactivation outcome: {outcome:?}"),
        };
        assert!(matches!(
            persistence
                .deactivate(deactivate_input("webshop-deactivate-happy", 1))
                .await
                .unwrap(),
            WebshopMutationOutcome::Replay {
                status: 202,
                body: Some(_)
            }
        ));
        let deactivate_evidence = sqlx::query_as::<_, (String, i64, Value, Option<String>, Option<String>, Vec<u8>, Value, i64, Uuid, Uuid)>(
            "select wm.state,wm.version,o.payload,o.trace_parent,o.trace_state,c.request_digest,c.response_body,
                    (select count(*) from control.audit_events where workshop_id=$1 and action='module.deactivate'),
                    o.correlation_id,(select correlation_id from control.audit_events where workshop_id=$1 and action='module.deactivate')
               from control.workshop_modules wm
               join control.operations o on o.id=$2
               join control.commands c on c.operation_id=o.id
              where wm.workshop_id=$1 and wm.module_key='webshop'",
        )
        .bind(workshop)
        .bind(restriction_operation)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(
            (deactivate_evidence.0.as_str(), deactivate_evidence.1),
            ("restricting", 2)
        );
        assert_eq!(deactivate_evidence.2["reason"], "merchant_deactivated");
        assert_eq!(
            deactivate_evidence.3.as_deref(),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        );
        assert_eq!(
            deactivate_evidence.4.as_deref(),
            Some("vendor=webshop-deactivate")
        );
        assert_eq!(
            deactivate_evidence.5,
            crate::api_commands::request_digest(
                &serde_json::json!({"module_key":"webshop","reason":"merchant_deactivated"})
            )
            .unwrap()
            .to_vec()
        );
        assert_eq!(
            deactivate_evidence.6,
            serde_json::json!({"operation_id":restriction_operation,"version":2,"state":"restricting"})
        );
        assert_eq!(deactivate_evidence.7, 1);
        assert_eq!(deactivate_evidence.8, deactivate_evidence.9);

        sqlx::query(
            "delete from control.workshop_modules where workshop_id=$1 and module_key='webshop'",
        )
        .bind(workshop)
        .execute(store.pool())
        .await
        .unwrap();
        sqlx::query("insert into control.workshop_modules(workshop_id,module_key,state,requested_by,enabled_at,version,registry_version) values($1,'webshop','enabled',$2,now(),3,1)")
            .bind(workshop)
            .bind(actor)
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("alter table control.audit_events add constraint test_reject_webshop_deactivate check(action<>'module.deactivate') not valid")
            .execute(store.pool())
            .await
            .unwrap();
        assert!(matches!(
            persistence
                .deactivate(deactivate_input("webshop-deactivate-rollback", 3))
                .await,
            Err(WebshopWorkflowError::Persistence(_))
        ));
        let deactivate_rollback = sqlx::query_as::<_, (String, i64, i64)>(
            "select state,version,(select count(*) from control.commands where idempotency_key='webshop-deactivate-rollback') from control.workshop_modules where workshop_id=$1 and module_key='webshop'",
        )
        .bind(workshop)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(deactivate_rollback, ("enabled".into(), 3, 0));
        sqlx::query(
            "alter table control.audit_events drop constraint test_reject_webshop_deactivate",
        )
        .execute(store.pool())
        .await
        .unwrap();
    }
}

/// Returns whether the webshop module is currently enabled.
async fn webshop_enabled(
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
async fn ensure_onboarding(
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
async fn lock_onboarding_version(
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
async fn mark_refresh_started(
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
async fn load_completion_readiness(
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
async fn mark_completed(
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
struct WebshopDeactivationState {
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
async fn load_deactivation_state(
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
async fn mark_restricting(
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

/// Returns whether locked durable evidence permits onboarding completion.
#[must_use]
pub fn completion_is_ready(readiness: &WebshopCompletionReadiness) -> bool {
    readiness.state == "ready"
        && readiness
            .observation
            .get("launch_ready")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        && readiness.odoo_issues.as_array().is_some_and(Vec::is_empty)
        && readiness.platform_ready
        && readiness.blocking_count == 0
}

async fn require_authority(
    transaction: &mut WorkshopTransaction<'_>,
    authority: WebshopAuthority,
) -> Result<(), WebshopWorkflowError> {
    let current = sqlx::query_as::<_, (String, i32)>(
        "select role,authority_epoch from control.memberships
         where workshop_id=$1 and user_id=$2 and status='active'
         for share",
    )
    .bind(authority.workshop_id)
    .bind(authority.principal_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?
    .ok_or(WebshopWorkflowError::NotFound)?;
    let role = current
        .0
        .parse::<WorkshopRole>()
        .map_err(|_| WebshopWorkflowError::ContractDrift)?;
    if current.1 != authority.authority_epoch
        || role != authority.role
        || !role.allows(WorkshopPermission::ManageModules)
    {
        return Err(WebshopWorkflowError::Forbidden);
    }
    Ok(())
}

async fn lock_lifecycle(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<(), PersistenceError> {
    sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(workshop_id.to_string())
        .execute(&mut **transaction)
        .await
        .map_err(PersistenceError::from)?;
    Ok(())
}

async fn ensure_lifecycle_idle(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
) -> Result<(), WebshopWorkflowError> {
    let active = sqlx::query_scalar::<_, bool>(
        "select
         exists(select 1 from control.operations where workshop_id=$1 and kind='tenant.lifecycle' and state in ('pending','in_flight','awaiting_reconciliation'))
         or exists(select 1 from control.tenant_release_adoptions where workshop_id=$1 and state in ('pending','isolating','backing_up','upgrading','verifying','prepared','failed','restoring'))",
    )
    .bind(workshop_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    if active {
        return Err(WebshopWorkflowError::Conflict(
            "another database operation is already running",
        ));
    }
    Ok(())
}

async fn audit_command(
    transaction: &mut WorkshopTransaction<'_>,
    authority: WebshopAuthority,
    action: &str,
    target_type: &str,
    target_id: &str,
    correlation_id: Uuid,
    command_id: Uuid,
) -> Result<(), PersistenceError> {
    sqlx::query(
        "insert into control.audit_events(
           id,actor_audit_subject_id,workshop_id,action,target_type,target_id,
           correlation_id,outcome,detail
         )
         select $1,(select audit_subject_id from control.users where id=$2),$3,$4,$5,$6,$7,
                'accepted',jsonb_build_object(
                    'command_id',$8,
                    'request_digest',encode(c.request_digest,'hex'),
                    'result_class','accepted'
                )
         from control.commands c where c.id=$8",
    )
    .bind(Uuid::new_v4())
    .bind(authority.principal_id)
    .bind(authority.workshop_id)
    .bind(action)
    .bind(target_type)
    .bind(target_id)
    .bind(correlation_id)
    .bind(command_id)
    .execute(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    Ok(())
}
