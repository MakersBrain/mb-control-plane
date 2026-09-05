//! Read capabilities for webshop custom-domain API routes.

use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PersistenceError, WorkshopTransaction};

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

/// Locks the webshop capability row and reports whether it is enabled.
///
/// The shared row lock prevents a concurrent restriction from committing
/// until the caller's custom-domain mutation transaction has completed.
pub async fn webshop_enabled(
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
pub struct ClaimDomain<'a> {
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
pub enum ClaimDomainOutcome {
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
pub async fn claim(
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

/// Stable DNS ownership evidence loaded before an external observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainOwnershipChallenge {
    /// DNS record name.
    pub verification_name: String,
    /// Expected DNS record value.
    pub verification_value: String,
}

/// Loads current ownership evidence without retaining a database lock.
pub async fn ownership_challenge(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    domain_id: Uuid,
) -> Result<Option<DomainOwnershipChallenge>, PersistenceError> {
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
            |(verification_name, verification_value)| DomainOwnershipChallenge {
                verification_name,
                verification_value,
            },
        )
    })
}

/// Records a DNS observation only if it matches the exact preflight challenge.
pub async fn record_ownership_observation(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    domain_id: Uuid,
    challenge: &DomainOwnershipChallenge,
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
pub async fn attach_operation(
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
pub async fn active_hostname(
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
pub async fn make_canonical(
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
pub async fn disconnect_state(
    transaction: &mut WorkshopTransaction<'_>,
    workshop_id: Uuid,
    domain_id: Uuid,
    version: i64,
) -> Result<Option<bool>, PersistenceError> {
    sqlx::query_scalar("select canonical from control.webshop_domains where id=$1 and workshop_id=$2 and state<>'disconnected' and desired_state='active' and version=$3 for update")
        .bind(domain_id).bind(workshop_id).bind(version).fetch_optional(&mut **transaction).await.map_err(PersistenceError::from)
}

/// Marks a domain disconnecting and updates redirect projections atomically.
pub async fn mark_disconnecting(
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
pub async fn list(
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
    use serde_json::json;

    use super::*;
    use crate::Store;
    use crate::api_commands::{CommandAdmission, CommandResult, CommandTransaction, NewCommand};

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
