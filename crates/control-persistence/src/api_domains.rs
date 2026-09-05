//! Read capabilities for webshop custom-domain API routes.

use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PersistenceError, Store, WorkshopTransaction};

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

/// Returns whether the webshop module is enabled for the workshop.
pub async fn webshop_enabled(store: &Store, workshop_id: Uuid) -> Result<bool, PersistenceError> {
    sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.workshop_modules
          where workshop_id=$1 and module_key='webshop' and state='enabled')",
    )
    .bind(workshop_id)
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)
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
