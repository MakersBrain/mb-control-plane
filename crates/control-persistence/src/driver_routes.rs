//! Gateway routes as the deployment driver renders them.
//!
//! `control.gateway_routes` derives every present route from current workshop,
//! database, Paperless and webshop-domain state. The driver re-renders the whole
//! set after each change, so there is no route history to reconcile.

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

/// One present workshop route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayRoute {
    /// Workshop that owns the route.
    pub workshop_id: Uuid,
    /// Primary Odoo database row.
    pub database_id: Uuid,
    /// Opaque physical database name.
    pub database_ref: String,
    /// Public Odoo hostname.
    pub public_hostname: String,
    /// Workshop slug; the Paperless hostname is `docs-{slug}.{tenant domain}`.
    pub slug: String,
    /// `absent`, `read_write` or `read_only`.
    pub paperless_mode: String,
    /// Sorted custom webshop hostnames and whether each is canonical.
    pub custom_hostnames: Vec<(String, bool)>,
    /// Whether the workshop is behind its maintenance page.
    pub maintenance: bool,
}

/// Failure to read or update route state.
#[derive(Debug, thiserror::Error)]
#[error("gateway route persistence failed")]
pub struct DriverRoutesError(#[from] sqlx::Error);

type Row = (Uuid, Uuid, String, String, String, String, Value, bool);

/// Lists every present route, ordered by workshop.
pub async fn gateway_routes(pool: &PgPool) -> Result<Vec<GatewayRoute>, DriverRoutesError> {
    let rows = sqlx::query_as::<_, Row>(
        "select workshop_id,database_id,database_ref,public_hostname,slug,
                paperless_mode,custom_hostnames,maintenance
           from control.gateway_routes order by workshop_id",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(route).collect())
}

fn route(row: Row) -> GatewayRoute {
    let custom_hostnames = row
        .6
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some((
                        item.get("hostname")?.as_str()?.to_owned(),
                        item.get("canonical")?.as_bool()?,
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    GatewayRoute {
        workshop_id: row.0,
        database_id: row.1,
        database_ref: row.2,
        public_hostname: row.3,
        slug: row.4,
        paperless_mode: row.5,
        custom_hostnames,
        maintenance: row.7,
    }
}

/// Puts one workshop behind (or takes it out of) its maintenance page.
///
/// Returns `false` when the workshop has no route row yet.
pub async fn set_workshop_maintenance(
    pool: &PgPool,
    workshop_id: Uuid,
    maintenance: bool,
) -> Result<bool, DriverRoutesError> {
    let changed = sqlx::query(
        "update control.workshop_routes set maintenance=$2,updated_at=now() where workshop_id=$1",
    )
    .bind(workshop_id)
    .bind(maintenance)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(changed == 1)
}

/// Returns the image of the active Odoo release, if one was adopted.
pub async fn active_odoo_image(pool: &PgPool) -> Result<Option<String>, DriverRoutesError> {
    Ok(sqlx::query_scalar(
        "select odoo_image from control.application_releases where status='active'",
    )
    .fetch_optional(pool)
    .await?)
}

/// One Odoo database a release must upgrade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseDatabase {
    /// Owning workshop.
    pub workshop_id: Uuid,
    /// Opaque physical database name.
    pub database_ref: String,
}

/// Lists every live primary Odoo database, ordered by workshop.
pub async fn release_databases(pool: &PgPool) -> Result<Vec<ReleaseDatabase>, DriverRoutesError> {
    let rows = sqlx::query_as::<_, (Uuid, String)>(
        "select d.workshop_id,d.database_ref
           from control.odoo_databases d
           join control.workshops w on w.id=d.workshop_id
          where d.kind='primary' and d.deleted_at is null
            and d.state in ('ready','suspended')
            and w.status not in ('provisioning','deleting','deleted')
          order by d.workshop_id",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(workshop_id, database_ref)| ReleaseDatabase {
            workshop_id,
            database_ref,
        })
        .collect())
}

/// Returns the identifier of the active Odoo release, if one was adopted.
pub async fn active_release_id(pool: &PgPool) -> Result<Option<String>, DriverRoutesError> {
    Ok(
        sqlx::query_scalar("select id from control.application_releases where status='active'")
            .fetch_optional(pool)
            .await?,
    )
}
