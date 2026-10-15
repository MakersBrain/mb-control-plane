//! Read-only database observations for fleet-release runtime verification.

use std::collections::HashSet;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{FromRow, PgPool};
use thiserror::Error;
use uuid::Uuid;

use crate::{PersistenceError, Store};

const MAX_TENANTS: usize = 500;

/// Exact reconciliation authority and immutable release identity.
pub struct TenantRequest<'a> {
    /// Reconciliation claim.
    pub reconciliation_id: Uuid,
    /// Claim owner.
    pub instance_owner: Uuid,
    /// Claim capability.
    pub execution_token: Uuid,
    /// Fleet run.
    pub fleet_run_id: Uuid,
    /// Release identifier.
    pub release_id: &'a str,
    /// Control operation.
    pub control_operation_id: Uuid,
    /// Driver operation.
    pub driver_operation_id: Uuid,
    /// Original driver instance.
    pub original_instance_owner: Uuid,
    /// Original positive fence.
    pub original_global_fence_token: i64,
}

/// One immutable tenant prepared for the release.
#[derive(Debug, FromRow)]
pub struct ObservedTenant {
    /// Adoption identifier.
    pub adoption_id: Uuid,
    /// Workshop identifier.
    pub workshop_id: Uuid,
    /// Database identifier.
    pub database_id: Uuid,
    /// Database name.
    pub database_ref: String,
    /// Public hostname.
    pub public_hostname: String,
    /// Closed component scope.
    pub component_scope: Vec<String>,
}

/// Connected PostgreSQL identity.
#[derive(Debug, FromRow, PartialEq, Eq)]
pub struct ConnectedIdentity {
    /// Authenticated role.
    pub current_user: String,
    /// Selected database.
    pub current_database: String,
}

/// Bounded runtime-observation persistence failure.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RuntimeObservationError {
    /// Input authority or identity is invalid.
    #[error("release runtime observation request is invalid")]
    InvalidRequest,
    /// Returned database state violates the closed contract.
    #[error("release runtime observation outcome is invalid")]
    InvalidOutcome,
    /// The administrative connection URL could not be parsed.
    #[error("release runtime observation connection configuration is invalid")]
    InvalidConnection,
    /// The target runtime-role connection did not complete in time.
    #[error("target runtime database connection timed out")]
    ConnectTimedOut,
    /// The target runtime-role connection was refused.
    #[error("target runtime database connection failed")]
    ConnectFailed,
    /// Database observation failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Reads the inactive retained runtime slot.
pub async fn retained_slot(
    store: &Store,
    target_slot: &str,
) -> Result<String, RuntimeObservationError> {
    if !matches!(target_slot, "blue" | "green") {
        return Err(RuntimeObservationError::InvalidRequest);
    }
    let slot: String = sqlx::query_scalar("select slot from control.runtime_release_slots where runtime_key='shared-odoo' and state='active' and slot<>$1")
        .bind(target_slot).fetch_optional(store.pool()).await.map_err(PersistenceError::from)?
        .ok_or(RuntimeObservationError::InvalidOutcome)?;
    if matches!(slot.as_str(), "blue" | "green") && slot != target_slot {
        Ok(slot)
    } else {
        Err(RuntimeObservationError::InvalidOutcome)
    }
}

/// Reads the bounded tenant set frozen under exact reconciliation authority.
pub async fn tenants(
    store: &Store,
    r: &TenantRequest<'_>,
) -> Result<Vec<ObservedTenant>, RuntimeObservationError> {
    if r.reconciliation_id.is_nil()
        || r.instance_owner.is_nil()
        || r.execution_token.is_nil()
        || r.fleet_run_id.is_nil()
        || !release_id(r.release_id)
        || r.control_operation_id.is_nil()
        || r.driver_operation_id.is_nil()
        || r.original_instance_owner.is_nil()
        || r.original_global_fence_token <= 0
    {
        return Err(RuntimeObservationError::InvalidRequest);
    }
    let rows: Vec<ObservedTenant> = sqlx::query_as(
        "select * from control.read_release_reconciliation_tenants($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(r.reconciliation_id)
    .bind(r.instance_owner)
    .bind(r.execution_token)
    .bind(r.fleet_run_id)
    .bind(r.release_id)
    .bind(r.control_operation_id)
    .bind(r.driver_operation_id)
    .bind(r.original_instance_owner)
    .bind(r.original_global_fence_token)
    .fetch_all(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    if invalid_tenants(&rows) {
        Err(RuntimeObservationError::InvalidOutcome)
    } else {
        Ok(rows)
    }
}

fn invalid_tenants(rows: &[ObservedTenant]) -> bool {
    if rows.is_empty() || rows.len() > MAX_TENANTS || rows.iter().any(invalid_tenant) {
        return true;
    }
    let unique_adoptions = rows
        .iter()
        .map(|row| row.adoption_id)
        .collect::<HashSet<_>>();
    let unique_workshops = rows
        .iter()
        .map(|row| row.workshop_id)
        .collect::<HashSet<_>>();
    let unique_databases = rows
        .iter()
        .map(|row| row.database_id)
        .collect::<HashSet<_>>();
    unique_adoptions.len() != rows.len()
        || unique_workshops.len() != rows.len()
        || unique_databases.len() != rows.len()
}

/// Checks the closed database-connect privilege policy for one runtime role.
pub async fn database_acl_matches(
    pool: &PgPool,
    role: &str,
    database: &str,
) -> Result<bool, RuntimeObservationError> {
    if !pg_identifier(role) || !pg_identifier(database) {
        return Err(RuntimeObservationError::InvalidRequest);
    }
    sqlx::query_scalar("select has_database_privilege($1,$2,'CONNECT') and coalesce(not has_database_privilege(to_regrole('odoo'),$2,'CONNECT'),true) and not exists(select 1 from pg_catalog.pg_database database,lateral aclexplode(coalesce(database.datacl,acldefault('d',database.datdba))) privilege where database.datname=$2 and privilege.grantee=0 and privilege.privilege_type='CONNECT') and not exists(select 1 from pg_catalog.pg_roles role where role.rolname like 'mb_runtime_%' and role.rolname<>$1 and has_database_privilege(role.rolname,$2,'CONNECT'))")
        .bind(role).bind(database).fetch_one(pool).await.map_err(|e| RuntimeObservationError::Persistence(PersistenceError::from(e)))
}

/// Reads the authenticated identity from a newly connected target pool.
pub async fn connected_identity(
    pool: &PgPool,
) -> Result<ConnectedIdentity, RuntimeObservationError> {
    let row: ConnectedIdentity =
        sqlx::query_as("select current_user,current_database() as current_database")
            .fetch_one(pool)
            .await
            .map_err(PersistenceError::from)?;
    if pg_identifier(&row.current_user) && pg_identifier(&row.current_database) {
        Ok(row)
    } else {
        Err(RuntimeObservationError::InvalidOutcome)
    }
}

/// Connects as the target runtime role and reads the authenticated identity.
///
/// The scrubbed administrative URL supplies only host and port; the role,
/// password and database are overridden. The pool is bounded to one connection
/// and a ten-second connect, and is always closed before returning.
///
/// # Errors
///
/// Returns a bounded [`RuntimeObservationError`] for an unparsable URL, a
/// connect timeout or refusal, or an identity outside the closed contract.
pub async fn runtime_role_identity(
    admin_url: &str,
    role: &str,
    password: &str,
    database: &str,
    application_name: &str,
) -> Result<ConnectedIdentity, RuntimeObservationError> {
    let options = admin_url
        .parse::<PgConnectOptions>()
        .map_err(|_| RuntimeObservationError::InvalidConnection)?
        .username(role)
        .password(password)
        .database(database)
        .application_name(application_name);
    let pool = tokio::time::timeout(
        Duration::from_secs(10),
        PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options),
    )
    .await
    .map_err(|_| RuntimeObservationError::ConnectTimedOut)?
    .map_err(|_| RuntimeObservationError::ConnectFailed)?;
    let identity = connected_identity(&pool).await;
    pool.close().await;
    identity
}

fn invalid_tenant(row: &ObservedTenant) -> bool {
    row.adoption_id.is_nil()
        || row.workshop_id.is_nil()
        || row.database_id.is_nil()
        || !pg_identifier(&row.database_ref)
        || !hostname(&row.public_hostname)
        || !row.component_scope.iter().any(|value| value == "odoo")
        || row.component_scope.len() > 2
        || row
            .component_scope
            .iter()
            .enumerate()
            .any(|(index, value)| row.component_scope[..index].contains(value))
        || row
            .component_scope
            .iter()
            .any(|v| !matches!(v.as_str(), "odoo" | "paperless"))
}
fn pg_identifier(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 63
        && v.as_bytes()[0].is_ascii_lowercase()
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
fn hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && !value.starts_with('.')
        && !value.ends_with('.')
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}
fn release_id(value: &str) -> bool {
    let Some((date, commit)) = value.strip_prefix("odoo-").and_then(|v| v.rsplit_once('-')) else {
        return false;
    };
    let parts = date.split('.').collect::<Vec<_>>();
    parts.len() == 3
        && parts[0].len() == 4
        && parts[1].len() == 2
        && parts[2].len() == 2
        && parts
            .iter()
            .all(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
        && (7..=64).contains(&commit.len())
        && commit
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identifiers_are_bounded() {
        assert!(pg_identifier("mb_runtime_blue"));
        assert!(!pg_identifier("bad-role"));
    }
    #[test]
    fn tenant_scope_is_closed() {
        let row = ObservedTenant {
            adoption_id: Uuid::new_v4(),
            workshop_id: Uuid::new_v4(),
            database_id: Uuid::new_v4(),
            database_ref: "tenant_1".into(),
            public_hostname: "x.example".into(),
            component_scope: vec!["future".into()],
        };
        assert!(invalid_tenant(&row));
    }

    #[test]
    fn tenant_scope_accepts_schema_valid_component_order() {
        let row = ObservedTenant {
            adoption_id: Uuid::new_v4(),
            workshop_id: Uuid::new_v4(),
            database_id: Uuid::new_v4(),
            database_ref: "tenant_1".into(),
            public_hostname: "x.example".into(),
            component_scope: vec!["paperless".into(), "odoo".into()],
        };
        assert!(!invalid_tenant(&row));
    }
}
