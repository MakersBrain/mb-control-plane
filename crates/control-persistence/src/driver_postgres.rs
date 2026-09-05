//! Administrative PostgreSQL workflows used by the deployment driver.
//!
//! These operations intentionally remain separate from tenant-scoped application
//! queries: creating, replacing, and dropping tenant databases require the
//! deployment driver's administrative database role.

use sqlx::AssertSqlSafe;
use thiserror::Error;

use crate::{PersistenceError, Store};

/// A failure from an administrative deployment-driver database workflow.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum DriverPostgresError {
    /// A database or role identifier was outside PostgreSQL's safe identifier subset.
    #[error("PostgreSQL identifier is invalid")]
    InvalidIdentifier,
    /// A new role required a password, but none was supplied.
    #[error("database role password is missing")]
    MissingPassword,
    /// A generated role password was outside the deliberately narrow safe subset.
    #[error("generated database role password is invalid")]
    InvalidPassword,
    /// PostgreSQL rejected or could not complete the workflow.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Returns whether a value is in the bounded identifier subset used for
/// deployment-managed PostgreSQL databases and roles.
pub fn safe_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Ensures that a login role and its owned database exist.
///
/// The return value is `true` only when this call created the role. Existing
/// roles do not require the caller to retain or resupply their password.
pub async fn ensure_database(
    store: &Store,
    database: &str,
    role: &str,
    password: Option<&str>,
) -> Result<bool, DriverPostgresError> {
    validate_database_and_owner(database, role)?;
    let role_exists: bool =
        sqlx::query_scalar("select exists(select 1 from pg_roles where rolname=$1)")
            .bind(role)
            .fetch_one(store.pool())
            .await
            .map_err(PersistenceError::from)?;
    let role_created = !role_exists;
    if role_created {
        let password = password.ok_or(DriverPostgresError::MissingPassword)?;
        if !password.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(DriverPostgresError::InvalidPassword);
        }
        sqlx::query(AssertSqlSafe(format!(
            "create role \"{role}\" login password '{password}'"
        )))
        .execute(store.pool())
        .await
        .map_err(PersistenceError::from)?;
    }

    let database_exists: bool =
        sqlx::query_scalar("select exists(select 1 from pg_database where datname=$1)")
            .bind(database)
            .fetch_one(store.pool())
            .await
            .map_err(PersistenceError::from)?;
    if !database_exists {
        sqlx::query(AssertSqlSafe(format!(
            "create database \"{database}\" owner \"{role}\""
        )))
        .execute(store.pool())
        .await
        .map_err(PersistenceError::from)?;
    }
    Ok(role_created)
}

/// Replaces a database and assigns it to the supplied owner.
pub async fn replace_database(
    store: &Store,
    database: &str,
    owner: &str,
) -> Result<(), DriverPostgresError> {
    validate_database_and_owner(database, owner)?;
    terminate_database_sessions(store, database).await?;
    let exists: bool =
        sqlx::query_scalar("select exists(select 1 from pg_database where datname=$1)")
            .bind(database)
            .fetch_one(store.pool())
            .await
            .map_err(PersistenceError::from)?;
    if exists {
        sqlx::query(AssertSqlSafe(format!("drop database \"{database}\"")))
            .execute(store.pool())
            .await
            .map_err(PersistenceError::from)?;
    }
    sqlx::query(AssertSqlSafe(format!(
        "create database \"{database}\" owner \"{owner}\""
    )))
    .execute(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    Ok(())
}

/// Drops a database if it exists after terminating its other sessions.
pub async fn drop_database(store: &Store, database: &str) -> Result<(), DriverPostgresError> {
    if !safe_identifier(database) {
        return Err(DriverPostgresError::InvalidIdentifier);
    }
    terminate_database_sessions(store, database).await?;
    sqlx::query(AssertSqlSafe(format!(
        "drop database if exists \"{database}\""
    )))
    .execute(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    Ok(())
}

fn validate_database_and_owner(database: &str, owner: &str) -> Result<(), DriverPostgresError> {
    if !safe_identifier(database) || !safe_identifier(owner) {
        return Err(DriverPostgresError::InvalidIdentifier);
    }
    Ok(())
}

async fn terminate_database_sessions(
    store: &Store,
    database: &str,
) -> Result<(), DriverPostgresError> {
    sqlx::query(
        "select pg_terminate_backend(pid) from pg_stat_activity where datname=$1 and pid<>pg_backend_pid()",
    )
    .bind(database)
    .execute(store.pool())
    .await
    .map_err(PersistenceError::from)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{DriverPostgresError, safe_identifier, validate_database_and_owner};

    #[test]
    fn administrative_identifiers_are_closed_and_postgres_bounded() {
        assert!(safe_identifier("odoo_0123456789"));
        assert!(safe_identifier(&"a".repeat(63)));
        for rejected in ["", "Odoo", "odoo-db", "odoo.db", "odoo db"] {
            assert!(!safe_identifier(rejected), "accepted {rejected:?}");
        }
        assert!(!safe_identifier(&"a".repeat(64)));
    }

    #[test]
    fn database_and_owner_are_validated_before_the_workflow() {
        assert_eq!(
            validate_database_and_owner("valid_db", "invalid-owner"),
            Err(DriverPostgresError::InvalidIdentifier)
        );
        assert_eq!(validate_database_and_owner("valid_db", "odoo"), Ok(()));
    }
}
