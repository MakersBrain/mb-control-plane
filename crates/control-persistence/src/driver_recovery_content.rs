//! Restore fencing and restored-database content checks.
//!
//! These workflows span the driver's administrative pool and a bounded pool
//! onto one managed tenant database, so they take the composed
//! [`DriverPersistence`](crate::driver_persistence::DriverPersistence) and always
//! close the tenant pool before returning.

use std::collections::BTreeSet;

use sqlx::AssertSqlSafe;
use thiserror::Error;

use crate::PersistenceError;
use crate::driver_persistence::{DriverPersistence, TenantDatabaseError};
use crate::driver_postgres::safe_identifier;

/// Failure of a restore-fencing or content-check workflow.
#[derive(Debug, Error)]
pub enum RecoveryContentError {
    /// A database or table name is outside the closed managed-identifier policy.
    #[error("recovery database identifier is unsafe")]
    UnsafeIdentifier,
    /// The tenant database could not be reached.
    #[error(transparent)]
    Connect(#[from] TenantDatabaseError),
    /// Database observation failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

fn database(error: sqlx::Error) -> RecoveryContentError {
    RecoveryContentError::Persistence(PersistenceError::from(error))
}

/// Fences a database for `pg_restore`.
///
/// Revokes `CONNECT` from `PUBLIC` and `odoo`, terminates every non-superuser
/// session, then re-grants the `odoo` role schema privileges inside the
/// database so object ownership can be preserved without runtime `CONNECT`.
pub async fn fence_restore_target(
    persistence: &DriverPersistence,
    database_name: &str,
) -> Result<(), RecoveryContentError> {
    if !safe_identifier(database_name) {
        return Err(RecoveryContentError::UnsafeIdentifier);
    }
    sqlx::query(AssertSqlSafe(format!(
        "revoke connect on database \"{database_name}\" from public,odoo"
    )))
    .execute(&persistence.postgres)
    .await
    .map_err(database)?;
    sqlx::query(
        "select pg_terminate_backend(pid) from pg_stat_activity where datname=$1 and usename<>'postgres'",
    )
    .bind(database_name)
    .execute(&persistence.postgres)
    .await
    .map_err(database)?;
    let pool = persistence.tenant_database_pool(database_name).await?;
    let grant = sqlx::query("grant usage,create on schema public to odoo")
        .execute(&pool)
        .await;
    pool.close().await;
    grant.map_err(database)?;
    Ok(())
}

/// Reports whether `public.<table>` exists in a managed database.
pub async fn table_exists(
    persistence: &DriverPersistence,
    database_name: &str,
    table: &str,
) -> Result<bool, RecoveryContentError> {
    if !safe_identifier(database_name) || !safe_identifier(table) {
        return Err(RecoveryContentError::UnsafeIdentifier);
    }
    let pool = persistence.tenant_database_pool(database_name).await?;
    let exists = sqlx::query_scalar("select to_regclass($1) is not null")
        .bind(format!("public.{table}"))
        .fetch_one(&pool)
        .await;
    pool.close().await;
    exists.map_err(database)
}

/// Document facts read from a restored Paperless database.
#[derive(Clone, Debug)]
pub struct PaperlessDocuments {
    /// Documents with a missing or blank checksum.
    pub invalid_checksums: i64,
    /// Identifiers of every document.
    pub ids: BTreeSet<i64>,
}

/// Reads checksum validity and document identifiers from a restored Paperless database.
pub async fn paperless_documents(
    persistence: &DriverPersistence,
    database_name: &str,
) -> Result<PaperlessDocuments, RecoveryContentError> {
    let pool = persistence.tenant_database_pool(database_name).await?;
    let result = async {
        let invalid_checksums = sqlx::query_scalar(
            "select count(*)::bigint from documents_document where checksum is null or btrim(checksum)=''",
        )
        .fetch_one(&pool)
        .await?;
        let ids = sqlx::query_scalar::<_, i64>("select id::bigint from documents_document order by id")
            .fetch_all(&pool)
            .await?
            .into_iter()
            .collect();
        Ok::<_, sqlx::Error>(PaperlessDocuments {
            invalid_checksums,
            ids,
        })
    }
    .await;
    pool.close().await;
    result.map_err(database)
}

/// Reads the Paperless document links captured by a restored Odoo database.
///
/// Returns `None` when the invoice-capture table does not exist.
pub async fn odoo_paperless_links(
    persistence: &DriverPersistence,
    database_name: &str,
) -> Result<Option<Vec<String>>, RecoveryContentError> {
    let pool = persistence.tenant_database_pool(database_name).await?;
    let result = async {
        let capture_table: bool =
            sqlx::query_scalar("select to_regclass('public.mb_invoice_capture') is not null")
                .fetch_one(&pool)
                .await?;
        if !capture_table {
            return Ok(None);
        }
        let links = sqlx::query_scalar(
            "select external_document_id from mb_invoice_capture where external_document_id like 'paperless:%'",
        )
        .fetch_all(&pool)
        .await?;
        Ok::<_, sqlx::Error>(Some(links))
    }
    .await;
    pool.close().await;
    result.map_err(database)
}
