//! Authenticated physical database identity for privileged provisioning.

use thiserror::Error;
use uuid::Uuid;

/// Opaque physical database identity derived from tenant-scoped persistence.
pub struct PhysicalDatabaseIdentity {
    workshop_id: Uuid,
    database_id: Uuid,
    database_ref: Box<str>,
}

impl PhysicalDatabaseIdentity {
    /// Workshop authenticated by the tenant-scoped lookup.
    #[must_use]
    pub const fn workshop_id(&self) -> Uuid {
        self.workshop_id
    }

    /// Durable database UUID authenticated by the lookup.
    #[must_use]
    pub const fn database_id(&self) -> Uuid {
        self.database_id
    }

    /// Physical PostgreSQL identifier derived from durable state.
    #[must_use]
    pub fn database_ref(&self) -> &str {
        &self.database_ref
    }
}

/// Physical-identity derivation failure.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PhysicalDatabaseIdentityError {
    /// Tenant-scoped persistence lookup failed.
    #[error("physical database identity lookup failed")]
    Lookup(control_persistence::driver_postgres::DriverPostgresError),
    /// No durable row matched the exact workshop/database identity.
    #[error("physical database identity was not found")]
    NotFound,
    /// Persistence returned an unsafe physical identifier.
    #[error("physical database identity is invalid")]
    Invalid,
}

/// Resolves and validates physical database identity before privileged effects.
///
/// The lookup receives both workshop and database UUID, so a database UUID
/// cannot be rebound across tenants. No caller-provided database name is accepted.
///
/// # Errors
///
/// Returns the lookup error or rejects an unsafe PostgreSQL identifier.
pub async fn resolve_physical_database_identity(
    store: &control_persistence::Store,
    workshop_id: Uuid,
    database_id: Uuid,
) -> Result<PhysicalDatabaseIdentity, PhysicalDatabaseIdentityError> {
    let persisted = control_persistence::driver_postgres::physical_database_identity(
        store,
        workshop_id,
        database_id,
    )
    .await
    .map_err(PhysicalDatabaseIdentityError::Lookup)?
    .ok_or(PhysicalDatabaseIdentityError::NotFound)?;
    let database_ref = persisted.database_ref();
    if database_ref.is_empty()
        || database_ref.len() > 63
        || !database_ref
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(PhysicalDatabaseIdentityError::Invalid);
    }
    Ok(PhysicalDatabaseIdentity {
        workshop_id,
        database_id,
        database_ref: database_ref.into(),
    })
}

/// ```compile_fail
/// use control_driver::provisioning::PhysicalDatabaseIdentity;
/// # use uuid::Uuid;
/// let _forged = PhysicalDatabaseIdentity {
///     workshop_id: Uuid::nil(),
///     database_id: Uuid::nil(),
///     database_ref: "caller_supplied".into(),
/// };
/// ```
pub struct PhysicalDatabaseIdentityCannotBeForged;
