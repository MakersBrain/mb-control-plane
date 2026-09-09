//! Composed persistence capabilities retained by driver application state.

use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use thiserror::Error;

use crate::{Store, TenantStore};

/// Failure while establishing the driver's persistence capabilities.
#[derive(Debug, Error)]
pub enum DriverPersistenceConnectError {
    /// The fleet store could not be connected.
    #[error("driver fleet store connection failed")]
    Store(#[source] crate::PersistenceError),
    /// The administrative PostgreSQL pool could not be connected.
    #[error("driver administrative PostgreSQL connection failed")]
    Postgres(#[source] sqlx::Error),
}

/// Persistence capabilities required by the deployment driver.
#[derive(Clone)]
pub struct DriverPersistence {
    /// Fleet/control-plane store.
    pub store: Store,
    /// Pool used by legacy driver workflows.
    pub ledger: PgPool,
    /// Tenant-scoped store for authorized workflows.
    pub tenant_ledger: TenantStore,
    /// Administrative PostgreSQL pool for managed databases.
    pub postgres: PgPool,
}

impl DriverPersistence {
    /// Connects both driver persistence pools with the supplied application name.
    pub async fn connect(
        database_url: &str,
        postgres_admin_url: &str,
        application_name: &str,
    ) -> Result<Self, DriverPersistenceConnectError> {
        let store = Store::connect(database_url)
            .await
            .map_err(DriverPersistenceConnectError::Store)?;
        let options = postgres_admin_url
            .parse::<PgConnectOptions>()
            .map_err(DriverPersistenceConnectError::Postgres)?
            .application_name(application_name);
        let postgres = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(options)
            .await
            .map_err(DriverPersistenceConnectError::Postgres)?;
        Ok(Self::new(store, postgres))
    }

    /// Composes the control-plane store and administrative PostgreSQL pool.
    #[must_use]
    pub fn new(store: Store, postgres: PgPool) -> Self {
        let ledger = store.pool().clone();
        let tenant_ledger = store.worker_tenant_scope();
        Self {
            store,
            ledger,
            tenant_ledger,
            postgres,
        }
    }
}
