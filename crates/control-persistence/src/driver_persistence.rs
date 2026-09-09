//! Composed persistence capabilities retained by driver application state.

use sqlx::PgPool;

use crate::{Store, TenantStore};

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
