//! Compatibility facade for the extracted PostgreSQL persistence adapter.

use std::ops::Deref;

use sqlx::PgConnection;
use uuid::Uuid;

pub use control_persistence::{
    CheckpointSaveError, InitialReleaseActivation, InitialReleaseActivationError, LeaseRenewal,
    LeasedOperation, NewOperation, OperationOutcome, OperationStoreError, PersistenceError,
    TenantStore, WorkshopTransaction, activate_initial_release, lock_current_operation_lease,
};
pub const EMBEDDED_SCHEMA_RELEASE: &str = control_persistence::EMBEDDED_SCHEMA_RELEASE;

pub(crate) mod api_webshop {
    pub(crate) use control_persistence::api_webshop::*;
}

pub(crate) mod service_instances {
    pub(crate) use control_persistence::service_instances::*;
}

/// Application-facing store that supplies root-owned registry and trace data
/// to the extracted persistence adapter.
#[derive(Clone)]
pub struct Store(control_persistence::Store);

impl Store {
    pub async fn connect(database_url: &str) -> anyhow::Result<Self> {
        Ok(control_persistence::Store::connect(database_url)
            .await
            .map(Self)?)
    }

    pub async fn migrate(&self) -> anyhow::Result<()> {
        let embedded = crate::modules::embedded_registry()?;
        let registry = control_persistence::CapabilityRegistry {
            version: embedded.version,
            minimum_application_release: embedded.minimum_application_release,
            capabilities: embedded
                .capabilities
                .into_iter()
                .map(|entry| control_persistence::CapabilityRegistryEntry {
                    key: entry.key,
                    dependencies: entry.dependencies,
                    odoo_modules: entry.odoo_modules,
                    service: entry.service,
                })
                .collect(),
        };
        Ok(self
            .0
            .migrate(&registry, &crate::modules::embedded_registry_digest())
            .await?)
    }

    pub async fn enqueue(
        transaction: &mut PgConnection,
        operation: NewOperation<'_>,
    ) -> Result<Uuid, PersistenceError> {
        control_persistence::Store::enqueue(
            transaction,
            operation,
            crate::telemetry::current_trace_context(),
        )
        .await
    }

    pub(crate) fn periodic_admission(&self) -> PeriodicAdmission<'_> {
        PeriodicAdmission(self.0.periodic_admission())
    }

    pub(crate) fn platform_overview(
        &self,
    ) -> control_persistence::api_platform::PlatformOverviewStore {
        control_persistence::api_platform::PlatformOverviewStore::new(self.0.clone())
    }

    pub(crate) fn current_identity(
        &self,
    ) -> control_persistence::api_authentication::CurrentIdentityStore {
        control_persistence::api_authentication::CurrentIdentityStore::new(self.0.clone())
    }

    pub(crate) fn platform_mutations(
        &self,
        tenant_store: &TenantStore,
    ) -> control_persistence::api_platform::PlatformMutationStore {
        control_persistence::api_platform::PlatformMutationStore::new(
            self.0.clone(),
            tenant_store.clone(),
        )
    }
}

impl Deref for Store {
    type Target = control_persistence::Store;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub(crate) struct PeriodicAdmission<'a>(
    control_persistence::periodic_admission::PeriodicAdmission<'a>,
);

impl PeriodicAdmission<'_> {
    pub(crate) async fn webshop_domains(&self) -> Result<usize, PersistenceError> {
        self.0
            .webshop_domains(crate::telemetry::current_trace_context())
            .await
    }

    pub(crate) async fn webshop_email_domains(&self) -> Result<usize, PersistenceError> {
        self.0
            .webshop_email_domains(crate::telemetry::current_trace_context())
            .await
    }

    pub(crate) async fn tenants(&self, domain: &str) -> Result<usize, PersistenceError> {
        self.0
            .tenants(domain, crate::telemetry::current_trace_context())
            .await
    }
}
