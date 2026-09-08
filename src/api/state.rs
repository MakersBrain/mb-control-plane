//! Least-capability Axum substates for API route families.

use std::sync::Arc;

use axum::extract::FromRef;

use super::AppState;
use control_api::authentication::Authenticator;
use control_persistence::{Store, TenantStore};

#[derive(Clone)]
pub struct PlatformState {
    store: Store,
    tenant_store: TenantStore,
}

impl PlatformState {
    pub(crate) fn store(&self) -> &Store {
        &self.store
    }

    pub(crate) fn tenant_store(&self) -> &TenantStore {
        &self.tenant_store
    }
}

/// Root adapter containing only the dependencies required by readiness probes.
pub(crate) struct ReadinessAdapterState {
    store: Store,
    auth: Arc<Authenticator>,
}

#[async_trait::async_trait]
impl control_api::router::ReadinessCapability for ReadinessAdapterState {
    async fn persistence_ready(&self) -> bool {
        self.store.ready().await
    }

    async fn identity_ready(&self) -> bool {
        self.auth.ready().await
    }
}

impl FromRef<Arc<AppState>> for ReadinessAdapterState {
    fn from_ref(state: &Arc<AppState>) -> Self {
        Self {
            store: state.store.clone(),
            auth: state.auth.clone(),
        }
    }
}

impl FromRef<Arc<AppState>> for PlatformState {
    fn from_ref(state: &Arc<AppState>) -> Self {
        Self {
            store: state.store.clone(),
            tenant_store: state.tenant_store.clone(),
        }
    }
}
