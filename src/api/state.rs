//! Least-capability Axum substates for API route families.

use std::sync::Arc;

use axum::extract::FromRef;

use super::AppState;
use crate::auth::Authenticator;
use crate::persistence::{Store, TenantStore};

#[derive(Clone)]
pub struct PlatformState {
    store: Store,
    tenant_store: TenantStore,
    auth: Arc<Authenticator>,
}

impl PlatformState {
    pub(crate) fn store(&self) -> &Store {
        &self.store
    }

    pub(crate) fn authenticator(&self) -> &Authenticator {
        &self.auth
    }

    pub(crate) fn tenant_store(&self) -> &TenantStore {
        &self.tenant_store
    }
}

impl FromRef<Arc<AppState>> for PlatformState {
    fn from_ref(state: &Arc<AppState>) -> Self {
        Self {
            store: state.store.clone(),
            tenant_store: state.tenant_store.clone(),
            auth: state.auth.clone(),
        }
    }
}

#[derive(Clone)]
#[expect(
    dead_code,
    reason = "route-family migration proceeds one family at a time"
)]
pub struct WorkshopState {
    tenant_store: TenantStore,
}

#[expect(
    dead_code,
    reason = "route-family migration proceeds one family at a time"
)]
impl WorkshopState {
    pub(crate) fn tenant_store(&self) -> &TenantStore {
        &self.tenant_store
    }
}

impl FromRef<Arc<AppState>> for WorkshopState {
    fn from_ref(state: &Arc<AppState>) -> Self {
        Self {
            tenant_store: state.tenant_store.clone(),
        }
    }
}

#[derive(Clone)]
#[expect(
    dead_code,
    reason = "route-family migration proceeds one family at a time"
)]
pub struct PublicUrlState {
    origin: url::Url,
    tenant_domain: String,
    tenant_public_port: Option<u16>,
}

#[expect(
    dead_code,
    reason = "route-family migration proceeds one family at a time"
)]
impl PublicUrlState {
    pub(crate) fn origin(&self) -> &url::Url {
        &self.origin
    }

    pub(crate) fn tenant_domain(&self) -> &str {
        &self.tenant_domain
    }

    pub(crate) fn tenant_public_port(&self) -> Option<u16> {
        self.tenant_public_port
    }
}

impl FromRef<Arc<AppState>> for PublicUrlState {
    fn from_ref(state: &Arc<AppState>) -> Self {
        Self {
            origin: state.public_origin.clone(),
            tenant_domain: state.tenant_domain.clone(),
            tenant_public_port: state.tenant_public_port,
        }
    }
}
