//! Least-capability Axum substates for API route families.

use std::sync::Arc;

use axum::extract::FromRef;

use super::AppState;
use crate::auth::Authenticator;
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

/// Capabilities required by webshop dashboard and onboarding routes.
#[derive(Clone)]
pub struct WebshopState {
    tenant_store: TenantStore,
    public_scheme: String,
    tenant_is_local: bool,
    tenant_public_port: Option<u16>,
}

/// Capabilities required by custom-domain routes.
#[derive(Clone)]
pub struct DomainsState {
    application: control_api::domains::DomainsState,
    tenant_domain: String,
    dns_client: reqwest::Client,
}

/// Root composition adapter for the package-owned email-domain state.
#[derive(Clone)]
pub struct EmailDomainsAdapterState(control_api::email_domains::EmailDomainsState);

impl EmailDomainsAdapterState {
    pub(crate) fn application(&self) -> &control_api::email_domains::EmailDomainsState {
        &self.0
    }
}

impl FromRef<Arc<AppState>> for EmailDomainsAdapterState {
    fn from_ref(state: &Arc<AppState>) -> Self {
        Self(control_api::email_domains::EmailDomainsState::new(
            state.tenant_store.clone(),
            state.tenant_domain.clone(),
        ))
    }
}

impl DomainsState {
    pub(crate) fn application(&self) -> &control_api::domains::DomainsState {
        &self.application
    }

    pub(crate) fn tenant_domain(&self) -> &str {
        &self.tenant_domain
    }

    pub(crate) fn dns_client(&self) -> &reqwest::Client {
        &self.dns_client
    }
}

impl FromRef<Arc<AppState>> for DomainsState {
    fn from_ref(state: &Arc<AppState>) -> Self {
        Self {
            application: control_api::domains::DomainsState::new(
                control_persistence::api_domains::DomainPersistence::new(
                    state.tenant_store.clone(),
                ),
                state.tenant_domain.clone(),
            ),
            tenant_domain: state.tenant_domain.clone(),
            dns_client: state.dns_client.clone(),
        }
    }
}

impl WebshopState {
    pub(crate) fn tenant_store(&self) -> &TenantStore {
        &self.tenant_store
    }

    pub(crate) fn odoo_external_url(&self, primary_hostname: Option<&str>) -> Option<String> {
        let hostname = primary_hostname?;
        let mut origin = format!("{}://{hostname}", self.public_scheme);
        if self.tenant_is_local
            && let Some(port) = self.tenant_public_port
        {
            origin.push_str(&format!(":{port}"));
        }
        Some(origin)
    }
}

impl FromRef<Arc<AppState>> for WebshopState {
    fn from_ref(state: &Arc<AppState>) -> Self {
        Self {
            tenant_store: state.tenant_store.clone(),
            public_scheme: state.public_origin.scheme().to_owned(),
            tenant_is_local: state.tenant_domain == "localhost",
            tenant_public_port: state.tenant_public_port,
        }
    }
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
