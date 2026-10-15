//! Construction of the API's least-capability route state.

use std::sync::Arc;

use control_persistence::{Store, TenantStore};

use crate::identity::IdentityLinkState;
use crate::invitation::InvitationVerifier;
use crate::platform::{
    PlatformMutationState, PlatformReadState, PrivacyMutationState, ReleaseMutationState,
};
use crate::transport::ApiTransportConfig;
use crate::{
    carrier_secrets, domains, email_domains, operations, recovery, smtp, webshop, workshops,
};

/// All route-family capabilities required by the API router.
///
/// Each field is already narrowed to the capability consumed by its route
/// family.  The application boundary constructs this bundle once at startup;
/// route composition only receives these opaque, cloneable capabilities.
#[derive(Clone)]
pub struct RouteStates {
    /// Identity-link capability.
    pub identity_link: Arc<IdentityLinkState>,
    /// Operation-detail capability.
    pub operations: Arc<operations::OperationState>,
    /// Workshop capability.
    pub workshops: Arc<workshops::WorkshopState>,
    /// Workshop URL integration settings.
    pub workshop_origins: workshops::IntegrationOrigins,
    /// Email-domain capability.
    pub email_domains: Arc<email_domains::EmailDomainsState>,
    /// SMTP capability.
    pub smtp: Arc<smtp::SmtpState>,
    /// Recovery capability.
    pub recovery: Arc<recovery::RecoveryState>,
    /// Carrier-secret capability.
    pub carrier_secrets: Arc<carrier_secrets::http::CarrierHttpState>,
    /// Custom-domain capability.
    pub domains: Arc<domains::DomainsState>,
    /// Webshop capability.
    pub webshop: Arc<webshop::WebshopState>,
    /// Platform read capability.
    pub platform_read: Arc<PlatformReadState>,
    /// Platform mutation capability.
    pub platform_mutation: Arc<PlatformMutationState>,
    /// Privacy mutation capability.
    pub platform_privacy_mutation: Arc<PrivacyMutationState>,
    /// Release mutation capability.
    pub platform_release_mutation: Arc<ReleaseMutationState>,
}

/// Builds all API route capabilities from startup-validated inputs.
#[expect(
    clippy::too_many_arguments,
    reason = "composition binds startup-validated route capabilities"
)]
pub fn route_states(
    store: Store,
    tenant_store: TenantStore,
    invitation_verifier: Arc<InvitationVerifier>,
    public_origin: &url::Url,
    tenant_domain: &str,
    tenant_public_port: Option<u16>,
    invitation_signing_key_id: &str,
    allow_self_signup: bool,
    operator_emails: &std::collections::HashSet<String>,
    request_timeout: std::time::Duration,
    transport: ApiTransportConfig,
) -> RouteStates {
    let identity_link = Arc::new(IdentityLinkState::new(
        control_persistence::api_authentication::IdentityLinkStore::new(store.clone()),
        allow_self_signup,
    ));
    let workshops = Arc::new(workshops::WorkshopState::new(
        control_persistence::api_workshops::WorkshopPersistence::new(
            Store::from_existing_pool(store.pool().clone()),
            tenant_store.clone(),
        ),
        tenant_domain.to_owned(),
        invitation_signing_key_id.to_owned(),
        invitation_verifier,
    ));
    let workshop_origins = workshops::IntegrationOrigins {
        scheme: public_origin.scheme().to_owned(),
        tenant_domain: tenant_domain.to_owned(),
        tenant_public_port,
    };
    let operations = Arc::new(operations::OperationState::new(
        control_persistence::api_operations::OperationPersistence::new(store.clone()),
        control_persistence::api_authentication::CurrentIdentityStore::new(store.clone()),
        operator_emails.clone(),
    ));
    let email_domains = Arc::new(email_domains::EmailDomainsState::new(
        tenant_store.clone(),
        tenant_domain.to_owned(),
    ));
    let smtp = Arc::new(smtp::SmtpState::new(tenant_store.clone(), request_timeout));
    let recovery_driver = recovery::BackupDownloadDriver::try_new(
        transport.deployment_driver_client.clone(),
        &transport.deployment_driver_url,
        &transport.deployment_driver_authorization,
    )
    .expect("startup validated deployment-driver capability");
    let recovery = Arc::new(recovery::RecoveryState::new(
        control_persistence::api_recovery::RecoveryPersistence::new(
            store.clone(),
            tenant_store.clone(),
        ),
        recovery_driver,
    ));
    let carrier_secrets = Arc::new(carrier_secrets::http::CarrierHttpState::new(
        store.clone(),
        tenant_store.clone(),
        transport.clone(),
        request_timeout,
    ));
    let domains = Arc::new(domains::DomainsState::new(
        control_persistence::api_domains::DomainPersistence::new(tenant_store.clone()),
        tenant_domain.to_owned(),
        transport.dns_client.clone(),
    ));
    let webshop = Arc::new(webshop::WebshopState::new(
        control_persistence::api_webshop::WebshopPersistence::new(tenant_store.clone()),
        public_origin.scheme().to_owned(),
        tenant_domain == "localhost",
        tenant_public_port,
    ));
    let platform_read = Arc::new(PlatformReadState::new(
        control_persistence::api_platform::PlatformOverviewStore::new(store.clone()),
        crate::platform::PlatformServiceOrigins {
            scheme: public_origin.scheme().to_owned(),
            tenant_domain: tenant_domain.to_owned(),
            tenant_public_port,
        },
    ));
    let platform_mutation = Arc::new(PlatformMutationState::new(
        control_persistence::api_platform::PlatformOverviewStore::new(store.clone()),
        control_persistence::api_platform::PlatformMutationStore::new(
            store.clone(),
            tenant_store.clone(),
        ),
        tenant_domain.to_owned(),
        Arc::new(crate::trace_context::current_trace_context),
    ));
    let platform_privacy_mutation = Arc::new(PrivacyMutationState::new(
        control_persistence::api_platform::PlatformOverviewStore::new(store.clone()),
        control_persistence::api_platform::PlatformMutationStore::new(
            store.clone(),
            tenant_store.clone(),
        ),
        Arc::new(crate::trace_context::current_trace_context),
    ));
    let platform_release_mutation = Arc::new(
        ReleaseMutationState::new(
            control_persistence::api_platform::PlatformOverviewStore::new(store.clone()),
            control_persistence::api_platform::PlatformMutationStore::new(store, tenant_store),
            Arc::new(crate::trace_context::current_trace_context),
        )
        .with_ci(transport.release_ci.clone())
        .with_local_builds(transport.local_release_builds),
    );
    RouteStates {
        identity_link,
        operations,
        workshops,
        workshop_origins,
        email_domains,
        smtp,
        recovery,
        carrier_secrets,
        domains,
        webshop,
        platform_read,
        platform_mutation,
        platform_privacy_mutation,
        platform_release_mutation,
    }
}
