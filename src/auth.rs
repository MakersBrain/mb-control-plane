//! Compatibility facade for package-owned authentication.

use axum::http::HeaderMap;
use control_domain::{WorkshopPermission, WorkshopRole};
use control_persistence::api_authentication::AuthenticationStore;
use url::Url;
use uuid::Uuid;

use crate::api_error::ApiError;
use crate::persistence::Store;

pub(crate) use control_api::authentication::PlatformPermission;
pub use control_api::authentication::{Principal, VerifiedIdToken, VerifiedToken};

pub struct Authenticator(control_api::authentication::Authenticator);

impl Authenticator {
    pub fn new(issuer: Url, audience: String, discovery_url: Url) -> anyhow::Result<Self> {
        control_api::authentication::Authenticator::new(issuer, audience, discovery_url)
            .map(Self)
            .map_err(anyhow::Error::new)
    }

    pub async fn warm(&self) -> anyhow::Result<()> {
        self.0.warm().await.map_err(anyhow::Error::new)
    }

    pub async fn ready(&self) -> bool {
        self.0.ready().await
    }

    pub async fn verify_headers(&self, headers: &HeaderMap) -> Result<VerifiedToken, ApiError> {
        self.0
            .verify_headers(headers)
            .await
            .map_err(authentication_error)
    }

    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        store: &Store,
    ) -> Result<Principal, ApiError> {
        let authentication = AuthenticationStore::new((**store).clone());
        self.0
            .authenticate(headers, &authentication)
            .await
            .map_err(authentication_error)
    }

    pub async fn verify_id_token(
        &self,
        token: &str,
        access_token: &str,
        expected_nonce: &str,
        expected_audience: &str,
    ) -> Result<VerifiedIdToken, ApiError> {
        self.0
            .verify_id_token(token, access_token, expected_nonce, expected_audience)
            .await
            .map_err(authentication_error)
    }
}

fn authentication_error(error: control_api::authentication::AuthenticationError) -> ApiError {
    match error {
        control_api::authentication::AuthenticationError::Unauthenticated => {
            ApiError::Unauthenticated
        }
        error => ApiError::Internal(anyhow::Error::new(error)),
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WorkshopAuthority {
    pub workshop_id: Uuid,
    pub role: WorkshopRole,
    pub epoch: i32,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WorkshopScope {
    pub workshop_id: Uuid,
    pub principal_id: Uuid,
    pub role: WorkshopRole,
    pub authority_epoch: i32,
    pub permission: WorkshopPermission,
}

/// Compatibility route authority. Package handlers independently revalidate
/// durable roles before receiving their opaque application authority.
#[derive(Debug, Clone)]
pub struct PlatformScope {
    principal: Principal,
    permission: PlatformPermission,
}

impl PlatformScope {
    pub(crate) fn new(principal: Principal, permission: PlatformPermission) -> Self {
        Self {
            principal,
            permission,
        }
    }

    pub(crate) fn principal(&self) -> &Principal {
        &self.principal
    }

    pub(crate) fn permission(&self) -> PlatformPermission {
        self.permission
    }
}
