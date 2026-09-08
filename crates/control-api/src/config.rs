use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use axum::http::HeaderValue;
use control_runtime_secrets::SecretString;
use url::Url;

use crate::authentication::BearerCredential;

/// Startup-validated configuration required to construct the API application.
///
/// Environment loading and process-level configuration remain outside this
/// crate. This type is the package-owned boundary between startup and the API
/// application itself.
pub struct ApiStateConfig {
    /// Public origin used in generated links and responses.
    pub public_origin: Url,
    /// CORS origin accepted by the API.
    pub cors_origin: Url,
    /// OIDC issuer URL.
    pub oidc_issuer: Url,
    /// OIDC audience expected in identity tokens.
    pub oidc_audience: String,
    /// OIDC discovery document URL.
    pub oidc_discovery_url: Url,
    /// Tenant domain used for public workshop URLs.
    pub tenant_domain: String,
    /// Optional public port used when constructing tenant URLs.
    pub tenant_public_port: Option<u16>,
    /// Internal service bearer credential.
    pub internal_token: ApiSecret,
    /// Metrics endpoint bearer credential.
    pub metrics_token: ApiSecret,
    /// Mail-event endpoint bearer credential.
    pub mail_event_token: ApiSecret,
    /// Release-publication endpoint bearer credential.
    pub release_publish_token: ApiSecret,
    /// PEM file containing invitation verification keys.
    pub invitation_verification_keys_file: PathBuf,
    /// Identifier of the invitation signing key.
    pub invitation_signing_key_id: String,
    /// Deployment-driver service URL.
    pub deployment_driver_url: Url,
    /// Optional deployment-driver Unix socket.
    pub deployment_driver_socket: Option<PathBuf>,
    /// Deployment-driver bearer credential.
    pub deployment_driver_token: ApiSecret,
    /// Extraction-broker service URL.
    pub extraction_broker_url: Url,
    /// Extraction-broker bearer credential.
    pub extraction_broker_token: ApiSecret,
    /// Whether self-signup is enabled.
    pub allow_self_signup: bool,
    /// Normalized operator email addresses.
    pub operator_emails: HashSet<String>,
    /// Maximum request processing duration.
    pub request_timeout: Duration,
    /// Whether synthetic data mode is enabled.
    pub synthetic_data_only: bool,
}

/// Process-bootstrap values handed to the API binary composition boundary.
pub struct ApiBootstrapParts {
    /// API listen address.
    pub listen: SocketAddr,
    /// Fleet/platform database credential.
    pub database_url: Box<str>,
    /// Tenant database credential.
    pub tenant_database_url: Box<str>,
    /// API runtime state configuration.
    pub state: ApiStateConfig,
}

/// Opaque startup secret consumed only while constructing a runtime client.
pub struct ApiSecret(Box<str>);

impl ApiSecret {
    /// Wraps a resolved runtime secret at process composition.
    #[must_use]
    pub fn from_secret(secret: SecretString) -> Self {
        Self(secret.expose_for_construction().into_boxed_str())
    }

    /// Consumes the secret for construction of a narrow runtime capability.
    #[must_use]
    pub fn expose_for_construction(self) -> String {
        self.0.into_string()
    }

    /// Consumes this startup secret into an opaque internal-route credential.
    #[must_use]
    pub fn into_bearer_credential(self) -> BearerCredential {
        BearerCredential::from_bytes(
            self.expose_for_construction()
                .into_bytes()
                .into_boxed_slice(),
        )
    }

    /// Consumes this startup secret into a sensitive `Authorization` header.
    pub fn into_authorization_header(
        self,
    ) -> Result<HeaderValue, axum::http::header::InvalidHeaderValue> {
        let mut value =
            HeaderValue::from_str(&format!("Bearer {}", self.expose_for_construction()))?;
        value.set_sensitive(true);
        Ok(value)
    }
}
