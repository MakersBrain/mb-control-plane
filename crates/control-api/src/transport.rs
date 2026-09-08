//! Validated outbound transport capabilities used by API workflows.

use axum::http::HeaderValue;
use control_extraction_client::ExtractionBrokerClient;
use reqwest::Client;
use url::Url;

/// Outbound clients and non-secret routing inputs admitted during startup.
///
/// Constructors remain in the executable while this package-owned value makes
/// the API's transport dependencies explicit and clonable for route state.
#[derive(Clone)]
pub struct ApiTransportConfig {
    /// DNS provider HTTP client.
    pub dns_client: Client,
    /// Deployment-driver HTTP client.
    pub deployment_driver_client: Client,
    /// Authenticated extraction-broker capability.
    pub extraction_broker: ExtractionBrokerClient,
    /// Deployment-driver endpoint.
    pub deployment_driver_url: Url,
    /// Deployment-driver authorization header.
    pub deployment_driver_authorization: HeaderValue,
}

impl ApiTransportConfig {
    /// Bundles already-validated transport clients and routing inputs.
    #[must_use]
    pub fn new(
        dns_client: Client,
        deployment_driver_client: Client,
        extraction_broker: ExtractionBrokerClient,
        deployment_driver_url: Url,
        deployment_driver_authorization: HeaderValue,
    ) -> Self {
        Self {
            dns_client,
            deployment_driver_client,
            extraction_broker,
            deployment_driver_url,
            deployment_driver_authorization,
        }
    }
}
