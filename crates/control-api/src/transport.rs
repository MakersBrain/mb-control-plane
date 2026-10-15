//! Validated outbound transport capabilities used by API workflows.

use axum::http::HeaderValue;
use control_extraction_client::ExtractionBrokerClient;
use reqwest::Client;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use url::Url;

use crate::config::ApiSecret;

/// Failure while constructing an API outbound transport capability.
#[derive(Debug, Error)]
pub enum ApiTransportError {
    /// The bounded DNS client could not be constructed.
    #[error("DNS provider HTTP transport could not be constructed")]
    Dns(#[source] reqwest::Error),
    /// The bounded deployment-driver client could not be constructed.
    #[error("deployment-driver HTTP transport could not be constructed")]
    DeploymentDriver(#[source] control_http_client::DeploymentDriverClientError),
    /// The process-scoped extraction-broker client could not be obtained.
    #[error("extraction-broker HTTP transport could not be constructed: {0}")]
    ExtractionBroker(String),
    /// The configured deployment-driver credential could not become a header.
    #[error("deployment-driver authorization is invalid")]
    DeploymentDriverAuthorization(#[source] axum::http::header::InvalidHeaderValue),
    /// The extraction-broker endpoint or credential violated its contract.
    #[error("extraction-broker configuration is invalid")]
    ExtractionBrokerConfiguration(#[source] control_extraction_client::ExtractionClientConfigError),
}

/// Outbound clients and non-secret routing inputs admitted during startup.
///
/// Constructors remain in the executable while this package-owned value makes
/// the API's transport dependencies explicit and clonable for route state.
#[derive(Clone)]
pub struct ApiTransportConfig {
    /// Fixed synthetic-workspace local build configuration.
    pub local_release_builds: crate::local_release_builds::LocalBuildConfig,
    /// Optional dedicated GitHub release capability.
    pub release_ci: Option<crate::release_ci::ReleaseCi>,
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
            release_ci: None,
            local_release_builds: Default::default(),
            dns_client,
            deployment_driver_client,
            extraction_broker,
            deployment_driver_url,
            deployment_driver_authorization,
        }
    }

    /// Constructs the API's bounded outbound capabilities from startup-only values.
    ///
    /// The credential arguments are consumed while constructing the opaque
    /// clients and are not retained as raw strings by this capability.
    pub fn from_startup_inputs(
        deployment_driver_url: Url,
        deployment_driver_socket: Option<&Path>,
        deployment_driver_token: ApiSecret,
        extraction_broker_url: Url,
        extraction_broker_token: ApiSecret,
        timeout: Duration,
    ) -> Result<Self, ApiTransportError> {
        let dns_client = control_http_client::dns_client().map_err(ApiTransportError::Dns)?;
        let deployment_driver_client =
            control_http_client::deployment_driver_client(timeout, deployment_driver_socket)
                .map_err(ApiTransportError::DeploymentDriver)?;
        let extraction_broker_http = control_http_client::extraction_broker_service_client()
            .map_err(ApiTransportError::ExtractionBroker)?;
        let extraction_broker_token = extraction_broker_token.expose_for_construction();
        let extraction_broker = ExtractionBrokerClient::try_from_parts(
            extraction_broker_http,
            extraction_broker_url.as_str(),
            &extraction_broker_token,
            Duration::from_secs(12),
            Arc::new(crate::trace_context::current_extraction_trace_context),
        )
        .map_err(ApiTransportError::ExtractionBrokerConfiguration)?;
        let deployment_driver_authorization =
            deployment_driver_token
                .into_authorization_header()
                .map_err(ApiTransportError::DeploymentDriverAuthorization)?;

        Ok(Self::new(
            dns_client,
            deployment_driver_client,
            extraction_broker,
            deployment_driver_url,
            deployment_driver_authorization,
        ))
    }
}
