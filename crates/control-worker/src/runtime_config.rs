use std::sync::Arc;
use std::time::Duration;

use crate::config::{
    AuthenticatedEndpointInputs, InventoryExtractionInputs, InvoiceExtractionInputs, RauthyInputs,
    WorkerConfigError, WorkerRuntimeInputs,
};
use crate::email_delivery::{EmailDeliveryConfig, EmailDeliveryConfigError};
use control_persistence::privacy_crypto::PrivacyCryptoInputs;

use crate::domains::CloudflareCustomHostnameClient;
use crate::privacy_client::PrivacyProcessorClient;
use crate::rauthy::RauthyClient;
use control_domain::extraction_client::ExtractionBrokerClient;

pub use crate::deployment_driver::DeploymentDriverConfig;

#[derive(Debug, thiserror::Error)]
enum ConfigError {
    #[error("worker startup setting {name} is invalid: {reason}")]
    Invalid { name: &'static str, reason: String },
}

/// Immutable process configuration shared by the durable worker loop.
///
/// This is intentionally loaded before the database connection is opened. A
/// worker therefore cannot register itself, lease work, and only then discover
/// that its release identity or tenant routing suffix is malformed.
pub struct WorkerRuntimeConfig {
    release_id: String,
    tenant_domain: Option<String>,
    invoice_extraction: Option<InvoiceExtractionInputs>,
    inventory_extraction: Option<InventoryExtractionInputs>,
    extraction_broker: Option<ExtractionBrokerClient>,
    email_delivery: Option<EmailDeliveryConfig>,
    deployment_driver: Option<DeploymentDriverConfig>,
    privacy_processor: Option<PrivacyProcessorClient>,
    custom_hostname_provider: Option<CloudflareCustomHostnameClient>,
    rauthy: Option<RauthyClient>,
    email_domain_provider: Option<crate::email_domains::ScalewayEmailDomains>,
}

impl WorkerRuntimeConfig {
    /// Constructs only the authenticated clients owned by the selected queue.
    ///
    /// Returns the privacy cryptography inputs separately because the root
    /// process composes that capability for both API and worker runtimes.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerConfigError::RuntimeAdapter`] when any queue-owned
    /// client cannot be constructed from its already validated inputs.
    pub fn from_startup_inputs(
        inputs: WorkerRuntimeInputs,
        release_id: String,
        trace_context: Arc<dyn Fn() -> control_persistence::W3cTraceContext + Send + Sync>,
    ) -> Result<(Self, Option<PrivacyCryptoInputs>), WorkerConfigError> {
        Self::try_from_startup_inputs(inputs, release_id, trace_context)
            .map_err(|_| WorkerConfigError::RuntimeAdapter)
    }

    fn try_from_startup_inputs(
        inputs: WorkerRuntimeInputs,
        release_id: String,
        trace_context: Arc<dyn Fn() -> control_persistence::W3cTraceContext + Send + Sync>,
    ) -> Result<(Self, Option<PrivacyCryptoInputs>), ConfigError> {
        let (
            tenant_domain,
            invoice_extraction,
            inventory_extraction,
            extraction_broker,
            email_delivery,
            deployment_driver,
            privacy_driver,
            custom_hostname_provider,
            rauthy,
            privacy_crypto,
            email_domain_provider,
        ) = inputs.into_components();
        let config = Self {
            release_id,
            tenant_domain,
            invoice_extraction,
            inventory_extraction,
            extraction_broker: extraction_broker
                .map(|inputs| build_extraction_broker(inputs, Arc::clone(&trace_context)))
                .transpose()?,
            email_delivery: email_delivery
                .map(EmailDeliveryConfig::from_inputs)
                .transpose()
                .map_err(map_email_delivery_config)?,
            deployment_driver: deployment_driver.map(build_deployment_driver).transpose()?,
            privacy_processor: privacy_driver
                .map(|inputs| build_privacy_processor(inputs, Arc::clone(&trace_context)))
                .transpose()?,
            custom_hostname_provider: custom_hostname_provider
                .map(|input| {
                    CloudflareCustomHostnameClient::new(
                        input.token.into_string(),
                        input.zone_id,
                        Duration::from_secs(20),
                    )
                    .map_err(|_| ConfigError::Invalid {
                        name: "CONTROL_CLOUDFLARE_API_TOKEN",
                        reason: "custom-hostname provider credentials are malformed".into(),
                    })
                })
                .transpose()?,
            rauthy: rauthy.map(build_rauthy).transpose()?,
            email_domain_provider: email_domain_provider
                .map(crate::email_domains::ScalewayEmailDomains::from_inputs)
                .transpose()
                .map_err(|_| ConfigError::Invalid {
                    name: "email domain provider",
                    reason: "provider inputs are invalid".into(),
                })?,
        };
        Ok((config, privacy_crypto))
    }

    /// Returns the immutable release identity advertised by this worker.
    pub fn release_id(&self) -> &str {
        &self.release_id
    }

    /// The validated routing suffix for worker classes which construct tenant
    /// hostnames. Absence means this worker class never constructs such a name.
    pub fn tenant_domain(&self) -> Option<&str> {
        self.tenant_domain.as_deref()
    }

    /// Returns invoice-extraction tuning when owned by this queue.
    pub fn invoice_extraction(&self) -> Option<&InvoiceExtractionInputs> {
        self.invoice_extraction.as_ref()
    }

    /// Returns inventory-extraction tuning when owned by this queue.
    pub fn inventory_extraction(&self) -> Option<&InventoryExtractionInputs> {
        self.inventory_extraction.as_ref()
    }

    /// Returns the reusable extraction-broker client when owned by this queue.
    pub fn extraction_broker(&self) -> Option<&ExtractionBrokerClient> {
        self.extraction_broker.as_ref()
    }

    /// Returns the email-delivery capability when owned by this queue.
    pub fn email_delivery(&self) -> Option<&EmailDeliveryConfig> {
        self.email_delivery.as_ref()
    }

    /// Returns deployment-driver configuration when owned by this queue.
    pub fn deployment_driver(&self) -> Option<&DeploymentDriverConfig> {
        self.deployment_driver.as_ref()
    }

    /// Returns the privacy-processor client when owned by this queue.
    pub fn privacy_processor(&self) -> Option<&PrivacyProcessorClient> {
        self.privacy_processor.as_ref()
    }

    /// Returns the custom-hostname provider when owned by this queue.
    pub fn custom_hostname_provider(&self) -> Option<&CloudflareCustomHostnameClient> {
        self.custom_hostname_provider.as_ref()
    }

    /// Returns the Rauthy administration client when owned by this queue.
    pub fn rauthy(&self) -> Option<&RauthyClient> {
        self.rauthy.as_ref()
    }

    /// Returns the email-domain provider when owned by this queue.
    pub fn email_domain_provider(&self) -> Option<&crate::email_domains::ScalewayEmailDomains> {
        self.email_domain_provider.as_ref()
    }
}

fn build_rauthy(inputs: RauthyInputs) -> Result<RauthyClient, ConfigError> {
    RauthyClient::from_inputs(inputs, Duration::from_secs(10)).map_err(|_| ConfigError::Invalid {
        name: "CONTROL_RAUTHY_ADMIN_URL",
        reason: "could not initialize the Rauthy capability".into(),
    })
}

fn map_email_delivery_config(error: EmailDeliveryConfigError) -> ConfigError {
    match error {
        EmailDeliveryConfigError::Authorization => ConfigError::Invalid {
            name: "CONTROL_MAIL_WEBHOOK_TOKEN",
            reason: "must be valid as an HTTP bearer credential".into(),
        },
        EmailDeliveryConfigError::Signing => ConfigError::Invalid {
            name: "CONTROL_INVITATION_SIGNING_KEYS_FILE",
            reason: "must contain a valid signing key ring including the current key ID".into(),
        },
        EmailDeliveryConfigError::Transport => ConfigError::Invalid {
            name: "CONTROL_MAIL_WEBHOOK_URL",
            reason: "could not initialize the mail gateway transport".into(),
        },
    }
}

fn build_privacy_processor(
    inputs: AuthenticatedEndpointInputs,
    trace_context: Arc<dyn Fn() -> control_persistence::W3cTraceContext + Send + Sync>,
) -> Result<PrivacyProcessorClient, ConfigError> {
    let token = inputs.token.into_string();
    let authorization = sensitive_bearer("CONTROL_PRIVACY_DRIVER_TOKEN", token)?;
    let client = crate::outbound_http::deployment_driver_client(
        Duration::from_secs(300),
        inputs.socket.as_deref(),
    )
    .map_err(|error| ConfigError::Invalid {
        name: "CONTROL_PRIVACY_DRIVER_URL",
        reason: format!("could not initialize the privacy driver transport: {error}"),
    })?;
    PrivacyProcessorClient::from_sensitive_parts(
        client,
        inputs.url,
        authorization,
        Duration::from_secs(300),
        Arc::new(move |request| {
            crate::outbound_http::inject_reported_trace_context(request, &trace_context())
        }),
    )
    .map_err(|_| ConfigError::Invalid {
        name: "CONTROL_PRIVACY_DRIVER_URL",
        reason: "could not initialize the privacy driver capability".into(),
    })
}

fn build_extraction_broker(
    inputs: AuthenticatedEndpointInputs,
    trace_context: Arc<dyn Fn() -> control_persistence::W3cTraceContext + Send + Sync>,
) -> Result<ExtractionBrokerClient, ConfigError> {
    let token = inputs.token.into_string();
    ExtractionBrokerClient::try_from_parts(
        crate::outbound_http::extraction_broker_service_client().map_err(|_| {
            ConfigError::Invalid {
                name: "CONTROL_EXTRACTION_BROKER_URL",
                reason: "could not initialize the extraction broker capability".into(),
            }
        })?,
        inputs.url.as_str(),
        &token,
        Duration::from_secs(120),
        Arc::new(move || {
            let trace = trace_context();
            let parent = trace.trace_parent.as_deref()?;
            control_domain::extraction_client::TraceContext::try_new(
                parent,
                trace.trace_state.as_deref(),
            )
            .ok()
        }),
    )
    .map_err(|_| ConfigError::Invalid {
        name: "CONTROL_EXTRACTION_BROKER_URL",
        reason: "could not initialize the extraction broker capability".into(),
    })
}

fn build_deployment_driver(
    inputs: AuthenticatedEndpointInputs,
) -> Result<DeploymentDriverConfig, ConfigError> {
    let token = inputs.token.into_string();
    let authorization = sensitive_bearer("CONTROL_DEPLOYMENT_DRIVER_TOKEN", token)?;
    let client = crate::outbound_http::deployment_driver_client(
        Duration::from_secs(900),
        inputs.socket.as_deref(),
    )
    .map_err(|error| ConfigError::Invalid {
        name: "CONTROL_DEPLOYMENT_DRIVER_URL",
        reason: format!("could not initialize the deployment driver transport: {error}"),
    })?;
    Ok(DeploymentDriverConfig::from_validated_parts(
        inputs.url,
        authorization,
        inputs.socket,
        client,
    ))
}

fn sensitive_bearer(
    name: &'static str,
    token: String,
) -> Result<reqwest::header::HeaderValue, ConfigError> {
    let mut authorization = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| ConfigError::Invalid {
            name,
            reason: "must be valid as an HTTP bearer credential".into(),
        })?;
    authorization.set_sensitive(true);
    Ok(authorization)
}
