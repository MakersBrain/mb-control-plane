#[cfg(test)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
use url::Url;

use crate::config::{
    AuthenticatedEndpointInputs, InventoryExtractionInputs, InvoiceExtractionInputs, RauthyInputs,
    ReleaseProvenanceInputs, WorkerConfigError, WorkerRuntimeInputs,
};
use crate::email_delivery::{EmailDeliveryConfig, EmailDeliveryConfigError};
#[cfg(test)]
use crate::queue_policy::{
    requires_custom_hostname_provider, requires_deployment_driver, requires_rauthy,
    requires_tenant_domain,
};
use control_privacy_crypto::PrivacyCryptoInputs;

use crate::domains::CloudflareCustomHostnameClient;
use crate::privacy_client::PrivacyProcessorClient;
use crate::rauthy::RauthyClient;
use control_extraction_client::ExtractionBrokerClient;

pub use crate::deployment_driver::DeploymentDriverConfig;

#[derive(Debug, thiserror::Error)]
enum ConfigError {
    #[cfg(test)]
    #[error("worker startup setting {0} is required")]
    Missing(&'static str),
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
    release_provenance: Option<ReleaseProvenanceInputs>,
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
            release_provenance,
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
                        input.token.expose_for_construction(),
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
            release_provenance,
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

    #[cfg(test)]
    fn from_lookup(
        queue: &str,
        configuration: &dyn Fn(&'static str) -> Result<Option<String>, ConfigError>,
        secret: &dyn Fn(&'static str) -> Result<Option<String>, ConfigError>,
    ) -> Result<Self, ConfigError> {
        use crate::queue_policy::*;
        crate::queue_policy::validate_queue(queue).map_err(|_| ConfigError::Invalid {
            name: "worker queue",
            reason: "is unsupported".into(),
        })?;
        let database_url = required(secret, "CONTROL_DATABASE_URL")?;
        validate_database_url(&database_url)?;
        let release_id = required(configuration, "CONTROL_RELEASE_ID")?;
        validate_release_id(&release_id)?;
        let tenant_domain = requires_tenant_domain(queue)
            .then(|| parse_tenant_domain(required(configuration, "CONTROL_TENANT_DOMAIN")?))
            .transpose()?;
        let invoice_extraction = requires_invoice_extraction(queue)
            .then(|| load_invoice_extraction(configuration))
            .transpose()?;
        let inventory_extraction = requires_inventory_extraction(queue)
            .then(|| load_inventory_extraction(configuration))
            .transpose()?;
        let extraction_broker = requires_extraction_broker(queue)
            .then(|| {
                ExtractionBrokerClient::try_from_parts(
                    crate::outbound_http::extraction_broker_service_client().map_err(|_| {
                        ConfigError::Invalid {
                            name: "CONTROL_EXTRACTION_BROKER_URL",
                            reason: "could not initialize the extraction broker capability".into(),
                        }
                    })?,
                    &required(configuration, "CONTROL_EXTRACTION_BROKER_URL")?,
                    &required(secret, "CONTROL_EXTRACTION_BROKER_TOKEN")?,
                    Duration::from_secs(120),
                    Arc::new(|| None),
                )
                .map_err(|_| ConfigError::Invalid {
                    name: "CONTROL_EXTRACTION_BROKER_URL",
                    reason: "could not initialize the extraction broker capability".into(),
                })
            })
            .transpose()?;
        // The test-only root loader does not reconstruct package-owned mail
        // capabilities. Their startup parsing and construction are exercised
        // in `control-worker`.
        let email_delivery = None;
        let deployment_driver = requires_deployment_driver(queue)
            .then(|| deployment_driver_config(configuration, secret))
            .transpose()?;
        let privacy_processor = requires_privacy_driver(queue)
            .then(|| privacy_processor_config(configuration, secret))
            .transpose()?;
        let custom_hostname_provider = requires_custom_hostname_provider(queue)
            .then(|| {
                CloudflareCustomHostnameClient::new(
                    required(secret, "CONTROL_CLOUDFLARE_API_TOKEN")?,
                    required(configuration, "CONTROL_CLOUDFLARE_ZONE_ID")?,
                    Duration::from_secs(20),
                )
                .map_err(|_| ConfigError::Invalid {
                    name: "CONTROL_CLOUDFLARE_API_TOKEN",
                    reason: "custom-hostname provider credentials are malformed".into(),
                })
            })
            .transpose()?;
        let rauthy = requires_rauthy(queue)
            .then(|| {
                RauthyClient::from_inputs(
                    RauthyInputs {
                        url: absolute_http_url(
                            "CONTROL_RAUTHY_ADMIN_URL",
                            &required(configuration, "CONTROL_RAUTHY_ADMIN_URL")?,
                        )?,
                        key: control_runtime_secrets::SecretString::new(required(
                            secret,
                            "CONTROL_RAUTHY_ADMIN_KEY",
                        )?),
                    },
                    Duration::from_secs(10),
                )
                .map_err(|_| ConfigError::Invalid {
                    name: "CONTROL_RAUTHY_ADMIN_URL",
                    reason: "could not initialize the Rauthy capability".into(),
                })
            })
            .transpose()?;
        Ok(Self {
            release_id,
            tenant_domain,
            invoice_extraction,
            inventory_extraction,
            extraction_broker,
            email_delivery,
            deployment_driver,
            privacy_processor,
            custom_hostname_provider,
            rauthy,
            release_provenance: None,
            email_domain_provider: None,
        })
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

    /// Returns release-provenance policy when owned by this queue.
    pub fn release_provenance(&self) -> Option<&ReleaseProvenanceInputs> {
        self.release_provenance.as_ref()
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

#[cfg(test)]
fn load_invoice_extraction(
    lookup: &dyn Fn(&'static str) -> Result<Option<String>, ConfigError>,
) -> Result<InvoiceExtractionInputs, ConfigError> {
    Ok(InvoiceExtractionInputs {
        captured_tag_ids: optional(lookup, "CONTROL_PAPERLESS_CAPTURED_TAG_IDS")?
            .map(parse_captured_tag_ids)
            .transpose()?,
        monthly_page_limit: bounded_i64(
            lookup,
            "CONTROL_AZURE_MONTHLY_PAGE_LIMIT",
            1_000,
            0,
            1_000_000_000,
        )?,
        azure_min_interval: azure_min_interval(lookup)?,
    })
}

#[cfg(test)]
fn load_inventory_extraction(
    lookup: &dyn Fn(&'static str) -> Result<Option<String>, ConfigError>,
) -> Result<InventoryExtractionInputs, ConfigError> {
    Ok(InventoryExtractionInputs {
        azure_monthly_image_limit: bounded_i64(
            lookup,
            "CONTROL_AZURE_MONTHLY_IMAGE_LIMIT",
            500,
            0,
            1_000_000_000,
        )?,
        ai_monthly_image_limit: bounded_i64(
            lookup,
            "CONTROL_INVENTORY_AI_MONTHLY_IMAGE_LIMIT",
            500,
            0,
            1_000_000_000,
        )?,
        azure_min_interval: azure_min_interval(lookup)?,
    })
}

fn build_privacy_processor(
    inputs: AuthenticatedEndpointInputs,
    trace_context: Arc<dyn Fn() -> control_persistence::W3cTraceContext + Send + Sync>,
) -> Result<PrivacyProcessorClient, ConfigError> {
    let authorization = sensitive_bearer(
        "CONTROL_PRIVACY_DRIVER_TOKEN",
        inputs.token.expose_for_construction(),
    )?;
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

#[cfg(test)]
fn privacy_processor_config(
    configuration: &dyn Fn(&'static str) -> Result<Option<String>, ConfigError>,
    secret: &dyn Fn(&'static str) -> Result<Option<String>, ConfigError>,
) -> Result<PrivacyProcessorClient, ConfigError> {
    let value = required(configuration, "CONTROL_PRIVACY_DRIVER_URL")?;
    let url = absolute_http_url("CONTROL_PRIVACY_DRIVER_URL", &value)?;
    let socket = optional(configuration, "CONTROL_DEPLOYMENT_DRIVER_SOCKET")?.map(PathBuf::from);
    if socket.as_ref().is_some_and(|path| !path.is_absolute()) {
        return Err(ConfigError::Invalid {
            name: "CONTROL_DEPLOYMENT_DRIVER_SOCKET",
            reason: "must be an absolute path".into(),
        });
    }
    build_privacy_processor(
        AuthenticatedEndpointInputs {
            url,
            socket,
            token: control_runtime_secrets::SecretString::new(required(
                secret,
                "CONTROL_PRIVACY_DRIVER_TOKEN",
            )?),
        },
        Arc::new(control_persistence::W3cTraceContext::default),
    )
}

#[cfg(test)]
fn deployment_driver_config(
    configuration: &dyn Fn(&'static str) -> Result<Option<String>, ConfigError>,
    secret: &dyn Fn(&'static str) -> Result<Option<String>, ConfigError>,
) -> Result<DeploymentDriverConfig, ConfigError> {
    let url = absolute_http_url(
        "CONTROL_DEPLOYMENT_DRIVER_URL",
        &required(configuration, "CONTROL_DEPLOYMENT_DRIVER_URL")?,
    )?;
    let authorization = sensitive_bearer(
        "CONTROL_DEPLOYMENT_DRIVER_TOKEN",
        required(secret, "CONTROL_DEPLOYMENT_DRIVER_TOKEN")?,
    )?;
    let socket = optional(configuration, "CONTROL_DEPLOYMENT_DRIVER_SOCKET")?.map(PathBuf::from);
    if socket.as_ref().is_some_and(|path| !path.is_absolute()) {
        return Err(ConfigError::Invalid {
            name: "CONTROL_DEPLOYMENT_DRIVER_SOCKET",
            reason: "must be an absolute path".into(),
        });
    }
    let client =
        crate::outbound_http::deployment_driver_client(Duration::from_secs(900), socket.as_deref())
            .map_err(|error| ConfigError::Invalid {
                name: "CONTROL_DEPLOYMENT_DRIVER_URL",
                reason: format!("could not initialize the deployment driver transport: {error}"),
            })?;
    Ok(DeploymentDriverConfig::from_validated_parts(
        url,
        authorization,
        socket,
        client,
    ))
}

fn build_extraction_broker(
    inputs: AuthenticatedEndpointInputs,
    trace_context: Arc<dyn Fn() -> control_persistence::W3cTraceContext + Send + Sync>,
) -> Result<ExtractionBrokerClient, ConfigError> {
    ExtractionBrokerClient::try_from_parts(
        crate::outbound_http::extraction_broker_service_client().map_err(|_| {
            ConfigError::Invalid {
                name: "CONTROL_EXTRACTION_BROKER_URL",
                reason: "could not initialize the extraction broker capability".into(),
            }
        })?,
        inputs.url.as_str(),
        &inputs.token.expose_for_construction(),
        Duration::from_secs(120),
        Arc::new(move || {
            let trace = trace_context();
            let parent = trace.trace_parent.as_deref()?;
            control_extraction_client::TraceContext::try_new(parent, trace.trace_state.as_deref())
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
    let authorization = sensitive_bearer(
        "CONTROL_DEPLOYMENT_DRIVER_TOKEN",
        inputs.token.expose_for_construction(),
    )?;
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

#[cfg(test)]
fn required(
    lookup: &dyn Fn(&'static str) -> Result<Option<String>, ConfigError>,
    name: &'static str,
) -> Result<String, ConfigError> {
    lookup(name)?
        .filter(|value| !value.trim().is_empty())
        .ok_or(ConfigError::Missing(name))
}

#[cfg(test)]
fn optional(
    lookup: &dyn Fn(&'static str) -> Result<Option<String>, ConfigError>,
    name: &'static str,
) -> Result<Option<String>, ConfigError> {
    Ok(lookup(name)?.filter(|value| !value.trim().is_empty()))
}

#[cfg(test)]
fn bounded_i64(
    lookup: &dyn Fn(&'static str) -> Result<Option<String>, ConfigError>,
    name: &'static str,
    default: i64,
    minimum: i64,
    maximum: i64,
) -> Result<i64, ConfigError> {
    let Some(value) = optional(lookup, name)? else {
        return Ok(default);
    };
    let parsed = value
        .trim()
        .parse::<i64>()
        .map_err(|error| ConfigError::Invalid {
            name,
            reason: format!("must be an integer: {error}"),
        })?;
    if !(minimum..=maximum).contains(&parsed) {
        return Err(ConfigError::Invalid {
            name,
            reason: format!("must be between {minimum} and {maximum}"),
        });
    }
    Ok(parsed)
}

#[cfg(test)]
fn azure_min_interval(
    lookup: &dyn Fn(&'static str) -> Result<Option<String>, ConfigError>,
) -> Result<Duration, ConfigError> {
    let millis = bounded_i64(
        lookup,
        "CONTROL_AZURE_ANALYZE_MIN_INTERVAL_MS",
        1_100,
        100,
        60_000,
    )?;
    Ok(Duration::from_millis(millis as u64))
}

#[cfg(test)]
fn parse_captured_tag_ids(value: String) -> Result<Vec<i64>, ConfigError> {
    let mut ids = value
        .split(',')
        .map(str::trim)
        .map(|value| {
            value
                .parse::<i64>()
                .ok()
                .filter(|id| *id > 0)
                .ok_or_else(|| ConfigError::Invalid {
                    name: "CONTROL_PAPERLESS_CAPTURED_TAG_IDS",
                    reason: "must contain comma-separated positive integer tag IDs".into(),
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if ids.len() > 100 {
        return Err(ConfigError::Invalid {
            name: "CONTROL_PAPERLESS_CAPTURED_TAG_IDS",
            reason: "must contain no more than 100 tag IDs".into(),
        });
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

#[cfg(test)]
fn absolute_http_url(name: &'static str, value: &str) -> Result<Url, ConfigError> {
    let url = Url::parse(value).map_err(|error| ConfigError::Invalid {
        name,
        reason: format!("must be an absolute HTTP URL: {error}"),
    })?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(ConfigError::Invalid {
            name,
            reason: "must be an absolute HTTP or HTTPS URL".into(),
        });
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ConfigError::Invalid {
            name,
            reason: "must not contain credentials, a query, or a fragment".into(),
        });
    }
    Ok(url)
}

#[cfg(test)]
fn validate_release_id(value: &str) -> Result<(), ConfigError> {
    if !(1..=200).contains(&value.len()) || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(ConfigError::Invalid {
            name: "CONTROL_RELEASE_ID",
            reason: "must be 1-200 printable ASCII characters without whitespace".into(),
        });
    }
    Ok(())
}

#[cfg(test)]
fn validate_database_url(value: &str) -> Result<(), ConfigError> {
    let url = Url::parse(value).map_err(|error| ConfigError::Invalid {
        name: "CONTROL_DATABASE_URL",
        reason: error.to_string(),
    })?;
    if !matches!(url.scheme(), "postgres" | "postgresql") || url.host_str().is_none() {
        return Err(ConfigError::Invalid {
            name: "CONTROL_DATABASE_URL",
            reason: "must be an absolute PostgreSQL URL".into(),
        });
    }
    Ok(())
}

#[cfg(test)]
fn parse_tenant_domain(value: String) -> Result<String, ConfigError> {
    let value = value.trim().trim_matches('.').to_ascii_lowercase();
    let valid = !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        });
    if !valid {
        return Err(ConfigError::Invalid {
            name: "CONTROL_TENANT_DOMAIN",
            reason: "must be a valid DNS suffix".into(),
        });
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use uuid::Uuid;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn load(
        queue: &str,
        values: &[(&'static str, &str)],
    ) -> Result<WorkerRuntimeConfig, ConfigError> {
        let mut values = values.iter().copied().collect::<HashMap<_, _>>();
        values
            .entry("CONTROL_DATABASE_URL")
            .or_insert("postgresql://worker:secret@db/control");
        if requires_deployment_driver(queue) {
            values
                .entry("CONTROL_DEPLOYMENT_DRIVER_URL")
                .or_insert("http://deployment-driver:8080");
            values
                .entry("CONTROL_DEPLOYMENT_DRIVER_TOKEN")
                .or_insert("private-driver-token");
        }
        if requires_custom_hostname_provider(queue) {
            values
                .entry("CONTROL_CLOUDFLARE_API_TOKEN")
                .or_insert("cloudflare-provider-token");
            values
                .entry("CONTROL_CLOUDFLARE_ZONE_ID")
                .or_insert("cloudflare-zone-identity");
        }
        if requires_rauthy(queue) {
            values
                .entry("CONTROL_RAUTHY_ADMIN_URL")
                .or_insert("https://identity.example.test/auth/v1");
            values
                .entry("CONTROL_RAUTHY_ADMIN_KEY")
                .or_insert("private-rauthy-key");
        }
        if matches!(
            queue,
            "invoice-capture" | "inventory-capture" | "tenant-reconciliation"
        ) {
            values
                .entry("CONTROL_EXTRACTION_BROKER_URL")
                .or_insert("http://extraction-broker:8080");
            values
                .entry("CONTROL_EXTRACTION_BROKER_TOKEN")
                .or_insert("private-extraction-token");
        }
        WorkerRuntimeConfig::from_lookup(
            queue,
            &|name| Ok(values.get(name).map(|value| (*value).to_owned())),
            &|name| Ok(values.get(name).map(|value| (*value).to_owned())),
        )
    }

    #[test]
    fn every_worker_requires_a_bounded_immutable_release_identity() {
        assert!(matches!(
            load("membership-provisioning", &[]),
            Err(ConfigError::Missing("CONTROL_RELEASE_ID"))
        ));
        assert!(
            load(
                "membership-provisioning",
                &[("CONTROL_RELEASE_ID", "release with spaces")]
            )
            .is_err()
        );
        assert!(
            load(
                "membership-provisioning",
                &[("CONTROL_RELEASE_ID", &"x".repeat(201))]
            )
            .is_err()
        );
        assert_eq!(
            load(
                "membership-provisioning",
                &[("CONTROL_RELEASE_ID", "sha256:abc123")]
            )
            .unwrap()
            .release_id(),
            "sha256:abc123"
        );
    }

    #[test]
    fn every_worker_requires_a_valid_postgresql_url() {
        let missing = HashMap::from([("CONTROL_RELEASE_ID", "release-1")]);
        assert!(matches!(
            WorkerRuntimeConfig::from_lookup(
                "membership-provisioning",
                &|name| Ok(missing.get(name).map(|value| (*value).to_owned())),
                &|name| Ok(missing.get(name).map(|value| (*value).to_owned())),
            ),
            Err(ConfigError::Missing("CONTROL_DATABASE_URL"))
        ));
        assert!(
            load(
                "membership-provisioning",
                &[
                    ("CONTROL_RELEASE_ID", "release-1"),
                    ("CONTROL_DATABASE_URL", "https://db/control"),
                ],
            )
            .is_err()
        );
        assert!(
            load(
                "membership-provisioning",
                &[
                    ("CONTROL_RELEASE_ID", "release-1"),
                    (
                        "CONTROL_DATABASE_URL",
                        "postgresql://worker:secret@db/control",
                    ),
                ],
            )
            .is_ok()
        );
    }

    #[test]
    fn hostname_building_workers_require_a_valid_tenant_domain() {
        for queue in crate::queue_policy::TENANT_DOMAIN_QUEUES {
            assert!(load(queue, &[("CONTROL_RELEASE_ID", "release-1")]).is_err());
            assert!(
                load(
                    queue,
                    &[
                        ("CONTROL_RELEASE_ID", "release-1"),
                        ("CONTROL_TENANT_DOMAIN", "not a domain")
                    ]
                )
                .is_err()
            );
            assert_eq!(
                load(
                    queue,
                    &[
                        ("CONTROL_RELEASE_ID", "release-1"),
                        ("CONTROL_TENANT_DOMAIN", "Example.TEST")
                    ]
                )
                .unwrap()
                .tenant_domain(),
                Some("example.test")
            );
        }
    }

    #[test]
    fn unrelated_workers_do_not_acquire_unused_tenant_configuration() {
        let config = load(
            "membership-provisioning",
            &[
                ("CONTROL_RELEASE_ID", "release-1"),
                ("CONTROL_TENANT_DOMAIN", "invalid value ignored"),
                ("CONTROL_AZURE_MONTHLY_PAGE_LIMIT", "invalid ignored"),
                ("CONTROL_PRIVACY_DRIVER_URL", "invalid ignored"),
            ],
        )
        .unwrap();
        assert_eq!(config.tenant_domain(), None);
        assert!(config.invoice_extraction().is_none());
        assert!(config.inventory_extraction().is_none());
        assert!(config.extraction_broker().is_none());
        assert!(config.email_delivery().is_none());
        assert!(config.deployment_driver().is_none());
        assert!(config.privacy_processor().is_none());
        assert!(config.custom_hostname_provider().is_none());
        assert!(config.rauthy().is_some());
    }

    #[test]
    fn membership_worker_consumes_rauthy_credentials_at_startup_only() {
        let membership = load(
            "membership-provisioning",
            &[
                ("CONTROL_RELEASE_ID", "release-1"),
                (
                    "CONTROL_RAUTHY_ADMIN_URL",
                    "https://identity.example.test/auth/v1",
                ),
                ("CONTROL_RAUTHY_ADMIN_KEY", "private-key"),
            ],
        )
        .unwrap();
        assert!(membership.rauthy().is_some());

        let invoice = load(
            "invoice-capture",
            &[
                ("CONTROL_RELEASE_ID", "release-1"),
                ("CONTROL_TENANT_DOMAIN", "example.test"),
                ("CONTROL_RAUTHY_ADMIN_URL", "not a URL"),
                ("CONTROL_RAUTHY_ADMIN_KEY", "ignored\nsecret"),
            ],
        )
        .unwrap();
        assert!(invoice.rauthy().is_none());
    }

    #[test]
    fn deployment_transport_is_queue_owned_validated_and_reused() {
        let config = load(
            "tenant-reconciliation",
            &[
                ("CONTROL_RELEASE_ID", "release-1"),
                ("CONTROL_TENANT_DOMAIN", "example.test"),
                ("CONTROL_DEPLOYMENT_DRIVER_URL", "http://driver:8080"),
                ("CONTROL_DEPLOYMENT_DRIVER_TOKEN", "private-token"),
                ("CONTROL_DEPLOYMENT_DRIVER_SOCKET", "/run/driver.sock"),
            ],
        )
        .unwrap();
        let driver = config.deployment_driver().unwrap();
        assert_eq!(driver.url().as_str(), "http://driver:8080/");
        assert_eq!(driver.socket(), Some(Path::new("/run/driver.sock")));
        assert!(driver.authorization().is_sensitive());
        assert!(std::ptr::eq(driver.client(), driver.client()));
        let unauthenticated = driver.client().post(driver.url().clone()).build().unwrap();
        assert!(
            !unauthenticated
                .headers()
                .contains_key(reqwest::header::AUTHORIZATION)
        );
        let authenticated = driver
            .client()
            .post(driver.url().clone())
            .header(
                reqwest::header::AUTHORIZATION,
                driver.authorization().clone(),
            )
            .build()
            .unwrap();
        assert!(
            authenticated
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .unwrap()
                .is_sensitive()
        );

        for (name, value) in [
            ("CONTROL_DEPLOYMENT_DRIVER_URL", "ftp://driver"),
            ("CONTROL_DEPLOYMENT_DRIVER_URL", "http://user:pass@driver"),
            ("CONTROL_DEPLOYMENT_DRIVER_SOCKET", "relative.sock"),
            ("CONTROL_DEPLOYMENT_DRIVER_TOKEN", "token\nheader"),
        ] {
            assert!(
                load(
                    "tenant-reconciliation",
                    &[
                        ("CONTROL_RELEASE_ID", "release-1"),
                        ("CONTROL_TENANT_DOMAIN", "example.test"),
                        (name, value),
                    ],
                )
                .is_err(),
                "{name}={value} must be rejected"
            );
        }
    }

    #[test]
    fn reconciliation_provider_is_validated_before_work_is_leased() {
        let config = load(
            "tenant-reconciliation",
            &[
                ("CONTROL_RELEASE_ID", "release-1"),
                ("CONTROL_TENANT_DOMAIN", "example.test"),
            ],
        )
        .unwrap();
        assert!(config.custom_hostname_provider().is_some());

        for (name, value) in [
            ("CONTROL_CLOUDFLARE_API_TOKEN", "short"),
            ("CONTROL_CLOUDFLARE_ZONE_ID", "contains spaces invalid"),
        ] {
            assert!(
                load(
                    "tenant-reconciliation",
                    &[
                        ("CONTROL_RELEASE_ID", "release-1"),
                        ("CONTROL_TENANT_DOMAIN", "example.test"),
                        (name, value),
                    ],
                )
                .is_err(),
                "{name} must be validated at startup"
            );
        }
    }

    #[test]
    fn invoice_extraction_settings_are_strict_and_queue_owned() {
        let config = load(
            "invoice-capture",
            &[
                ("CONTROL_RELEASE_ID", "release-1"),
                ("CONTROL_TENANT_DOMAIN", "example.test"),
                ("CONTROL_PAPERLESS_CAPTURED_TAG_IDS", "7, 3,7"),
                ("CONTROL_AZURE_MONTHLY_PAGE_LIMIT", "2500"),
                ("CONTROL_AZURE_ANALYZE_MIN_INTERVAL_MS", "900"),
            ],
        )
        .unwrap();
        let extraction = config.invoice_extraction().unwrap();
        assert_eq!(
            extraction.captured_tag_ids.as_deref(),
            Some([3, 7].as_slice())
        );
        assert_eq!(extraction.monthly_page_limit, 2_500);
        assert_eq!(extraction.azure_min_interval, Duration::from_millis(900));
        assert!(config.extraction_broker().is_some());
        assert!(config.inventory_extraction().is_none());

        for (name, value) in [
            ("CONTROL_PAPERLESS_CAPTURED_TAG_IDS", "3,nope"),
            ("CONTROL_AZURE_MONTHLY_PAGE_LIMIT", "-1"),
            ("CONTROL_AZURE_ANALYZE_MIN_INTERVAL_MS", "99"),
            ("CONTROL_AZURE_ANALYZE_MIN_INTERVAL_MS", "60001"),
        ] {
            assert!(
                load(
                    "invoice-capture",
                    &[
                        ("CONTROL_RELEASE_ID", "release-1"),
                        ("CONTROL_TENANT_DOMAIN", "example.test"),
                        (name, value),
                    ],
                )
                .is_err(),
                "{name}={value} must be rejected"
            );
        }
    }

    #[test]
    fn inventory_extraction_defaults_and_limits_are_queue_owned() {
        let defaults = load("inventory-capture", &[("CONTROL_RELEASE_ID", "release-1")]).unwrap();
        assert!(defaults.extraction_broker().is_some());
        let defaults_extraction = defaults.inventory_extraction().unwrap();
        assert_eq!(defaults_extraction.azure_monthly_image_limit, 500);
        assert_eq!(defaults_extraction.ai_monthly_image_limit, 500);
        assert_eq!(
            defaults_extraction.azure_min_interval,
            Duration::from_millis(1_100)
        );

        let configured = load(
            "inventory-capture",
            &[
                ("CONTROL_RELEASE_ID", "release-1"),
                ("CONTROL_AZURE_MONTHLY_IMAGE_LIMIT", "750"),
                ("CONTROL_INVENTORY_AI_MONTHLY_IMAGE_LIMIT", "125"),
            ],
        )
        .unwrap();
        assert_eq!(
            configured
                .inventory_extraction()
                .unwrap()
                .azure_monthly_image_limit,
            750
        );
        assert_eq!(
            configured
                .inventory_extraction()
                .unwrap()
                .ai_monthly_image_limit,
            125
        );
    }

    #[test]
    fn privacy_transport_is_validated_once_and_cached_as_a_canonical_client() {
        let config = load(
            "privacy-operations",
            &[
                ("CONTROL_RELEASE_ID", "release-1"),
                ("CONTROL_PRIVACY_DRIVER_URL", "http://driver:8080"),
                ("CONTROL_PRIVACY_DRIVER_TOKEN", "private-token"),
                ("CONTROL_DEPLOYMENT_DRIVER_SOCKET", "/run/driver.sock"),
            ],
        )
        .unwrap();
        assert!(std::ptr::eq(
            config.privacy_processor().unwrap(),
            config.privacy_processor().unwrap()
        ));

        for (name, value) in [
            ("CONTROL_PRIVACY_DRIVER_URL", "ftp://driver"),
            ("CONTROL_PRIVACY_DRIVER_URL", "http://user:pass@driver"),
            ("CONTROL_DEPLOYMENT_DRIVER_SOCKET", "relative.sock"),
        ] {
            assert!(
                load(
                    "privacy-operations",
                    &[
                        ("CONTROL_RELEASE_ID", "release-1"),
                        ("CONTROL_PRIVACY_DRIVER_URL", "http://driver:8080"),
                        ("CONTROL_PRIVACY_DRIVER_TOKEN", "private-token"),
                        (name, value),
                    ],
                )
                .is_err(),
                "{name}={value} must be rejected"
            );
        }
        assert!(
            load(
                "privacy-operations",
                &[
                    ("CONTROL_RELEASE_ID", "release-1"),
                    ("CONTROL_PRIVACY_DRIVER_URL", "http://driver:8080"),
                ],
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn startup_constructed_privacy_client_sends_exact_authenticated_request() {
        let server = MockServer::start().await;
        let workshop = Uuid::new_v4();
        let request = Uuid::new_v4();
        Mock::given(method("POST"))
            .and(path(format!("/v1/privacy/{workshop}/export")))
            .and(header("authorization", "Bearer private-token"))
            .and(body_json(serde_json::json!({"request_id":request})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "records": []
            })))
            .expect(1)
            .mount(&server)
            .await;

        let config = load(
            "privacy-operations",
            &[
                ("CONTROL_RELEASE_ID", "release-1"),
                ("CONTROL_PRIVACY_DRIVER_URL", &server.uri()),
                ("CONTROL_PRIVACY_DRIVER_TOKEN", "private-token"),
            ],
        )
        .unwrap();
        assert_eq!(
            config
                .privacy_processor()
                .unwrap()
                .export(workshop, request, 1024)
                .await
                .unwrap(),
            serde_json::json!({"records":[]})
        );
    }

    #[test]
    fn tenant_domain_ownership_matches_the_machine_readable_process_contract() {
        let specification: serde_json::Value =
            serde_json::from_str(include_str!("../../../deploy/configuration-spec.json")).unwrap();
        let required = specification["required_environment"].as_object().unwrap();
        for (queue, process) in [
            ("tenant-provisioning", "provisioning_worker"),
            ("membership-provisioning", "membership_worker"),
            ("invoice-capture", "invoice_worker"),
            ("inventory-capture", "inventory_worker"),
            ("email-delivery", "email_worker"),
            ("tenant-reconciliation", "reconciliation_worker"),
            ("tenant-lifecycle", "lifecycle_worker"),
            ("release-adoption", "release_worker"),
            ("privacy-operations", "privacy_worker"),
        ] {
            let process_variables = required[process].as_array().unwrap();
            assert!(
                process_variables
                    .iter()
                    .any(|name| name == "CONTROL_RELEASE_ID"),
                "{process} startup contract omits the worker release identity"
            );
            let contract_requires_domain = process_variables
                .iter()
                .any(|name| name == "CONTROL_TENANT_DOMAIN");
            assert_eq!(
                requires_tenant_domain(queue),
                contract_requires_domain,
                "typed worker configuration and {process} startup contract disagree"
            );
        }
    }

    #[test]
    fn per_queue_tuning_ownership_matches_the_runtime_contract() {
        let specification: serde_json::Value =
            serde_json::from_str(include_str!("../../../deploy/configuration-spec.json")).unwrap();
        let runtime = specification["runtime_environment"].as_object().unwrap();
        for (service, expected) in [
            (
                "worker-invoice",
                &[
                    "CONTROL_PAPERLESS_CAPTURED_TAG_IDS",
                    "CONTROL_AZURE_MONTHLY_PAGE_LIMIT",
                    "CONTROL_AZURE_ANALYZE_MIN_INTERVAL_MS",
                ][..],
            ),
            (
                "worker-inventory",
                &[
                    "CONTROL_AZURE_MONTHLY_IMAGE_LIMIT",
                    "CONTROL_INVENTORY_AI_MONTHLY_IMAGE_LIMIT",
                    "CONTROL_AZURE_ANALYZE_MIN_INTERVAL_MS",
                ][..],
            ),
            (
                "worker-privacy",
                &["CONTROL_PRIVACY_DRIVER_URL", "CONTROL_PRIVACY_DRIVER_TOKEN"][..],
            ),
            (
                "worker-email",
                &[
                    "CONTROL_MAIL_WEBHOOK_URL",
                    "CONTROL_MAIL_WEBHOOK_TOKEN",
                    "CONTROL_PUBLIC_ORIGIN",
                    "CONTROL_INVITATION_SIGNING_KEY_ID",
                    "CONTROL_INVITATION_SIGNING_KEYS_FILE",
                ][..],
            ),
        ] {
            let variables = runtime[service]["variables"].as_array().unwrap();
            for name in expected {
                assert!(
                    variables.iter().any(|entry| entry == *name),
                    "{service} omits {name}"
                );
            }
        }
    }
}
