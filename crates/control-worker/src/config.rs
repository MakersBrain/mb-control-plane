//! Secret-consuming worker startup configuration.

use std::path::PathBuf;
use std::time::Duration;

use control_domain::runtime_secrets::{SecretResolutionError, SecretString};
use control_persistence::privacy_crypto::PrivacyCryptoInputs;
use thiserror::Error;

/// Constructs the optional privacy capability from validated startup inputs.
///
/// This conversion is kept in the worker package so process binaries only
/// select the package-owned startup contract; malformed key material is
/// projected to the same bounded configuration error as other runtime
/// capabilities.
pub fn prepare_privacy_crypto(
    inputs: Option<PrivacyCryptoInputs>,
) -> Result<Option<control_persistence::privacy_crypto::PrivacyCrypto>, WorkerConfigError> {
    inputs
        .map(control_persistence::privacy_crypto::PrivacyCrypto::from_inputs)
        .transpose()
        .map_err(|_| WorkerConfigError::RuntimeAdapter)
}

/// A bounded worker startup/configuration failure that never includes values.
#[derive(Debug, Error)]
pub enum WorkerConfigError {
    /// A named startup setting was absent.
    #[error("worker startup setting {0} is required")]
    Missing(&'static str),
    /// A named startup setting was malformed.
    #[error("worker startup setting {0} is invalid")]
    Invalid(&'static str),
    /// A mounted secret could not be resolved safely.
    #[error("worker startup secret resolution failed")]
    Secret(#[source] SecretResolutionError),
    /// A composition-owned database adapter could not connect.
    #[error("worker database connection failed")]
    DatabaseAdapter,
    /// Composition could not construct the authenticated clients.
    #[error("worker runtime configuration is invalid")]
    RuntimeAdapter,
    /// Composition could not initialize telemetry.
    #[error("worker telemetry initialization failed")]
    Telemetry,
}

/// Validated startup-only worker inputs.
///
/// Fields are private and this type intentionally has no `Debug`
/// implementation. Resolved secrets are consumed only by
/// [`WorkerStartupInputs::into_parts`].
pub struct WorkerStartupInputs {
    release_id: Box<str>,
    database_url: Box<str>,
    runtime: WorkerRuntimeInputs,
}

/// Validated settings of every worker queue, consumed by runtime composition.
///
/// Sensitive fields are private or available only by-value, and this type
/// intentionally has no `Debug` implementation.
pub struct WorkerRuntimeInputs {
    /// Validated tenant routing suffix.
    tenant_domain: Option<String>,
    /// Invoice extraction limits.
    invoice_extraction: Option<InvoiceExtractionInputs>,
    /// Inventory extraction limits.
    inventory_extraction: Option<InventoryExtractionInputs>,
    /// Extraction broker endpoint and bearer.
    extraction_broker: Option<AuthenticatedEndpointInputs>,
    /// Mail gateway and invitation settings.
    email_delivery: Option<EmailDeliveryInputs>,
    /// Deployment driver settings.
    deployment_driver: Option<AuthenticatedEndpointInputs>,
    /// Privacy driver settings.
    privacy_driver: Option<AuthenticatedEndpointInputs>,
    /// Custom-hostname provider credentials, when that provider is configured.
    custom_hostname_provider: Option<CustomHostnameInputs>,
    /// Rauthy administration endpoint and API key.
    rauthy: Option<RauthyInputs>,
    privacy_crypto: Option<PrivacyCryptoInputs>,
    email_domain_provider: Option<EmailDomainProviderInputs>,
}

/// Consuming projection of opaque runtime inputs for concrete process composition.
pub type WorkerRuntimeComponents = (
    Option<String>,
    Option<InvoiceExtractionInputs>,
    Option<InventoryExtractionInputs>,
    Option<AuthenticatedEndpointInputs>,
    Option<EmailDeliveryInputs>,
    Option<AuthenticatedEndpointInputs>,
    Option<AuthenticatedEndpointInputs>,
    Option<CustomHostnameInputs>,
    Option<RauthyInputs>,
    Option<PrivacyCryptoInputs>,
    Option<EmailDomainProviderInputs>,
);

impl WorkerRuntimeInputs {
    /// Consumes validated runtime inputs into their components.
    #[must_use]
    pub fn into_components(self) -> WorkerRuntimeComponents {
        (
            self.tenant_domain,
            self.invoice_extraction,
            self.inventory_extraction,
            self.extraction_broker,
            self.email_delivery,
            self.deployment_driver,
            self.privacy_driver,
            self.custom_hostname_provider,
            self.rauthy,
            self.privacy_crypto,
            self.email_domain_provider,
        )
    }
}

/// Validated invoice extraction limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvoiceExtractionInputs {
    /// Optional closed set of captured Paperless tag IDs.
    pub captured_tag_ids: Option<Vec<i64>>,
    /// Monthly Azure page allowance.
    pub monthly_page_limit: i64,
    /// Minimum interval between Azure calls.
    pub azure_min_interval: Duration,
}

/// Validated inventory extraction limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryExtractionInputs {
    /// Monthly Azure image allowance.
    pub azure_monthly_image_limit: i64,
    /// Monthly AI image allowance.
    pub ai_monthly_image_limit: i64,
    /// Minimum interval between Azure calls.
    pub azure_min_interval: Duration,
}

/// Validated endpoint settings whose credential is consumed by composition.
pub struct AuthenticatedEndpointInputs {
    /// Absolute HTTP(S) endpoint.
    pub url: url::Url,
    /// Optional absolute Unix socket path.
    pub socket: Option<PathBuf>,
    /// Secret bearer token, deliberately only available by-value.
    pub token: Box<str>,
}

/// Validated mail and invitation inputs.
pub struct EmailDeliveryInputs {
    /// Exact mail gateway route.
    pub webhook_url: url::Url,
    /// Mail gateway bearer token.
    pub token: Box<str>,
    /// Invitation acceptance URL derived from the trusted public origin.
    pub invitation_accept_url: url::Url,
    /// Current invitation signing key identifier.
    pub invitation_signing_key_id: String,
    /// Absolute signing key-ring path.
    pub invitation_signing_keys_file: PathBuf,
}

/// Validated custom-hostname provider inputs.
pub struct CustomHostnameInputs {
    /// Provider API token, available only by value for capability construction.
    pub token: Box<str>,
    /// Provider zone identifier.
    pub zone_id: String,
}

/// Validated Rauthy administration inputs consumed by composition.
pub struct RauthyInputs {
    /// Absolute Rauthy administration base URL.
    pub url: url::Url,
    /// Secret API key, deliberately available only by value.
    pub key: Box<str>,
}

impl RauthyInputs {
    pub(crate) fn into_parts(self) -> (url::Url, String) {
        (self.url, self.key.into_string())
    }
}

/// Validated hosted email-domain provider inputs.
pub struct EmailDomainProviderInputs {
    /// Provider API secret.
    pub token: Box<str>,
    /// Provider project identity.
    pub project_id: uuid::Uuid,
    /// Notification topic for inbound mail events.
    pub topic_arn: String,
}

impl WorkerStartupInputs {
    /// Resolves the settings and secrets of every worker queue from the
    /// process environment.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerConfigError`] for absent or malformed settings, or a
    /// bounded secret-resolution failure.
    pub fn from_environment() -> Result<Self, WorkerConfigError> {
        Self::from_lookups(
            &|name| {
                control_domain::runtime_secrets::configuration(name)
                    .map_err(WorkerConfigError::Secret)
            },
            &|name| {
                control_domain::runtime_secrets::environment(name)
                    .map(|value| value.map(SecretString::new))
                    .map_err(WorkerConfigError::Secret)
            },
        )
    }

    fn from_lookups(
        configuration: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
        secret: &dyn Fn(&'static str) -> Result<Option<SecretString>, WorkerConfigError>,
    ) -> Result<Self, WorkerConfigError> {
        let database_url = required_secret(secret, "CONTROL_DATABASE_URL")?
            .expose_for_construction()
            .into_boxed_str();
        validate_database_url(&database_url)?;
        let release_id = required_configuration(configuration, "CONTROL_RELEASE_ID")?;
        if !(1..=200).contains(&release_id.len())
            || !release_id.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(WorkerConfigError::Invalid("CONTROL_RELEASE_ID"));
        }
        let runtime = load_runtime(configuration, secret)?;
        Ok(Self {
            release_id: release_id.into(),
            database_url,
            runtime,
        })
    }

    /// Consumes the validated startup capabilities for process composition.
    #[must_use]
    pub fn into_parts(self) -> (Box<str>, Box<str>, WorkerRuntimeInputs) {
        let WorkerStartupInputs {
            database_url,
            release_id,
            runtime,
        } = self;
        tracing::debug!("worker startup inputs validated");
        (database_url, release_id, runtime)
    }
}

fn required_configuration(
    lookup: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
    name: &'static str,
) -> Result<String, WorkerConfigError> {
    lookup(name)?
        .filter(|value| !value.trim().is_empty())
        .ok_or(WorkerConfigError::Missing(name))
}

fn required_secret(
    lookup: &dyn Fn(&'static str) -> Result<Option<SecretString>, WorkerConfigError>,
    name: &'static str,
) -> Result<SecretString, WorkerConfigError> {
    let value = lookup(name)?
        .ok_or(WorkerConfigError::Missing(name))?
        .expose_for_construction();
    if value.trim().is_empty() {
        return Err(WorkerConfigError::Missing(name));
    }
    Ok(SecretString::new(value))
}

fn validate_database_url(value: &str) -> Result<(), WorkerConfigError> {
    let url =
        url::Url::parse(value).map_err(|_| WorkerConfigError::Invalid("CONTROL_DATABASE_URL"))?;
    if !matches!(url.scheme(), "postgres" | "postgresql") || url.host_str().is_none() {
        return Err(WorkerConfigError::Invalid("CONTROL_DATABASE_URL"));
    }
    Ok(())
}

fn load_runtime(
    configuration: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
    secret: &dyn Fn(&'static str) -> Result<Option<SecretString>, WorkerConfigError>,
) -> Result<WorkerRuntimeInputs, WorkerConfigError> {
    let tenant_domain = parse_tenant_domain(required_configuration(
        configuration,
        "CONTROL_TENANT_DOMAIN",
    )?)?;
    let invoice_extraction = load_invoice(configuration)?;
    let inventory_extraction = load_inventory(configuration)?;
    let extraction_broker = authenticated_endpoint(
        configuration,
        secret,
        "CONTROL_EXTRACTION_BROKER_URL",
        "CONTROL_EXTRACTION_BROKER_TOKEN",
        None,
    )?;
    // Without a mail gateway (local development) the email-delivery queue
    // does not run; deliveries wait in the outbox, visible to operators.
    let email_delivery =
        optional_provider(configuration, secret, &["CONTROL_MAIL_WEBHOOK_URL"], &[])?
            .then(|| load_email(configuration, secret))
            .transpose()?;
    let deployment_driver = authenticated_endpoint(
        configuration,
        secret,
        "CONTROL_DEPLOYMENT_DRIVER_URL",
        "CONTROL_DEPLOYMENT_DRIVER_TOKEN",
        Some("CONTROL_DEPLOYMENT_DRIVER_SOCKET"),
    )?;
    let privacy_driver = authenticated_endpoint(
        configuration,
        secret,
        "CONTROL_PRIVACY_DRIVER_URL",
        "CONTROL_PRIVACY_DRIVER_TOKEN",
        Some("CONTROL_DEPLOYMENT_DRIVER_SOCKET"),
    )?;
    // Custom shop domains and branded email domains are optional providers:
    // when none of a provider's settings is present, its reconciliation is off.
    let custom_hostname_provider = optional_provider(
        configuration,
        secret,
        &["CONTROL_CLOUDFLARE_ZONE_ID"],
        &["CONTROL_CLOUDFLARE_API_TOKEN"],
    )?
    .then(|| {
        let token = required_secret(secret, "CONTROL_CLOUDFLARE_API_TOKEN")?;
        let token_value = token.expose_for_construction();
        validate_provider_component("CONTROL_CLOUDFLARE_API_TOKEN", &token_value, 512)?;
        let zone_id = required_configuration(configuration, "CONTROL_CLOUDFLARE_ZONE_ID")?;
        validate_provider_component("CONTROL_CLOUDFLARE_ZONE_ID", &zone_id, 64)?;
        Ok::<_, WorkerConfigError>(CustomHostnameInputs {
            token: token_value.into_boxed_str(),
            zone_id,
        })
    })
    .transpose()?;
    let rauthy = {
        let url = absolute_http_url(
            "CONTROL_RAUTHY_ADMIN_URL",
            &required_configuration(configuration, "CONTROL_RAUTHY_ADMIN_URL")?,
        )?;
        let key = required_secret(secret, "CONTROL_RAUTHY_ADMIN_KEY")?;
        validate_header_with_prefix("CONTROL_RAUTHY_ADMIN_KEY", "API-Key ", key).map(|key| {
            RauthyInputs {
                url,
                key: key.expose_for_construction().into_boxed_str(),
            }
        })?
    };
    let privacy_crypto = load_privacy_crypto(configuration, secret)?;
    let email_domain_provider = optional_provider(
        configuration,
        secret,
        &["CONTROL_MAIL_SCW_PROJECT_ID", "CONTROL_MAIL_SNS_TOPIC_ARN"],
        &["CONTROL_MAIL_SCW_SECRET_KEY"],
    )?
    .then(|| {
        let token = required_secret(secret, "CONTROL_MAIL_SCW_SECRET_KEY")?;
        let project_id = required_configuration(configuration, "CONTROL_MAIL_SCW_PROJECT_ID")?
            .parse()
            .map_err(|_| WorkerConfigError::Invalid("CONTROL_MAIL_SCW_PROJECT_ID"))?;
        let topic_arn = required_configuration(configuration, "CONTROL_MAIL_SNS_TOPIC_ARN")?;
        Ok::<_, WorkerConfigError>(EmailDomainProviderInputs {
            token: token.expose_for_construction().into_boxed_str(),
            project_id,
            topic_arn,
        })
    })
    .transpose()?;
    Ok(WorkerRuntimeInputs {
        tenant_domain: Some(tenant_domain),
        invoice_extraction: Some(invoice_extraction),
        inventory_extraction: Some(inventory_extraction),
        extraction_broker: Some(extraction_broker),
        email_delivery,
        deployment_driver: Some(deployment_driver),
        privacy_driver: Some(privacy_driver),
        custom_hostname_provider,
        rauthy: Some(rauthy),
        privacy_crypto: Some(privacy_crypto),
        email_domain_provider,
    })
}

/// Whether an optional provider is configured: any of its settings or
/// secrets is non-empty. A partly configured provider then fails on the
/// first missing value instead of being silently disabled.
fn optional_provider(
    configuration: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
    secret: &dyn Fn(&'static str) -> Result<Option<SecretString>, WorkerConfigError>,
    settings: &[&'static str],
    secrets: &[&'static str],
) -> Result<bool, WorkerConfigError> {
    for name in settings {
        if optional_configuration(configuration, name)?.is_some() {
            return Ok(true);
        }
    }
    for name in secrets {
        if secret(name)?.is_some_and(|value| !value.expose_for_construction().trim().is_empty()) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn load_privacy_crypto(
    configuration: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
    secret: &dyn Fn(&'static str) -> Result<Option<SecretString>, WorkerConfigError>,
) -> Result<PrivacyCryptoInputs, WorkerConfigError> {
    let lookup_key_id = required_configuration(configuration, "CONTROL_PRIVACY_LOOKUP_KEY_ID")?;
    validate_key_id(&lookup_key_id)?;
    let lookup_key = required_secret(secret, "CONTROL_PRIVACY_LOOKUP_KEY")?;
    let export_key_id = required_configuration(configuration, "CONTROL_PRIVACY_EXPORT_KEY_ID")?;
    validate_key_id(&export_key_id)?;
    let export_key = required_secret(secret, "CONTROL_PRIVACY_EXPORT_KEY")?;
    let export_root = PathBuf::from(required_configuration(
        configuration,
        "CONTROL_PRIVACY_EXPORT_ROOT",
    )?);
    if !export_root.is_absolute() {
        return Err(WorkerConfigError::Invalid("CONTROL_PRIVACY_EXPORT_ROOT"));
    }
    let retained_export_keys_file =
        optional_configuration(configuration, "CONTROL_PRIVACY_EXPORT_DECRYPTION_KEYS_FILE")?
            .map(PathBuf::from);
    if retained_export_keys_file
        .as_ref()
        .is_some_and(|path| !path.is_absolute())
    {
        return Err(WorkerConfigError::Invalid(
            "CONTROL_PRIVACY_EXPORT_DECRYPTION_KEYS_FILE",
        ));
    }
    Ok(PrivacyCryptoInputs {
        lookup_key_id,
        lookup_key: lookup_key.expose_for_construction().into_boxed_str(),
        export_key_id: Some(export_key_id),
        export_key: Some(export_key.expose_for_construction().into_boxed_str()),
        export_root: Some(export_root),
        retained_export_keys_file,
    })
}

fn load_invoice(
    lookup: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
) -> Result<InvoiceExtractionInputs, WorkerConfigError> {
    Ok(InvoiceExtractionInputs {
        captured_tag_ids: optional_configuration(lookup, "CONTROL_PAPERLESS_CAPTURED_TAG_IDS")?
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

fn load_inventory(
    lookup: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
) -> Result<InventoryExtractionInputs, WorkerConfigError> {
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

fn authenticated_endpoint(
    configuration: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
    secret: &dyn Fn(&'static str) -> Result<Option<SecretString>, WorkerConfigError>,
    url_name: &'static str,
    token_name: &'static str,
    socket_name: Option<&'static str>,
) -> Result<AuthenticatedEndpointInputs, WorkerConfigError> {
    let url = absolute_http_url(url_name, &required_configuration(configuration, url_name)?)?;
    let token = required_secret(secret, token_name)?;
    let token = validate_header_secret(token_name, token)?;
    let socket = socket_name
        .map(|name| optional_configuration(configuration, name))
        .transpose()?
        .flatten()
        .map(PathBuf::from);
    if socket.as_ref().is_some_and(|path| !path.is_absolute()) {
        return Err(WorkerConfigError::Invalid(socket_name.unwrap_or(url_name)));
    }
    Ok(AuthenticatedEndpointInputs {
        url,
        socket,
        token: token.expose_for_construction().into_boxed_str(),
    })
}

fn load_email(
    configuration: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
    secret: &dyn Fn(&'static str) -> Result<Option<SecretString>, WorkerConfigError>,
) -> Result<EmailDeliveryInputs, WorkerConfigError> {
    let webhook_url = exact_http_route(
        "CONTROL_MAIL_WEBHOOK_URL",
        &required_configuration(configuration, "CONTROL_MAIL_WEBHOOK_URL")?,
        "/v1/mail",
    )?;
    let token = validate_header_secret(
        "CONTROL_MAIL_WEBHOOK_TOKEN",
        required_secret(secret, "CONTROL_MAIL_WEBHOOK_TOKEN")?,
    )?;
    let public_origin = trusted_root_origin(
        "CONTROL_PUBLIC_ORIGIN",
        &required_configuration(configuration, "CONTROL_PUBLIC_ORIGIN")?,
    )?;
    let invitation_accept_url = public_origin
        .join("invitations/accept")
        .map_err(|_| WorkerConfigError::Invalid("CONTROL_PUBLIC_ORIGIN"))?;
    let invitation_signing_key_id =
        required_configuration(configuration, "CONTROL_INVITATION_SIGNING_KEY_ID")?;
    validate_key_id(&invitation_signing_key_id)?;
    let invitation_signing_keys_file = PathBuf::from(required_configuration(
        configuration,
        "CONTROL_INVITATION_SIGNING_KEYS_FILE",
    )?);
    if !invitation_signing_keys_file.is_absolute() {
        return Err(WorkerConfigError::Invalid(
            "CONTROL_INVITATION_SIGNING_KEYS_FILE",
        ));
    }
    Ok(EmailDeliveryInputs {
        webhook_url,
        token: token.expose_for_construction().into_boxed_str(),
        invitation_accept_url,
        invitation_signing_key_id,
        invitation_signing_keys_file,
    })
}

fn validate_header_secret(
    name: &'static str,
    token: SecretString,
) -> Result<SecretString, WorkerConfigError> {
    let value = token.expose_for_construction();
    reqwest::header::HeaderValue::from_str(&format!("Bearer {value}"))
        .map_err(|_| WorkerConfigError::Invalid(name))?;
    Ok(SecretString::new(value))
}

fn validate_header_with_prefix(
    name: &'static str,
    prefix: &str,
    token: SecretString,
) -> Result<SecretString, WorkerConfigError> {
    let value = token.expose_for_construction();
    reqwest::header::HeaderValue::from_str(&format!("{prefix}{value}"))
        .map_err(|_| WorkerConfigError::Invalid(name))?;
    Ok(SecretString::new(value))
}

fn optional_configuration(
    lookup: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
    name: &'static str,
) -> Result<Option<String>, WorkerConfigError> {
    Ok(lookup(name)?.filter(|value| !value.trim().is_empty()))
}

fn bounded_i64(
    lookup: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
    name: &'static str,
    default: i64,
    minimum: i64,
    maximum: i64,
) -> Result<i64, WorkerConfigError> {
    let Some(value) = optional_configuration(lookup, name)? else {
        return Ok(default);
    };
    let parsed = value
        .trim()
        .parse::<i64>()
        .map_err(|_| WorkerConfigError::Invalid(name))?;
    (minimum..=maximum)
        .contains(&parsed)
        .then_some(parsed)
        .ok_or(WorkerConfigError::Invalid(name))
}

fn azure_min_interval(
    lookup: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
) -> Result<Duration, WorkerConfigError> {
    bounded_i64(
        lookup,
        "CONTROL_AZURE_ANALYZE_MIN_INTERVAL_MS",
        1_100,
        100,
        60_000,
    )
    .map(|millis| Duration::from_millis(millis as u64))
}

fn parse_captured_tag_ids(value: String) -> Result<Vec<i64>, WorkerConfigError> {
    let mut ids = value
        .split(',')
        .map(str::trim)
        .map(|value| {
            value
                .parse::<i64>()
                .ok()
                .filter(|id| *id > 0)
                .ok_or(WorkerConfigError::Invalid(
                    "CONTROL_PAPERLESS_CAPTURED_TAG_IDS",
                ))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if ids.len() > 100 {
        return Err(WorkerConfigError::Invalid(
            "CONTROL_PAPERLESS_CAPTURED_TAG_IDS",
        ));
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

fn parse_tenant_domain(value: String) -> Result<String, WorkerConfigError> {
    let value = value.trim().to_ascii_lowercase();
    if value.len() > 253
        || !value.contains('.') && value != "localhost"
        || value.starts_with('.')
        || value.ends_with('.')
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
        })
    {
        return Err(WorkerConfigError::Invalid("CONTROL_TENANT_DOMAIN"));
    }
    Ok(value)
}

fn absolute_http_url(name: &'static str, value: &str) -> Result<url::Url, WorkerConfigError> {
    let url = url::Url::parse(value).map_err(|_| WorkerConfigError::Invalid(name))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(WorkerConfigError::Invalid(name));
    }
    Ok(url)
}

fn exact_http_route(
    name: &'static str,
    value: &str,
    path: &str,
) -> Result<url::Url, WorkerConfigError> {
    let url = absolute_http_url(name, value)?;
    (url.path() == path)
        .then_some(url)
        .ok_or(WorkerConfigError::Invalid(name))
}

fn trusted_root_origin(name: &'static str, value: &str) -> Result<url::Url, WorkerConfigError> {
    let url = absolute_http_url(name, value)?;
    let loopback_http = url.scheme() == "http"
        && url.host_str().is_some_and(|host| {
            matches!(host, "localhost" | "127.0.0.1" | "::1") || host.ends_with(".localhost")
        });
    if (url.scheme() != "https" && !loopback_http) || url.path() != "/" {
        return Err(WorkerConfigError::Invalid(name));
    }
    Ok(url)
}

fn validate_key_id(value: &str) -> Result<(), WorkerConfigError> {
    if !(1..=100).contains(&value.len())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(WorkerConfigError::Invalid(
            "CONTROL_INVITATION_SIGNING_KEY_ID",
        ));
    }
    Ok(())
}

fn validate_provider_component(
    name: &'static str,
    value: &str,
    maximum: usize,
) -> Result<(), WorkerConfigError> {
    if !(16..=maximum).contains(&value.len())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(WorkerConfigError::Invalid(name));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    use super::*;

    const PRIVACY_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn malformed_privacy_key_is_a_bounded_runtime_adapter_failure() {
        let result = prepare_privacy_crypto(Some(PrivacyCryptoInputs {
            lookup_key_id: "lookup-v1".into(),
            lookup_key: "not-a-key".into(),
            export_key_id: None,
            export_key: None,
            export_root: None,
            retained_export_keys_file: None,
        }));

        assert!(matches!(result, Err(WorkerConfigError::RuntimeAdapter)));
    }

    #[test]
    fn inaccessible_export_root_and_key_ring_are_runtime_adapter_failures() {
        let root = std::env::temp_dir().join(format!("worker-crypto-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let blocking_file = root.join("not-a-directory");
        std::fs::write(&blocking_file, b"blocked").unwrap();
        let missing_ring = root.join("missing-key-ring.json");

        assert!(matches!(
            prepare_privacy_crypto(Some(crypto_inputs(Some(blocking_file.clone()), None))),
            Err(WorkerConfigError::RuntimeAdapter)
        ));
        assert!(matches!(
            prepare_privacy_crypto(Some(crypto_inputs(Some(root.clone()), Some(missing_ring)))),
            Err(WorkerConfigError::RuntimeAdapter)
        ));

        std::fs::remove_file(blocking_file).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    fn crypto_inputs(
        export_root: Option<std::path::PathBuf>,
        retained_export_keys_file: Option<std::path::PathBuf>,
    ) -> PrivacyCryptoInputs {
        PrivacyCryptoInputs {
            lookup_key_id: "lookup-v1".into(),
            lookup_key: PRIVACY_KEY.into(),
            export_key_id: Some("export-v1".into()),
            export_key: Some(PRIVACY_KEY.into()),
            export_root,
            retained_export_keys_file,
        }
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<String>>);

    struct FieldCapture<'a>(&'a Arc<Mutex<String>>);

    impl Visit for FieldCapture<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            let mut capture = self.0.lock().expect("capture lock");
            capture.push_str(field.name());
            capture.push('=');
            capture.push_str(&format!("{value:?}"));
        }
    }

    impl Subscriber for Captured {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, attributes: &Attributes<'_>) -> Id {
            attributes.record(&mut FieldCapture(&self.0));
            Id::from_u64(1)
        }

        fn record(&self, _: &Id, values: &Record<'_>) {
            values.record(&mut FieldCapture(&self.0));
        }

        fn record_follows_from(&self, _: &Id, _: &Id) {}

        fn event(&self, event: &Event<'_>) {
            event.record(&mut FieldCapture(&self.0));
        }

        fn enter(&self, _: &Id) {}

        fn exit(&self, _: &Id) {}
    }

    fn consume_then_reject(inputs: WorkerStartupInputs) -> WorkerConfigError {
        let (database_url, _, runtime) = inputs.into_parts();
        drop(database_url);
        let (
            _,
            _,
            _,
            extraction,
            email,
            deployment,
            privacy,
            provider,
            rauthy,
            crypto,
            email_domain,
        ) = runtime.into_components();
        for endpoint in [extraction, deployment, privacy].into_iter().flatten() {
            drop(endpoint.token);
        }
        if let Some(email) = email {
            drop(email.token);
        }
        if let Some(provider) = provider {
            drop(provider.token);
        }
        if let Some(rauthy) = rauthy {
            drop(rauthy.key);
        }
        if let Some(crypto) = crypto {
            drop(crypto.lookup_key);
            if let Some(key) = crypto.export_key {
                drop(key);
            }
        }
        if let Some(provider) = email_domain {
            drop(provider.token);
        }
        WorkerConfigError::DatabaseAdapter
    }

    fn full_configuration() -> HashMap<&'static str, String> {
        HashMap::from([
            ("CONTROL_RELEASE_ID", "release-1".to_owned()),
            ("CONTROL_TENANT_DOMAIN", "example.test".to_owned()),
            (
                "CONTROL_EXTRACTION_BROKER_URL",
                "http://extract:8080".to_owned(),
            ),
            (
                "CONTROL_MAIL_WEBHOOK_URL",
                "http://mail:8080/v1/mail".to_owned(),
            ),
            (
                "CONTROL_PUBLIC_ORIGIN",
                "https://control.example.test/".to_owned(),
            ),
            ("CONTROL_INVITATION_SIGNING_KEY_ID", "current-1".to_owned()),
            (
                "CONTROL_INVITATION_SIGNING_KEYS_FILE",
                "/run/secrets/invitation.json".to_owned(),
            ),
            (
                "CONTROL_DEPLOYMENT_DRIVER_URL",
                "http://driver:8080".to_owned(),
            ),
            (
                "CONTROL_PRIVACY_DRIVER_URL",
                "http://privacy:8080".to_owned(),
            ),
            ("CONTROL_CLOUDFLARE_ZONE_ID", "provider_zone_123".to_owned()),
            (
                "CONTROL_RAUTHY_ADMIN_URL",
                "https://identity.example.test/auth/v1".to_owned(),
            ),
            ("CONTROL_PRIVACY_LOOKUP_KEY_ID", "lookup-1".to_owned()),
            ("CONTROL_PRIVACY_EXPORT_KEY_ID", "export-1".to_owned()),
            (
                "CONTROL_PRIVACY_EXPORT_ROOT",
                "/tmp/privacy-exports".to_owned(),
            ),
            (
                "CONTROL_MAIL_SCW_PROJECT_ID",
                "00000000-0000-0000-0000-000000000001".to_owned(),
            ),
            ("CONTROL_MAIL_SNS_TOPIC_ARN", "topic:test".to_owned()),
        ])
    }

    fn full_secret(name: &str) -> String {
        if name == "CONTROL_DATABASE_URL" {
            "postgres://worker:secret@db/control".to_owned()
        } else {
            "private_token_value_1234".to_owned()
        }
    }

    fn load_with(
        configuration: &HashMap<&'static str, String>,
        secrets: &HashMap<&'static str, String>,
    ) -> Result<WorkerStartupInputs, WorkerConfigError> {
        WorkerStartupInputs::from_lookups(&|name| Ok(configuration.get(name).cloned()), &|name| {
            Ok(Some(SecretString::new(
                secrets
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| full_secret(name)),
            )))
        })
    }

    #[test]
    fn production_startup_seam_never_formats_or_traces_any_secret() {
        const SENTINEL: &str = "W7-SENTINEL-SECRET-DO-NOT-LOG";
        let configuration = full_configuration();
        let capture = Captured::default();
        let guard = tracing::subscriber::set_default(capture.clone());
        let inputs = WorkerStartupInputs::from_lookups(
            &|name| Ok(configuration.get(name).cloned()),
            &|name| {
                let value = if name == "CONTROL_DATABASE_URL" {
                    format!("postgres://worker:{SENTINEL}@db/control")
                } else {
                    SENTINEL.to_owned()
                };
                Ok(Some(SecretString::new(value)))
            },
        )
        .expect("valid startup inputs");
        let error = consume_then_reject(inputs);
        assert!(!format!("{error:?} {error}").contains(SENTINEL));
        drop(guard);
        let traced = capture.0.lock().expect("capture lock").clone();
        assert!(!traced.contains(SENTINEL));
        assert!(traced.contains("worker startup inputs validated"));
    }

    #[test]
    fn optional_providers_are_off_when_unset_and_fail_when_partial() {
        let mut configuration = full_configuration();
        let mut secrets = HashMap::new();
        let runtime = load_with(&configuration, &secrets).unwrap().runtime;
        let parts = runtime.into_components();
        assert!(parts.4.is_some() && parts.7.is_some() && parts.10.is_some());

        for name in [
            "CONTROL_MAIL_WEBHOOK_URL",
            "CONTROL_CLOUDFLARE_ZONE_ID",
            "CONTROL_MAIL_SCW_PROJECT_ID",
            "CONTROL_MAIL_SNS_TOPIC_ARN",
        ] {
            configuration.remove(name);
        }
        secrets.insert("CONTROL_CLOUDFLARE_API_TOKEN", String::new());
        secrets.insert("CONTROL_MAIL_SCW_SECRET_KEY", " ".to_owned());
        let runtime = load_with(&configuration, &secrets).unwrap().runtime;
        let parts = runtime.into_components();
        assert!(parts.4.is_none() && parts.7.is_none() && parts.10.is_none());

        secrets.remove("CONTROL_CLOUDFLARE_API_TOKEN");
        assert!(matches!(
            load_with(&configuration, &secrets),
            Err(WorkerConfigError::Missing("CONTROL_CLOUDFLARE_ZONE_ID"))
        ));
    }

    #[test]
    fn tenant_domain_and_captured_tags_are_validated() {
        let mut configuration = full_configuration();
        for bad in ["-", ".example.test", "Exa mple.test", "single"] {
            configuration.insert("CONTROL_TENANT_DOMAIN", bad.to_owned());
            assert!(
                matches!(
                    load_with(&configuration, &HashMap::new()),
                    Err(WorkerConfigError::Invalid("CONTROL_TENANT_DOMAIN"))
                ),
                "{bad}"
            );
        }
        configuration.insert("CONTROL_TENANT_DOMAIN", "localhost".to_owned());
        assert!(load_with(&configuration, &HashMap::new()).is_ok());
        assert_eq!(
            parse_captured_tag_ids("3, 1,3".to_owned()).unwrap(),
            vec![1, 3]
        );
        assert!(parse_captured_tag_ids("0".to_owned()).is_err());
        assert!(parse_captured_tag_ids("a".to_owned()).is_err());
    }

    #[test]
    fn database_validation_precedes_every_other_read() {
        let reads = std::cell::RefCell::new(Vec::new());
        let result = WorkerStartupInputs::from_lookups(
            &|name| {
                reads.borrow_mut().push(name);
                Ok(Some("release-1".to_owned()))
            },
            &|name| {
                reads.borrow_mut().push(name);
                Ok(Some(SecretString::new("https://not-postgres".to_owned())))
            },
        );
        assert!(matches!(
            result,
            Err(WorkerConfigError::Invalid("CONTROL_DATABASE_URL"))
        ));
        assert_eq!(&*reads.borrow(), &["CONTROL_DATABASE_URL"]);
    }

    #[test]
    fn required_database_and_bearer_secrets_reject_empty_mounted_values() {
        let configuration = full_configuration();
        for empty in ["", " \t "] {
            for name in ["CONTROL_DATABASE_URL", "CONTROL_MAIL_WEBHOOK_TOKEN"] {
                let secrets = HashMap::from([(name, empty.to_owned())]);
                let result = load_with(&configuration, &secrets);
                assert!(
                    matches!(result, Err(WorkerConfigError::Missing(missing)) if missing == name),
                    "{name}"
                );
            }
        }
    }

    fn email_inputs(
        overrides: &[(&'static str, &str)],
    ) -> Result<EmailDeliveryInputs, WorkerConfigError> {
        let mut configuration = full_configuration();
        let mut secrets = HashMap::new();
        for (name, value) in overrides {
            if *name == "CONTROL_MAIL_WEBHOOK_TOKEN" {
                secrets.insert(*name, (*value).to_owned());
            } else {
                configuration.insert(*name, (*value).to_owned());
            }
        }
        let inputs = load_with(&configuration, &secrets)?;
        Ok(inputs
            .runtime
            .into_components()
            .4
            .expect("the worker always loads email inputs"))
    }

    #[test]
    fn email_delivery_inputs_are_exact_and_fail_closed() {
        let inputs = email_inputs(&[]).unwrap();
        assert_eq!(inputs.webhook_url.as_str(), "http://mail:8080/v1/mail");
        assert_eq!(
            inputs.invitation_accept_url.as_str(),
            "https://control.example.test/invitations/accept"
        );
        assert_eq!(inputs.invitation_signing_key_id, "current-1");
        assert_eq!(
            inputs.invitation_signing_keys_file,
            std::path::Path::new("/run/secrets/invitation.json")
        );

        for (name, value) in [
            ("CONTROL_MAIL_WEBHOOK_URL", "http://mail:8080/v1/other"),
            (
                "CONTROL_MAIL_WEBHOOK_URL",
                "http://mail:8080/v1/mail?forward=other",
            ),
            ("CONTROL_PUBLIC_ORIGIN", "http://control.example.test/"),
            (
                "CONTROL_PUBLIC_ORIGIN",
                "https://control.example.test/application/",
            ),
            ("CONTROL_INVITATION_SIGNING_KEY_ID", "bad key id"),
            ("CONTROL_INVITATION_SIGNING_KEYS_FILE", "relative.json"),
            ("CONTROL_MAIL_WEBHOOK_TOKEN", "token\nheader"),
        ] {
            assert!(email_inputs(&[(name, value)]).is_err(), "{name}={value}");
        }
        assert!(email_inputs(&[("CONTROL_PUBLIC_ORIGIN", "http://localhost:4175/")]).is_ok());
    }
}
