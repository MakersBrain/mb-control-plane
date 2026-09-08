//! Secret-consuming worker startup configuration.

use std::path::PathBuf;
use std::time::Duration;

use control_persistence::PersistenceError;
use control_runtime_secrets::{SecretResolutionError, SecretString};
use thiserror::Error;

use crate::queue_policy::{self, UnsupportedQueue};

/// A bounded worker startup/configuration failure that never includes values.
#[derive(Debug, Error)]
pub enum WorkerConfigError {
    /// The queue is not part of the closed worker dispatch set.
    #[error(transparent)]
    UnsupportedQueue(#[from] UnsupportedQueue),
    /// A named startup setting was absent.
    #[error("worker startup setting {0} is required")]
    Missing(&'static str),
    /// A named startup setting was malformed.
    #[error("worker startup setting {0} is invalid")]
    Invalid(&'static str),
    /// A mounted secret could not be resolved safely.
    #[error("worker startup secret resolution failed")]
    Secret(#[source] SecretResolutionError),
    /// The worker database could not be connected.
    #[error("worker database connection failed")]
    Database(#[source] PersistenceError),
    /// A composition-owned database adapter could not connect.
    #[error("worker database connection failed")]
    DatabaseAdapter,
    /// Composition could not construct queue-specific authenticated clients.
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
/// [`WorkerApplication::from_startup_inputs`].
pub struct WorkerStartupInputs {
    queue: Box<str>,
    release_id: Box<str>,
    database_url: SecretString,
    runtime: WorkerRuntimeInputs,
}

/// Queue-specific validated settings consumed by the root composition adapter.
///
/// Secret fields remain wrapped and this type intentionally has no `Debug`.
pub struct WorkerRuntimeInputs {
    /// Validated tenant routing suffix, when owned by this queue.
    tenant_domain: Option<String>,
    /// Invoice extraction limits, when owned by this queue.
    invoice_extraction: Option<InvoiceExtractionInputs>,
    /// Inventory extraction limits, when owned by this queue.
    inventory_extraction: Option<InventoryExtractionInputs>,
    /// Extraction broker endpoint and bearer, when owned by this queue.
    extraction_broker: Option<AuthenticatedEndpointInputs>,
    /// Mail gateway and invitation settings, when owned by this queue.
    email_delivery: Option<EmailDeliveryInputs>,
    /// Deployment driver settings, when owned by this queue.
    deployment_driver: Option<AuthenticatedEndpointInputs>,
    /// Privacy driver settings, when owned by this queue.
    privacy_driver: Option<AuthenticatedEndpointInputs>,
    /// Custom-hostname provider credentials, when owned by this queue.
    custom_hostname_provider: Option<CustomHostnameInputs>,
    /// Rauthy administration endpoint and API key, when owned by this queue.
    rauthy: Option<RauthyInputs>,
    release_provenance: Option<ReleaseProvenanceInputs>,
    privacy_crypto: Option<PrivacyCryptoInputs>,
    email_domain_provider: Option<EmailDomainProviderInputs>,
}

/// Consuming projection of opaque runtime inputs for a typed application factory.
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
    Option<ReleaseProvenanceInputs>,
    Option<PrivacyCryptoInputs>,
    Option<EmailDomainProviderInputs>,
);

impl WorkerRuntimeInputs {
    /// Consumes validated runtime inputs into their queue-owned components.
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
            self.release_provenance,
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
    pub token: SecretString,
}

/// Validated mail and invitation inputs.
pub struct EmailDeliveryInputs {
    /// Exact mail gateway route.
    pub webhook_url: url::Url,
    /// Mail gateway bearer token.
    pub token: SecretString,
    /// Invitation acceptance URL derived from the trusted public origin.
    pub invitation_accept_url: url::Url,
    /// Current invitation signing key identifier.
    pub invitation_signing_key_id: String,
    /// Absolute signing key-ring path.
    pub invitation_signing_keys_file: PathBuf,
}

/// Validated custom-hostname provider inputs.
pub struct CustomHostnameInputs {
    /// Provider API token.
    pub token: SecretString,
    /// Provider zone identifier.
    pub zone_id: String,
}

/// Validated Rauthy administration inputs consumed by composition.
pub struct RauthyInputs {
    /// Absolute Rauthy administration base URL.
    pub url: url::Url,
    /// Secret API key, deliberately available only by value.
    pub key: SecretString,
}

impl RauthyInputs {
    pub(crate) fn into_parts(self) -> (url::Url, SecretString) {
        (self.url, self.key)
    }
}

/// Validated release-provenance command inputs.
pub struct ReleaseProvenanceInputs {
    /// Cosign executable path or command.
    pub cosign_executable: String,
    /// Required certificate OIDC issuer.
    pub oidc_issuer: String,
    /// Required certificate identity.
    pub identity: String,
    /// Required source repository.
    pub repository: String,
    /// ORAS executable path or command.
    pub oras_executable: String,
}

/// Validated privacy cryptography inputs consumed by root composition.
pub struct PrivacyCryptoInputs {
    /// Current lookup-key identifier.
    pub lookup_key_id: String,
    /// Current lookup encryption key.
    pub lookup_key: SecretString,
    /// Current export-key identifier, when this queue publishes exports.
    pub export_key_id: Option<String>,
    /// Current export encryption key.
    pub export_key: Option<SecretString>,
    /// Absolute export artifact root.
    pub export_root: Option<PathBuf>,
    /// Optional absolute retained decryption key-ring file.
    pub retained_export_keys_file: Option<PathBuf>,
}

/// Validated hosted email-domain provider inputs.
pub struct EmailDomainProviderInputs {
    /// Provider API secret.
    pub token: SecretString,
    /// Provider project identity.
    pub project_id: uuid::Uuid,
    /// Notification topic for inbound mail events.
    pub topic_arn: String,
}

/// Runtime worker application resources produced after secrets are consumed.
///
/// This type intentionally has no `Debug` implementation so startup resource
/// diagnostics cannot grow into a secret-bearing output surface.
pub struct WorkerApplication<S, R> {
    store: S,
    runtime: R,
    queue: Box<str>,
    release_id: Box<str>,
}

impl WorkerStartupInputs {
    /// Resolves the minimum queue-owned settings and secrets from process
    /// composition. Queue validation always precedes every environment read.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerConfigError`] for an unsupported queue, absent or
    /// malformed settings, or bounded secret-resolution failure.
    pub fn from_environment(queue: &str) -> Result<Self, WorkerConfigError> {
        Self::from_lookups(
            queue,
            &|name| control_runtime_secrets::configuration(name).map_err(WorkerConfigError::Secret),
            &|name| {
                control_runtime_secrets::environment(name)
                    .map(|value| value.map(SecretString::new))
                    .map_err(WorkerConfigError::Secret)
            },
        )
    }

    fn from_lookups(
        queue: &str,
        configuration: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
        secret: &dyn Fn(&'static str) -> Result<Option<SecretString>, WorkerConfigError>,
    ) -> Result<Self, WorkerConfigError> {
        queue_policy::validate_queue(queue)?;
        let database_url =
            required_secret(secret, "CONTROL_DATABASE_URL")?.expose_for_construction();
        validate_database_url(&database_url)?;
        let database_url = SecretString::new(database_url);
        let release_id = required_configuration(configuration, "CONTROL_RELEASE_ID")?;
        if !(1..=200).contains(&release_id.len())
            || !release_id.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(WorkerConfigError::Invalid("CONTROL_RELEASE_ID"));
        }
        let runtime = load_runtime(queue, configuration, secret)?;
        Ok(Self {
            queue: queue.into(),
            release_id: release_id.into(),
            database_url,
            runtime,
        })
    }

    /// Returns the already validated queue for composition-owned adapters.
    #[must_use]
    pub fn queue(&self) -> &str {
        &self.queue
    }

    /// Returns the validated immutable release identity for runtime state.
    #[must_use]
    pub fn release_id(&self) -> &str {
        &self.release_id
    }
}

/// Typed composition boundary for consuming validated startup capabilities.
#[async_trait::async_trait]
pub trait WorkerApplicationFactory: Send {
    /// Root or package-owned store returned on a successful connection.
    type Store;
    /// Queue-specific authenticated runtime configuration.
    type Runtime;

    /// Consumes all redacted and validated inputs inside one narrow factory.
    async fn construct(
        self,
        database_url: SecretString,
        release_id: String,
        runtime: WorkerRuntimeInputs,
    ) -> Result<(Self::Store, Self::Runtime), WorkerConfigError>;
}

impl<S, R> WorkerApplication<S, R> {
    /// Consumes the database startup secret, constructs the store, and returns
    /// only runtime state. Queue-owned authenticated clients are constructed by
    /// root composition before this call and are never duplicated here.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerConfigError`] when the database URL is invalid or the
    /// database connection cannot be constructed.
    pub async fn from_startup_inputs<F>(
        inputs: WorkerStartupInputs,
        factory: F,
    ) -> Result<Self, WorkerConfigError>
    where
        F: WorkerApplicationFactory<Store = S, Runtime = R>,
    {
        let WorkerStartupInputs {
            database_url,
            queue,
            release_id,
            runtime,
        } = inputs;
        tracing::debug!(queue = queue.as_ref(), "worker startup inputs validated");
        let (store, runtime) = factory
            .construct(database_url, release_id.to_string(), runtime)
            .await?;
        Ok(Self {
            store,
            runtime,
            queue,
            release_id,
        })
    }
    /// Returns the validated queue name.
    #[must_use]
    pub fn queue(&self) -> &str {
        &self.queue
    }

    /// Returns the validated immutable release identity.
    #[must_use]
    pub fn release_id(&self) -> &str {
        &self.release_id
    }

    /// Consumes the startup application and returns its composition-owned store.
    #[must_use]
    pub fn into_parts(self) -> (S, R, Box<str>) {
        (self.store, self.runtime, self.queue)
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
    queue: &str,
    configuration: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
    secret: &dyn Fn(&'static str) -> Result<Option<SecretString>, WorkerConfigError>,
) -> Result<WorkerRuntimeInputs, WorkerConfigError> {
    let tenant_domain = queue_policy::requires_tenant_domain(queue)
        .then(|| {
            parse_tenant_domain(required_configuration(
                configuration,
                "CONTROL_TENANT_DOMAIN",
            )?)
        })
        .transpose()?;
    let invoice_extraction = queue_policy::requires_invoice_extraction(queue)
        .then(|| load_invoice(configuration))
        .transpose()?;
    let inventory_extraction = queue_policy::requires_inventory_extraction(queue)
        .then(|| load_inventory(configuration))
        .transpose()?;
    let extraction_broker = queue_policy::requires_extraction_broker(queue)
        .then(|| {
            authenticated_endpoint(
                configuration,
                secret,
                "CONTROL_EXTRACTION_BROKER_URL",
                "CONTROL_EXTRACTION_BROKER_TOKEN",
                None,
            )
        })
        .transpose()?;
    let email_delivery = queue_policy::requires_email_delivery(queue)
        .then(|| load_email(configuration, secret))
        .transpose()?;
    let deployment_driver = queue_policy::requires_deployment_driver(queue)
        .then(|| {
            authenticated_endpoint(
                configuration,
                secret,
                "CONTROL_DEPLOYMENT_DRIVER_URL",
                "CONTROL_DEPLOYMENT_DRIVER_TOKEN",
                Some("CONTROL_DEPLOYMENT_DRIVER_SOCKET"),
            )
        })
        .transpose()?;
    let privacy_driver = queue_policy::requires_privacy_driver(queue)
        .then(|| {
            authenticated_endpoint(
                configuration,
                secret,
                "CONTROL_PRIVACY_DRIVER_URL",
                "CONTROL_PRIVACY_DRIVER_TOKEN",
                Some("CONTROL_DEPLOYMENT_DRIVER_SOCKET"),
            )
        })
        .transpose()?;
    let custom_hostname_provider = queue_policy::requires_custom_hostname_provider(queue)
        .then(|| {
            let token = required_secret(secret, "CONTROL_CLOUDFLARE_API_TOKEN")?;
            let token_value = token.expose_for_construction();
            validate_provider_component("CONTROL_CLOUDFLARE_API_TOKEN", &token_value, 512)?;
            let zone_id = required_configuration(configuration, "CONTROL_CLOUDFLARE_ZONE_ID")?;
            validate_provider_component("CONTROL_CLOUDFLARE_ZONE_ID", &zone_id, 64)?;
            Ok::<_, WorkerConfigError>(CustomHostnameInputs {
                token: SecretString::new(token_value),
                zone_id,
            })
        })
        .transpose()?;
    let rauthy = queue_policy::requires_rauthy(queue)
        .then(|| {
            let url = absolute_http_url(
                "CONTROL_RAUTHY_ADMIN_URL",
                &required_configuration(configuration, "CONTROL_RAUTHY_ADMIN_URL")?,
            )?;
            let key = required_secret(secret, "CONTROL_RAUTHY_ADMIN_KEY")?;
            validate_header_with_prefix("CONTROL_RAUTHY_ADMIN_KEY", "API-Key ", key)
                .map(|key| RauthyInputs { url, key })
        })
        .transpose()?;
    let release_provenance = queue_policy::requires_release_provenance(queue)
        .then(|| load_release_provenance(configuration))
        .transpose()?;
    let privacy_crypto = queue_policy::requires_privacy_lookup_crypto(queue)
        .then(|| load_privacy_crypto(queue, configuration, secret))
        .transpose()?;
    let email_domain_provider = queue_policy::requires_email_domain_provider(queue)
        .then(|| {
            let token = required_secret(secret, "CONTROL_MAIL_SCW_SECRET_KEY")?;
            let project_id = required_configuration(configuration, "CONTROL_MAIL_SCW_PROJECT_ID")?
                .parse()
                .map_err(|_| WorkerConfigError::Invalid("CONTROL_MAIL_SCW_PROJECT_ID"))?;
            let topic_arn = required_configuration(configuration, "CONTROL_MAIL_SNS_TOPIC_ARN")?;
            Ok::<_, WorkerConfigError>(EmailDomainProviderInputs {
                token,
                project_id,
                topic_arn,
            })
        })
        .transpose()?;
    Ok(WorkerRuntimeInputs {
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
    })
}

fn load_release_provenance(
    configuration: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
) -> Result<ReleaseProvenanceInputs, WorkerConfigError> {
    Ok(ReleaseProvenanceInputs {
        cosign_executable: required_configuration(
            configuration,
            "CONTROL_RELEASE_COSIGN_EXECUTABLE",
        )?,
        oidc_issuer: required_configuration(configuration, "CONTROL_RELEASE_COSIGN_OIDC_ISSUER")?,
        identity: required_configuration(configuration, "CONTROL_RELEASE_COSIGN_IDENTITY")?,
        repository: required_configuration(configuration, "CONTROL_RELEASE_COSIGN_REPOSITORY")?,
        oras_executable: required_configuration(configuration, "CONTROL_RELEASE_ORAS_EXECUTABLE")?,
    })
}

fn load_privacy_crypto(
    queue: &str,
    configuration: &dyn Fn(&'static str) -> Result<Option<String>, WorkerConfigError>,
    secret: &dyn Fn(&'static str) -> Result<Option<SecretString>, WorkerConfigError>,
) -> Result<PrivacyCryptoInputs, WorkerConfigError> {
    let lookup_key_id = required_configuration(configuration, "CONTROL_PRIVACY_LOOKUP_KEY_ID")?;
    validate_key_id(&lookup_key_id)?;
    let lookup_key = required_secret(secret, "CONTROL_PRIVACY_LOOKUP_KEY")?;
    let export = queue_policy::requires_privacy_export_crypto(queue);
    let export_key_id = export
        .then(|| required_configuration(configuration, "CONTROL_PRIVACY_EXPORT_KEY_ID"))
        .transpose()?;
    if let Some(value) = &export_key_id {
        validate_key_id(value)?;
    }
    let export_key = export
        .then(|| required_secret(secret, "CONTROL_PRIVACY_EXPORT_KEY"))
        .transpose()?;
    let export_root = export
        .then(|| {
            required_configuration(configuration, "CONTROL_PRIVACY_EXPORT_ROOT").map(PathBuf::from)
        })
        .transpose()?;
    if export_root.as_ref().is_some_and(|path| !path.is_absolute()) {
        return Err(WorkerConfigError::Invalid("CONTROL_PRIVACY_EXPORT_ROOT"));
    }
    let retained_export_keys_file = if export {
        optional_configuration(configuration, "CONTROL_PRIVACY_EXPORT_DECRYPTION_KEYS_FILE")?
            .map(PathBuf::from)
    } else {
        None
    };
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
        lookup_key,
        export_key_id,
        export_key,
        export_root,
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
    Ok(AuthenticatedEndpointInputs { url, socket, token })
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
        token,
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

    #[test]
    fn unsupported_queue_precedes_every_lookup() {
        let reads = std::cell::Cell::new(0);
        let result = WorkerStartupInputs::from_lookups(
            "unsupported",
            &|_| {
                reads.set(reads.get() + 1);
                Ok(None)
            },
            &|_| {
                reads.set(reads.get() + 1);
                Ok(Some(SecretString::from("unused")))
            },
        );
        assert!(matches!(
            result,
            Err(WorkerConfigError::UnsupportedQueue(_))
        ));
        assert_eq!(reads.get(), 0);
    }

    struct RejectingFactory;

    #[async_trait::async_trait]
    impl WorkerApplicationFactory for RejectingFactory {
        type Store = ();
        type Runtime = ();

        async fn construct(
            self,
            database_url: SecretString,
            _: String,
            runtime: WorkerRuntimeInputs,
        ) -> Result<(Self::Store, Self::Runtime), WorkerConfigError> {
            drop(database_url.expose_for_construction());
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
                _,
                crypto,
                email_domain,
            ) = runtime.into_components();
            for endpoint in [extraction, deployment, privacy].into_iter().flatten() {
                drop(endpoint.token.expose_for_construction());
            }
            if let Some(email) = email {
                drop(email.token.expose_for_construction());
            }
            if let Some(provider) = provider {
                drop(provider.token.expose_for_construction());
            }
            if let Some(rauthy) = rauthy {
                drop(rauthy.key.expose_for_construction());
            }
            if let Some(crypto) = crypto {
                drop(crypto.lookup_key.expose_for_construction());
                if let Some(key) = crypto.export_key {
                    drop(key.expose_for_construction());
                }
            }
            if let Some(provider) = email_domain {
                drop(provider.token.expose_for_construction());
            }
            Err(WorkerConfigError::DatabaseAdapter)
        }
    }

    #[tokio::test]
    async fn production_startup_seam_never_formats_or_traces_any_queue_secret_class() {
        const SENTINEL: &str = "W7-SENTINEL-SECRET-DO-NOT-LOG";
        let configuration = HashMap::from([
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
            ("CONTROL_RELEASE_COSIGN_EXECUTABLE", "cosign".to_owned()),
            ("CONTROL_RELEASE_COSIGN_OIDC_ISSUER", "issuer".to_owned()),
            ("CONTROL_RELEASE_COSIGN_IDENTITY", "identity".to_owned()),
            ("CONTROL_RELEASE_COSIGN_REPOSITORY", "repository".to_owned()),
            ("CONTROL_RELEASE_ORAS_EXECUTABLE", "oras".to_owned()),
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
        ]);
        let capture = Captured::default();
        let guard = tracing::subscriber::set_default(capture.clone());
        for queue in queue_policy::WORKER_QUEUES {
            let inputs = WorkerStartupInputs::from_lookups(
                queue,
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
            let error = match WorkerApplication::from_startup_inputs(inputs, RejectingFactory).await
            {
                Ok(_) => panic!("rejecting factory must fail"),
                Err(error) => error,
            };
            assert!(!format!("{error:?} {error}").contains(SENTINEL));
        }
        drop(guard);
        let traced = capture.0.lock().expect("capture lock").clone();
        assert!(!traced.contains(SENTINEL));
        assert!(traced.contains("worker startup inputs validated"));
    }

    #[test]
    fn database_validation_precedes_release_and_queue_specific_reads() {
        let reads = std::cell::RefCell::new(Vec::new());
        let result = WorkerStartupInputs::from_lookups(
            "tenant-provisioning",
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
        for empty in ["", " \t "] {
            let database = WorkerStartupInputs::from_lookups(
                "membership-provisioning",
                &|name| {
                    (name == "CONTROL_RELEASE_ID")
                        .then(|| "release-1".to_owned())
                        .ok_or(WorkerConfigError::Missing(name))
                        .map(Some)
                },
                &|name| {
                    (name == "CONTROL_DATABASE_URL")
                        .then(|| SecretString::from(empty))
                        .ok_or(WorkerConfigError::Missing(name))
                        .map(Some)
                },
            );
            assert!(matches!(
                database,
                Err(WorkerConfigError::Missing("CONTROL_DATABASE_URL"))
            ));

            let email = WorkerStartupInputs::from_lookups(
                "email-delivery",
                &|name| {
                    let value = match name {
                        "CONTROL_RELEASE_ID" => "release-1",
                        "CONTROL_MAIL_WEBHOOK_URL" => "http://mail:8080/v1/mail",
                        "CONTROL_PUBLIC_ORIGIN" => "https://control.example.test/",
                        "CONTROL_INVITATION_SIGNING_KEY_ID" => "current-1",
                        "CONTROL_INVITATION_SIGNING_KEYS_FILE" => "/run/secrets/invitation.json",
                        _ => return Ok(None),
                    };
                    Ok(Some(value.to_owned()))
                },
                &|name| {
                    let value = match name {
                        "CONTROL_DATABASE_URL" => "postgres://worker:secret@db/control",
                        "CONTROL_MAIL_WEBHOOK_TOKEN" => empty,
                        _ => return Ok(None),
                    };
                    Ok(Some(SecretString::from(value)))
                },
            );
            assert!(matches!(
                email,
                Err(WorkerConfigError::Missing("CONTROL_MAIL_WEBHOOK_TOKEN"))
            ));
        }
    }

    fn email_inputs(
        overrides: &[(&'static str, &str)],
    ) -> Result<EmailDeliveryInputs, WorkerConfigError> {
        let mut configuration = HashMap::from([
            ("CONTROL_RELEASE_ID", "release-1".to_owned()),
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
        ]);
        let mut secrets = HashMap::from([
            (
                "CONTROL_DATABASE_URL",
                "postgres://worker:secret@db/control".to_owned(),
            ),
            ("CONTROL_MAIL_WEBHOOK_TOKEN", "private-token".to_owned()),
        ]);
        for (name, value) in overrides {
            if *name == "CONTROL_MAIL_WEBHOOK_TOKEN" {
                secrets.insert(*name, (*value).to_owned());
            } else {
                configuration.insert(*name, (*value).to_owned());
            }
        }
        let inputs = WorkerStartupInputs::from_lookups(
            "email-delivery",
            &|name| Ok(configuration.get(name).cloned()),
            &|name| Ok(secrets.get(name).cloned().map(SecretString::new)),
        )?;
        Ok(inputs
            .runtime
            .into_components()
            .4
            .expect("email queue owns email inputs"))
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
