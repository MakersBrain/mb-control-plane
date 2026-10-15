use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use axum::http::HeaderValue;
use control_runtime_secrets::{SecretResolutionError, SecretString};
use thiserror::Error;
use url::Url;

use crate::authentication::BearerCredential;

/// Startup-validated configuration required to construct the API application.
///
/// Environment loading and process-level configuration remain outside this
/// crate. This type is the package-owned boundary between startup and the API
/// application itself.
pub struct ApiStateConfig {
    /// Explicitly enabled synthetic-workspace local build capability.
    pub local_release_builds: crate::local_release_builds::LocalBuildConfig,
    /// Optional dedicated GitHub release CI capability configuration.
    pub release_ci: Option<crate::release_ci::ReleaseCiConfig>,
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

/// Errors raised while loading and validating the API process environment.
#[derive(Debug, Error)]
pub enum ApiConfigError {
    /// A required setting was not provided.
    #[error("{0} is required")]
    Missing(&'static str),
    /// A setting violates the API startup contract.
    #[error("{name} is invalid: {reason}")]
    Invalid {
        /// Environment setting that failed validation.
        name: &'static str,
        /// Bounded explanation of the validation failure.
        reason: String,
    },
}

/// Process-owned API startup configuration.
///
/// This boundary resolves environment settings and secrets into the package
/// bootstrap parts consumed by the API binary. Runtime route state never
/// receives unresolved environment names or secret-resolution errors.
pub struct ApiProcessConfig;

impl ApiProcessConfig {
    /// Loads and validates all settings required by the API process.
    pub fn from_environment() -> Result<ApiBootstrapParts, ApiConfigError> {
        let internal_token = required_secret("CONTROL_INTERNAL_TOKEN")?;
        let metrics_token = required_secret("CONTROL_METRICS_TOKEN")?;
        distinct_secret(
            "CONTROL_METRICS_TOKEN",
            &metrics_token,
            "CONTROL_INTERNAL_TOKEN",
            &internal_token,
        )?;
        let platform_database_url = database_url("CONTROL_DATABASE_URL")?;
        let tenant_database_url = database_url("CONTROL_TENANT_DATABASE_URL")?;
        distinct_database_login(&platform_database_url, &tenant_database_url)?;
        Ok(ApiBootstrapParts {
            listen: required("CONTROL_LISTEN")?.parse().map_err(|error| {
                ApiConfigError::Invalid {
                    name: "CONTROL_LISTEN",
                    reason: format!("must be a TCP address: {error}"),
                }
            })?,
            database_url: platform_database_url.into_boxed_str(),
            tenant_database_url: tenant_database_url.into_boxed_str(),
            state: ApiStateConfig {
                release_ci: release_ci_configuration()?,
                local_release_builds:
                    crate::local_release_builds::LocalBuildConfig::from_environment()?,
                public_origin: trusted_origin("CONTROL_PUBLIC_ORIGIN")?,
                cors_origin: trusted_origin("CONTROL_CORS_ORIGIN")?,
                oidc_issuer: trusted_origin("CONTROL_OIDC_ISSUER")?,
                oidc_audience: required("CONTROL_OIDC_AUDIENCE")?,
                oidc_discovery_url: absolute_url("CONTROL_OIDC_DISCOVERY_URL")?,
                tenant_domain: parse_tenant_domain(required("CONTROL_TENANT_DOMAIN")?)?,
                tenant_public_port: optional_port("CONTROL_TENANT_PUBLIC_PORT")?,
                internal_token: ApiSecret::from_secret(internal_token.into()),
                metrics_token: ApiSecret::from_secret(metrics_token.into()),
                mail_event_token: ApiSecret::from_secret(
                    required_secret("CONTROL_MAIL_EVENT_TOKEN")?.into(),
                ),
                release_publish_token: ApiSecret::from_secret(
                    required_secret("CONTROL_RELEASE_PUBLISH_TOKEN")?.into(),
                ),
                invitation_verification_keys_file: PathBuf::from(required(
                    "CONTROL_INVITATION_VERIFICATION_KEYS_FILE",
                )?),
                invitation_signing_key_id: required("CONTROL_INVITATION_SIGNING_KEY_ID")?,
                deployment_driver_url: absolute_url("CONTROL_DEPLOYMENT_DRIVER_URL")?,
                deployment_driver_socket: configured_socket()?,
                deployment_driver_token: ApiSecret::from_secret(
                    required_secret("CONTROL_DEPLOYMENT_DRIVER_TOKEN")?.into(),
                ),
                extraction_broker_url: service_url("CONTROL_EXTRACTION_BROKER_URL")?,
                extraction_broker_token: ApiSecret::from_secret(
                    required_secret("CONTROL_EXTRACTION_BROKER_TOKEN")?.into(),
                ),
                allow_self_signup: std::env::var("CONTROL_ALLOW_SELF_SIGNUP")
                    .is_ok_and(|value| value.eq_ignore_ascii_case("true")),
                operator_emails: std::env::var("CONTROL_OPERATOR_EMAILS")
                    .unwrap_or_default()
                    .split(',')
                    .map(|value| value.trim().to_ascii_lowercase())
                    .filter(|value| !value.is_empty())
                    .collect(),
                request_timeout: Duration::from_secs(20),
                synthetic_data_only: data_mode(&required("CONTROL_DATA_MODE")?)?,
            },
        })
    }
}

fn required(name: &'static str) -> Result<String, ApiConfigError> {
    control_runtime_secrets::required_configuration(name).map_err(|error| match error {
        SecretResolutionError::Required { .. } => ApiConfigError::Missing(name),
        error => ApiConfigError::Invalid {
            name,
            reason: error.to_string(),
        },
    })
}

fn required_secret(name: &'static str) -> Result<String, ApiConfigError> {
    control_runtime_secrets::required(name).map_err(|error| match error {
        SecretResolutionError::Required { .. } => ApiConfigError::Missing(name),
        error => ApiConfigError::Invalid {
            name,
            reason: error.to_string(),
        },
    })
}

fn database_url(name: &'static str) -> Result<String, ApiConfigError> {
    let value = required_secret(name)?;
    validate_database_url(name, &value)?;
    Ok(value)
}

fn validate_database_url(name: &'static str, value: &str) -> Result<(), ApiConfigError> {
    let url = Url::parse(value).map_err(|error| ApiConfigError::Invalid {
        name,
        reason: format!("must be a PostgreSQL URL: {error}"),
    })?;
    if !matches!(url.scheme(), "postgres" | "postgresql") || url.host_str().is_none() {
        return Err(ApiConfigError::Invalid {
            name,
            reason: "must use the postgres or postgresql scheme and include a host".into(),
        });
    }
    Ok(())
}

fn distinct_database_login(platform_url: &str, tenant_url: &str) -> Result<(), ApiConfigError> {
    let platform = Url::parse(platform_url).map_err(|_| ApiConfigError::Invalid {
        name: "CONTROL_DATABASE_URL",
        reason: "must be validated before database identity comparison".into(),
    })?;
    let tenant = Url::parse(tenant_url).map_err(|_| ApiConfigError::Invalid {
        name: "CONTROL_TENANT_DATABASE_URL",
        reason: "must be validated before database identity comparison".into(),
    })?;
    if platform.username().is_empty() || tenant.username().is_empty() {
        return Err(ApiConfigError::Invalid {
            name: "CONTROL_TENANT_DATABASE_URL",
            reason: "both API database URLs must name explicit login roles".into(),
        });
    }
    if platform.username() == tenant.username() {
        return Err(ApiConfigError::Invalid {
            name: "CONTROL_TENANT_DATABASE_URL",
            reason: "must use a login role distinct from CONTROL_DATABASE_URL".into(),
        });
    }
    Ok(())
}

fn distinct_secret(
    name: &'static str,
    value: &str,
    other_name: &str,
    other: &str,
) -> Result<(), ApiConfigError> {
    if value == other {
        return Err(ApiConfigError::Invalid {
            name,
            reason: format!("must differ from {other_name}"),
        });
    }
    Ok(())
}

fn optional_port(name: &'static str) -> Result<Option<u16>, ApiConfigError> {
    let Some(value) = std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
    else {
        return Ok(None);
    };
    value
        .parse()
        .map(Some)
        .map_err(|error| ApiConfigError::Invalid {
            name,
            reason: format!("must be a TCP port: {error}"),
        })
}

fn absolute_url(name: &'static str) -> Result<Url, ApiConfigError> {
    let value = required(name)?;
    let url = Url::parse(&value).map_err(|error| ApiConfigError::Invalid {
        name,
        reason: error.to_string(),
    })?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(ApiConfigError::Invalid {
            name,
            reason: "must be an absolute HTTP(S) URL".into(),
        });
    }
    Ok(url)
}

fn service_url(name: &'static str) -> Result<Url, ApiConfigError> {
    let value = required(name)?;
    parse_service_url(name, &value)
}

fn parse_service_url(name: &'static str, value: &str) -> Result<Url, ApiConfigError> {
    let url = Url::parse(value).map_err(|error| ApiConfigError::Invalid {
        name,
        reason: error.to_string(),
    })?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(ApiConfigError::Invalid {
            name,
            reason: "must be an absolute HTTP(S) URL".into(),
        });
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ApiConfigError::Invalid {
            name,
            reason: "must not contain credentials, a query, or a fragment".into(),
        });
    }
    Ok(url)
}

fn trusted_origin(name: &'static str) -> Result<Url, ApiConfigError> {
    let url = absolute_url(name)?;
    let loopback_http = url.scheme() == "http"
        && url.host_str().is_some_and(|host| {
            matches!(host, "localhost" | "127.0.0.1" | "::1") || host.ends_with(".localhost")
        });
    if (url.scheme() != "https" && !loopback_http)
        || url.cannot_be_a_base()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ApiConfigError::Invalid {
            name,
            reason: "must be a clean HTTPS origin (HTTP is allowed only on loopback)".into(),
        });
    }
    Ok(url)
}

fn parse_tenant_domain(value: String) -> Result<String, ApiConfigError> {
    let value = value.trim().to_ascii_lowercase();
    if value.len() > 253
        || (!value.contains('.') && value != "localhost")
        || value.starts_with('.')
        || value.ends_with('.')
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'.'
        })
    {
        return Err(ApiConfigError::Invalid {
            name: "CONTROL_TENANT_DOMAIN",
            reason: "must be a lower-case DNS suffix or localhost".into(),
        });
    }
    Ok(value)
}

fn configured_socket() -> Result<Option<PathBuf>, ApiConfigError> {
    let socket = control_runtime_secrets::configuration("CONTROL_DEPLOYMENT_DRIVER_SOCKET")
        .map_err(|error| ApiConfigError::Invalid {
            name: "CONTROL_DEPLOYMENT_DRIVER_SOCKET",
            reason: error.to_string(),
        })?
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from);
    if socket.as_ref().is_some_and(|path| !path.is_absolute()) {
        return Err(ApiConfigError::Invalid {
            name: "CONTROL_DEPLOYMENT_DRIVER_SOCKET",
            reason: "must be absolute".into(),
        });
    }
    Ok(socket)
}

fn data_mode(value: &str) -> Result<bool, ApiConfigError> {
    data_mode_with(value, &|name| required(name).ok())
}

fn data_mode_with(
    value: &str,
    lookup: &dyn Fn(&'static str) -> Option<String>,
) -> Result<bool, ApiConfigError> {
    match value {
        "synthetic" => Ok(true),
        "personal" => {
            for name in [
                "CONTROL_PRIVACY_CONTROLLER_REF",
                "CONTROL_PRIVACY_PROCESSING_RECORD_REF",
                "CONTROL_PRIVACY_RETENTION_APPROVAL_REF",
                "CONTROL_PRIVACY_PROCESSOR_REGISTER_REF",
                "CONTROL_PRIVACY_DPIA_APPROVAL_REF",
            ] {
                let value = lookup(name).ok_or(ApiConfigError::Missing(name))?;
                let value = value.trim();
                let lower = value.to_ascii_lowercase();
                if !(8..=500).contains(&value.len())
                    || value.chars().any(char::is_whitespace)
                    || ["pending", "replace", "example", "todo"]
                        .iter()
                        .any(|word| lower.contains(word))
                {
                    return Err(ApiConfigError::Invalid {
                        name,
                        reason:
                            "must be a bounded opaque reference to approved governance evidence"
                                .into(),
                    });
                }
            }
            let region = lookup("CONTROL_PRIVACY_PROCESSING_REGION")
                .ok_or(ApiConfigError::Missing("CONTROL_PRIVACY_PROCESSING_REGION"))?;
            if !matches!(
                region.as_str(),
                "paris" | "azure-france-central" | "azure-west-europe"
            ) {
                return Err(ApiConfigError::Invalid {
                    name: "CONTROL_PRIVACY_PROCESSING_REGION",
                    reason: "must be paris, azure-france-central, or azure-west-europe".into(),
                });
            }
            Ok(false)
        }
        _ => Err(ApiConfigError::Invalid {
            name: "CONTROL_DATA_MODE",
            reason: "must be synthetic or personal".into(),
        }),
    }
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

fn release_ci_configuration() -> Result<Option<crate::release_ci::ReleaseCiConfig>, ApiConfigError>
{
    let token =
        control_runtime_secrets::environment("CONTROL_RELEASE_GITHUB_TOKEN").map_err(|_| {
            ApiConfigError::Invalid {
                name: "CONTROL_RELEASE_GITHUB_TOKEN",
                reason: "must reference a readable mounted secret".into(),
            }
        })?;
    Ok(token
        .filter(|v| !v.trim().is_empty())
        .map(|token| crate::release_ci::ReleaseCiConfig {
            token: ApiSecret::from_secret(token.into()),
            repository: std::env::var("CONTROL_RELEASE_GITHUB_REPOSITORY")
                .unwrap_or_else(|_| "MakersBrain/mb-odoo-addons".into()),
            workflow: std::env::var("CONTROL_RELEASE_GITHUB_WORKFLOW")
                .unwrap_or_else(|_| "release.yml".into()),
            branch: std::env::var("CONTROL_RELEASE_GITHUB_BRANCH")
                .unwrap_or_else(|_| "main".into()),
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_urls_reject_credentials_and_non_http_origins() {
        assert!(parse_service_url("BROKER", "http://document-extraction:8090").is_ok());
        for value in [
            "document-extraction:8090",
            "ftp://document-extraction/archive",
            "https://token@document-extraction",
            "https://document-extraction?token=secret",
            "https://document-extraction/#fragment",
        ] {
            assert!(
                parse_service_url("BROKER", value).is_err(),
                "{value} must fail"
            );
        }
    }

    #[test]
    fn database_urls_require_postgres_scheme_and_distinct_roles() {
        assert!(validate_database_url("DATABASE", "postgresql://control@postgres/control").is_ok());
        for value in [
            "control-db",
            "https://postgres/control",
            "postgresql:///control",
        ] {
            assert!(validate_database_url("DATABASE", value).is_err());
        }
        assert!(
            distinct_database_login(
                "postgresql://control_api@postgres/control",
                "postgresql://control_tenant_api@postgres/control",
            )
            .is_ok()
        );
        assert!(
            distinct_database_login(
                "postgresql://control_api@postgres/control",
                "postgresql://control_api@postgres/control",
            )
            .is_err()
        );
    }

    #[test]
    fn data_mode_is_explicit_and_governance_is_fail_closed() {
        let absent = |_| None;
        assert!(data_mode_with("synthetic", &absent).unwrap());
        assert!(data_mode_with("personal", &absent).is_err());
        assert!(data_mode_with("production", &absent).is_err());

        let approved = |name| {
            Some(
                match name {
                    "CONTROL_PRIVACY_PROCESSING_REGION" => "paris",
                    _ => "evidence://approved/2026-08-14",
                }
                .into(),
            )
        };
        assert!(!data_mode_with("personal", &approved).unwrap());

        let pending = |name| {
            Some(
                match name {
                    "CONTROL_PRIVACY_PROCESSING_REGION" => "paris",
                    "CONTROL_PRIVACY_DPIA_APPROVAL_REF" => "pending-controller-review",
                    _ => "evidence://approved/2026-08-14",
                }
                .into(),
            )
        };
        assert!(data_mode_with("personal", &pending).is_err());
    }

    #[test]
    fn tenant_domain_and_origins_are_normalized_and_bounded() {
        assert_eq!(
            parse_tenant_domain(" Atelier.Example.TEST ".into()).unwrap(),
            "atelier.example.test"
        );
        assert!(parse_tenant_domain("not a domain".into()).is_err());
        assert!(trusted_origin("ORIGIN").is_err());
    }
}
