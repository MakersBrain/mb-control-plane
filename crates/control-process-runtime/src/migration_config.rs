//! Startup configuration for the one-shot schema migration process.

use thiserror::Error;
use url::Url;

/// Configuration errors for migration startup.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// A required setting was absent.
    #[error("{0} is required")]
    Missing(&'static str),
    /// A setting failed validation.
    #[error("{name} is invalid: {reason}")]
    Invalid {
        /// Name of the invalid setting.
        name: &'static str,
        /// Safe explanation of the validation failure.
        reason: String,
    },
}

/// Immutable validated configuration for schema migration.
pub struct MigrationConfig {
    database_url: String,
    synthetic_data_only: bool,
}

impl MigrationConfig {
    /// Loads and validates migration settings from the environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Ok(Self {
            database_url: database_url()?,
            synthetic_data_only: synthetic_data_only()?,
        })
    }

    /// Returns the validated database URL.
    pub fn database_url(&self) -> &str {
        &self.database_url
    }

    /// Returns whether migration is operating in synthetic-data mode.
    pub fn synthetic_data_only(&self) -> bool {
        self.synthetic_data_only
    }
}

fn database_url() -> Result<String, ConfigError> {
    let value = required_secret("CONTROL_DATABASE_URL")?;
    let url = Url::parse(&value).map_err(|error| ConfigError::Invalid {
        name: "CONTROL_DATABASE_URL",
        reason: format!("must be a PostgreSQL URL: {error}"),
    })?;
    if !matches!(url.scheme(), "postgres" | "postgresql") || url.host_str().is_none() {
        return Err(ConfigError::Invalid {
            name: "CONTROL_DATABASE_URL",
            reason: "must use the postgres or postgresql scheme and include a host".into(),
        });
    }
    Ok(value)
}

fn synthetic_data_only() -> Result<bool, ConfigError> {
    let value = required_configuration("CONTROL_DATA_MODE")?;
    match value.as_str() {
        "synthetic" => Ok(true),
        "personal" => {
            for name in [
                "CONTROL_PRIVACY_CONTROLLER_REF",
                "CONTROL_PRIVACY_PROCESSING_RECORD_REF",
                "CONTROL_PRIVACY_RETENTION_APPROVAL_REF",
                "CONTROL_PRIVACY_PROCESSOR_REGISTER_REF",
                "CONTROL_PRIVACY_DPIA_APPROVAL_REF",
            ] {
                let value = required_configuration(name)?;
                let value = value.trim();
                let lower = value.to_ascii_lowercase();
                if !(8..=500).contains(&value.len())
                    || value.chars().any(char::is_whitespace)
                    || ["pending", "replace", "example", "todo"]
                        .iter()
                        .any(|word| lower.contains(word))
                {
                    return Err(ConfigError::Invalid {
                        name,
                        reason:
                            "must be a bounded opaque reference to approved governance evidence"
                                .into(),
                    });
                }
            }
            let region = required_configuration("CONTROL_PRIVACY_PROCESSING_REGION")?;
            if !matches!(
                region.as_str(),
                "paris" | "azure-france-central" | "azure-west-europe"
            ) {
                return Err(ConfigError::Invalid {
                    name: "CONTROL_PRIVACY_PROCESSING_REGION",
                    reason: "must be paris, azure-france-central, or azure-west-europe".into(),
                });
            }
            Ok(false)
        }
        _ => Err(ConfigError::Invalid {
            name: "CONTROL_DATA_MODE",
            reason: "must be synthetic or personal".into(),
        }),
    }
}

fn required_configuration(name: &'static str) -> Result<String, ConfigError> {
    control_runtime_secrets::required_configuration(name).map_err(|error| match error {
        control_runtime_secrets::SecretResolutionError::Required { .. } => {
            ConfigError::Missing(name)
        }
        error => ConfigError::Invalid {
            name,
            reason: error.to_string(),
        },
    })
}

fn required_secret(name: &'static str) -> Result<String, ConfigError> {
    control_runtime_secrets::required(name).map_err(|error| match error {
        control_runtime_secrets::SecretResolutionError::Required { .. } => {
            ConfigError::Missing(name)
        }
        error => ConfigError::Invalid {
            name,
            reason: error.to_string(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_non_postgres_urls() {
        assert!(database_url().is_err());
    }
}
