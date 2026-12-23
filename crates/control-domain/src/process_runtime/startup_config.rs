//! Process startup contract validation shared by application binaries.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

#[derive(Deserialize)]
struct ConfigurationSpecification {
    required_environment: HashMap<String, Vec<String>>,
    secrets: HashSet<String>,
}

fn specification() -> anyhow::Result<ConfigurationSpecification> {
    serde_json::from_str(include_str!("../../../../deploy/configuration-spec.json")).map_err(
        |error| anyhow::anyhow!("embedded configuration specification is invalid: {error}"),
    )
}

fn placeholder(value: &str) -> bool {
    let value = value.trim().to_ascii_lowercase();
    value.starts_with("replace-")
        || matches!(
            value.as_str(),
            "changeme" | "change-me" | "placeholder" | "example-secret" | "pending"
        )
}

fn validate_with(process: &str, lookup: impl Fn(&str) -> Option<String>) -> anyhow::Result<()> {
    let specification = specification()?;
    let required = specification
        .required_environment
        .get(process)
        .ok_or_else(|| {
            anyhow::anyhow!("process {process} is absent from configuration-spec.json")
        })?;
    for name in required {
        let value = lookup(name)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("{name} is required for {process}"))?;
        if specification.secrets.contains(name) && placeholder(&value) {
            anyhow::bail!("{name} contains a forbidden placeholder for {process}");
        }
    }
    if process == "worker" {
        let lookup_key = lookup("CONTROL_PRIVACY_LOOKUP_KEY").unwrap_or_default();
        let export_key = lookup("CONTROL_PRIVACY_EXPORT_KEY").unwrap_or_default();
        if lookup_key.trim() == export_key.trim() {
            anyhow::bail!("privacy lookup and export encryption keys must be distinct");
        }
    }
    Ok(())
}

/// Validates the required environment and secret contract for one process.
pub fn validate_process(process: &str) -> anyhow::Result<()> {
    let specification = specification()?;
    let result = validate_with(process, |name| {
        if specification.secrets.contains(name) {
            crate::runtime_secrets::environment(name).ok().flatten()
        } else {
            crate::runtime_secrets::configuration(name).ok().flatten()
        }
    });
    // Messages name settings, never their values, so they are safe to print
    // before telemetry starts.
    if let Err(error) = &result {
        eprintln!(
            "{}",
            serde_json::json!({"level": "ERROR", "process": process, "message": error.to_string()})
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_specification_contains_all_release_processes() {
        let specification = specification().unwrap();
        for process in [
            "migration",
            "api",
            "worker",
            "docker_driver",
            "document_extraction_broker",
            "mail_gateway",
        ] {
            assert!(specification.required_environment.contains_key(process));
        }
    }

    #[test]
    fn placeholders_fail_closed() {
        assert!(placeholder("replace-me"));
        assert!(!placeholder("safe-value"));
    }

    #[test]
    fn worker_privacy_keys_must_differ() {
        let same = |name: &str| match name {
            "CONTROL_PRIVACY_LOOKUP_KEY" | "CONTROL_PRIVACY_EXPORT_KEY" => Some("k".repeat(64)),
            _ => Some("configured".to_owned()),
        };
        assert!(validate_with("worker", same).is_err());
    }
}
