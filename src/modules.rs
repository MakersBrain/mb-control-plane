use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Deserialize)]
pub(crate) struct EmbeddedCapabilityRegistry {
    pub version: u32,
    pub minimum_application_release: String,
    pub capabilities: Vec<EmbeddedCapability>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct EmbeddedCapability {
    pub key: String,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub odoo_modules: Vec<String>,
    pub service: Option<String>,
}

const EMBEDDED_REGISTRY: &[u8] = include_bytes!("../deploy/capability-registry.json");

pub(crate) fn embedded_registry() -> anyhow::Result<EmbeddedCapabilityRegistry> {
    serde_json::from_slice(EMBEDDED_REGISTRY)
        .map_err(|error| anyhow::anyhow!("embedded capability registry is invalid: {error}"))
}

pub(crate) fn embedded_registry_digest() -> String {
    format!("sha256:{:x}", Sha256::digest(EMBEDDED_REGISTRY))
}

/// Applies the embedded capability registry and schema migrations to a store.
///
/// The root composition layer owns the embedded deployment registry; the
/// persistence crate owns migration execution and receives both inputs
/// explicitly.
pub async fn migrate_embedded_registry(store: &control_persistence::Store) -> anyhow::Result<()> {
    let embedded = embedded_registry()?;
    let registry = control_persistence::CapabilityRegistry {
        version: embedded.version,
        minimum_application_release: embedded.minimum_application_release,
        capabilities: embedded
            .capabilities
            .into_iter()
            .map(|entry| control_persistence::CapabilityRegistryEntry {
                key: entry.key,
                dependencies: entry.dependencies,
                odoo_modules: entry.odoo_modules,
                service: entry.service,
            })
            .collect(),
    };
    store
        .migrate(&registry, &embedded_registry_digest())
        .await
        .map_err(anyhow::Error::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_registry_matches_domain_catalogue() {
        let embedded = embedded_registry().unwrap();
        assert_eq!(embedded.version, control_domain::modules::REGISTRY_VERSION);
        assert_eq!(
            embedded.capabilities.len(),
            control_domain::modules::CATALOG.len()
        );
    }
}
