//! Application release publication contract.
//!
//! A release is one Odoo image with the MakersBrain addons baked in at
//! `/opt/makersbrain/addons`. CI builds it, pins it by digest and publishes it.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A release publication sent by CI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReleasePublication {
    /// Release identifier, for example `odoo-2026.12.23-abc1234`.
    pub id: String,
    /// Odoo image reference; outside development, pinned by digest.
    pub odoo_image: String,
    /// Source commit the image was built from.
    #[serde(default)]
    pub source_commit: Option<String>,
    /// Capability registry the release implements.
    pub capability_registry_version: u32,
}

/// A publication that does not meet the contract.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("release publication is invalid: {0}")]
pub struct ReleasePublicationError(&'static str);

impl ReleasePublication {
    /// Validates identifiers and the image reference.
    ///
    /// # Errors
    ///
    /// Returns the first violated rule.
    pub fn validate(&self) -> Result<(), ReleasePublicationError> {
        let id = self.id.as_bytes();
        if id.is_empty()
            || id.len() > 100
            || !id[0].is_ascii_lowercase() && !id[0].is_ascii_digit()
            || !id.iter().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(byte)
            })
        {
            return Err(ReleasePublicationError("id"));
        }
        if self.odoo_image.is_empty()
            || self.odoo_image.len() > 512
            || !self
                .odoo_image
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._/:@-".contains(&byte))
        {
            return Err(ReleasePublicationError("odoo_image"));
        }
        if self.source_commit.as_ref().is_some_and(|commit| {
            commit.len() < 7
                || commit.len() > 64
                || !commit.bytes().all(|byte| byte.is_ascii_hexdigit())
        }) {
            return Err(ReleasePublicationError("source_commit"));
        }
        if self.capability_registry_version == 0 {
            return Err(ReleasePublicationError("capability_registry_version"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn publication() -> ReleasePublication {
        ReleasePublication {
            id: "odoo-2026.12.23-abc1234".into(),
            odoo_image: "ghcr.io/makersbrain/mb-odoo@sha256:0123abcd".into(),
            source_commit: Some("abc1234".into()),
            capability_registry_version: 1,
        }
    }

    #[test]
    fn valid_publication_passes() {
        assert_eq!(publication().validate(), Ok(()));
    }

    #[test]
    fn invalid_fields_are_named() {
        let mut value = publication();
        value.id = "Odoo/1".into();
        assert_eq!(value.validate(), Err(ReleasePublicationError("id")));
        let mut value = publication();
        value.odoo_image = "odoo; rm -rf /".into();
        assert_eq!(value.validate(), Err(ReleasePublicationError("odoo_image")));
        let mut value = publication();
        value.source_commit = Some("not-hex".into());
        assert_eq!(
            value.validate(),
            Err(ReleasePublicationError("source_commit"))
        );
        let mut value = publication();
        value.capability_registry_version = 0;
        assert_eq!(
            value.validate(),
            Err(ReleasePublicationError("capability_registry_version"))
        );
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let parsed = serde_json::from_value::<ReleasePublication>(serde_json::json!({
            "id":"r1","odoo_image":"mb-odoo:dev","capability_registry_version":1,"manifest":{}
        }));
        assert!(parsed.is_err());
    }
}
