//! Compatibility facade for the pre-remediation module path.
//!
//! New code must use [`crate::integrations::deployment_driver`]. This facade is
//! retained for one migration wave so external consumers keep compiling.

pub use crate::integrations::deployment_driver::{
    DeploymentDriverTransportError, client, configured_socket, traced,
};
