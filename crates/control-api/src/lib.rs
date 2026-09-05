//! HTTP application boundary for the MakersBrain control plane.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// Idempotent command persistence types used by API handlers.
pub mod command {
    pub use control_persistence::api_commands::*;
}

/// Carrier credential route contracts and durable orchestration.
pub mod carrier_secrets;

/// Stable HTTP request and response wire contracts.
pub mod contracts;

/// Custom-domain wire contracts, validation, and safe projection.
pub mod domains;

/// Webshop email-domain wire contracts, validation, and safe projection.
pub mod email_domains;
/// Internal service contracts and durable workflows.
pub mod internal;

/// Fallible API timestamp conversion.
pub mod timestamp;

/// Inbound W3C trace-context validation.
pub mod trace_context;

/// Webshop dashboard contracts and deterministic application projection.
pub mod webshop;

/// Request ID validation and propagation middleware.
pub mod request_id;

/// Webshop SMTP configuration workflows and public contracts.
pub mod smtp;
