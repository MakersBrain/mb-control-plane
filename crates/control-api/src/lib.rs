//! HTTP application boundary for the MakersBrain control plane.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// Idempotent command persistence types used by API handlers.
pub mod command {
    pub use control_persistence::api_commands::*;
}

/// Stable HTTP request and response wire contracts.
pub mod contracts;

/// Fallible API timestamp conversion.
pub mod timestamp;

/// Inbound W3C trace-context validation.
pub mod trace_context;

/// Request ID validation and propagation middleware.
pub mod request_id;
