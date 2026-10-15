//! HTTP application boundary for the MakersBrain control plane.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// Idempotent command persistence types and request-key policy used by API handlers.
pub mod command;

/// Route authorization middleware and opaque authority proofs.
pub mod composition;

/// Startup construction of least-capability API route state.
pub mod application;
/// Bearer-token verification and enabled-identity resolution.
pub mod authentication;
/// Carrier credential route contracts and durable orchestration.
pub mod carrier_secrets;
/// Strong ETag and optimistic-concurrency request policy.
pub mod concurrency;
/// Startup-validated API application configuration.
pub mod config;

/// Stable HTTP request and response wire contracts.
pub mod contracts;

/// Custom-domain wire contracts, validation, and safe projection.
pub mod domains;

/// Webshop email-domain wire contracts, validation, and safe projection.
pub mod email_domains;
/// Stable bounded HTTP error projection.
pub mod error;
/// Current authenticated identity HTTP route.
pub mod identity;
/// Internal service contracts and durable workflows.
pub mod internal;
/// Signed invitation verification and opaque acceptance authority.
pub mod invitation;
/// Internal Prometheus metrics application projection.
pub mod metrics;
/// Stable OpenAPI document construction from executable route metadata.
pub mod openapi;
/// Authenticated operation-detail application workflow.
pub mod operations;
/// Platform administration application workflows.
pub mod platform;
/// Filesystem-backed privacy export artifact capability.
pub mod privacy_artifacts;
/// Typed public schema registry and OpenAPI document entry point.
pub mod public_openapi;
/// Workshop database-recovery application workflows.
pub mod recovery;
/// Fallible API timestamp conversion.
pub mod timestamp;

/// Startup-validated outbound transport capabilities.
pub mod transport;

/// Inbound W3C trace-context validation.
pub mod trace_context;

/// Webshop dashboard contracts and deterministic application projection.
pub mod webshop;

/// Workshop, invitation, membership, and ownership-transfer contracts.
pub mod workshops;

/// Request ID validation and propagation middleware.
pub mod request_id;

/// Public route metadata shared by executable routing and OpenAPI emission.
pub mod router;

/// Webshop SMTP configuration workflows and public contracts.
pub mod smtp;

/// HTTP server lifecycle and graceful shutdown supervision.
pub mod server;

/// Synthetic-workspace durable local release builds.
pub mod local_release_builds;
/// Release build discovery and publication.
pub mod release_ci;
