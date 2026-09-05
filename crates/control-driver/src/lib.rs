//! Container and deployment-driver application boundary for the control plane.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// Read-only release-executor identity and quiescence orchestration.
pub mod executor_quiescence;
/// Observation-only fleet reconciliation policy.
pub mod fleet_reconciliation;
/// Immutable route projection validation and deterministic gateway rendering.
pub mod route_projection;
