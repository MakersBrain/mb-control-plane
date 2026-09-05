//! Container and deployment-driver application boundary for the control plane.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// Read-only release-executor identity and quiescence orchestration.
pub mod executor_quiescence;
/// Observation-only fleet reconciliation policy.
pub mod fleet_reconciliation;
/// Immutable release-overlay generation filesystem typestates.
pub mod release_generation_fs;
/// Safe descriptor-relative validation and observation for immutable route generations.
pub mod route_generation_fs;
/// Immutable route projection validation and deterministic gateway rendering.
pub mod route_projection;
/// Immutable full-route-set generation filesystem typestates.
pub mod route_set_generation_fs;
/// Startup route generation filesystem typestates.
pub mod startup_generation_fs;
