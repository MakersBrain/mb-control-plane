//! Container and deployment-driver application boundary for the control plane.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// Secret-consuming driver application construction and listener ownership.
pub mod application;
/// Process-owned driver startup configuration.
pub mod config;
/// Read-only release-executor identity and quiescence orchestration.
pub mod executor_quiescence;
/// Bounded recovery filesystem leaves.
pub mod filesystem;
/// Observation-only fleet reconciliation policy.
pub mod fleet_reconciliation;
/// Cross-process authority for effects on the shared Odoo runtime.
pub mod host_guard;
/// OIDC client provisioning policy and transport contract.
pub mod oidc;
/// Physical database identity derivation before privileged provisioning effects.
pub mod provisioning;
/// Quadlet runtime backend and immutable unit publication.
#[allow(missing_docs)]
pub mod quadlet;
/// Stable recovery-manifest and storage contracts.
pub mod recovery_contracts;
/// Authorized recovery and maintenance orchestration.
pub mod recovery_orchestration;
/// Tenant-scoped Redis ACL provisioning.
pub mod redis_acl;
/// Immutable release-overlay generation filesystem typestates.
pub mod release_generation_fs;
/// Fleet release adoption and publication orchestration.
pub mod release_orchestration;
/// Bounded immutable-generation retention orchestration.
pub mod retention;
/// Safe descriptor-relative validation and observation for immutable route generations.
pub mod route_generation_fs;
/// Immutable route projection validation and deterministic gateway rendering.
pub mod route_projection;
/// Immutable full-route-set generation filesystem typestates.
pub mod route_set_generation_fs;
/// Capability-driven full route-set publication orchestration.
pub mod route_set_orchestration;
/// Runtime backend selection and bounded Docker Engine transport.
pub mod runtime;
/// Startup route generation filesystem typestates.
pub mod startup_generation_fs;
/// Capability-driven deployment-driver startup publication orchestration.
pub mod startup_orchestration;
/// Startup reconciliation health reporting.
pub mod startup_report;
/// Structured driver task supervision.
#[allow(missing_docs)]
pub mod task_supervision;
