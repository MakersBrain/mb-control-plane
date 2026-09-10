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
mod outbound_http;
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
/// Complete deployment-driver HTTP application and orchestration boundary.
pub mod server;
mod trace_context;

#[cfg(test)]
mod test_tracing {
    use std::sync::{Condvar, Mutex, OnceLock};

    static SUBSCRIBER_STATE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
    static GLOBAL_SUBSCRIBER: OnceLock<()> = OnceLock::new();

    pub(crate) struct SubscriberGuard;

    pub(crate) fn subscriber_guard() -> SubscriberGuard {
        GLOBAL_SUBSCRIBER.get_or_init(|| {
            tracing::subscriber::set_global_default(tracing_subscriber::registry())
                .expect("test tracing global subscriber must be installed exactly once");
            tracing::callsite::rebuild_interest_cache();
        });
        let (state, available) = &SUBSCRIBER_STATE;
        let mut occupied = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while *occupied {
            occupied = available
                .wait(occupied)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        *occupied = true;
        SubscriberGuard
    }

    pub(crate) fn refresh_interest_cache() {
        tracing::callsite::rebuild_interest_cache();
    }

    impl Drop for SubscriberGuard {
        fn drop(&mut self) {
            let (state, available) = &SUBSCRIBER_STATE;
            let mut occupied = state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *occupied = false;
            available.notify_one();
        }
    }
}
/// Startup route generation filesystem typestates.
pub mod startup_generation_fs;
/// Capability-driven deployment-driver startup publication orchestration.
pub mod startup_orchestration;
/// Startup reconciliation health reporting.
pub mod startup_report;
/// Structured driver task supervision.
#[allow(missing_docs)]
pub mod task_supervision;
