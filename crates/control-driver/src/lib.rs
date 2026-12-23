//! Container and deployment-driver application boundary for the control plane.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// Secret-consuming driver application construction and listener ownership.
pub mod application;
/// Process-owned driver startup configuration.
pub mod config;
/// Bounded recovery filesystem leaves.
pub mod filesystem;
/// OIDC client provisioning policy and transport contract.
pub mod oidc;
mod outbound_http;
/// Physical database identity derivation before privileged provisioning effects.
pub mod provisioning;
/// Stable recovery-manifest and storage contracts.
pub mod recovery_contracts;
/// Complete deployment-driver HTTP application.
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
