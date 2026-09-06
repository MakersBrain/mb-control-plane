pub mod api;
pub mod api_error;
pub mod auth;
pub mod backup_scheduler;
pub mod backup_scheduler_config;
pub mod command;
pub mod config;
pub mod docker_driver;
pub mod document;
pub mod error_reporting;
pub mod extraction_broker;
pub mod integrations;
pub mod inventory_label;
pub mod invitation;
pub mod invoice;
pub mod invoice_cli;
pub mod invoice_input;
pub mod invoice_pdf;
pub mod mail_gateway;
pub mod modules;
pub mod openapi;
pub(crate) mod outbound_http;
pub(crate) mod privacy_crypto;
pub mod release;
pub mod startup_config;
pub mod telemetry;
pub mod worker;
pub mod worker_config;
pub(crate) mod workers;

pub use api::app;
pub use config::Config;

pub fn validate_privacy_export_configuration() -> anyhow::Result<()> {
    privacy_crypto::validate_export_configuration()
        .map_err(|_| anyhow::anyhow!("privacy export encryption is not configured"))
}

#[cfg(test)]
pub(crate) mod test_tracing {
    use std::sync::{Condvar, Mutex, OnceLock};

    static SUBSCRIBER_STATE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
    static GLOBAL_SUBSCRIBER: OnceLock<()> = OnceLock::new();

    /// Serializes tests that replace the process-wide tracing dispatch interest.
    pub(crate) struct SubscriberGuard;

    /// Acquires exclusive tracing-subscriber test ownership for this process.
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

    /// Re-evaluates callsites after the serialized subscriber becomes active.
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
