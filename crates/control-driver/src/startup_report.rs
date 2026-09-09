//! Bounded startup health reporting for the driver application.

use serde::Serialize;

/// Snapshot of the driver's startup reconciliation health.
#[derive(Clone, Debug, Default, Serialize)]
pub struct StartupReport {
    /// Whether the runtime backend is usable.
    pub backend_ready: bool,
    /// Whether the published route set is authoritative.
    pub routes_authoritative: bool,
    /// Number of routes opened during reconciliation.
    pub routes_opened: usize,
    /// Managed resources that reconciled into a degraded state.
    pub degraded_resources: Vec<String>,
    /// Managed resources whose state could not be determined.
    pub unknown_resources: Vec<String>,
}

impl StartupReport {
    /// Returns whether the driver can accept tenant work.
    #[must_use]
    pub fn command_ready(&self) -> bool {
        self.backend_ready && self.routes_authoritative
    }

    /// Records a bounded resource degradation and emits its low-cardinality class.
    pub fn degraded(&mut self, resource: impl Into<String>, error_class: &'static str) {
        let resource = resource.into();
        let resource_class = safe_resource_class(&resource);
        tracing::error!(
            resource_class,
            error_class,
            "startup reconciliation left a managed resource degraded"
        );
        self.degraded_resources.push(resource);
    }
}

/// Maps a startup resource identifier to a stable telemetry class.
#[must_use]
pub fn safe_resource_class(resource: &str) -> &'static str {
    match resource.split(':').next() {
        Some("runtime-backend") => "runtime_backend",
        Some("driver-ledger") => "driver_ledger",
        Some("odoo-slot") => "odoo_slot",
        Some("paperless-fence") => "paperless_fence",
        Some("paperless") => "paperless",
        Some("odoo-tenant") => "odoo_tenant",
        Some("gateway") => "gateway",
        _ => "unknown",
    }
}
