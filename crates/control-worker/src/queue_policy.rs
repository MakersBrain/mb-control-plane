//! Queue ownership of startup-constructed worker capabilities.

use thiserror::Error;

/// Stable worker queues accepted by startup composition, in dispatch order.
pub const WORKER_QUEUES: [&str; 9] = [
    "tenant-provisioning",
    "membership-provisioning",
    "invoice-capture",
    "inventory-capture",
    "email-delivery",
    "tenant-reconciliation",
    "tenant-lifecycle",
    "release-adoption",
    "privacy-operations",
];

/// An unsupported worker queue supplied before startup performs I/O.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("worker queue is unsupported")]
pub struct UnsupportedQueue;

/// Process identity selected by a validated worker queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkerProcess {
    /// Stable service name used for telemetry and operator diagnostics.
    pub service_name: &'static str,
    /// Startup-contract process key used by configuration validation.
    pub process_name: &'static str,
}

impl WorkerProcess {
    /// Resolves the stable process identity for `queue`.
    ///
    /// # Errors
    ///
    /// Returns [`UnsupportedQueue`] when the queue is outside the closed
    /// worker dispatch set.
    pub fn from_queue(queue: &str) -> Result<Self, UnsupportedQueue> {
        let process = match queue {
            "tenant-provisioning" => Self {
                service_name: "mb-worker-provisioning",
                process_name: "provisioning_worker",
            },
            "membership-provisioning" => Self {
                service_name: "mb-worker-membership",
                process_name: "membership_worker",
            },
            "invoice-capture" => Self {
                service_name: "mb-worker-invoice",
                process_name: "invoice_worker",
            },
            "inventory-capture" => Self {
                service_name: "mb-worker-inventory",
                process_name: "inventory_worker",
            },
            "email-delivery" => Self {
                service_name: "mb-worker-email",
                process_name: "email_worker",
            },
            "tenant-reconciliation" => Self {
                service_name: "mb-worker-reconciliation",
                process_name: "reconciliation_worker",
            },
            "tenant-lifecycle" => Self {
                service_name: "mb-worker-lifecycle",
                process_name: "lifecycle_worker",
            },
            "release-adoption" => Self {
                service_name: "mb-worker-release",
                process_name: "release_worker",
            },
            "privacy-operations" => Self {
                service_name: "mb-worker-privacy",
                process_name: "privacy_worker",
            },
            _ => return Err(UnsupportedQueue),
        };
        Ok(process)
    }
}

/// Validates that a queue belongs to the closed worker dispatch set.
pub fn validate_queue(queue: &str) -> Result<(), UnsupportedQueue> {
    WORKER_QUEUES
        .contains(&queue)
        .then_some(())
        .ok_or(UnsupportedQueue)
}

/// Queues which construct tenant hostnames and therefore require a tenant domain.
///
/// Order is stable and matches the worker configuration contract.
pub const TENANT_DOMAIN_QUEUES: [&str; 3] = [
    "tenant-provisioning",
    "invoice-capture",
    "tenant-reconciliation",
];

/// Queues which can invoke the authenticated deployment driver.
///
/// Order is stable and matches the worker configuration contract.
pub const DEPLOYMENT_DRIVER_QUEUES: [&str; 4] = [
    "tenant-provisioning",
    "tenant-reconciliation",
    "tenant-lifecycle",
    "release-adoption",
];

/// Whether `queue` requires the validated tenant routing suffix.
#[must_use]
pub fn requires_tenant_domain(queue: &str) -> bool {
    TENANT_DOMAIN_QUEUES.contains(&queue)
}

/// Whether `queue` owns invoice extraction limits.
#[must_use]
pub fn requires_invoice_extraction(queue: &str) -> bool {
    queue == "invoice-capture"
}

/// Whether `queue` owns inventory extraction limits.
#[must_use]
pub fn requires_inventory_extraction(queue: &str) -> bool {
    queue == "inventory-capture"
}

/// Whether `queue` communicates with the extraction broker.
#[must_use]
pub fn requires_extraction_broker(queue: &str) -> bool {
    matches!(
        queue,
        "invoice-capture" | "inventory-capture" | "tenant-reconciliation"
    )
}

/// Whether `queue` reconciles identities through Rauthy.
#[must_use]
pub fn requires_rauthy(queue: &str) -> bool {
    queue == "membership-provisioning"
}

/// Whether `queue` owns email-delivery configuration.
#[must_use]
pub fn requires_email_delivery(queue: &str) -> bool {
    queue == "email-delivery"
}

/// Whether `queue` communicates with the deployment driver.
#[must_use]
pub fn requires_deployment_driver(queue: &str) -> bool {
    DEPLOYMENT_DRIVER_QUEUES.contains(&queue)
}

/// Whether `queue` owns privacy-driver configuration.
#[must_use]
pub fn requires_privacy_driver(queue: &str) -> bool {
    queue == "privacy-operations"
}

/// Whether `queue` owns the custom-hostname provider.
#[must_use]
pub fn requires_custom_hostname_provider(queue: &str) -> bool {
    queue == "tenant-reconciliation"
}

/// Whether `queue` verifies immutable release provenance.
#[must_use]
pub fn requires_release_provenance(queue: &str) -> bool {
    queue == "release-adoption"
}

/// Whether `queue` encrypts or decrypts privacy lookup subjects.
#[must_use]
pub fn requires_privacy_lookup_crypto(queue: &str) -> bool {
    matches!(queue, "tenant-lifecycle" | "privacy-operations")
}

/// Whether `queue` publishes encrypted privacy export artifacts.
#[must_use]
pub fn requires_privacy_export_crypto(queue: &str) -> bool {
    queue == "privacy-operations"
}

/// Whether `queue` reconciles hosted webshop email domains.
#[must_use]
pub fn requires_email_domain_provider(queue: &str) -> bool {
    queue == "tenant-reconciliation"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy)]
    struct ExpectedCapabilities {
        tenant_domain: bool,
        invoice_extraction: bool,
        inventory_extraction: bool,
        extraction_broker: bool,
        rauthy: bool,
        email_delivery: bool,
        deployment_driver: bool,
        privacy_driver: bool,
        custom_hostname_provider: bool,
    }

    #[test]
    fn queue_sets_preserve_exact_names_and_order() {
        assert_eq!(
            WORKER_QUEUES,
            [
                "tenant-provisioning",
                "membership-provisioning",
                "invoice-capture",
                "inventory-capture",
                "email-delivery",
                "tenant-reconciliation",
                "tenant-lifecycle",
                "release-adoption",
                "privacy-operations",
            ]
        );
        assert_eq!(
            TENANT_DOMAIN_QUEUES,
            [
                "tenant-provisioning",
                "invoice-capture",
                "tenant-reconciliation"
            ]
        );
        assert_eq!(
            DEPLOYMENT_DRIVER_QUEUES,
            [
                "tenant-provisioning",
                "tenant-reconciliation",
                "tenant-lifecycle",
                "release-adoption"
            ]
        );
    }

    #[test]
    fn every_worker_queue_has_the_exact_capability_set() {
        let none = ExpectedCapabilities {
            tenant_domain: false,
            invoice_extraction: false,
            inventory_extraction: false,
            extraction_broker: false,
            rauthy: false,
            email_delivery: false,
            deployment_driver: false,
            privacy_driver: false,
            custom_hostname_provider: false,
        };
        for (queue, expected) in [
            (
                "tenant-provisioning",
                ExpectedCapabilities {
                    tenant_domain: true,
                    deployment_driver: true,
                    ..none
                },
            ),
            (
                "membership-provisioning",
                ExpectedCapabilities {
                    rauthy: true,
                    ..none
                },
            ),
            (
                "invoice-capture",
                ExpectedCapabilities {
                    tenant_domain: true,
                    invoice_extraction: true,
                    extraction_broker: true,
                    ..none
                },
            ),
            (
                "inventory-capture",
                ExpectedCapabilities {
                    inventory_extraction: true,
                    extraction_broker: true,
                    ..none
                },
            ),
            (
                "email-delivery",
                ExpectedCapabilities {
                    email_delivery: true,
                    ..none
                },
            ),
            (
                "tenant-reconciliation",
                ExpectedCapabilities {
                    tenant_domain: true,
                    extraction_broker: true,
                    deployment_driver: true,
                    custom_hostname_provider: true,
                    ..none
                },
            ),
            (
                "tenant-lifecycle",
                ExpectedCapabilities {
                    deployment_driver: true,
                    ..none
                },
            ),
            (
                "release-adoption",
                ExpectedCapabilities {
                    deployment_driver: true,
                    ..none
                },
            ),
            (
                "privacy-operations",
                ExpectedCapabilities {
                    privacy_driver: true,
                    ..none
                },
            ),
            ("unknown-queue", none),
        ] {
            assert_eq!(
                requires_tenant_domain(queue),
                expected.tenant_domain,
                "{queue}"
            );
            assert_eq!(
                requires_invoice_extraction(queue),
                expected.invoice_extraction,
                "{queue}"
            );
            assert_eq!(
                requires_inventory_extraction(queue),
                expected.inventory_extraction,
                "{queue}"
            );
            assert_eq!(
                requires_extraction_broker(queue),
                expected.extraction_broker,
                "{queue}"
            );
            assert_eq!(requires_rauthy(queue), expected.rauthy, "{queue}");
            assert_eq!(
                requires_email_delivery(queue),
                expected.email_delivery,
                "{queue}"
            );
            assert_eq!(
                requires_deployment_driver(queue),
                expected.deployment_driver,
                "{queue}"
            );
            assert_eq!(
                requires_privacy_driver(queue),
                expected.privacy_driver,
                "{queue}"
            );
            assert_eq!(
                requires_custom_hostname_provider(queue),
                expected.custom_hostname_provider,
                "{queue}"
            );
        }
        assert_eq!(validate_queue("unknown-queue"), Err(UnsupportedQueue));
        for queue in WORKER_QUEUES {
            assert_eq!(validate_queue(queue), Ok(()), "{queue}");
        }
    }

    #[test]
    fn sensitive_worker_capabilities_are_queue_minimal() {
        for queue in WORKER_QUEUES {
            assert_eq!(
                requires_release_provenance(queue),
                queue == "release-adoption"
            );
            assert_eq!(
                requires_privacy_lookup_crypto(queue),
                matches!(queue, "tenant-lifecycle" | "privacy-operations")
            );
            assert_eq!(
                requires_privacy_export_crypto(queue),
                queue == "privacy-operations"
            );
            assert_eq!(
                requires_email_domain_provider(queue),
                queue == "tenant-reconciliation"
            );
        }
    }

    #[test]
    fn process_identity_is_closed_and_stable() {
        let process = WorkerProcess::from_queue("release-adoption").unwrap();
        assert_eq!(process.service_name, "mb-worker-release");
        assert_eq!(process.process_name, "release_worker");
        assert_eq!(
            WorkerProcess::from_queue("unknown-queue"),
            Err(UnsupportedQueue)
        );
    }
}
