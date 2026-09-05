//! Queue ownership of startup-constructed worker capabilities.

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

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy)]
    struct ExpectedCapabilities {
        tenant_domain: bool,
        invoice_extraction: bool,
        inventory_extraction: bool,
        extraction_broker: bool,
        email_delivery: bool,
        deployment_driver: bool,
        privacy_driver: bool,
        custom_hostname_provider: bool,
    }

    #[test]
    fn queue_sets_preserve_exact_names_and_order() {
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
            ("membership-provisioning", none),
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
    }
}
