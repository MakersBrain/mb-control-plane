//! The durable operation queues the worker runs.

/// Every worker queue, in dispatch order. The worker process runs one loop
/// per queue.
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
