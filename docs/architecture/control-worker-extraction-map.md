# Control-worker extraction move map

Snapshot: 2026-09-05. This is the executable sequencing map for Phase 1 W1–W8.
Production handler files cannot move to `control-worker` until the corresponding
named `control-persistence` capability exists: the target crate is forbidden
from depending on `sqlx`, and `WorkshopTransaction::as_transaction` is a
temporary bridge rather than application-level SQL authority.

## Persistence verticals

The counts below are production-and-inline-test lexical SQL occurrences. Tests
must be separated from production APIs during the move.

| Application owner | SQL occurrences | Destination persistence module | Required named workflows and rows | Current SQL objects/functions |
|---|---:|---|---|---|
| `src/worker.rs` | 47 | `worker_runtime`, `module_activation`, `membership`, `tenant_provisioning` | worker registration/heartbeat/shutdown; lease/checkpoint/renew/finish; enable/restrict admission and terminal failure; membership target load/record; entitlement load; provisioning service/adoption transaction | `operations`, `worker_heartbeats`, `workshop_modules`, `entitlements`, `users`, `external_identities`, `memberships`, `membership_targets`, `service_instances`, `odoo_databases`, `application_releases`, `capability_registry_versions`, `tenant_release_adoptions`, `webshop_domains`, `webshop_email_domains`, `carrier_secrets` |
| `src/workers/domains.rs` | 13 | `domain_reconciliation` | `DomainSnapshot`, `ProviderDeletionAdvance`, operation-lock, coherent route snapshot, observation/action-required/finalize transaction | `advance_webshop_domain_provider_deletion`, `webshop_domains`, `workshops`, `users`, `operations` |
| `src/workers/onboarding.rs` | 3 | `onboarding` | owned onboarding state, ready transition, bounded failure transition | `webshop_onboarding` |
| `src/workers/email.rs` | 11 | `email_delivery` | `OwnedOutbox`, `ClaimedDelivery`, invitation ownership check, claim/defer/dead-letter/sent transitions | `outbox`, `invitations`, `webshop_email_domains`, `workshops` |
| `src/workers/email_domains.rs` | 11 | `email_domains` | `EmailDomainWork`, provider observation, disconnect/verification/test-delivery transaction, failure transition | `webshop_email_domains`, `email_suppressions`, `outbox`, `users` |
| `src/workers/routes.rs` | 5 | extend `route_projection` | `RouteProjection`, `ServiceConnection`, opaque committed projection/tombstone witness, operation and projection locks | `lock_workshop_route_projection`, `materialize_workshop_route_projection`, `materialize_workshop_route_tombstone`, `operations`, `workshops`, `workshop_modules`, `odoo_databases`, `service_instances` |
| `src/workers/lifecycle.rs` | 52 | `lifecycle` | source ownership validation, atomic prepare/finalize/failure workflows, `RecoveryComponent`, restored-erasure replay page and compare-and-set | `operations`, `workshops`, `odoo_databases`, `service_instances`, `carrier_secrets`, `workshop_deletions`, `workshop_recovery_points`, `workshop_recovery_components`, `erasure_restore_replays`, `erasure_subject_lookups`, `erasure_tombstones`, `users` |
| `src/workers/extraction.rs` | 8 | `extraction_usage` | workshop/module readiness, `UsageReservation`, bounded Azure/AI reservation and usage recording, provider throttle lease | `workshops`, `workshop_modules`, `odoo_databases`, `provider_rate_limits`, `usage_reservations`, `usage_counters` |
| `src/workers/privacy.rs` | 77 | `privacy` | named export user/identity/history/task/membership rows (replace five tuple aliases), subject-workshop page, snapshot transaction, tombstone/hold/processor transitions, retention batch, export-cleanup lease claim/renew/mark/release | `claim_privacy_export_cleanup`, `renew_privacy_export_cleanup`, `mark_privacy_export_artifact_purged`, `release_privacy_export_cleanup`, `purge_expired_data_subject_exports`, `read_privacy_subject_workshops`, `run_privacy_retention_batch`, plus `data_subject_*`, `privacy_export_cleanup_lease`, `retention_*`, `legal_*`, `processing_holds`, `erasure_*`, `users`, `memberships`, `external_identities`, `invitations`, `outbox`, `operations`, `workshops`, `workshop_modules` |
| `src/workers/release.rs` | 0 (**complete**, moved to `control-worker::release`) | `worker_release` | named preflight snapshot/checkpoint, exact receipt comparison, operation→release→fleet lock sequence, lease-fenced initial/fleet terminal compare-and-swap and terminal-failure workflows | `operations`, `application_releases`, `release_fleet_runs`, `runtime_release_slots`, `fleet_activation_intents`, `deployment_driver_operations`, `capability_registry_versions`, `tenant_release_adoptions`, `odoo_databases`, `workshops` |

The operation core already lives partly in `control-persistence::Store`
(`start_worker`, `heartbeat_worker`, `shutdown_worker`, `lease`,
`operation_checkpoint`, `save_operation_checkpoint`, `renew_lease`, `finish`)
and preserves the three typed durable errors. It should move to a named module
without reopening `Store::pool()` to the application crate.

## Non-SQL application dependencies

| Worker vertical | Root modules that must move or be replaced by a port | Direct external crates after concrete-error cleanup |
|---|---|---|
| loop/dispatcher | `telemetry`, `shutdown_signal`, `error_reporting`, root `Store` facade | `serde_json`, `tokio`, `tracing`, `uuid` |
| configuration | `config`, `outbound_http`, `invitation`; consumes `control-runtime-secrets::SecretString` | `base64`, `reqwest`, `serde_json`, `time`, `url`, `uuid` |
| domains | `integrations::{cloudflare,odoo}`, route application port | `async-trait`, `serde_json`, `sha2`, `tracing`, `uuid` |
| onboarding | `integrations::odoo` | `serde_json` |
| email | `outbound_http::TraceRequestBuilderExt`, `invitation` signer | `reqwest`, `serde_json`, `uuid` |
| email domains | `integrations::scaleway_tem`; startup must replace handler environment reads | `reqwest`, `serde_json`, `uuid` |
| routes/lifecycle/release | deployment-driver client is already canonical in `control-worker`; lifecycle also needs a crypto port | `async-trait`, `serde_json`, `sha2`, `tokio`, `tracing`, `uuid` |
| extraction | `integrations::{extraction,odoo,paperless}` and `control-contracts` | `base64`, `serde`, `serde_json`, `sha2`, `tokio`, `tracing`, `url`, `uuid` |
| privacy | privacy crypto and bounded HTTP tracing adapters | `aws-lc-rs`, `base64`, `rand`, `reqwest`, `serde_json`, `sha2`, `time`, `tokio`, `tracing`, `uuid` |

The eventual `control-worker/Cargo.toml` dependency set is therefore expected
to add `control-contracts`, `control-runtime-secrets`, `async-trait`,
`aws-lc-rs`, `base64`, `jsonwebtoken`, `rand`, `serde`, `sha2`, `time`,
`tokio`, and `tracing` to its existing dependencies. `anyhow` and `sqlx` are
explicitly excluded. Root adapters which still return `anyhow` must gain
concrete errors before moving.

## Shared-adapter blockers

`cloudflare`, `rauthy`, and `scaleway_tem` are worker-only today and may move
with their handlers. The following are not worker-exclusive and cannot simply
be rehomed without creating a forbidden application dependency:

- `odoo` is also consumed by API and driver/privacy code;
- `paperless` is also consumed by driver/privacy code;
- `extraction` is also consumed by API and the invoice CLI;
- `outbound_http` is shared by API, driver, mail gateway, and integrations;
- `invitation` is shared with API;
- `privacy_crypto` is shared with API governance and driver privacy.

These require either a dependency-light capability/contract destination or
separate application adapters over shared DTOs. A root compatibility re-export
is acceptable for callers, but making the canonical type worker-owned would
invert API/driver ownership.

## Source-scan retirement gates

Two worker-related rows remain in `tests/worker_route_authority.rs`:

- `shared_worker_materializer_owns_modes_and_commits_before_route_io` may retire
  only after the persistence projection method returns an opaque committed
  witness required by the driver port, with recording and PostgreSQL tests;
- `recovery_maintenance_is_worker_orchestrated_and_never_restores_backup_bytes`
  may retire only after lifecycle recording/fault tests prove maintenance entry
  → restore finalize → erasure replay → maintenance exit, and driver filesystem
  tests prove no backup-byte restoration path.

Neither row can be removed merely because its inventory description says the
intended replacement. The semantic tests and authority types must land in the
same commit as deletion of the source-reading test and allowlist row.
