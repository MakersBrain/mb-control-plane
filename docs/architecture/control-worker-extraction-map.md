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
| `crates/control-worker/src/runtime.rs` | 0 (**complete**) | `Store` operation capabilities and `periodic_admission` | worker registration/heartbeat/shutdown; lease/checkpoint/renew/finish; bounded periodic admission | The package owns concrete runtime composition and calls named persistence capabilities directly; the five lease/checkpoint/admission PostgreSQL proofs live in `crates/control-persistence/tests/worker_runtime_postgres.rs` |
| `src/workers/domains.rs` | 13 | `domain_reconciliation` | `DomainSnapshot`, `ProviderDeletionAdvance`, operation-lock, coherent route snapshot, observation/action-required/finalize transaction | `advance_webshop_domain_provider_deletion`, `webshop_domains`, `workshops`, `users`, `operations` |
| `src/workers/onboarding.rs` | 3 | `onboarding` | owned onboarding state, ready transition, bounded failure transition | `webshop_onboarding` |
| `src/workers/email.rs` | 11 | `email_delivery` | `OwnedOutbox`, `ClaimedDelivery`, invitation ownership check, claim/defer/dead-letter/sent transitions | `outbox`, `invitations`, `webshop_email_domains`, `workshops` |
| `src/workers/email_domains.rs` | 11 | `email_domains` | `EmailDomainWork`, provider observation, disconnect/verification/test-delivery transaction, failure transition | `webshop_email_domains`, `email_suppressions`, `outbox`, `users` |
| `src/workers/routes.rs` | 5 | extend `route_projection` | `RouteProjection`, `ServiceConnection`, opaque committed projection/tombstone witness, operation and projection locks | `lock_workshop_route_projection`, `materialize_workshop_route_projection`, `materialize_workshop_route_tombstone`, `operations`, `workshops`, `workshop_modules`, `odoo_databases`, `service_instances` |
| `src/workers/lifecycle.rs` | 52 | `lifecycle` | source ownership validation, atomic prepare/finalize/failure workflows, `RecoveryComponent`, restored-erasure replay page and compare-and-set | `operations`, `workshops`, `odoo_databases`, `service_instances`, `carrier_secrets`, `workshop_deletions`, `workshop_recovery_points`, `workshop_recovery_components`, `erasure_restore_replays`, `erasure_subject_lookups`, `erasure_tombstones`, `users` |
| `control-worker::extraction` | 0 (**complete**) | `worker_extraction` | workshop/module readiness, bounded Azure/AI reservation and usage recording, provider throttle lease, inventory checkpoint replay | `workshops`, `workshop_modules`, `odoo_databases`, `provider_rate_limits`, `usage_reservations`, `usage_counters` |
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
| loop/dispatcher | `telemetry`, `error_reporting`; consumes `control-process-runtime::shutdown_signal` | `serde_json`, `tokio`, `tracing`, `uuid` |
| configuration | **complete:** `control-worker::config` validates startup inputs and `control-worker::runtime_config` constructs the queue-minimal reusable clients; shared privacy cryptography inputs are returned explicitly to root composition | `base64`, `reqwest`, `serde_json`, `time`, `url`, `uuid` |
| domains | `integrations::cloudflare`, `control-odoo-client`, route application port | `async-trait`, `serde_json`, `sha2`, `tracing`, `uuid` |
| onboarding | `control-odoo-client` | `serde_json` |
| email | `outbound_http::TraceRequestBuilderExt`, `invitation` signer | `reqwest`, `serde_json`, `uuid` |
| email domains | `integrations::scaleway_tem`; startup must replace handler environment reads | `reqwest`, `serde_json`, `uuid` |
| routes/lifecycle/release | deployment-driver client is already canonical in `control-worker`; lifecycle also needs a crypto port | `async-trait`, `serde_json`, `sha2`, `tokio`, `tracing`, `uuid` |
| extraction | `control-extraction-client`, `control-odoo-client`, `control-paperless-client`, `control-persistence::worker_extraction`, and `control-runtime-secrets` | `async-trait`, `base64`, `serde_json`, `sha2`, `tokio`, `tracing`, `uuid` |
| privacy | privacy crypto and bounded HTTP tracing adapters | `aws-lc-rs`, `base64`, `rand`, `reqwest`, `serde_json`, `sha2`, `time`, `tokio`, `tracing`, `uuid` |

The eventual `control-worker/Cargo.toml` dependency set is therefore expected
to add `control-contracts`, `control-runtime-secrets`, `async-trait`,
`aws-lc-rs`, `base64`, `jsonwebtoken`, `rand`, `serde`, `sha2`, `time`,
`tokio`, and `tracing` to its existing dependencies. `anyhow` and `sqlx` are
explicitly excluded. Root adapters which still return `anyhow` must gain
concrete errors before moving.

## Shared-adapter blockers

`rauthy` is now worker-owned with membership identity reconciliation.
`cloudflare` and `scaleway_tem` are worker-only today and may move with their
handlers. The following are not worker-exclusive and cannot simply
be rehomed without creating a forbidden application dependency:

- `control-paperless-client` now owns the shared Paperless transport used by
  worker and driver/privacy code;
- `extraction` is also consumed by API and the invoice CLI;
- root `outbound_http` remains shared by API, driver, mail gateway, and
  integrations; worker-owned clients use a private bounded transport and trace
  policy inside `control-worker`;
- `invitation` is shared with API;
- `control-privacy-crypto` now owns the shared concrete cryptography,
  filesystem artifact capability, input type, and neutral worker ports. API,
  driver, and worker consumers import it directly without a root facade.

These require either a dependency-light capability/contract destination or
separate application adapters over shared DTOs. Callers import canonical types
directly; making a shared canonical type worker-owned would invert API/driver
ownership.

## Source-scan retirement gates

The former `tests/worker_route_authority.rs` rows are retired. Persistence now
mints an opaque committed projection, worker route application additionally
requires a selected-root witness, and restore maintenance uses a non-forgeable
session consumed into exit authority. Compile-fail doctests and recording tests
replace the former source assertions.

Neither row can be removed merely because its inventory description says the
intended replacement. The semantic tests and authority types must land in the
same commit as deletion of the source-reading test and allowlist row.
