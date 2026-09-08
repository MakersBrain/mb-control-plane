# Rust architecture baseline and source-inspection test inventory

Snapshot date: 2026-09-04. This is the Wave 0 baseline for ADR 0010 and the
Rust architecture remediation plan. It records lexical consumers; it does not
claim that lexical inspection proves runtime behavior.

## Rust-source scan baseline and ratchet

The exact baseline is **178 `include_str!` calls that load `.rs` files, in 90
tests across 40 Rust files, plus one test that dynamically reads Rust paths
from the tenant-isolation manifest**: 91 source-inspection tests in total. The
machine-readable test/target registry is
`tools/rust-source-scan-allowlist.tsv`. Run:

```console
python3 tools/check_rust_source_scans.py
```

The check rejects a new scan, a changed target set, or a stale entry. When a
semantic replacement lands, delete the source scan and its registry row in the
same change. Registry additions or broadened rows are forbidden. The scanner
is a temporary ratchet, not correctness evidence.

The inventory below records every source-reading test. Its test name is the
intended invariant, written as a sentence. Each entry also names a replacement
class. All entries are owned by the Wave 5 contracts/testing coordinator, who
assigns file-exclusive implementation lanes; `registered` means the semantic
replacement has not landed yet.

Replacement classes:

| Code | Semantic replacement | Primary implementation wave |
|---|---|---:|
| `E` | Recording port plus boundary fault injection proving effect order and absence of later effects | 4-5 |
| `P` | PostgreSQL role/fence/catalog test against actual functions, grants, policies, binds, and mutations | 3-5 |
| `T` | Captured tracing events checked against typed allowlisted fields and redaction behavior | 5-7 |
| `D` | Module privacy, compiler/feature isolation, Cargo graph rule, activation, or deletion | 5, 8 |
| `B` | Behavioral integration test through a public capability or composition function | 3-5 |
| `F` | Filesystem/fault test asserting bytes, permissions, selector, digest, and recovery observations | 4-5 |
| `C` | Compile-fail/type-capability test proving forbidden authority is unavailable | 3-5, 8 |
| `R` | Retire the assertion when the dormant compatibility substrate is activated or deleted | 5 |

### Complete test register

Every row has owner `contracts/testing`, status `registered`, and replacement
wave 5 unless its class lists an earlier prerequisite above.

| Source file | Tests (intended invariant → replacement class) |
|---|---|
| `crates/control-driver/src/release_generation_fs.rs` | `active_cutover_remains_forbidden_until_normal_route_writes_are_copy_on_write` → F/C |
| `src/api/governance.rs` | `privacy_scope_and_export_effect_boundaries_are_explicit` → E — **complete:** executable recording-boundary tests cover per-workshop authorization, commit/read/decrypt order, and failure short-circuiting |
| `src/backup_scheduler.rs` | `scheduler_binary_is_thin_and_fleet_access_is_explicit` → B/C — **complete:** fleet reads live behind a private typed capability with only the three bounded discovery operations; the public scheduler facade is compiler-checked as a supervisable capability, and the PostgreSQL concurrency test executes fleet discovery followed by transaction-scoped claiming and atomic audit |
| `src/docker_driver/generation_retention_scheduler.rs` | `module_has_no_spawn_or_active_registration_surface` → D/R |
| `src/docker_driver/recovery.rs` | `workshop_owned_recovery_sql_uses_the_tenant_capability` → P/C |
| `src/docker_driver/release.rs` | `release_persistence_is_package_owned` → P/E; `fleet_snapshot_is_canonical_and_verified_before_external_effects` → E/P; `initial_empty_fleet_precondition_precedes_materialization` → E; `release_effects_checkpoint_the_database_lease_and_publish_fenced_evidence` → E/P |
| `src/docker_driver/release_route_publication_db.rs` | `registered_without_activation` → D/R |
| `src/docker_driver/release_route_recovery.rs` | `module_is_registered_without_callsite` → D/R |
| `src/docker_driver/release_route_recovery_db.rs` | `tracing_records_only_parsed_outcomes_and_safe_identity` → T; `module_is_private_and_has_no_active_callsite` → D/R; `adapter_binds_every_0037_through_0041_runtime_function` → P |
| `src/docker_driver/release_route_recovery_observation.rs` | `module_is_dormant_opaque_and_observation_only` → C/R |
| `src/docker_driver/release_route_retention.rs` | `dormant_coordinator_orders_authority_and_has_privacy_safe_tracing` → E/T/R — release-overlay retention calls persistence-owned discovery/claim/renew/finalize capabilities directly; the root SQL adapter is deleted while host-guard, renewal, filesystem-effect, completion, dormancy, and privacy ordering remain exact |
| `src/docker_driver/release_runtime_observation.rs` | `verified_recovery_payload_is_exact_and_names_are_closed` → B/C |
| `src/docker_driver/route_set_prior.rs` | `boot_live_is_classifiable_but_cannot_satisfy_worker_binding` → F/C; `module_is_registered_but_has_no_active_callsite` → D/R |
| `src/docker_driver/route_set_publication.rs` | `recovery_kind_entrypoint_is_supervised_dormant_and_privacy_safe` → E/T/R; `startup_entrypoint_is_supervised_full_fleet_and_dormant` → E/R; `coordinator_is_registered_once_dormant_and_privacy_safe` → D/T/R |
| `src/docker_driver/route_set_publication_db.rs` | `sql_signatures_and_binding_order_match_migration_0027` → P — **complete:** the extracted persistence adapter executes admission, renewal, and a bounded immutable snapshot read against PostgreSQL, including exact authority, replay, stale-fence, and cross-tenant rollback cases; `finalization_and_result_reader_signatures_are_exact_and_dormant` → P/R — **complete:** the same PostgreSQL flow finalizes exact evidence, reads it back through the shared result contract, and rejects a terminal quarantine; `transition_sql_signatures_and_bind_counts_match_migration_0028` → P — **complete:** the PostgreSQL flow executes prior and entry recording, sealing, publication start, exact selector observation, quarantine refusal, and completion through the extracted adapter; `adapter_is_registered_but_has_no_active_writer_callsite` → D/R; `tracing_contract_excludes_private_tokens_and_projection_payloads` → T |
| `src/docker_driver/route_set_recovery_db.rs` | `tracing_records_only_parsed_database_outcomes` → T |
| `src/docker_driver/route_set_recovery_publication_db.rs` | `sql_bindings_are_exact_dormant_and_privacy_safe` → P/T/R |
| `src/docker_driver/route_set_retention.rs` | `dormant_coordinator_orders_authority_and_keeps_tracing_privacy_safe` → E/T/R — universal route-set retention calls persistence-owned discovery/claim/renew/finalize capabilities directly; the root SQL adapter is deleted while host-guard, renewal, filesystem-effect, completion, dormancy, and privacy ordering remain exact |
| `src/docker_driver/route_set_staging.rs` | `adapter_is_registered_but_has_no_active_writer_callsite` → D/R |
| `src/docker_driver/route_set_startup_publication_db.rs` | `request_and_fleet_lease_are_exact_without_a_fake_target` → P/C; `sql_surfaces_are_exact_and_dormant` → P/R |
| `src/docker_driver/startup.rs` | `interrupted_publication_reconciliation_precedes_new_admission_and_is_bounded` → E/P; `interrupted_publication_crash_matrix_preserves_selector_evidence_order` → F; `staged_route_loop_uses_the_protocol_batch_bound` → B/P; `startup_tenant_discovery_is_keyset_batched_from_one_coherent_snapshot` → B/P |
| `src/telemetry.rs` | `exporter_is_opt_in_and_never_defaults_to_localhost` → B — **complete:** a typed activation decision has no default-endpoint state, deterministic tests prove missing or blank endpoint configuration disables export, and either explicit OTLP endpoint enables it |
| `src/worker.rs` | `worker_driver_call_sites_cannot_bypass_the_leased_operation_transport` → C/B — **complete:** worker composition calls the package-owned leased transport directly, with typed dispatcher policy tests and a captured-request test proving the exact worker lease tuple; `periodic_fleet_admission_stays_behind_bounded_database_capabilities` → C/P — **complete:** the worker receives only a typed periodic-admission capability, recording tests prove each workflow selects its bounded page operation, and `crates/control-persistence/tests/worker_runtime_postgres.rs` proves durable lease/checkpoint fencing plus terminal domain re-admission without root worker SQL |
| `src/workers/domains.rs` | `domain_execution_uses_only_the_transaction_scoped_capability` → C/P — **complete:** compiler-checked route and service loaders require `WorkshopTransaction`, while the PostgreSQL domain test rejects cross-workshop snapshots and fences stale operation attempts |
| `crates/control-worker/src/release.rs`, `crates/control-persistence/src/worker_release.rs` | `activation_and_failure_paths_share_lock_order_and_terminal_cas` → E/P — **complete:** the production persistence capability acquires operation, release, then fleet-run locks and requires both terminal compare-and-swaps; typed tests cover error disposition and exact manifest/evidence binding, while PostgreSQL coverage exercises the durable transitions. `initial_and_fleet_release_evidence_require_the_exact_driver_receipt` → B/P — **complete:** the opaque persistence request binds driver identity, positive fence token, exact worker lease tuple, target key, and evidence before terminal mutation. |
| `tests/tenant_isolation.rs` | `first_wave_manifest_tracks_touch_paths_grants_and_staged_rls_readiness` → P/C — **complete:** the manifest is validated as normalized structured data, while executable PostgreSQL role/policy tests prove cross-tenant rejection and capability grants without reading Rust source text |
| `crates/control-worker/src/lifecycle.rs`, `crates/control-worker/src/routes.rs` | Worker route authority → C/E/F — **complete:** generic driver actions use a closed enum without physical route writers; every route application consumes a package-minted selected root borrowing a persistence-minted committed witness; restore maintenance is represented by a non-forgeable session consumed into exit authority and exposes no backup-byte restoration operation. Compile-fail doctests and recording tests exercise the forbidden constructions and effect ordering. |

## Dependency and authority consumer inventory

Counts below are lexical occurrence counts and intentionally include inline
unit-test modules in `src/`; test-only occurrences are migration context, not
production authority. Line numbers are omitted because these refactors will
move them. Regenerate counts with `rg` before each owning wave.

### `crate::worker` consumers

There are 15 exact consumers. The binary entry point
`src/bin/control-worker.rs` calls `mb_control_plane::worker::run`. Production
cross-module consumers are:

- `src/api.rs`: `secret` (1).
- `src/api/carrier_secrets.rs`: `service` and `secret` (3 calls).
- `src/api/platform.rs`: `routable_custom_hostnames` (1).
- `src/workers/domains.rs`: `secret` and `driver_request_with_key` (3).
- `src/workers/onboarding.rs`: `service` and `secret` (2).
- `control-worker::release` owns the typed `release_driver_request_with_key` call; the root release module is only process provenance/configuration composition.
- `src/workers/routes.rs`: `driver_request_with_key` (1).
- `src/workers/lifecycle.rs`: `driver_request_with_key` and `payload_uuid`
  (one grouped import).

Wave 3 moves each helper to its capability owner; Wave 8 makes the direction a
crate-graph property.

### `Store::pool()` consumers

`Store::pool()` is public at `src/persistence.rs:465`. The targeted lexical
scan finds 254 calls across 24 `src` files (including inline tests):

```text
api.rs 18; api/domains.rs 1;
api/email_domains.rs 1; api/governance.rs 14; api/internal.rs 1;
api/platform.rs 29; api/recovery.rs 1; api/routes.rs 14;
api/webshop.rs 3; api/workshops.rs 6; auth.rs 1; backup_scheduler.rs 8;
docker_driver.rs 17; docker_driver/recovery.rs 5; worker.rs 24;
workers/domains.rs 7; workers/email.rs 3; workers/email_domains.rs 1;
workers/lifecycle.rs 17; workers/onboarding.rs 2;
workers/release.rs 13;
workers/release_route_recovery_review_db.rs 1
```

The worker runtime and privacy worker now have zero `Store::pool()` calls. Their
SQL behavior is owned by `control-persistence`; the former root runtime fixtures
are exercised by `crates/control-persistence/tests/worker_runtime_postgres.rs`.

Direct pool access is migrated by vertical use case in Waves 3 and 8. Fixture
setup keeps a separate explicit test authority; it must not keep the production
method public.

### `state.config` consumers

There are 273 field/method occurrences across 22 files:

```text
api.rs 8; api/carrier_secrets.rs 3; api/domains.rs 2;
api/email_domains.rs 1; api/internal.rs 1; api/platform.rs 1;
api/recovery.rs 2; api/workshops.rs 4;
docker_driver.rs 24; docker_driver/docker_client.rs 4;
docker_driver/gateway.rs 15; docker_driver/postgres.rs 9;
docker_driver/privacy.rs 3; docker_driver/recovery.rs 86;
docker_driver/release.rs 38; docker_driver/release_generation_fs.rs 1;
docker_driver/release_runtime_observation.rs 6;
docker_driver/route_set_prior.rs 5; docker_driver/route_set_publication.rs 8;
docker_driver/route_set_recovery.rs 4; docker_driver/services.rs 28;
docker_driver/startup.rs 20
```

The API subset is removed by consumed bootstrap configuration and Axum
substates in Wave 6. Driver configuration is split into typed runtime
capabilities during Waves 3, 4, and 8; secret-bearing fields are highest
priority.

### Public root exports

`src/lib.rs` publicly exports 24 modules: `api`, `api_error`, `auth`,
`backup_scheduler`, `backup_scheduler_config`, `command`, `config`,
`docker_driver`, `document`, `error_reporting`, `extraction_broker`, `integrations`,
`inventory_label`, `invoice`, `invoice_cli`, `invoice_input`,
`invoice_pdf`, `mail_gateway`, `modules`, `openapi`, `startup_config`,
`telemetry`, `worker`, and `worker_config`.
It also re-exports `api::app` and `config::Config`, and exports
`validate_privacy_export_configuration`. Shutdown reason, signal observation,
and service-drain supervision now belong to `control-process-runtime`; the
remaining public root items form the compatibility-facade migration list for
Wave 8.

### Application SQL call sites

Excluding `src/persistence.rs` and any future `src/persistence/**`, the lexical
query-construction scan finds 698 occurrences in 47 files. Concentrations are:

```text
API/auth: api.rs 31, auth.rs 2,
api/domains.rs 16, api/email_domains.rs 7, api/governance.rs 26,
api/platform.rs 30, api/recovery.rs 14,
api/routes.rs 13, api/webshop.rs 11, api/workshops.rs 35.

Workers/schedulers: worker.rs 0 (its five PostgreSQL fixtures moved to the
package-owned worker-runtime target), backup_scheduler.rs 21,
workers/domains.rs 10, workers/email.rs 10, workers/email_domains.rs 10,
workers/lifecycle.rs 51, workers/onboarding.rs 3,
workers/release.rs 39,
workers/release_route_recovery_review_db.rs 1.

`src/workers/privacy.rs` is now a SQL-free composition adapter. Its privacy
workflows are executable capabilities in `control-persistence::worker_privacy`.

Driver: docker_driver.rs 26, docker_driver/startup.rs 12,
docker_driver/release.rs 40, docker_driver/recovery.rs 32,
docker_driver/startup_publication.rs 15, and 74 across the dedicated
`*_db.rs` route/release modules; remaining driver helpers contribute 23.

Other composition/integration files: backup_scheduler_config.rs 1, command.rs 2,
config.rs 2, integrations/azure.rs 1, mail_gateway.rs 4, worker_config.rs 1.
```

This count includes inline test SQL and query-like helper calls, so it is an
upper-bound migration ledger. Owners must classify each occurrence as
production SQL, fixture SQL, or a false positive before moving it. Production
SQL moves by atomic vertical workflow in Waves 3 and 8.

## Compatibility-fixture baseline

- Extraction v1 currently has literal JSON in broker/client unit and HTTP tests
  (including success, admission failure, and unsupported schema examples), but
  no independent file-backed golden fixture. Wave 2 owns the canonical DTO and
  independent fixture set; adding a second Wave 0 fixture while that contract
  is being moved would risk tautological or conflicting coverage.
- Generation implementations already pin exact digest outputs in
  `route_set_generation_fs.rs` and `release_generation_fs.rs`, alongside byte,
  selector, seal, and recovery tests. Those constants are the compatibility
  baseline for Wave 4. The typestate work must preserve them and expand the
  crash matrix; no digest implementation or fixture was changed in Wave 0.
