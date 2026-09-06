# Rust architecture remediation plan

## Status

Implementation is active through the high-risk control-flow, contract,
boundary, typestate, secret-state, shutdown, foundational-workspace, R0, and
initial R1/R5 tranches as of 2026-09-06. The resolver-3 workspace owns
`control-domain`, `control-contracts`, `control-persistence`, and the sole unsafe
authority `control-driver-os`. Compiling `control-worker`, `control-api`, and
`control-driver` packages also exist. `control-worker` owns its startup
configuration, operation loop, queue policies, lifecycle, backup scheduling,
and external clients. `control-api` owns the extracted domain, workshop,
authentication, error, and initial platform workflows. `control-driver` owns
filesystem generation plus typed orchestration boundaries, with production
cutover still incomplete. The compatibility root retains the remaining API and
driver implementation plus all twelve stable binary targets.

The Rust-source inspection ratchet has fallen from 91 to 33 registered tests
(70 literal Rust-source reads and no dynamic manifest scan) and remains
mandatory until each remaining test has a semantic replacement. Machine-
checked ledgers now cover workspace edges, migrations, SQL and test ownership,
compatibility shims, unsafe authority, worker queues, durable error classifiers,
CLI surfaces, and reproducible compatibility artifacts. Extraction v1 plus the
startup, route-set, and release generation families now have file-backed frozen
fixtures, pinned SHA-256 values, and an independent specification-driven Python
digest oracle; the generated TypeScript API artifact remains reproducible too.
Consequently the global definition of done is still in progress. The complete
local non-database architecture matrix, the canonical PostgreSQL 17 wrapper,
the real digest-pinned Odoo bridge suite, and the exact-SHA local five-image
release dry-run pass. Docker recovery and the remote exact-SHA release status
remain outstanding. Runtime behavior, HTTP and durable protocols, SQL migrations, queue
names, binary names, filesystem formats, and deployment topology remain
compatible throughout.

## Objectives

- Give durable-operation failures typed control-flow semantics.
- Make stable in-process generation states unrepresentable when invalid.
- Replace Rust-source substring tests with behavioral or compiler-enforced checks.
- Give each wire protocol one canonical owner.
- Establish acyclic domain, persistence, and application boundaries.
- Keep secret material out of broad configuration and handler state.
- Remove identified production panics and strengthen lint and rustdoc gates.

## Non-goals

- No big-bang rewrite or generic repository layer.
- No schema, API, queue, CLI, filesystem-format, or digest change.
- No trait per concrete type. Add ports only at external-effect or testing seams.
- No typestate for genuinely dynamic database or recovery state.
- No mechanical deduplication of similar-looking code without shared knowledge.

## Architectural target

```text
control-domain                 control-contracts
pure policy                           ^
      ^                               |
      |                               |
control-persistence                   |
typed PostgreSQL capabilities         |
      ^                               |
      +---------------+---------------+
                      |
             application crates
                      ^
                      |
       temporary root facade/binary shims
```

The exact workspace edge policy is authoritative: `control-domain` and
`control-contracts` have no workspace dependencies; `control-persistence` may
depend on `control-domain`, but not on `control-contracts`; application crates may
depend on those three foundational crates; and the temporary root may depend on
foundational and application crates. Foundational crates never depend on an
application or the root. Applications never depend on the root or one another.
Final binary-composition packages may depend only on their owning application and
the exact CLI/top-level-error dependencies recorded in R0; they never depend on
the root, persistence, or another application.
`control-driver-os` is the sole unsafe-authority crate. In the final graph only
`control-driver` may depend on it; R0a may add one recorded temporary
root-to-`control-driver-os` edge while the driver implementation remains in the
root, and R3 removes that edge atomically. The crate exposes safe descriptor-
relative filesystem and inherited-socket capabilities and never exposes raw
descriptors or pointers.
Any additional narrowly named capability crate must be approved in the R0 ledger
with its exact consumers and edge set; a generic `common` or `utils` crate is
forbidden. The root remains a compatibility facade until the shim-specific gates
defined in R0 and R4 pass. `control-persistence` is the sole final owner of
migrations, raw SQL, `Store`, and `WorkshopTransaction`; applications consume
named capabilities and convert persistence rows at their own boundaries.
Application library packages do not depend on `anyhow`; temporary root binaries
and final dedicated binary-composition packages own contextual top-level errors.

## Invariants preserved in every tranche

- Existing migration checksums and `_sqlx_migrations` history remain unchanged.
- Tenant SQL remains reachable only through a transaction-scoped workshop
  capability; no public raw tenant pool is introduced.
- Durable leases remain fenced by operation ID, owner, attempt, state, and expiry.
- No secret, database URL, payload, or provider response is added to logs.
- Extraction job v1 JSON remains byte/value compatible.
- Route generation names, permissions, markers, selector targets, digest
  preimages, and recovery phases remain unchanged.
- Every merge passes formatting, Clippy, unit tests, and its focused tests.

## Multi-agent operating model

Use isolated branches/worktrees and one integration owner. At most one agent
owns a production file in a wave. Research and independent tests may run in
parallel; overlapping refactors merge serially.

Roles:

- **Lead/integration agent:** owns ADRs, shared vocabulary, merge order, full
  verification, compatibility decisions, and this checklist.
- **Error/control-flow agent:** `persistence.rs`, worker error propagation, lease
  and checkpoint tests.
- **State-machine agent:** pilots startup-generation typestate, then provides the
  reviewed pattern for route-set and release agents.
- **Contracts/testing agent:** canonical extraction DTOs and source-test burn-down.
- **Security/API-state agent:** secret wrappers, consumed bootstrap configuration,
  Axum substates.
- **Boundary/workspace agent:** dependency cleanup, crate extraction, manifests,
  CI, lints, and documentation.

Merge rules:

1. Each PR handles one invariant or vertical slice and contains no drive-by work.
2. The lead assigns an explicit file ownership list before work begins.
3. Agents rebase before handoff; only the lead performs cross-stream conflict resolution.
4. Quick gates run after each merge; PostgreSQL/deployment gates run at wave boundaries.
5. Compatibility shims have a named removal wave and cannot become permanent APIs.

## Wave 0: baseline, ADR, and inventories

**Owner:** lead. **Blocks:** all structural work.

1. Add `docs/adr/0010-rust-workspace-and-capability-boundaries.md` documenting
   dependency direction, SQL ownership, secret handling, protocol ownership,
   source-test policy, and facade migration.
2. Inventory all `crate::worker::*` consumers, `Store::pool()` consumers,
   `state.config` uses, public root exports, and application SQL call sites.
3. Add `docs/architecture/source-inspection-test-inventory.md`. Record every
   test that loads/searches Rust source, its intended invariant, semantic
   replacement, owner, wave, and status. Current baseline is approximately 178
   Rust `include_str!` calls across 40 files and about 90 tests; regenerate and
   review the exact count at implementation time.
4. Add a temporary CI ratchet that rejects unregistered new Rust-source scans.
   The allowlist may only shrink and must reach zero. This ratchet is not proof
   of correctness.
5. Capture compatibility fixtures for extraction v1 JSON and generation digests.

**Acceptance:** inventories are complete; every source test has a replacement or
retirement decision; baseline commands pass; no runtime code changes.

## Wave 1: typed durable-operation errors

**Owner:** error/control-flow agent. **Files:** `src/persistence.rs`,
`src/worker.rs`, `src/workers/extraction.rs`, `src/workers/release.rs`.

1. Add `thiserror` types. Prefer narrow enums:
   `OperationStoreError::{Database, LeaseLost}` and
   `CheckpointSaveError::{Database, LeaseLost, Conflict}`.
2. Make `save_operation_checkpoint` authenticate authority before classifying
   checkpoint state. Exact repeated checkpoint content is idempotent success;
   different content is `Conflict`; invalid authority is always `LeaseLost`.
3. Change `finish` to distinguish database failure from lost authority. Express
   renewal as `LeaseRenewal::{Renewed, Lost}` or document `false` exhaustively.
4. Add worker-private
   `OperationExecutionError::{Integration(IntegrationError), Database,
   CheckpointConflict, LeaseLost}`. Convert `OperationStoreError` and
   `CheckpointSaveError` without passing through `IntegrationError`, so the
   persistence classes remain available to the dispatcher.
5. Give every execution error one explicit dispatcher policy:
   - `Integration` retains the existing success/unknown/retry/failed outcome
     classification and may call `finish` while the lease remains authoritative;
   - `CheckpointConflict` is a terminal `checkpoint_conflict` outcome, never an
     integration retry, and may call `finish` only under the current lease;
   - `LeaseLost`, whether detected by a handler or heartbeat, follows one
     cancellation branch, skips terminal cleanup and outcome classification,
     and never calls `finish` with the stale handle;
   - `Database` is an infrastructure cancellation: leave the operation leased
     for expiry/recovery, attempt worker shutdown only as best effort, and return
     process failure without calling `finish`.
6. Remove blanket `map_err(|_| IntegrationError::Unavailable)` at checkpoint
   sites. Match every typed store/checkpoint variant exhaustively; do not use a
   catch-all conversion that can erase a newly added persistence class.
7. Keep error displays bounded: no JSON checkpoint, owner, URL, or connection detail.
8. Classify `OperationExecutionError`, `OperationStoreError`, and
   `CheckpointSaveError` only with exhaustive matches and deny
   `clippy::wildcard_enum_match_arm` in their owning crates. Adding a variant must
   fail compilation until its dispatcher policy is defined. Keep `anyhow` at
   process composition boundaries; application libraries retain concrete errors.

Tests cover first write, exact replay, conflicting replay, expired lease, lease
takeover, concurrent writers, finish-after-loss, and worker continuation after
loss. Dispatcher tests prove that checkpoint conflict finalizes exactly once,
database failure never calls `finish`, and both handler- and heartbeat-detected
lease loss use the same no-finish branch. PostgreSQL tests must assert exact
variants.

**Acceptance:** typed classifier tests construct every current error variant and
prove its finish/retry/shutdown policy; lease loss cannot enter normal retry
handling; all existing lease fencing tests retain their meaning. Acceptance is
based on types and behavior, not a lexical search for `anyhow::bail!`.
**Rollback:** code-only; no schema change.

## Wave 2: canonical extraction contract

**Owner:** contracts/testing agent. May run alongside Wave 1 with exclusive
ownership of `src/extraction_broker.rs`, `src/integrations/extraction.rs`,
`src/invoice_cli.rs`, and the new contract module.

1. Add dependency-light `src/extraction_contract.rs`, designed to move later to
   `control-contracts`.
2. Move the schema version constant, job task/state, failure stage/error, create
   request, provider capability, limits, capabilities, and status envelope into it.
3. Use `InvoiceJobStatusEnvelope<R = serde_json::Value>` so the server can retain
   typed `ProviderInvoiceResult` while the client stays wire-neutral.
4. Preserve every existing v1 serde field name, omission/default rule, and
   status/header behavior. Closed enums remain fail-closed. Apply
   `deny_unknown_fields` only to request objects whose producers and consumers
   upgrade atomically. Evolvable response and status objects must ignore unknown
   fields so an older v1 reader can accept a newer v1 writer.
5. Temporarily re-export old client paths only when the R0 consumer ledger records
   a compatibility obligation. The ledger, not an assumed release count, defines
   each shim's removal gate.
6. An optional field may remain v1 only when omission has an explicit default,
   old readers ignore it, and old writers remain accepted. New required fields,
   removals, semantic changes, renamed fields, or closed-enum variants require
   v2. Unsupported versions fail closed. Add asymmetric literal-fixture tests for
   old-reader/new-writer and new-reader/old-writer behavior.

Tests include independent golden JSON for success and every failure class,
round-trips, malformed/unknown data, unsupported versions, pre/post value
equivalence, and HTTP broker/client tests using literal fixtures to avoid
tautological shared-type tests.

**Acceptance:** one definition per shared DTO/enum; no duplicated schema-version
literals outside fixtures; v1 fixtures and existing clients remain compatible.

## Wave 3: correct dependency direction inside the current crate

**Owner:** boundary agent. Land helper families separately.

1. Move secret resolution from `worker` into a typed
   `runtime_secret::SecretReferenceResolver`.
2. Move service lookup into `persistence::service_instances`, returning a named
   `ServiceEndpoint`, not a tuple.
3. Move routable-route queries into `persistence::route_projection`, retaining
   the `&mut WorkshopTransaction` requirement.
4. Move deployment-driver transport helpers into
   `integrations::deployment_driver` with lease identity, idempotency, tracing,
   timeout, and response validation intact.
5. Inject a startup-constructed extraction capability through `WorkerConfig`;
   do not read environment variables from handlers.
6. Move `payload_uuid` to a neutral operation parser.
7. Move membership, entitlement, provisioning, capability, and reconciliation
   handlers into vertical `workers` modules. Leave `worker.rs` responsible only
   for registration, heartbeat, lease guard, dispatch, outcome, and shutdown.
8. Migrate SQL by vertical use case. Keep atomic workflows together; do not make
   one-method DAO wrappers merely to hide SQL. Return named rows/domain values.

**Acceptance:** production `src/workers` and `src/api` contain no imports from
the worker dispatcher; no new environment reads or unscoped tenant SQL; all
effect order and PostgreSQL tests pass.

## Wave 4: pilot durable-boundary-safe typestate

**Owner:** state-machine agent. Pilot only in
`src/docker_driver/startup_generation_fs.rs` and `startup.rs`.

Represent stable local handles as `StartupGeneration<Staging>`,
`StartupGeneration<Sealed>`, and `StartupGeneration<PublicationStarted>`.
State values carry mandatory seal evidence; remove `GenerationPhase + Option<Seal>`.
Only staging can accept writes/seal, only sealed can publish, only
publication-started can observe/resume/restore, and published handles expose no
dispose method.

External durability makes transition failure genuinely dynamic. The following
linearization points are distinct and must be named in code and fault tests:

1. **Local filesystem seal:** identity bytes, sealed permissions, the candidate
   directory, and the generations parent have been synced and revalidated. A
   successful transition returns `StartupGeneration<Sealed>`. A failed local
   seal returns a cleanup-only `UnpublishedGeneration` token when exact
   inspection proves that the selector and publication marker are untouched;
   otherwise it returns `RecoveryRequired`. The cleanup token exposes neither
   staging writes nor publication.
2. **Database seal:** this is the call to `startup_publication::seal`, not the
   local filesystem seal. Immediately before polling that database transition,
   move the sealed handle into the orchestration transition. Any error from the
   call is commit-ambiguous and returns `RecoveryRequired`; it must not enter
   pre-seal disposal even if the local candidate still looks disposable.
3. **Database publication start:** immediately before polling
   `startup_publication::start_publication`, enter recovery-required ownership.
   Success authorizes local marker creation; any error remains recovery-required.
4. **Local publication start:** durable creation and parent sync of
   `.publication-started-v1` is the local boundary. Before marker creation, a
   sealed handle may be returned only when database publication start was never
   attempted. During or after marker creation, and around selector exchange,
   every error is recovery-required and no cleanup-capable handle is returned.

Database phases remain runtime state in the orchestration adapter; filesystem
typestate must not pretend to prove a database commit. Recovery reconstructs a
typed local handle only after validating the recorded database phase, marker,
selector, directory identity, and seal evidence.

Do not change marker bytes, permissions, digest input, selector behavior, or
recovery interpretation. Add fault injection on both sides of every durable
boundary and compile-fail doctests/`trybuild` for illegal calls.

**Pilot gate:** review ergonomics and recovery correctness before replication.
Then separate agents port the approved vocabulary to
`route_set_generation_fs.rs`/publication/recovery and
`release_generation_fs.rs`/staging/recovery/coordinator. Adapter boundaries may
use an explicit runtime enum because their protocol is dynamic; primitive FS
handles stay typed.

**Acceptance:** no phase-plus-optional-seal representation or state-invariant
production `expect`; ambiguous failures cannot yield a cleanup-capable handle;
the complete crash matrix and golden digests pass.

## Wave 5: semantic replacement of source-string tests

**Owner:** contracts/testing agent coordinating parallel, file-exclusive lanes.

- **Effect ordering:** narrow generic ports and typed recording fakes; inject a
  failure at each boundary and prove later effects are absent.
- **SQL/RLS/lease:** PostgreSQL tests using roles, tenant context, actual
  mutations, fences, and catalog inspection (`pg_policy`, grants, function
  security/search path), not SQL substrings.
- **Protocol/serialization:** golden JSON and negative serde tests.
- **Tracing/privacy:** capture emitted typed fields and assert allowlisted keys;
  never infer safety from absence of source words.
- **Forbidden dependency/dormant code:** module privacy, crate graph checks,
  compile-fail tests, feature isolation, activation, or deletion.
- **Thin binaries/configuration:** invoke extracted composition functions and
  parsers; eventually enforce thinness through crate boundaries.

Delete each scanner only when its recorded invariant has semantic coverage.
Rust source-spelling changes alone must not fail correctness tests. Parsed
non-Rust fixtures may continue using `include_str!`.

**Acceptance:** zero allowlisted Rust-source scans and zero behavioral or
architectural claims inferred from `.contains`, `.find`, `.matches`, or ordering
over Rust source text. Those operations remain valid in tests of actual returned
strings, serialized values, parsed non-Rust fixtures, and other runtime behavior.

## Wave 6: secret types and least-capability API state

**Owner:** security/API-state agent. **Files:** `config.rs`, `runtime_secret.rs`,
`api.rs`, new `api/state.rs`, route modules, and `control-api.rs`.

1. Introduce `SecretString(Box<str>)`: redacted `Debug`, no `Display`, no broad
   `AsRef<str>`, and one deliberately named exposure method for construction.
   Convert DB URLs and all tokens while retaining the current field visibility
   until their consumers have a replacement.
2. Add a consuming `Config::into_api_bootstrap_parts` and change
   `control-api.rs` to construct stores, clients, sensitive headers, verifier
   capabilities, and minimal public settings at the composition root. Raw DB
   URLs and bearer strings are exposed only inside this consuming construction
   path and are not copied into runtime state.
3. Put the replacement state in `api/state.rs`. Its fields are private and it
   provides Axum `FromRef` substates per route family. During migration only,
   `AppState` may retain private, typed compatibility substates for unmigrated
   families; these expose constructed capabilities and non-secret settings,
   never `Config`, `SecretString`, `&str` token getters, or raw database URLs.
4. Convert one router family per PR to its least-capability substate. Each PR
   removes that family's compatibility surface, and every intermediate revision
   compiles and passes the focused authorization tests.
5. After the final family migrates, remove `Config` from `AppState`, delete all
   compatibility substates/accessors, and make every `Config` field private.
   The final privatization PR includes repository-wide consumer proof.

Tests prove redacted debug output, exact bearer behavior, inaccessible fields,
absence of sentinel secrets in logs, unchanged endpoint authorization, and
successful construction without retaining raw configuration.

**Acceptance:** zero production `state.config` references; no public fields on
`Config` or `AppState`; no handler-accessible raw token getter; API/OpenAPI
behavior remains unchanged.

## Wave 7: remove production panic paths

**Owner:** `control-process-runtime` for shutdown; API agent for timestamps.

1. Keep `ShutdownReason`, `ShutdownSignalError`, `shutdown_signal`, and service
   supervision in the dependency-light `control-process-runtime` crate. Return
   `Result<ShutdownReason, ShutdownSignalError>` from `shutdown_signal`
   and make the result observable at every composition root. Server binaries
   must use a supervisor: it polls the result-bearing signal future, sends a
   separate output-`()` cancellation future to Axum's `with_graceful_shutdown`,
   awaits server drain, and then returns failure if signal registration failed.
   Direct `.with_graceful_shutdown(shutdown_signal())` calls are forbidden.
   Worker and scheduler loops receive the same supervised cancellation, perform
   their existing best-effort drain/unregistration, and propagate the retained
   signal error to `main`. Driver and broker supervisors likewise drain owned
   tasks before returning failure. No `select!` arm may discard the signal
   result.
2. Make `api_timestamp` fallible or introduce `TryFrom<OffsetDateTime> for
   ApiTimestamp`. Required values use `?`; optional values use
   `map(...).transpose()`; response iterators collect `ApiResult<Vec<_>>`.
3. Extreme PostgreSQL timestamps must produce a bounded HTTP 500 and safe log
   class. Valid RFC 3339 output remains identical.
4. Deny `clippy::panic`, `clippy::unwrap_used`, and `clippy::expect_used` in
   production targets. Any unavoidable invariant proof uses the smallest-scope
   `#[expect(..., reason = "owner/issue: justification")]`; OS-, signal-,
   timestamp-, filesystem-, database-, and input-driven paths receive no
   exception. The production panic-exception inventory is empty at completion.

**Acceptance:** neither function contains `expect`/panic; every long-running
binary recorded in R0 as registering shutdown signals has an executable
registration-failure test proving its applicable drain and/or unregistration plus
a failing process result; one-shot binaries are explicitly marked not applicable.
No result-bearing signal future is passed directly to an output-`()`
graceful-shutdown API or ignored by `select!`; out-of-range timestamps have
executable tests; no valid wire change.

## Wave 8: workspace extraction

**Owner:** workspace agent. Begin only after Waves 2, 3, and 6 settle ownership.

1. Add a resolver-3 workspace, shared package/dependency/lint tables, while the
   root remains a member with every existing binary name.
2. Extract `control-domain` first. It depends only on minimal pure dependencies;
   keep OpenAPI conversion outside if it would pull `utoipa` inward.
   The root API module initially owns schema-only mirror or wrapper types for
   foundational types because it cannot implement the foreign `ToSchema` trait
   for a foreign type; `control-api` takes ownership of those mirrors in R2.
   Register each mirror under the existing public component name and compare its
   object shape and enum values with literal expected OpenAPI JSON; do not change
   the runtime serde/domain type.
3. Extract `control-contracts`, then `control-persistence`. Remove persistence's
   upward dependencies by passing trace context and registry data downward.
   Keep repository-root `migrations/` as the single canonical directory; do not
   copy migrations into a crate. Make the extracted migrator resolve that exact
   directory and preserve tenant transaction capability. A gate recomputes the
   committed filename/digest manifest, rejects unowned additions, removals,
   reorderings, or byte changes, and verifies identical `_sqlx_migrations`
   version/checksum/success rows after migrating both an empty database and a
   pre-extraction ledger.
4. Extract applications in order: worker, API, driver. Retain root binary shims
   until Docker/release commands prove compatibility.
5. Evaluate broker, scheduler, mail gateway, and CLI independently; crate count
   is not itself a goal.
6. Enforce allowed edges from `cargo metadata`; remove root re-export and binary
   shims only through their recorded R0/R4 compatibility gates.

**Acceptance:** application crates compile/test independently and do not depend
on one another; the root facade is small; `control-persistence` is the sole raw
SQL and migration owner; all
binary and deployment contracts remain stable. Each extraction is independently
revertible because it contains no data-format migration.

## Wave 9: lint, documentation, and final ratchet

1. Apply `[lints] workspace = true` to every member. Curate denies for
   `unsafe_code`, `unsafe_op_in_unsafe_fn`, `unused_must_use`, `broken_intra_doc_links`,
   `dbg_macro`, `todo`, `unimplemented`, `redundant_clone`, `clone_on_copy`, and
   `needless_collect`. Production targets also deny
   `clippy::undocumented_unsafe_blocks`, `clippy::wildcard_enum_match_arm`,
   `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic`; narrowly
   justified exceptions use local `#[expect(..., reason = "...")]`. Every crate
   except `control-driver-os` also declares `#![forbid(unsafe_code)]`, which inner
   modules cannot override. `control-driver-os` declares `#![deny(unsafe_code)]`;
   only its exact R0-registered filesystem and socket-adoption modules use local
   `#[expect(unsafe_code, reason = "...")]`, and every block has an adjacent
   `// SAFETY:` argument. A permanent AST-based unsafe-authority gate compares
   every unsafe block and expectation with a reviewed manifest of crate, module,
   purpose, and owner; it rejects an unregistered or stale entry. This gate
   enforces authority rather than claiming runtime correctness. Tests may expect
   panic only when panic is the behavior
   under test. Production code has no `panic`/`unwrap`/`expect` expectations at
   final completion. Do not blanket-deny pedantic or nursery.
2. New small library crates start with crate docs and `deny(missing_docs)`.
   Enable it on the legacy facade only after shrinking its public surface.
3. Replace justified `#[allow]` with local `#[expect(..., reason = "...")]`;
   dormant-code exceptions require an ADR/issue and owner.
4. CI runs workspace formatting, all-target/all-feature Clippy, workspace tests,
   doctests, warning-free rustdoc, dependency-graph validation, PostgreSQL suites,
   and existing deployment/security checks.

## Remaining implementation plan

This section is the executable plan for closing the two remaining gaps: moving
process applications out of the compatibility root and reducing the temporary
Rust-source inspection ratchet from 83 registered tests to zero. Each tranche
must be independently mergeable and revertible. A tranche may move code and
tests, but it must not combine that move with a wire, schema, queue, filesystem,
or deployment-format change.

### R0: freeze the remaining dependency and test ledger

**Owner:** lead/integration agent. **Blocks:** R1-R4.

1. Generate an import ledger for `worker`, `api`, and `docker_driver`, including
   root modules, workspace crates, features, binaries, integration tests, and
   source-inspection tests that mention each application. For every import, record
   the destination package, prerequisite tranche, and whether it is production,
   development-only, or temporary. R1 cannot start with an unresolved root import.
2. Classify every imported root module as foundational policy, wire contract,
   persistence capability, application-owned integration adapter, or process
   composition. Give shared shutdown, observability, secret resolution, outbound
   HTTP policy, and startup-validation code an explicit destination. A narrowly
   named capability crate is allowed only when the ledger proves shared knowledge
   and a stable contract. Do not create a generic `common` crate; keep merely
   similar adapters application-owned. Root-owned composition may construct and
   pass capabilities or cancellation into an application, but application code
   must never call a root helper; extract a focused capability crate first when
   an application must initialize shared behavior itself.
3. Create documented, compiling empty-library skeletons for `control-worker`,
   `control-api`, and `control-driver`; each has a manifest, a crate-documented
   `src/lib.rs`, and workspace membership but no production API or implementation.
   Then extend `tools/check_control_domain_edges.py` to validate
   the exact allowed edge set above and the following forbidden edges before
   moving production code:
   foundational crate to application, application to compatibility root, and
   application to another application. The same metadata gate rejects `sqlx` and
   `anyhow` as normal dependencies of every application library package.
4. Snapshot all twelve binary names, queue names, generated OpenAPI output,
   extraction fixtures, migration checksums, and generation digest fixtures.
   Commit a machine-readable manifest of every migration filename and SHA-256
   byte digest plus the newest schema-release identifier. Snapshot each binary's
   normalized `--help`, accepted legacy invocations, invalid-argument stderr
   class, and exit code; record whether it is long-running and registers shutdown
   signals. Commit the exact unsafe-authority manifest for `control-driver-os`.
5. Partition the then-current 83 registered source-inspection tests into
   file-exclusive batches by replacement class (`E`, `P`, `T`, `D`, `B`, `F`,
   `C`, or `R`). The live ratchet now contains 48 tests.
6. Record every compatibility shim with its old path, owning replacement, known
   Rust/deployment consumers, compatibility class, and removal tranche. Internal
   unpublished re-exports require zero-consumer proof; externally supported paths
   require an explicit deprecation window; binary shims require deployment proof.

**Acceptance:** the generated ledger accounts for every production module and
registered source test and has no unresolved application imports; skeleton-package metadata
rejects every forbidden edge; migration and CLI manifests reproduce from the
current tree; all existing checks still pass without a production-code move.

### R0a: establish approved shared capabilities

**Owner:** lead/integration agent. **Runs only when:** the R0 ledger approves a
shared capability crate. **Blocks:** the first application that consumes it.

1. Create each approved crate as a compiling workspace member with a capability-
   specific name, exact allowed edges, crate documentation, and inherited lints.
2. Move the complete shared contract and its semantic tests before moving an
   application consumer. Keep process composition in the root: it constructs and
   passes capabilities or cancellation rather than exposing root helpers.
3. Add temporary documented root re-exports only for recorded consumers, then
   validate their directional root-to-foundation edges and removal gates.

**Acceptance:** every approved shared crate builds and tests independently; its
consumer list and edge set match the R0 ledger; no application has a root import;
no generic support crate or unassigned shared-runtime module remains.

`control-driver-os` is the one single-consumer exception to the normal shared-
capability rule because it creates a compiler-enforced unsafe boundary. R0a moves
descriptor-relative filesystem operations and systemd inherited-FD adoption into
its safe facade, registers every unsafe location, and permits the root driver code
to consume that facade through the single temporary edge recorded above. Fault
tests prove ownership transfer, descriptor validation, close behavior, and
hostile-path handling.

### R1: extract the worker application

**Owner:** worker application agent. **Files:** assigned exclusively from
`worker.rs`, `worker_config.rs`, `workers/**`, `operation.rs`, worker-owned
integration adapters, and the R0-assigned worker persistence vertical modules.

1. Create `crates/control-worker` with crate documentation, inherited workspace
   lints, and `deny(missing_docs)`. Its direct dependencies may point to
   `control-domain`, `control-contracts`, `control-persistence`, approved
   foundational capability crates, and external libraries, but never to
   `mb-control-plane` or another application crate. Production application crates
   must not depend on `sqlx`; test-only PostgreSQL harnesses may use it as a
   development dependency.
2. Move worker configuration parsing, queue ownership, lease orchestration,
   dispatcher policy, and handlers together. Before moving each handler, move its
   complete raw SQL/transaction workflow into the R0-assigned persistence
   capability without splitting transaction ownership. Preserve typed lease/checkpoint
   errors and keep library errors concrete with `thiserror`. The application
   package has no `anyhow` dependency; contextual `anyhow` errors remain in the
   root binary composition boundary until R4.
3. Keep worker-owned HTTP clients and provider adapters inside the worker crate
   unless R0 proves a genuinely shared contract. Pass narrow capabilities into
   handlers; do not recreate raw environment, pool, or dispatcher access. The
   worker owns the deployment-driver client adapter; `control-contracts` owns its
   wire protocol, while the driver owns only server transport and orchestration.
4. Change the root `worker` modules to temporary documented re-exports and keep
   `src/bin/control-worker.rs` as a thin shim calling `control_worker::run`.
5. Move unit tests with their owned code and keep PostgreSQL lease, checkpoint,
   terminal-cleanup, and tenant-fencing tests exercising the extracted crate.

**Acceptance:** both `cargo check -p control-worker --all-features --locked` and
`cargo test -p control-worker --all-features --locked` succeed independently;
metadata proves there is no worker-to-root or worker-to-application dependency;
the production dependency graph contains no worker-to-`sqlx` or worker-to-`anyhow`
edge and the worker
contains no raw SQL; queue and durable-operation
fixtures are unchanged; the worker binary and its ignored PostgreSQL suites
pass. The tranche can be reverted without changing persisted data.

### R2: extract the API application

**Owner:** API application agent. **Starts after:** R1 settles shared ownership.

1. Create `crates/control-api` and move API state, route composition, handlers,
   authorization, API error projection, and API-owned integration adapters.
   Before moving each handler, move its complete transaction and raw SQL workflow
   into the R0-assigned `control-persistence` vertical capability. Do not split a
   transaction across crates or expose a raw pool to the API.
2. Keep `SecretString` values at startup composition boundaries. Handler state
   contains only validated substates and narrow capabilities; it must not gain
   raw configuration, database URLs, provider tokens, or unrestricted pools.
3. Keep OpenAPI conversion in the API application so `control-domain` and
   `control-contracts` remain independent of `utoipa`. Preserve generated
   operation IDs, schemas, security declarations, and the checked-in web client.
4. Leave documented root re-exports only where an in-repository compatibility
   consumer still exists. Keep `control-api` and `control-openapi` root binaries
   as thin shims until deployment commands and image entrypoints pass.
5. Move route, role-matrix, timestamp, authentication, and API-state tests with
   their code. Cross-workshop rejection remains covered by executable HTTP and
   PostgreSQL tests. Move each integration target together with its recorded
   package owner, delete the obsolete root target, assert its new owner through
   metadata, and invoke it with an explicit `cargo test -p control-api --test
   <target>` command, including `-- --ignored` where applicable.

**Acceptance:** both `cargo check -p control-api --all-features --locked` and
`cargo test -p control-api --all-features --locked` succeed independently;
metadata shows no API-to-worker/root dependency and no production API-to-`sqlx`
or API-to-`anyhow` edge or raw SQL; generated OpenAPI and browser-client
diffs are empty; route authorization, tenant isolation, and API PostgreSQL gates
pass; both binary names and command lines remain unchanged.

### R3: extract the driver application

**Owner:** driver application agent, including the R0-assigned driver persistence
vertical modules. **Starts after:** R1 and R2 remove shared composition ambiguity.

1. Create `crates/control-driver` and move Docker/container orchestration,
   deployment-driver server transport, task supervision, recovery coordinators,
   and the startup/route-set/release typestate families. The worker-side client
   remains in `control-worker`; both sides use the `control-contracts` protocol.
   Move each driver SQL/transaction workflow into its R0-assigned persistence
   capability before moving its caller.
   Remove the temporary root-to-`control-driver-os` edge in the same change and
   replace it with the final `control-driver`-to-`control-driver-os` edge.
2. Preserve consuming typestate transitions. `Staging`, `Sealed`, and
   `PublicationStarted` handles must retain mandatory evidence; uncertain I/O
   continues to return recovery ownership and can never yield an old-state or
   disposable handle.
3. Move audited descriptor-relative filesystem code and systemd inherited-socket
   adoption behind the safe `control-driver-os` facade. `control-driver` and its
   binary packages forbid unsafe code. Every registered unsafe block retains an
   adjacent safety argument and remains covered by descriptor-ownership, socket-
   activation, and hostile-filesystem fault tests.
4. Keep `control-docker-driver` and `control-container-driver` root binaries as
   thin shims. Preserve socket activation, shutdown/drain order, image/runtime
   selection, generation names, permissions, marker bytes, selector targets,
   and digest preimages.
5. Move driver unit and fault tests with the implementation. Keep PostgreSQL
   publication/recovery suites and local Docker tests as integration gates.

**Acceptance:** both `cargo check -p control-driver --all-features --locked` and
`cargo test -p control-driver --all-features --locked` succeed independently;
metadata shows no driver-to-API/worker/root dependency and no production
driver-to-`sqlx` or driver-to-`anyhow` edge or raw SQL; all generation crash matrices and
golden digests pass; release builds contain both unchanged driver binaries; the
driver PostgreSQL and Docker CI lanes pass.

### R4: remove compatibility facades

**Owner:** lead/integration agent. **Starts after:** R1-R3.

1. Migrate every in-repository consumer to the owning workspace crate.
2. Remove an internal unpublished root re-export only when metadata and repository
   search prove its recorded consumer set is empty. An externally supported Rust
   path remains deprecated for the explicit window recorded in R0. Do not retain
   aliases solely to make old source-inspection tests pass.
3. Reduce the root library to process-independent compatibility composition, or
   remove it if no real consumer remains. The root package continues to own the
   twelve stable binary targets until release-binary CLI fixtures and every
   recorded deployment/image consumer pass a deliberate manifest migration. At
   that gate, move each extracted application's binary target into its dedicated
   binary-composition package under the same executable name and delete the
   corresponding root shim; deployment builds become package-qualified.
   Unextracted process binaries may remain root-owned.
4. Tighten the metadata gate to assert the final exact edge set and absence of
   application dependencies on the root or one another.
5. Create dedicated binary-composition packages for the extracted applications
   when their root shims retire. Each package contains only binary targets, keeps
   the existing executable names, and has a closed metadata allowlist consisting
   of its owning application plus explicitly recorded CLI/top-level error
   dependencies. It cannot depend on `control-persistence`, `sqlx`, or another
   application. The corresponding application library cannot depend on `anyhow`.
   Remove a thin-binary source scanner only after this dependency boundary exists.

**Acceptance:** the root facade has no domain, contract, persistence, worker,
API, or driver implementation; every application crate builds and tests alone;
all shim-specific removal gates pass; release-built binaries preserve names,
argument grammar/defaults, normalized help, stdout/stderr classes, and exit codes;
metadata proves every dedicated binary package has only its closed composition
edges and every application library is free of `anyhow`.

### R5: source-inspection burn-down

**Owner:** contracts/testing agent, with file-exclusive batches delegated in
parallel with R1-R4. A test is removed from
`tools/rust-source-scan-allowlist.tsv` only in the same change as its semantic
replacement.

1. Replace effect-order scans (`E`) with recording ports and injected failures
   that prove commit/authorization/effect order and short-circuiting.
2. Replace SQL, grant, RLS, and fence scans (`P`) with disposable PostgreSQL
   tests against actual functions, binds, roles, policies, and mutations.
3. Replace privacy/log scans (`T`) with captured tracing events checked against
   typed, closed, redacted fields.
4. Replace architecture and authority scans (`C`/`D`) with module privacy,
   compile-fail doctests, type-capability assertions, feature isolation, and
   `cargo metadata` edge checks.
5. Replace behavioral and filesystem scans (`B`/`F`) with public-capability
   integration tests and fault tests asserting bytes, permissions, selectors,
   digests, and recovery observations.
6. For dormant substrate (`R`), choose activation, explicit feature isolation,
   or deletion. A renamed source search is not a replacement.
7. Run the ratchet after every batch. It must decrease monotonically from the
   recorded 83-test R0 baseline (48 remain) to zero; additions and broadened
   target sets remain banned.

**Acceptance:** no test opens, includes, or searches Rust implementation source
to claim runtime or architectural correctness. At zero, delete only
`tools/rust-source-scan-allowlist.tsv`; retain
`tools/check_rust_source_scans.py` permanently and make CI run it with
`--require-zero`. That mode accepts no registry and fails on literal includes,
aliased or dynamic filesystem reads, and recursive `.rs` discovery. Checker
self-tests cover those cases and a permitted non-Rust fixture.

### Merge order and multi-agent ownership

1. The lead owns `Cargo.toml`, `Cargo.lock`, `src/lib.rs`, binary shims, metadata
   rules, merge order, and full verification. Other agents request these shared
   edits rather than modifying them concurrently.
2. After R0, one agent owns R1 while a contracts/testing agent burns down source
   tests in files outside the worker lane. No two agents own the same production
   file in a wave.
3. R2 starts after the worker handoff fixes shared-module ownership. R3 starts
   after both worker and API handoffs. Independent `P`, `T`, and dormant-code
   test batches may continue in parallel when their production files are not in
   an active extraction lane.
4. The lead integrates one tranche at a time and runs its focused gates before
   assigning the next shared-file lane. Full workspace, deployment, and
   PostgreSQL gates run at every application-crate boundary. The lead regenerates
   and validates the import, test-target, SQL, shim, and source-ratchet ledgers
   after each extraction so concurrent R5 work cannot leave stale ownership.

### Final completion gate

Completion requires all of the following at the same revision:

- `control-worker`, `control-api`, and `control-driver` compile and test
  independently and have no dependency on the compatibility root or each other.
- All foundational and application crates inherit workspace lints, have crate
  documentation, and pass warning-free rustdoc.
- `python3 tools/check_rust_source_scans.py --require-zero` and the checker's
  self-tests pass after the allowlist is removed; the permanent checker remains.
- All twelve binary names, deployment entrypoints, queues, migrations, wire
  fixtures, OpenAPI output, filesystem fixtures, and generation digests remain
  unchanged.
- The exact required CI statuses `rust-architecture`, `postgres-architecture`,
  `odoo-bridge`, `docker-recovery`, and `release-dry-run` pass for this revision.
  Historical or wave-boundary runs do not satisfy completion.

## Verification matrix

```console
bash tools/verify-rust-architecture.sh
bash tools/verify-postgres-suites.sh
cargo test --locked -p mb-control-plane --test bridge_compatibility -- --ignored --test-threads=1
bash tools/verify-docker-recovery.sh
bash tools/verify-release-dry-run.sh
```

`tools/verify-rust-architecture.sh` is a checked-in `set -eu` repository-root
aggregator. Its command registry runs, in order: formatting; dependency metadata;
the permanent zero-source-scan checker and its self-tests; the AST-based unsafe-
authority manifest checker; migration-manifest and CLI compatibility checks;
contract, secret, privacy, tenant scope, environment,
HTTP construction, log-safety, topology, and generated-client checks; then these
commands verbatim:

```console
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked -- --test-threads=1
cargo test --doc --workspace --all-features --locked
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --all-features --locked --no-deps
cargo build --workspace --all-targets --all-features --locked --release
git diff --check
```

`tools/verify-postgres-suites.sh` requires `CONTROL_TEST_DATABASE_URL` and
`CONTROL_TEST_ADMIN_URL`, reads the checked-in test-target ownership ledger, and
runs every ignored schema, persistence, startup-publication, API, worker,
scheduler, driver, tenant-isolation, and role-matrix target with an explicit
package and target, `--locked`, `--ignored`, and `--test-threads=1`. It fails if a
recorded target is absent or if an unregistered ignored PostgreSQL target exists.
The Odoo bridge, Docker/workspace recovery, and release dry-run scripts are
separate named required jobs because they need different service environments.

## Global definition of done

- Typed errors preserve lease authority, conflict, database, and domain semantics.
- Invalid stable generation states do not compile; uncertain durable outcomes
  enter recovery and cannot be disposed.
- No Rust-source substring test claims behavioral or architectural correctness.
- Extraction v1 has one canonical contract owner and unchanged wire fixtures.
- Worker handlers do not depend on the dispatcher; application crates are acyclic.
- SQL has an explicit capability owner and tenant access remains transaction scoped.
- Application libraries do not depend on `anyhow`; binary composition packages
  have closed dependency sets and contain no persistence or orchestration owner.
- Raw configuration and secret values never enter handler state or logs.
- Identified OS/data-driven panic paths are controlled errors, and the production
  panic/unwrap/expect exception inventory is empty.
- Public APIs have purposeful documentation and inherited lints.
- All current runtime, database, protocol, filesystem, binary, and deployment
  contracts remain compatible and the complete verification matrix passes.

## Principal risks and mitigations

- **Lost transaction semantics:** move one vertical use case at a time and add
  rollback/tenant-mismatch tests before deleting old code.
- **Fake/adapter divergence:** pair recording-fake tests with adapter and
  PostgreSQL integration tests.
- **Typestate hides uncertain I/O:** use typed transition errors around durable
  commit points; never return an old-state handle after an ambiguous mutation.
- **Shared DTO tests become tautological:** retain literal independent golden
  fixtures and HTTP end-to-end tests.
- **Parallel conflicts:** exclusive file ownership and small ordered merges.
- **Workspace/build regressions:** retain root shims, test clean builds and image
  entrypoints after each extraction.
- **Lint warning avalanche:** introduce individual lints only after cleanup and
  promote one at a time under the pinned Rust toolchain.
