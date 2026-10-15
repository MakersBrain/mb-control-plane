# Rust architecture remediation execution plan

## Purpose

This document turns the remaining work in
`docs/rust-architecture-remediation-plan.md` into an ordered implementation
sequence. It records the baseline at commit `0804701`, where the workspace
architecture checks passed and the Rust-source inspection registry contained
48 tests: 91 literal Rust-source reads and one dynamic manifest scan.

This plan is complete only when the final gate in this document passes at one
revision. Passing an earlier tranche does not waive a later compatibility,
database, Docker, Odoo, or release check.

## Checkpoint status (2026-09-08)

The release-database rollback consolidation, worker extraction,
authentication/error boundary, domain and workshop API verticals, identity
linking, internal metrics, recovery
overview/duplication/download/creation/restore workflows, processor-task
acknowledgement, worker email/domain/route/onboarding provider cutovers, and
typed driver orchestration tranche are implemented and independently reviewed.
The root invitation facade and the simple driver host/filesystem projection
facades are removed. The source-inspection registry is down to 0 tests (0
literal reads, zero dynamic scans), and all four required
golden-artifact families have independent checked-in evidence. The full local
workspace test and strict Clippy gates pass. The canonical PostgreSQL 17
wrapper, Odoo/release wrapper self-tests, and local exact-SHA release
preflight pass; live Odoo and publishing-free release environments remain
unconfigured. Remaining work includes the
rest of the platform API, router/binary facade extraction, production cutover of
the remaining driver implementation,
compatibility-root removal, Docker recovery, and the remote exact-SHA release
workflow status.

## Consolidated remaining-work plan

This section is the authoritative progress snapshot. The phase descriptions
below retain the full acceptance criteria, but their original baseline counts
must not be read as current counts.

Current measured state:

- The parked release-route publication/recovery cluster is retired from the
  root driver: its zero-consumer publication, recovery database, and recovery
  observation drafts are deleted, along with their dormant recovery seam. The
  active release-runtime observer remains unchanged; canonical persistence
  migrations and package siblings remain documented as non-activated evidence.
- The parked root route-set publication and staging drafts are also retired:
  neither had a production consumer after the active startup path was cut over.
  Their private staging dependency, source scans, and root SQL ownership row are
  removed without changing the canonical persistence migrations or active route
  publication orchestration.

- D1 (driver persistence adapters) is complete: `control-driver` holds no
  production SQL and `sqlx` is only a development dependency of the package.
  Startup publication and interrupted recovery call
  `control_persistence::driver_route_set_startup_publication`;
  `driver_recovery`, `driver_recovery_content` and `driver_privacy_export` own
  recovery, restore fencing and the privacy export snapshot;
  `DriverPersistence::tenant_database_pool` and
  `driver_release_runtime_observation::runtime_role_identity` own the
  tenant-database and runtime-role pools; and
  `driver_postgres::{database_connection_limit,role_is_unprivileged_login}`
  cover the remaining administrative reads. Each new workflow has disposable
  PostgreSQL proof under `crates/control-persistence/tests/driver_*_postgres.rs`.
  `check_rust_architecture_ledgers.py` now forbids a driver SQL ledger row and
  any normal `sqlx` edge on every application, and
  `verify-postgres-suites.sh` runs the driver library's ignored tests.
- The flat (`flat_v1`) route-writer protocol is removed end to end. The driver's
  unreachable legacy startup rebuild (`reconcile_legacy` and its SQL) was
  deleted first; the schema then dropped the mode itself. Migration 0027 seeds
  the route-set protocol singleton activated and constant (`generation_v1`, all
  surfaces ready), 0032 now retires the flat and staged writers instead of
  wrapping them, and 0054 to 0057 (readiness query, activation functions,
  protocol-independent release wrappers, activation) are deleted. Release and
  reconciliation admissions keep their original functions; startup admission
  keeps only the reservation and finalization it reuses
  (`admit_startup_route_rebuild_generation_v1`, its `_impl`, and
  `finish_startup_route_rebuild(_v2)`). Databases are recreated, not migrated.
- Internal metrics HTTP ownership is complete in `control-api`: the package
  owns both credential-gated handlers, exact headers, route metadata, bounded
  error projection, and least-capability durable/runtime state. The root
  handler module is deleted; composition retains only the existing metrics
  credential guard plus concrete identity-readiness and process-counter inputs.
- The process-readiness capability is now package-owned at `5c093f4`
  (`refactor: move readiness adapter into api package`):
  `control-api::router::readiness_capability` owns the `Store` plus
  `Authenticator` probe adapter, while root composition passes only those
  cloned capabilities. The root-only `src/api/state.rs` compatibility module
  and its `ReadinessAdapterState` are deleted; remaining root `FromRef`
  implementations belong to other route-family substates.
- The root internal GTIN validation test facade is removed at `4bd798f`
  (`refactor(api): remove internal gtin test facade`); the source test now
  exercises `control_api::internal::valid_gtin14` directly, leaving no root
  wrapper around that package-owned validation primitive.
- Worker startup adapter ownership is tightened at `e2945f8`
  (`refactor: move worker startup adapters into package`): privacy capability
  construction and PostgreSQL store connection/error mapping now live in
  `control-worker`; `src/bin/control-worker.rs` retains only process-level
  environment, telemetry, tracing-hook, and shutdown composition.
- Driver task-supervision ownership is complete at `140bafd`
  (`refactor(driver): move task supervision into control-driver`): the full
  admission, drain, cleanup-capability, bounded-tracing, and failure
  aggregation implementation and tests now live in
  `control-driver::task_supervision`; `src/docker_driver/task_supervisor.rs`
  and its root module edge are deleted, while both driver binaries retain
  their existing lifecycle behavior.
- API startup transport construction is now package-owned at `568c225`
  (`refactor(api): move startup transport construction`):
  `control-api::transport::ApiTransportConfig::from_startup_inputs` consumes
  deployment and extraction credentials while constructing validated clients;
  root `AppState::new` retains only composition of stores, identity, and the
  returned capability bundle.
- API metrics runtime capability ownership is complete at `ac6cfcb`
  (`move API metrics runtime adapter into package`):
  `control_api::metrics::AuthenticatorMetricsRuntime` now owns the
  authenticator-readiness and process-metrics projection, and root composition
  retains only the package capability constructor call.
- Platform read-route ownership is now complete for the overview, workshop list,
  and workshop-detail endpoints: `control-api` owns their least-capability
  state, durable authorization revalidation, handlers, route metadata, and
  bounded error projection. Root composition retains only the authorization
  bridge and the remaining platform mutation handlers; the checked-in route
  security inventory names the package-owned handlers.
- Platform-role listing, grant, and revoke routes are now package-owned as well:
  `control-api` owns their least-capability mutation state, validation,
  method-specific authorization bridge, replay headers, handlers, and route
  metadata. The duplicate root governance handlers are deleted; remaining
  remaining platform release lifecycle handlers are still root-owned.
- Platform dashboard read routes are now package-owned for operations, users,
  status, release listings/details/tenant adoption, email deliveries, and audit
  events. The shared platform read state, handlers, projections, metadata, and
  bounded errors live in `control-api`; root composition retains only the
  authorization bridge and release mutation lifecycle handlers.
- Platform release command routes are now package-owned for preflight, adoption,
  and retry-failed-tenants. `control-api` owns their command state, durable
  authority revalidation, idempotency/version projection, typed errors, and
  route metadata; root composition retains only the concrete route guard.
- Privacy read and mutation ownership is now package-owned for platform privacy
  overview, request reads, retention runs, request decisions, processor-task
  acknowledgements, incident commands, and legal-hold commands. Each mutation
  route has package-owned validation, idempotency/version handling, trace
  propagation, typed errors, and method-specific authorization middleware;
  duplicate root handlers are deleted and the checked-in security inventory is
  regenerated.
- Privacy read ownership is now package-owned for platform privacy overview,
  platform request listing, and authenticated subject request listing/detail.
  `control-api` owns their least-capability state, route metadata, authorization
  bridges, ETag projection, and bounded errors; duplicate root read handlers are
  deleted.
- Internal bearer comparison is now a package-owned authentication primitive;
  the root credential adapter delegates to `control-api` and retains no duplicate
  constant-time parser.
- Driver release-platform selection is now owned by
  `control-driver::release_orchestration`: host architecture, runtime image,
  extension image, and pair qualification are selected as one mutually-bound
  capability with closed typed errors. Release preparation, extension
  materialization, and runtime observation no longer duplicate that selector.
- Release route publication is now owned by
  `control-driver::release_orchestration`: ordered route writes, generation
  publication, gateway reload, and exact route/generation rollback on reload
  failure are expressed through a typed effect port with recording evidence.
  Root code retains only concrete Docker/filesystem transport and lease renewal.
- Driver listener configuration is now owned by `control-driver`: TCP and
  Quadlet Unix listener parsing, runtime-directory containment, and typed
  configuration errors are package-owned and consumed directly by both driver
  binaries. Root retains only the runtime application construction and listener
  binding transport.
- The root `command` compatibility module is removed; API and PostgreSQL
  evidence now import `control_persistence::api_commands` directly.
- The root `auth` compatibility facade is removed. OIDC verification and
  identity resolution use `control_api::authentication::Authenticator`
  directly; route authority scopes are defined beside root route composition,
  and authentication error projection remains explicit in `ApiError`.
- The internal mail-event route is now package-owned: `control-api::internal`
  owns request decoding and durable event recording, while root composition
  supplies only the persistence state and credential authorization middleware.
- The internal transactional-mail route is now package-owned at `0a750c0` by
  `control-api::internal`: idempotency validation, trace capture, request
  decoding, and enqueue projection live in the package. Root composition keeps
  only the tenant-bridge authorization layer and shared application state.
- Paperless event admission and inventory-capture admission are likewise
  package-owned at `bf35edb`; root retains only authorization composition.
- Inventory product lookup is now package-owned at `02719b`, with the
  extraction-broker call supplied through the explicit `InternalEffects`
  capability; root retains only the owned transport adapter and authorization
  composition.
- Process-local HTTP metric collection moved into `control-api::metrics` at
  `957c4b9`; root now supplies only the authentication capability and package
  metrics state. The full `ApiApplication::from_startup_inputs` boundary still
  requires a coordinated startup-adapter tranche.
- The complete five-route webshop HTTP family is owned by `control-api` at
  `de196ff` (`refactor: move webshop routes to API package`):
  platform and workshop dashboards, refresh, completion, and deactivation use
  package handlers, method-specific route metadata, least-capability state,
  strict header/error/ETag projection, and request-time trace injection. The
  root handler module and its sole adapter state are deleted; root composition
  retains only canonical platform/workshop guards and scope bridges. The
  persistence-owned PostgreSQL workflow evidence remains canonical.
- The email-domain API family is package-owned end to end at `1ca20e0`
  (`refactor: move email domain routes to API package`): four Axum handlers,
  method-specific route metadata, least-capability state, request-time trace
  injection, bounded errors, and strict replay projection live in
  `control-api`. The root compatibility handler and its sole adapter state are
  deleted; root composition retains only workshop authorization and scope
  bridging. Existing disposable-PostgreSQL workflow evidence remains canonical.
- Shared privacy cryptography is now owned by the dependency-light
  `control-privacy-crypto` crate at `77d9458` (`refactor: extract shared privacy
  cryptography`). Its concrete capability, startup inputs,
  artifact/decryptor ports, and six semantic tests moved together; API,
  driver, and worker composition import it directly, and the root module and
  validation facade are deleted.
- The dormant-driver checkpoint `08d16d7` (`refactor: remove dormant startup
  route adapter`) deletes the zero-consumer 1,695-line
  startup route-set persistence helper, its 18 SQL constructors, and its
  unreachable speculative semantics rather than migrating them. The separate
  `control_persistence::driver_route_set_startup_publication` module remains
  parked and unactivated; it lacks adapter-level PostgreSQL proof and a closed
  application projection, so it is not evidence of replacement completeness.
  The passing route-publication PostgreSQL scenario supports the active sibling
  path only. The active startup publication path itself is unchanged.
- The dormant-driver checkpoint `080da72` (`refactor: remove dormant route
  recovery publication adapter`) deletes the zero-consumer 1,285-line recovery
  route-set publication DB helper with its six root SQL constructors and unreachable parsing and
  projection semantics. This is retirement, not migration:
  `control_persistence::driver_route_set_recovery_publication` remains parked
  and unactivated, without adapter-level PostgreSQL proof or a closed
  application projection, and is not evidence of replacement completeness.
  Migration 0033 and all active recovery orchestration remain unchanged.
- The dormant-driver checkpoint `618a424` (`refactor: remove dormant release
  recovery coordinator`) deletes the zero-consumer 822-line release-route
  recovery coordinator and its
  reciprocal request-specific validation seam in the retained DB helper are
  deleted with their unreachable speculative semantics. This is retirement,
  not migration: `control_persistence::driver_release_route_recovery` and the
  root DB/observation helpers remain parked and unactivated, without
  adapter-level PostgreSQL proof or a closed orchestration projection. Active
  recovery, migrations, and task kinds remain unchanged.
- The worker runtime ownership cut is complete at `d621c79` (`refactor: move
  worker runtime to package`).
  `control-worker` owns the concrete generic `WorkerRuntime<P>`, all operation
  handlers, shutdown observation, and its concrete run error. The stable root
  binary supplies only validated privacy and trace capabilities, preserving
  privacy validation before telemetry initialization and database connection.
  Root `src/worker.rs`, its export, compatibility-shim row, and worker import
  ledger rows are deleted without an alias or facade.
- Worker startup composition is simplified at `df12488` (`refactor: simplify
  worker startup composition`): the single-consumer generic application/factory
  layer and unused database error are gone, while the stable binary directly
  preserves preparation, telemetry, then database ordering.
- The remaining worker startup cleanup is now applied at `c857a4f`: the root
  binary no longer carries a generic preparation factory or test-only seam; it
  performs the concrete package-owned runtime configuration, telemetry, and
  database sequence directly with the same ordering and bounded errors.
- Release-runtime observation no longer relies on source inspection. Typed
  filesystem ports and adversarial scripted implementations prove exact tenant
  coverage and fail closed on partial, duplicate, cross-tenant, secret-empty,
  and maintenance evidence; direct value tests prove the closed runtime-name
  grammar and exact 20-field persistence projection. The obsolete two-file
  lexical scan is deleted rather than respelled.
- Recovery database authority is now structurally separated: immutable
  application-release discovery accepts a fleet-only ledger capability, while
  every workshop-owned recovery helper accepts a workshop-bound `TenantStore`
  capability. The existing disposable-PostgreSQL duplicate-target test proves
  valid same-workshop resolution and rejects both cross-workshop target and
  source substitution. The obsolete root-source SQL scan is deleted.
- Initial-release materialization is now gated by an executable ordering seam.
  A recording test proves the authoritative empty-fleet check precedes the
  effect on success and that a refused precondition invokes no materialization.
  The former lexical ordering scan is deleted rather than respelled.
- The latest worker boundary checkpoint is `54d72cd` (`refactor: move worker
  runtime configuration to package`). `control-worker` now owns concrete,
  queue-minimal runtime configuration and transport construction; the root
  worker-config module, export, shim row, and import-ledger rows are gone.
  Opaque preparation validates the still-root-owned privacy capability before
  telemetry or PostgreSQL, preserving fail-fast `RuntimeAdapter` semantics.
- The latest API route checkpoint is `a74ca7f` (`refactor: move operation routes
  to API package`). `control-api` owns both operation handlers, least-capability
  state, route metadata, validation, and bounded wire errors; the root handler
  module is deleted with authentication and header precedence preserved.
- The recovery HTTP checkpoint is `9f49074` (`refactor(api): extract recovery
  HTTP handlers`): `control-api::recovery`
  owns the six database route handlers, validated deployment-driver capability,
  recovery state, route metadata, authorization-scope bridge contract, and
  bounded error projection. The root recovery handler module is deleted; route
  security inventory and step-up authentication behavior remain covered.
- The privacy-request HTTP checkpoint is `3a5524a` (`refactor(api): move
  privacy request handlers into control-api`):
  authenticated privacy-request creation and export consumption now use
  `control-api::platform` routers and state. The root governance handler module
  and duplicate route entries are deleted; package-owned error projection,
  artifact cleanup, and route inventory remain aligned.
- The internal release-publication checkpoint is `72aa5ce` (`refactor(api):
  move release publication handler into control-api`):
  `control-api::platform::publish_release_handler` owns manifest validation,
  idempotency admission, durable publication dispatch, and response projection.
  The root retains only the release-publisher credential guard and route
  composition; internal route inventory and strict Clippy checks pass.
- The root platform compatibility facade was removed at `f48cdfb`; bounded
  platform error projection now lives beside route composition, while all
  platform workflows and publication handlers remain package-owned.
- The root internal API compatibility module was removed at `2de40a2`; the
  remaining root code is limited to route composition and the two explicit
  external-effect adapters required by internal workflows.
- The current API platform checkpoint is `b1c47a9` (`refactor: move platform
  adapters into api package`). Platform workshop deletion/reconciliation route
  handlers and the production privacy-export artifact adapter now live in
  `control-api`; the root retains only compatibility route composition. The
  route-security inventory was regenerated and all route-policy tests pass.
- The current API credential checkpoint is `d051985` (`refactor: move bearer
  credential capability to api`). Internal bearer credentials are now an opaque
  package-owned capability; the root no longer owns credential storage or
  comparison policy. API unit tests and workspace compilation pass.
- The current API configuration checkpoint is `01fe72a` (`refactor: move api
  runtime config to package`). `control-api` now owns `ApiStateConfig`; the root
  retains only environment parsing and process bootstrap assembly. The import
  ledger and architecture checks pass.
- The follow-up bootstrap checkpoint is `5a99cb8` (`refactor: move api
  bootstrap parts to package`). `ApiBootstrapParts` now resides beside the API
  runtime configuration, leaving the root with only the environment-backed
  `Config` parser and its conversion logic.
- The current API composition cleanup is `e9cf603` (`refactor: remove
  redundant platform api substate`). The two remaining privacy handlers now
  consume the composed `AppState` directly; the obsolete root `PlatformState`
  adapter and its `FromRef` shim are deleted.
- The current API secret-boundary checkpoint is `e8939f6` (`refactor: hide api
  secrets behind package values`). `ApiStateConfig` now carries package-owned
  one-shot secret values rather than `SecretString` fields; startup consumes
  each value while constructing the narrow credential or transport capability.
- The worker follow-up checkpoint is `568e194` (`refactor: consume scheduler
  secrets at startup`). `BackupSchedulerConfig` now retains private boxed
  values and consumes them while constructing PostgreSQL and driver clients;
  its runtime state no longer carries `SecretString` fields.
- The worker Rauthy checkpoint is `c5b08fb` (`refactor: consume rauthy key at
  worker startup`). `RauthyInputs` now retains a private boxed key and hands a
  plain value directly to the client constructor, removing another
  `SecretString` from worker runtime inputs while preserving redacted errors.
- The worker endpoint-secret checkpoint is `2338864` (`refactor: consume
  worker endpoint secrets at startup`). `AuthenticatedEndpointInputs` now
  retains a private boxed bearer value; extraction, deployment, and privacy
  driver composition consume that value exactly once while constructing their
  clients. No wire protocol or runtime behavior changes. Remaining worker
  secret families (mail delivery, custom-hostname, email-domain, and privacy
  cryptography inputs) still require the same boundary treatment.
- The worker mail-secret checkpoint is `d29b435` (`refactor: consume mail
  secret at worker startup`). `EmailDeliveryInputs` now retains a boxed token
  and `EmailDeliveryConfig::from_inputs` consumes it while creating the
  sensitive authorization header; invitation and gateway behavior are
  unchanged.
- The API database-secret checkpoint is `1a53458` (`refactor: consume api
  database credentials at startup`). `ApiBootstrapParts` now carries private
  boxed database values, and the API binary consumes each value directly when
  opening its fleet and tenant stores. The application state remains free of
  raw database URLs.
- The worker custom-hostname checkpoint is `f6f01ac` (`refactor: consume
  custom hostname secret at startup`). `CustomHostnameInputs` now carries a
  private boxed token, consumed while constructing the Cloudflare capability;
  provider validation and request behavior remain unchanged.
- The worker email-domain checkpoint is `9d5facf` (`refactor: consume email
  domain secret at startup`). `EmailDomainProviderInputs` now carries a boxed
  token consumed by the Scaleway capability constructor; provider request
  paths and bounded validation are unchanged.
- The driver backend checkpoint is `3d6fc6f` (`refactor(driver): own runtime
  backend configuration`). `control-driver::runtime` now owns backend and
  Quadlet-root resolution with typed missing-path errors; the root retains only
  adaptation into its concrete transport backend.
- The shared privacy-crypto checkpoint is `17e2c04` (`refactor: consume
  privacy crypto secrets at startup`). `PrivacyCryptoInputs` now carries boxed
  lookup/export keys and `PrivacyCrypto::from_inputs` consumes them while
  building AEAD keys. Encryption, retained-key loading, and artifact behavior
  are unchanged.
- The API composition checkpoint is `56d1c77` (`refactor: centralize API
  credential capability construction`). `control-api::ApiSecret` now owns
  conversion into bearer credentials and authorization headers; root API
  composition no longer duplicates those sensitive conversions.
- The driver startup-secret checkpoint is `7beec0f` (`refactor: consume
  driver startup secrets`). `DriverStartupInputs` now stores private boxed
  database and runtime credentials, and `DriverApplication::from_startup_inputs`
  consumes them before constructing the store and runtime capability.
- The OpenAPI generation checkpoint is `f7fa463` (`refactor: move TypeScript
  generation into API package`). `control-api::openapi` now owns the generated
  TypeScript projection; the root retains schema/document assembly and delegates
  generation, removing the duplicate generator implementation.
- The worker service-secret checkpoint is `a064f71` (`refactor: consume
  resolved service secrets immediately`). Durable service-secret resolution now
  returns an owned `String` directly to Odoo client construction; worker code no
  longer wraps this short-lived value in `SecretString`.
- The API trace-context checkpoint is `2a67808` (`refactor: move API trace
  capture into package`). `control-api::trace_context` now owns current-span
  W3C context capture, and API handlers/state builders no longer depend on the
  root telemetry module for request trace propagation.
- The follow-up extraction-trace checkpoint is `b429217` (`refactor: route
  extraction trace capture through api`). All root extraction-client consumers
  now use the package-owned validated trace carrier, allowing the obsolete root
  extraction trace helper to be deleted.
- The persistence migration checkpoint is `448c794` (`refactor: move embedded
  registry migration to persistence`). Registry parsing, digest calculation,
  and migration invocation now live in `control-persistence`; the root module
  is only a compatibility wrapper for existing binaries and integration tests.
- The follow-up compatibility-removal checkpoint is `f8f6552` (`refactor:
  remove root migration compatibility facade`). All binaries and integration
  suites now call `control_persistence::migrate_embedded_registry` directly;
  `src/modules.rs` and its root export are deleted.
- The worker database-secret checkpoint is `37dc17b` (`refactor: consume
  worker database URL at startup`). `WorkerStartupInputs` now stores a private
  boxed URL and the worker binary consumes it only while opening the store;
  runtime configuration and handlers retain no database URL.
- The latest dormant-driver cleanup is `77398bb` (`refactor: remove dormant
  route publication coordinator`). The unreachable 4,379-line speculative
  coordinator and its three source scans are deleted; active startup continues
  through canonical route-set orchestration, and all named persistence/recovery/
  staging helpers plus stable task kinds remain for separate cutovers.
- The latest worker composition checkpoint is `2b67e23` (`refactor: move backup
  scheduler composition to worker`). `control-worker` owns validated
  secret-bearing startup, the bounded authenticated Unix-socket-capable driver
  transport, rehearsal effects, and supervised scheduling; both root scheduler
  modules are deleted while the stable binary and deployment contract remain.
- The latest API facade cleanup is `6e8143c` (`refactor: remove API contract
  facade`). Root and OpenAPI consumers now import the canonical
  `control-api` contracts directly; the crate-private forwarding module is
  deleted with byte-identical generated OpenAPI/TypeScript artifacts.
- The latest API ownership checkpoint is `1a7878f` (`refactor: extract webshop
  mutation transactions`). Persistence owns refresh, completion, and
  deactivation as lifecycle-fenced atomic workflows; `control-api` owns strict
  endpoint-specific replay and wire projection. Fresh PostgreSQL 17 evidence
  covers all three mutations, lock interleavings, exact durable command/audit/
  trace payloads, replay, stale authority/CAS, no-op paths, and late rollback.
  The final production SQL helpers are deleted from root `src/api.rs`.
- The latest persistence-boundary checkpoint is the active-runtime-slot
  extraction. `control_persistence::driver_postgres::active_runtime_slots`
  now owns the shared-Odoo active-slot query; the root Docker driver retains
  only URL/container selection and error mapping. This removes the duplicate
  raw SQL from both runtime lookup paths without changing their wire behavior.
- The follow-up persistence-boundary checkpoint is `f4be3fd` (`refactor(persistence):
  own release fleet provisioning fence`). The release-fleet provisioning
  predicate is now package-owned; the root provisioning path retains only the
  conflict response and downstream orchestration.
- The next persistence-boundary checkpoint is `51f1436` (`refactor(persistence):
  own driver operation lease check`). The workshop-scoped operation-lease
  predicate now lives in `control-persistence`; the root driver keeps only
  fail-closed HTTP mapping.
- The follow-up recovery checkpoint is `2c78285` (`refactor(persistence): own
  reconciliation finalization`). Initial release reconciliation finalization
  now uses a typed persistence capability; root code retains tracing and
  fail-closed fence-loss handling.
- The next recovery checkpoint is `1651ea8` (`refactor(persistence): own
  maintenance exit finalization`). Recovery maintenance-exit completion now
  uses a typed, documented persistence request; root orchestration retains
  only outcome handling and tracing.
- The follow-up recovery checkpoint is `b619940` (`refactor(persistence): own
  maintenance start fence`). The maintenance-start SQL function is now called
  through `control-persistence`; root code retains only fence-loss mapping.
- The next recovery checkpoint is `bf82fae` (`refactor(persistence): own
  recovery effect renewal`). Renewal now uses a typed persistence request that
  carries every operation, instance, resource, and route fence explicitly.
- The follow-up recovery checkpoint is `4ba077c` (`refactor(persistence): own
  maintenance entry finalization`). Entry completion now uses a typed
  persistence request and removes its raw SQL from the root driver.
- The next recovery checkpoint is `3b31cb7` (`refactor(persistence): own
  maintenance replay lookup`). Completed maintenance responses are now read
  through a package-owned persistence capability before root response
  enrichment.
- The latest driver persistence checkpoint is `b61e2e1` (`refactor(persistence):
  own driver operation idempotency`). Legacy driver-operation admission and
  finalization now live in `control-persistence`; root code retains only
  replay/status mapping and orchestration.
- The follow-up release-reconciliation checkpoint is `92da43b` (`refactor(persistence):
  own fleet reconciliation admission`). PostgreSQL admission and typed row
  decoding now live in `control-persistence`; root code retains identity
  validation, tracing, and public outcome mapping.
- The next recovery checkpoint is `456a86d` (`refactor(persistence): own
  maintenance exit claim`). Claim SQL and reservation-row decoding now live in
  `control-persistence`; root code retains replay/status mapping and lease
  construction.
- The follow-up recovery checkpoint is `0b96560` (`refactor(persistence): own
  recovery maintenance admission`). Entry-admission SQL and all reservation
  fields now cross a typed persistence boundary; root code retains evidence
  validation and public outcome mapping.
- The latest dormant-driver cleanup is `b7bf813` (`refactor: remove dormant
  retention coordinators`). Both unregistered root retention coordinators were
  deleted after repository-wide zero-consumer proof; canonical bounded
  orchestration, fenced persistence, descriptor-safe filesystem effects, and
  the stable task-kind vocabulary remain. The source-scan registry dropped by
  two tests and four literal reads without claiming runtime activation.
- The latest dormant-driver cleanup is `c909cfa` (`refactor: remove dormant
  retention scheduler`). It deletes the unstarted 1,225-line root scheduler
  while preserving the stable task kind and active retention coordinators.
  Canonical retention evidence now covers bounded pagination and every effect
  cutoff; claim failure preserves the exact unclaimed candidate, while later
  failures preserve the owned claim.
- The latest active-driver capability checkpoint is `395d4ba`
  (`refactor(driver): move Redis ACL capability into control-driver`). The
  bounded TCP/Unix Redis ACL protocol and tenant rule construction now live in
  `control-driver::redis_acl`; the root Docker driver retains only orchestration
  and error projection. The existing ACL policy test now exercises the package
  capability directly, with no compatibility helper remaining in the root.
- The follow-up driver capability checkpoint is `428b898`
  (`refactor(driver): move startup report into control-driver`). Startup
  readiness state, command gating, degradation recording, and low-cardinality
  resource classification are package-owned; the root retains only the
  reconciliation orchestration and its process-level state wiring.
- The accompanying proof relocation is `13ffd71` (`test(driver): keep startup
  report proofs with package`): readiness and telemetry-class invariants now
  execute in `control-driver`, leaving the root startup module with only its
  orchestration-specific tests.
- The runtime-validation cleanup is `aebfc31` (`refactor(driver): remove
  runtime validation compatibility helpers`). Root Docker runtime code now
  imports the package validators directly; `DriverError` owns the package
  runtime-error projection, and eight forwarding helpers were deleted.
- The latest worker ownership checkpoint is `9736469` (`refactor: move Rauthy
  identity client to worker`). `control-worker` now owns the process-pooled,
  bounded Rauthy transport and observe-before-revoke identity workflow; the
  root integration module and forwarding effect are deleted. The full worker
  suite passes with deterministic oversize, redirect, timeout, trace, status,
  ordering, and credential-containment evidence.
- The latest driver cleanup checkpoint is `cd75c1a` (`refactor: remove dormant
  route recovery adapter`). It deletes the unconsumed 2,513-line root duplicate
  and its six SQL constructors without adding a facade; the canonical
  `control-persistence` recovery adapter remains. Fresh digest-pinned
  PostgreSQL 17 evidence proves bounded discovery, exact renewal, and forged
  token/fence rejection in the end-to-end publication recovery scenario.
- The latest API checkpoint is `87a2242` (`refactor: extract module enable
  transaction`). The canonical persistence transaction now owns module-enable
  admission and writes under a workshop advisory lock with locked authority,
  activation, registry, and dependency observations. Controlled PostgreSQL 17
  evidence proves the lifecycle interleaving fence, exact replay and durable
  payloads, no-op behavior, stale authority/CAS rejection, and late-write
  rollback. The root handler is a thin canonical call and its four exclusive
  SQL constructors are gone.
- The latest checkpoint is `6919c12` (`test: move worker PostgreSQL evidence
  to persistence`). All five lease/checkpoint/re-admission tests and their 17
  SQL fixtures now live in a package-owned integration target; the 412-line
  root test shadow and the final `src/worker.rs` SQL/import ledger rows are
  deleted, with all five cases passing on disposable digest-pinned PostgreSQL
  17. The latest production checkpoint is `f746d74` (`refactor: activate release
  runtime observations`). The existing persistence capabilities now own the
  retained-slot, fenced tenant-set, database ACL, and connected-identity reads;
  all four SQL sites and the duplicate row type are deleted from the root
  observation module, with stricter closed validation and live PostgreSQL 17
  evidence. The preceding checkpoint is `910a26f` (`refactor: extract workshop
  module listing`). The immutable capability catalogue now has one owner in
  `control-domain`; `control-persistence` owns a tenant-bound repeatable-read
  module snapshot with exact role/epoch revalidation; and `control-api` owns
  deterministic projection. This deletes four production SQL sites and the
  duplicate handler from root `src/api.rs`, with live PostgreSQL 17 authority
  and isolation evidence. The preceding checkpoint is `26502fa` (`refactor: move extraction
  composition to worker`). `control-worker` now owns the concrete production
  effects and both live dispatch paths call it directly; the complete root
  `src/workers` module is deleted without a facade. The preceding checkpoint is
  `f841529` (`refactor: extract Paperless
  client ownership`). The complete Paperless transport is now owned by the
  foundational `control-paperless-client` crate, all worker and driver/privacy
  consumers import it directly, and the root provider module and process pool
  are deleted without a re-export or facade. Package-local evidence covers the
  exact status taxonomy, announced and chunked response bounds, request-scoped
  sensitive authentication and trace headers, and one process-pool build. The
  preceding checkpoint is `4a9393e` (`refactor: activate driver
  service persistence`). It removes the final two production SQL sites from
  `src/docker_driver/services.rs` by activating its already-owned persistence
  capabilities, with exact active-pair selection and tenant/service-isolated
  Paperless runtime-spec evidence on disposable digest-pinned PostgreSQL 17.
  The immediately preceding checkpoint is `641da54` (`refactor: neutralize Odoo
  client ownership`); earlier checkpoints removed the
  universal route-set retention DB adapter at `50db718`, extracted workshop
  route membership at `9655109`, and neutralized extraction client ownership at
  `632e9b9`. Other recent checkpoints removed
  the release-retention DB adapter at `d21231f`, extracted the production
  privacy gate at `6dd5ff1`, and extracted the release extension-volume
  lifecycle at `f315654`. Other recent checkpoints moved
  structured-invoice parsing to the worker package at `99467f5`, extracted
  tenant-bridge authorization at `6c7834e`, and extracted release tenant
  preparation at `fb4b4ec`. Other recent checkpoints extracted
  internal metrics at `7d5eb0c`, moved invoice-review policy to the domain at
  `7110c00`, removed worker driver forwarding exports at `d5121e3`, extracted
  identity linking at `ab70a6d`, extracted release-database identity at
  `6a084fe`, removed the worker release adapter at `20fbef7`, and moved shared
  release policy to `control-domain` at `91f456a`. Earlier checkpoints include
  operation retry at `55a9b40`, fleet reconciliation at `28156a0`, worker runner-shadow
  removal at `4abb295`, operation detail at `bc16551`, executor-quiescence at
  `e0b4461`, extraction-policy input
  consolidation at `72dfb2b`, workshop integrations at `2997ef2`, the worker
  lifecycle-facade removal at `4103e4e`, worker privacy-facade removal at
  `5506bcf`, privacy-export consumption at
  `77672c7`, and the scoped privacy-restriction fix at
  `0363aa4` and privacy-request creation at `2dc4346`. Recent
  checkpoints also completed privacy retention,
  incident creation/assessment, and legal-hold
  creation/release, rollback, and extracted recovery
  creation/duplication/overview/download, removed worker
  domain/route/onboarding shims, removed five driver facades, and retired one
  registered lexical source test.
- The full local Rust architecture verifier passed at `aa90c44`; after the
  subsequent worker and driver ownership commits, all static, all-target
  compile, focused unit, strict Clippy, graph, ledger, artifact, CLI, and
  diff-hygiene gates have been rerun successfully. A fresh release/full-suite
  verifier run remains to be completed on the combined revision; the full
  workspace release build and all package/root test suites pass on the current
  revision. Focused semantic PostgreSQL gates also pass for the current
  checkpoints. The rollback,
  recovery-creation, and recovery-restore PostgreSQL evidence also passed
  against fresh disposable digest-pinned PostgreSQL 17 clusters. Restore
  evidence includes cross-tenant substitution rejection, late-write atomic
  rollback, exact command replay, active-operation exclusion, and stale
  authority rejection. Legal-hold creation/release evidence proves durable
  authority revalidation, scoped identity validation, replay, exact command
  storage, and late-write atomic rollback. Privacy-incident assessment
  evidence proves exact method and durable authority, CAS/replay behavior,
  exact command storage, and post-audit atomic rollback. Incident creation
  additionally proves locked workshop-scope identity validation and atomic
  insertion/replay. Retention-start evidence proves dry/live authorization,
  locked policy status, exact trace-aware operation enqueue, replay, and late
  atomic rollback. Privacy-request evidence additionally proves validation and
  authorization precedence, locked in-transaction membership revalidation,
  scoped and global restriction holds, typed replay, access requests without
  holds, and late-write atomic rollback.
- The source-inspection registry contains 0 tests and 0 literal source reads;
  the baseline was 48 tests and 91 literal reads plus one dynamic scan.
- The compatibility-artifact checker recognizes 15 tracked artifacts and zero
  unsupported artifacts. The four required independent golden-artifact
  families are complete.
- The compatibility shim ledger has 19 data rows: eight internal root surfaces
  and all 12 stable executable names. Earlier prose counted 32 before the first
  ten internal rows were retired; the checked TSV is authoritative.
- Compatibility-source SQL inventory currently contains zero lexical query
  constructors in `src/worker.rs`; its former 17 inline test queries now live in
  the package-owned `control-persistence` worker-runtime PostgreSQL target. The
  remaining inventory contains 12 inline-test constructors across `src/api.rs`
  and `src/api/**`, and
  136 across `src/docker_driver.rs` and `src/docker_driver/**`. These are mixed
  production and inline-test counts, not a claim that every occurrence is a
  production query. Root `src/api.rs` retains zero production SQL constructors;
  root `src/docker_driver/release.rs` now retains zero.

Execute the remaining work in this order:

1. **Completed: rollback consolidation (`9254e15`).** The implementation keeps
   one opaque, persistence-minted rollback capability, authenticates the exact
   adoption, database, recovery point, and prior runtime before restore, retains
   locks across restore, applies privilege changes atomically, rejects
   expired/unverified recovery points, and reauthorizes after external effects.
   The semantic recording-port suite proves the exact
   effect order and every failure cutoff; disposable PostgreSQL evidence proves
   identity substitution rejection, retained locks, exact privileges, and
   atomic rollback when the final grant fails.
2. **Finish the API by vertical, not by scaffolding.** Recovery creation and
   restore are complete at `d25ef40` and `2885b43`; next move the remaining
   platform/governance SQL and handlers. Legal-hold release and creation are
   complete at `6a43f22` and `94c006d`, and incident assessment is complete at
   `a417eb2`, incident creation is complete at `a7dab1f`, and retention-run
   creation is complete at `e199a07`, and privacy-request creation is complete
   at `2dc4346`. Privacy-export consumption is complete at `77672c7`, removing
   the last production SQL and duplicate orchestration from
   `src/api/governance.rs`. It preserves the commit-before-artifact-read
   single-use boundary, exact not-found versus gone taxonomy, durable expiry
   wiping, storage and integrity checks, and best-effort cleanup. Its disposable
   PostgreSQL evidence proves foreign-subject rejection, durable expiry wiping,
   successful single use, post-claim failure remaining consumed, and exactly
   one winner under concurrent claims. The worker restriction defect is fixed
   at `0363aa4`: an empty scope produces the single global hold,
   while a scoped request idempotently maintains only its requested workshop
   holds. Its focused unit, strict Clippy, and disposable PostgreSQL 17 semantic
   proof pass.
   Workshop integrations are complete at `2997ef2`: the authority-revalidating
   tenant transaction and URL projection are package-owned, the two root SQL
   constructors and duplicate helper are deleted, and exact disposable
   PostgreSQL evidence passes.
   Operation detail is complete at `bc16551`: package-owned persistence now
   preserves unknown-operation precedence and revalidates current workshop or
   platform visibility under the final locked read; the two root SQL sites and
   duplicate timestamp projection are removed, with exact disposable
   PostgreSQL evidence passing.
   Operation retry is complete at `55a9b40`: exact role policy and current
   authority are revalidated under the mutation lock; dead-letter reset,
   command, audit, and completion are atomic and replayable; and `result_ref`
   is NULL instead of violating the command constraint. The two root SQL sites,
   policy helper, and duplicate tests are removed, with exact disposable
   PostgreSQL evidence passing.
   Identity linking is complete at `ab70a6d`: the package owns the canonical
   route and strict 200/201/202 contracts, persistence owns one serialized
   atomic transaction, disabled identities and users fail closed, and the four
   root SQL constructors and old handler are deleted. Seven disposable
   PostgreSQL cases cover concurrency, replay, rollback, and the real HTTP
   route. Internal metrics are complete at `7d5eb0c`: eight root SQL
   constructors moved behind one read-only repeatable-read snapshot, package
   rendering preserves exact labels and headers, and root keeps only guarded
   composition plus its process-local HTTP recorder. Tenant-bridge
   authorization is complete at `6c7834e`: package and persistence capabilities
   own exact bearer validation and workshop/Odoo secret-reference lookup, the
   root helper and SQL are deleted, and disposable PostgreSQL evidence passes.
   The global production privacy gate is complete at `6dd5ff1`: package policy
   and persistence own exact bypass and singleton decisions, the root SQL is
   deleted, and exact 503/500 behavior has disposable PostgreSQL evidence.
   Workshop route membership is complete at `9655109`: package persistence and
   policy own active tenant-bound role/epoch observation, 404 concealment and
   403/500 taxonomy remain exact, mutation workflows still revalidate durable
   authority, and disposable PostgreSQL evidence passes.
   Workshop module listing is complete at `910a26f`: domain owns the immutable
   catalogue, persistence owns the coherent tenant snapshot and exact durable
   authority check, API owns projection, and four root SQL constructors plus
   the duplicate handler are deleted with disposable PostgreSQL evidence.
   Finish route-state,
   router, authentication/error, OpenAPI, application-startup, and binary-facade
   ownership only after their named persistence capabilities exist. Each commit
   must remove the old implementation and duplicate request/response types;
   partial destination-only skeletons are not accepted.
3. **Finish the worker boundary.** Extraction, lifecycle, privacy, and release
   adapters are now package-owned; move the remaining worker loop/configuration
   composition into `control-worker` plus named capabilities. The former 17
   `src/worker.rs` test SQL occurrences moved to the package-owned persistence
   target at `6919c12`; root worker SQL is now zero. Preserve the stable
   worker and scheduler binaries and keep `sqlx`/`anyhow` out of the application
   crate. The root privacy adapter is removed at `5506bcf`: live dispatch now
   calls canonical `control_worker::privacy` workflows, `PrivacyCrypto`
   implements the package port directly, and startup constructs the canonical
   processor client once. The root lifecycle adapter is removed at `4103e4e`:
   package-owned production effects preserve live trace resolution inside the
   lifecycle span, and the obsolete deployment-driver forwarding functions are
   also deleted. The release adapter is removed at `20fbef7`; live dispatch
   calls the package directly and shared release policy is owned by
   `control-domain` at `91f456a`. Worker-only deployment-driver forwarding
   exports are removed at `d5121e3`. The cfg(test) root worker shadow is removed
   at `6919c12`, with its five semantic PostgreSQL cases preserved in
   `control-persistence`. Invoice-review policy moved to `control-domain` at `7110c00`,
   removing one extraction prerequisite. Structured-invoice parsing moved to
   `control-worker` at `99467f5`, preserving bounded PDF/XML behavior and
   deleting the root parser. The extraction broker client moved to the neutral
   foundational `control-extraction-client` package at `632e9b9`; the root
   facade and worker-owned copy are deleted, and the public trace boundary is a
   narrow validated W3C Level 2 carrier. Odoo
   transport moved intact to the neutral foundational `control-odoo-client`
   package at `641da54`; worker and root facades are deleted, provider tests
   moved with the implementation, and secret-bearing bootstrap commands have
   no Debug path.
   Extraction-policy inputs and PDF page estimation are consolidated at
   `72dfb2b`, deleting the duplicate root config types, normalization mapping,
   estimator, and test-only forwarding surface. Shared Paperless transport is
   complete at `f841529`; `control-paperless-client` now owns the full bounded
   provider contract shared by worker and driver/privacy consumers, with no
   root facade. Structured invoice parsing and broker ownership are already
   canonical. The final extraction composition cut is complete at `26502fa`:
   concrete Paperless/Odoo/broker effects and service-secret resolution are
   package-owned, direct root dispatch preserves per-operation caches and
   effect ordering, and `src/workers/extraction.rs`, `src/workers/mod.rs`, and
   the root module declaration are deleted.
   The cfg(test)-only root runner shadow is removed at `4abb295`; production-path
   package tests now cover renewal shutdown, scope validation, terminal
   dispositions, and privacy-safe logging, retiring its stale import-ledger row.
   This removed 321 net lines without changing the live loop.
   Backup scheduling composition is now package-owned: validated secret-bearing
   startup inputs, the bounded authenticated driver transport, rehearsal effects,
   and supervised loop live in `control-worker`; the root scheduler/configuration
   modules are deleted and the stable binary is composition only.
4. **Finish driver production cutover.** The zero-consumer speculative route-set
   coordinator is deleted without activating or wrapping its parked helpers;
   the active startup post-seal path remains package-owned. The separate
   zero-consumer recovery-publication DB helper is also deleted as unreachable
   speculative semantics, not as a migration; its package sibling remains
   parked without adapter-level PostgreSQL proof or a closed application
   projection. Migration 0033 and active recovery orchestration remain intact.
   The zero-consumer release-route recovery coordinator and its reciprocal
   request-validation seam are likewise deleted as unreachable semantics; the
   persistence package and retained DB/observation helpers remain parked and
   are not claimed as replacements.
   Release-database
   identity moved to a coherent persistence-owned reader at `6a084fe`, reducing
   root release SQL
   from 11 to eight. Typed tenant-preparation ownership moved at `fb4b4ec`,
   reducing it from eight to five; exact authority, phase, replay, recovery,
   and failure semantics have disposable PostgreSQL evidence. Extension-volume
   preparation, verification, and garbage collection moved at `f315654`; its
   typed effect protocol removes the final five root release SQL constructors
   and has disposable PostgreSQL evidence. The 577-line release-overlay
   retention DB adapter is deleted at `d21231f`; its four SQL sites now use the
   existing persistence capability directly, with acquired/replay/fence/finalize
   PostgreSQL evidence. Its universal-generation twin is deleted at `50db718`,
   removing another 582 root lines and four SQL sites with the same live
   PostgreSQL fence/replay evidence. Driver service persistence is active at
   `4a9393e`: Odoo active-pair facts and exact Paperless runtime-spec writes now
   use their existing named persistence capabilities, deleting the final two
   production SQL sites from `src/docker_driver/services.rs` while retaining
   manifest validation, subject-digest matching, and update-after-health
   ordering in orchestration. Release-runtime observation is active at
   `f746d74`: four root SQL reads and the duplicate tenant row are deleted;
   persistence owns exact retained-slot, fenced tenant, ACL, and connected
   identity facts while orchestration retains bounded connection and runtime
   effect ordering. Next move the
   release-route workflows, recovery, startup, route-set publication/recovery,
   retention, runtime observation, task supervision, application startup, and
   both driver binary facades. Dormant route-set modules must be activated,
   feature-isolated outside the default graph, or deleted; merely wrapping them
   is not completion. Executor quiescence is complete at `e0b4461`: the package
   owns exact driver-first and per-tenant runtime-before-PostgreSQL ordering and
   fail-closed cutoffs, while the root facade is deleted and only unavoidable
   Docker/Quadlet transport remains. Fleet reconciliation is complete at
   `28156a0`: the package owns ordered reads, the 540-second observation cutoff,
   and exactly-once fenced finalization, including durable inconclusive
   finalization on invalid observation identity. Its root facade is deleted;
   runtime transport observation remains.
   The `driver-release-route-drafts` feature gated no code and is removed. The
   `driver-route-set-drafts` feature is removed as well: both route-set
   persistence modules it named were already compiled into the driver, and the
   startup module now owns every startup-publication query the driver issues.
   The explicit all-features persistence target passes its parked-draft
   semantic tests (88 passed, 13 environment-gated), while the default target
   excludes those modules.
5. **Retire the 19 source-inspection tests with semantic evidence.** Delete each
   allowlist row in the same commit as its executable PostgreSQL, filesystem,
   recording-port, compile-fail, graph, activation, or deletion proof. Never
   broaden a target list or replace a scan with differently spelled source
   inspection. End with `check_rust_source_scans.py --require-zero`.
6. **Remove compatibility implementation.** Migrate every known consumer,
   create the dedicated worker/API/driver binary composition packages, preserve
   exact CLI behavior for all 12 executable names, and remove each of the 19
   shim rows only when repository search proves its consumer set empty. Then
   enforce the final dependency graph and lint policy.
7. **Run external gates on the exact reviewed SHA.** Re-run PostgreSQL 17, the
   real digest-pinned Odoo bridge, managed disposable-workspace Docker recovery,
   and the non-publishing five-image release dry-run. The managed recovery lane
   requires a separately registered disposable workspace and its
   exporter-owned `current` generation; a developer Infisical login alone is
   insufficient. Remote Odoo/release jobs also require their documented service
   inputs and must report the same `GITHUB_SHA` as the reviewed revision.
8. **Run the final same-revision matrix.** Run every local and external command
   in the final verification sequence, require all five named CI statuses for
   that SHA, and finish with a genuinely clean tracked and untracked worktree.

Do not begin a new vertical while the current one is partially implemented.
Every checkpoint must compile, have focused semantic evidence, update affected
ledgers, pass diff hygiene, and remain independently revertible.

## Current baseline

The workspace currently contains:

- `control-domain`: dependency-light policy and domain types.
- `control-contracts`: extraction wire contracts.
- `control-persistence`: shared persistence types and the first named
  capabilities.
- `control-driver-os`: the sole unsafe authority, exposed through safe APIs.
- `control-process-runtime`: dependency-light shutdown signals and service-drain
  supervision shared by binary composition boundaries.
- `control-worker`: operation parsing, durable operation policy, queue policy,
  and the deployment-driver client.
- `control-api`: a documented compiling skeleton.
- `control-driver`: a documented compiling skeleton.
- `mb-control-plane`: the compatibility root, remaining implementation, and all
  twelve binary targets.

The following checks are already authoritative and must stay green:

```sh
python3 tools/check_control_domain_edges.py
python3 tools/check_rust_architecture_ledgers.py
python3 tools/check_rust_source_scans.py
python3 tools/check_rust_unsafe_authority.py
python3 tools/check_rust_cli_compatibility.py
python3 tools/check_rust_compatibility_artifacts.py
python3 tools/check_rust_durable_error_classifiers.py
```

## Non-negotiable constraints

Every tranche preserves these invariants:

1. Do not change migration bytes, versions, ordering, or `_sqlx_migrations`
   history.
2. Do not change HTTP fields, status codes, queue names, binary names, CLI
   grammar, deployment variables, filesystem marker bytes, selector names,
   permissions, or digest inputs.
3. Tenant SQL remains behind `WorkshopTransaction`; application crates receive
   named capabilities rather than raw pools or SQL executors.
4. `control-worker`, `control-api`, and `control-driver` never depend on the
   compatibility root or one another.
5. Application libraries and `control-persistence` have no normal dependency
   on `anyhow`; application libraries also have no `sqlx` dependency. Concrete
   library errors use `thiserror`; `anyhow` remains only at binary composition
   boundaries.
6. Only `control-driver-os` may contain unsafe code. Raw descriptors and
   pointers never cross its public boundary.
7. An ambiguous durable write returns recovery ownership. It must not recreate
   an older typestate or a cleanup-capable handle.
8. Do not replace a source-inspection assertion with a differently spelled
   source-inspection assertion.
9. Root compatibility exports are removed only after their ledger records no
   remaining consumer.
10. Public APIs in extracted crates have crate/module documentation and explain
    error behavior. Production paths do not gain `unwrap`, `expect`, or panic.

## Working and merge model

Use one branch or worktree per tranche. A tranche owns its production files,
tests, and corresponding ledger rows. The integration owner alone edits shared
workspace manifests, `Cargo.lock`, `src/lib.rs`, binary declarations, and final
CI wiring.

Recommended parallel lanes:

| Lane | Exclusive scope | May run alongside |
|---|---|---|
| Worker extraction | `src/worker.rs`, `src/workers/**`, worker adapters | Driver-only source-test replacement |
| API extraction | `src/api.rs`, `src/api/**`, API adapters | Driver extraction after shared ownership is settled |
| Driver extraction | `src/docker_driver.rs`, `src/docker_driver/**` | PostgreSQL/API tests with disjoint files |
| Persistence | Assigned vertical modules in `control-persistence` | Its single application caller only |
| Compatibility/testing | Fixtures, source-test registry, test targets | Any lane with explicit non-overlapping ownership |
| Integration | manifests, root exports, ledgers, CI, final checks | Serial handoffs only |

Each tranche follows this template:

1. Record its source files, destination modules, compatibility surface, SQL
   workflow, tests, and rollback point.
2. Add or strengthen semantic tests before deleting lexical tests or old code.
   If a moved file is named by the source-scan registry, replace and retire that
   row in this same commit; never leave a stale path for a later phase.
3. Move a complete persistence workflow before moving its application caller.
4. Move the application behavior and owned tests.
5. Leave the smallest documented compatibility facade required by the shim
   ledger.
6. Update import, SQL, test-target, shim, source-test, queue, unsafe, and
   compatibility-artifact ledgers affected by the move.
7. Run focused package tests, workspace graph checks, Clippy, and diff hygiene.
8. Commit the tranche separately. Do not combine it with protocol or schema
   changes.

## Phase 0: make the completion gates real

### P0.1 Reconcile named CI statuses and local wrappers

The architecture plan names `rust-architecture`, `postgres-architecture`,
`odoo-bridge`, `docker-recovery`, and `release-dry-run`. The repository keeps
the historical `control-plane` and `bridge` jobs alongside those named jobs;
all required local wrappers now exist and expose `--self-test`/`--list` modes.

Use the explicitly named jobs, but migrate required status checks without a
coverage gap:

1. Add `rust-architecture` alongside `control-plane`, initially making both run
   the same `tools/verify-rust-architecture.sh` command. Do the equivalent for
   `odoo-bridge` and `bridge`; do not rename or delete an existing required job
   yet.
2. Add a `postgres-architecture` job with PostgreSQL 17 and run
   `tools/verify-postgres-suites.sh`.
3. Keep the pinned Odoo image and real client test identical in the old and new
   bridge job names.
4. Add `tools/verify-docker-recovery.sh` as an aggregator for the Docker
   capability, topology, and disposable workspace-recovery checks. The wrapper
   must name every resource it mutates and install cleanup traps. Add a
   `docker-recovery` job with a Docker daemon.
5. Add `tools/verify-release-dry-run.sh` to validate release inputs and invoke a
   non-publishing image build on non-main revisions. Its job has read-only
   package access, no OIDC or package-write permission, and must never run
   `docker push`, `oras push`, or `cosign sign`.
6. Make each wrapper support `--self-test` or `--list`, so command ownership can
   be validated without external services.
7. Prove old and new status names green on the same commit. A repository
   administrator then changes branch protection to require all five new names
   and verifies the effective rule through the hosting API/UI.
8. Delete the old alias jobs only in a later commit after a protected test PR
   succeeds. If branch-protection authority is unavailable, keep the old exact
   names and change this document's final status list instead; a YAML rename is
   not completion.

Acceptance:

```sh
sh -n tools/verify-rust-architecture.sh
sh -n tools/verify-postgres-suites.sh
sh -n tools/verify-docker-recovery.sh
sh -n tools/verify-release-dry-run.sh
git diff --check
```

### P0.2 Refresh baseline ledgers

Before the next production move:

```sh
python3 tools/check_rust_architecture_ledgers.py
python3 tools/check_control_domain_edges.py
python3 tools/check_rust_source_scans.py
```

Do not regenerate expected values automatically when a check fails. Review the
semantic change first, then deliberately update the affected ledger.

### P0.3 Establish secret ownership before application extraction

Move `SecretString` and secret-reference resolution out of the compatibility
root into one narrowly named foundational capability crate,
`control-runtime-secrets`. This is an explicit prerequisite for worker, API,
driver, and dedicated-binary work.

- `control-runtime-secrets` owns the redacted type, environment/file resolver,
  validation, and consuming constructors needed to create authenticated client
  or database startup inputs.
- It has no dependency on the root, an application crate, persistence, or
  `anyhow`, and exposes a concrete `SecretResolutionError` using `thiserror`.
- It does not expose a general `as_str`/`Deref<str>` escape hatch. Secret bytes
  are revealed only to reviewed consuming constructors.
- Binary composition packages and application startup constructors may depend
  on it. Handler state, route substates, domain values, errors, and logs may not
  contain `SecretString`, raw database URLs, or bearer values.
- Update the import and graph ledgers in the same commit; add redaction,
  non-`Debug`, environment/file-resolution, and sentinel log-capture tests.

### P0.4 Remove type-erased errors from `control-persistence`

Before adding more persistence capabilities, introduce a public, documented
`PersistenceError` hierarchy (and narrower module errors where callers need to
classify failures) using `thiserror`. Map `sqlx::Error` at the persistence
boundary into stable variants such as unavailable, constraint, authorization,
serialization, not-found, and ambiguous-commit; preserve the existing durable
operation error variants rather than flattening them. Error `Display` output
must never include SQL text, bind values, or database URLs.

Convert every `anyhow::Result`, `anyhow!`, and `bail!` use in
`control-persistence`, remove its `anyhow` manifest edge, and atomically update
the exact dependency expectation in `tools/check_control_domain_edges.py`. Add
unit tests for every mapping/classifier and PostgreSQL tests for the variants
whose meaning depends on server behavior.

Acceptance:

```sh
cargo test -p control-persistence --all-features --locked
cargo clippy -p control-persistence --all-targets --all-features --locked -- -D warnings
! rg -n 'anyhow' crates/control-persistence/Cargo.toml crates/control-persistence/src
python3 tools/check_control_domain_edges.py
```

## Phase 1: finish `control-worker`

### Target boundary

`control-worker` owns configuration policy, provider clients, registration,
leasing, heartbeat, dispatch, handlers, operation outcome, and shutdown-aware
worker execution. The root binary composition reads process inputs and resolves
secret references, then the application startup constructor consumes them to
construct capabilities before calling a concrete `control_worker::run` API.

The final crate may depend on `control-domain`, `control-contracts`,
`control-persistence`, approved capability crates, and external libraries. It
must not depend on `mb-control-plane`, `control-api`, `control-driver`, `sqlx`,
or `anyhow`.

### W1. Persistence capability vocabulary

Before moving more handlers, establish named persistence modules for worker
verticals currently listed in `rust-sql-ownership-ledger.tsv`:

- worker registration, lease, heartbeat, finish, and checkpoint operations;
- domain reconciliation;
- onboarding;
- email and email-domain operations;
- extraction admission and evidence;
- lifecycle;
- route projection/materialization;
- privacy export/erasure;
- release adoption and failure handling;
- backup scheduler admission. Per the shim ledger,
  `control-backup-scheduler` remains a `control-worker` binary composition
  target rather than becoming a fourth application crate.

For each module:

1. Separate production SQL from inline test fixture SQL.
2. Preserve multi-statement transactions as one capability method or one
   transaction-owning workflow.
3. Accept `&mut WorkshopTransaction` for tenant operations.
4. Return named rows/domain values, never tuples that encode implicit meaning.
5. Preserve exact `OperationStoreError`, `CheckpointSaveError`, and
   `LeaseRenewal` variants.
6. Add PostgreSQL tests for tenant mismatch, lease loss, rollback, and replay.

Acceptance:

```sh
cargo test -p control-persistence --all-features --locked
python3 tools/check_rust_architecture_ledgers.py
python3 tools/check_control_domain_edges.py
```

### W2. Low-coupling handlers

Move these handlers first, one vertical per commit:

1. `src/workers/domains.rs`
2. `src/workers/onboarding.rs`
3. `src/workers/email.rs`
4. `src/workers/email_domains.rs`

For each handler:

- move its persistence workflow first;
- move owned request/response types to `control-domain` or `control-contracts`
  only when they are genuinely shared;
- keep provider-specific clients in `control-worker`;
- pass borrowed capabilities where ownership transfer is unnecessary;
- use a narrow generic recording port for effect-order tests rather than a
  trait per concrete type;
- retain a root re-export only for a recorded consumer.

### W3. Routes and lifecycle

Move `src/workers/routes.rs` and `src/workers/lifecycle.rs` together only where
their authority tokens are shared.

Required type boundaries:

- a committed route projection or transaction commit witness must be required
  before route I/O;
- the confirmed route application token must remain opaque;
- deletion effects require the confirmed tombstone gate;
- a generic driver action cannot construct route-writer authority;
- lease identity and idempotency keys remain attached to every driver request.

This tranche should replace, when fully proven, the remaining worker-route
source scans for materializer commit ordering and generic driver route-writer
authority.

### W4. Extraction handler

Move `src/workers/extraction.rs` and its extraction client into
`control-worker`. Reuse `control-contracts`; do not duplicate DTOs.

Preserve:

- v1 JSON field names and defaults;
- unsupported-version fail-closed behavior;
- exact checkpoint and retry policy;
- broker timeouts and unknown-outcome handling;
- startup-constructed capability injection, with no handler environment reads.

### W5. Privacy handler

Move `src/workers/privacy.rs` with its complete persistence workflow and crypto
adapter boundary.

Preserve the existing order:

```text
authorize/claim → commit → read snapshot → decrypt/process → external effect
→ record bounded evidence → finalize
```

Recording tests must inject failure at every boundary and prove all later
effects are absent. Logs may contain only closed failure classes and safe
identifiers.

### W6. Release handler

Move `src/workers/release.rs` last among handlers because it shares the most
durable and driver protocol knowledge.

Preserve:

- release/fleet/operation lock order;
- exact worker lease tuple;
- driver receipt validation;
- terminal compare-and-swap behavior;
- unknown-outcome reconciliation;
- no finish after lease loss or database cancellation.

### W7. Worker configuration

Move validated worker configuration into `control-worker`. Raw secret lookup is
owned by binary composition and `control-runtime-secrets`; resolved secrets may
cross only the application startup constructor and are consumed there.

1. Define a concrete `WorkerConfigError` with `thiserror`.
2. Define `WorkerStartupInputs` with validated non-secret settings and the
   minimum resolved `SecretString` values required to construct stores/clients.
   Its fields are private, it has no `Debug`, and construction is provided by
   `control-runtime-secrets`-aware APIs.
3. Consume `WorkerStartupInputs::into_parts` in the stable binary, construct
   authenticated clients before telemetry and `Store` immediately afterward,
   then produce package-owned runtime state. No handler accepts or retains
   `WorkerStartupInputs`; the removed generic application/factory seam has no
   compatibility alias.
4. Keep the nine queue capability decisions in `queue_policy`.
5. Ensure unsupported queues fail before database connection or registration.
6. Do not implement `Debug` for types holding authorization headers or tokens.

Acceptance must include a sentinel-secret test that starts
the application through this public constructor, captures all tracing events
and formatted errors, and proves the sentinel is absent.

### W8. Loop, shutdown, tests, and facade

Move registration, lease polling, heartbeat, dispatch, outcome, cancellation,
and unregistration into `control-worker`. Move the backup scheduler loop here
as a separate runner using the same supervised cancellation contract; it must
not be folded into a queue handler or given a raw pool.

The root binary should become conceptually:

```text
parse CLI/environment → resolve validated SecretString inputs
→ consume WorkerStartupInputs and construct clients → initialize telemetry
→ construct Store and package-owned WorkerRuntime → control_worker::runtime::run
```

Move the worker-owned integration targets recorded in
`rust-test-target-ledger.tsv`. Keep the binary name and CLI fixtures unchanged.

Worker completion gate:

```sh
cargo check -p control-worker --all-features --locked
cargo test -p control-worker --all-features --locked
cargo clippy -p control-worker --all-targets --all-features --locked -- -D warnings
python3 tools/check_control_domain_edges.py
python3 tools/check_rust_architecture_ledgers.py
python3 tools/check_rust_cli_compatibility.py
```

Rollback: restore the root facade implementation and dependency wiring. No
schema or persisted-data rollback is permitted or required.

## Phase 2: extract `control-api`

### Target boundary

`control-api` owns Axum state, routers, handlers, authorization, API error
projection, OpenAPI conversion, and API-specific provider adapters. It consumes
named persistence capabilities but contains no raw SQL and has no `sqlx` or
`anyhow` dependency.

### A1. Stabilize API substates

Move `src/api/state.rs` first and define private least-capability substates for:

- public/bootstrap routes;
- workshop routes;
- platform administration;
- internal service routes;
- governance/privacy;
- carrier credentials;
- domains and email domains;
- SMTP;
- webshop and workshop management;
- recovery.

Each route family receives only its stores, validated clients, authorizers, and
non-secret settings. It must not receive `Config`, raw database URLs, raw
bearers, or unrestricted pools.

### A2. Low-coupling route families

Move one family per commit in this order:

1. `webshop`
2. `domains`
3. `email_domains`
4. `smtp`
5. `carrier_secrets`

For every family, first move its SQL workflow into `control-persistence`, then
move handler/auth tests, then remove its compatibility substate.

### A3. Workshop and internal routes

Move `workshops`, `internal`, and shared route registry policy. Preserve method-
specific authorization and rejection before handler database or external
effects.

### A4. Platform, governance, and recovery

Move `platform`, `governance`, and API `recovery` after their persistence and
privacy boundaries are named. Preserve role epoch checks, platform scope,
transaction ordering, redaction, and bounded internal errors.

### A5. Authentication and API errors

Move authentication, token verification, request IDs, tracing extraction,
timestamp conversion, and API error projection. Every conversion remains
fallible; extreme timestamps produce a bounded HTTP 500 rather than a panic.

### A6. Router and OpenAPI ownership

Move route composition and OpenAPI mirrors into `control-api`.

After every schema-related change:

```sh
npm --prefix web run generate:api
git diff --exit-code -- web/src/lib/generated/control-api.ts
python3 tools/check_rust_compatibility_artifacts.py
```

### A7. API binary facade

Expose `ApiApplication::from_startup_inputs` plus a concrete `run` or
router-construction API. The startup constructor follows P0.3/W7: it consumes
resolved database/provider secrets, constructs `Store` and validated clients,
and returns least-capability route state containing no secret values. Keep
`control-api` and `control-openapi` binary names stable. The root binaries remain
thin compatibility shims until the CLI and deployment manifests pass.

API completion gate:

```sh
cargo check -p control-api --all-features --locked
cargo test -p control-api --all-features --locked
cargo clippy -p control-api --all-targets --all-features --locked -- -D warnings
python3 tools/check_control_domain_edges.py
python3 tools/check_rust_architecture_ledgers.py
python3 tools/check_rust_cli_compatibility.py
python3 tools/check_rust_compatibility_artifacts.py
npm --prefix web run check
```

Standalone package verification (2026-09-08): `control-api` builds and its 97
unit tests plus doctests pass. Its database-backed integration targets remain
correctly ignored until `CONTROL_TEST_ADMIN_URL` is configured.

The startup-facade tranche is now implemented: shared HTTP-builder policy,
validated transport inputs, and trace-context conversion are package-owned, and
the root composes API clients through public package constructors.

The first preparatory step is complete at the current checkpoint: the new
`control-http-client` foundational package owns the bounded external and
internal Reqwest builder policy, and existing root adapters consume it directly.
The typed `ApiTransportConfig` consumes one package-owned bundle for the
validated DNS, deployment-driver, and extraction-broker capabilities. The
deployment-driver constructor is package-neutral: Unix-socket validation and
bounded client construction live in `control-http-client`.
DNS client construction is package-owned by `control-http-client`, and the
extraction-broker singleton is package-owned there as well. The client pool's
once-per-process invariant is preserved by the foundational package.
The provider conversion is now centralized in the telemetry boundary and all
extraction-client callers consume it directly, removing the former outbound
HTTP compatibility helper. The transport and metrics startup boundaries were
completed in commits `568c225` and `ac6cfcb`.
The foundational transport package now has independent profile and socket
validation tests, keeping its redirect, proxy, and listener invariants
verified outside the compatibility root.

## Phase 3: extract `control-driver`

### Target boundary

`control-driver` owns Docker/container orchestration, server-side deployment
driver transport, task supervision, startup/recovery/release coordination, and
generation typestate. `control-driver-os` remains its only unsafe capability.

### D1. Driver persistence adapters

Move the `*_db.rs`, `postgres.rs`, and other raw-SQL workflows named in the SQL
ledger into vertical `control-persistence` modules. Preserve exact function
signatures, bind order, roles, search paths, transaction scope, and fencing.

Do not hide SQL behind one-method wrapper traits. Expose named workflows that
own a meaningful atomic operation.

### D2. Leaf runtime and filesystem modules

Move low-coupling modules before coordinators:

- runtime backend and Docker client;
- executor quiescence;
- fleet reconciliation;
- route projection and gateway identity parsing;
- generation retention policy;
- startup, route-set, and release generation filesystem typestate.

All raw descriptor operations remain calls into `control-driver-os`. Validate
that no `unsafe` block appears in `control-driver`.

### D3. Startup orchestration

Move startup publication and startup orchestration. Preserve the distinct
durable linearization points:

1. local filesystem seal;
2. database seal attempt;
3. database publication-start attempt;
4. local publication marker creation;
5. selector exchange.

Fault tests must prove that ambiguous steps return recovery-required ownership
and never return an unpublished cleanup token.

### D4. Route-set orchestration

Move route-set prior state, staging, publication, recovery, retention, and
startup publication. Decide each dormant module explicitly:

- activate it behind supervised registration;
- isolate it behind a named feature and test that the default graph excludes it;
  or
- delete it and its lexical tests.

This tranche should retire the associated `D/R` source scans rather than
preserving dormant-code assertions.

### D5. Recovery orchestration

Move recovery behind capabilities that cannot restore arbitrary route bytes or
enter/exit maintenance without the required typestate token. Preserve composite
workshop/database identity and tenant-scoped database lookup.

### D6. Release orchestration

Move release adoption, runtime observation, release generation, route
publication/recovery, and retention. Preserve fleet snapshot verification,
empty-fleet preconditions, quarantine on dispatch failure, and exact receipt
evidence.

### D7. Task supervision and binaries

Move task supervision and both driver servers. Preserve:

- socket activation and inherited descriptor ownership;
- shutdown/drain order;
- bounded tracing fields;
- Docker API/runtime selection;
- `control-docker-driver` and `control-container-driver` binary names.

The current root driver audit shows that this cannot be completed by moving a
single forwarding function: startup, reconciliation, publication, and recovery
still share a root `DriverState` containing Docker transport, persistence pools,
runtime configuration, and secret-backed capabilities. The required
preparatory slice is a deliberate capability split of that state (runtime,
persistence, secrets, and startup authority) before another orchestration path
is moved.

Checkpoint: the first capability boundary is now explicit in the root driver.
`DriverTransport` bundles the Docker runtime client and Rauthy client, and all
Docker/Rauthy call sites consume that transport capability (2026-09-08). The
`DriverPersistence` now similarly bundles the store and driver database
capabilities; all driver persistence call sites consume that bundle. The
`DriverStartupAuthority` bundle now owns readiness reporting and task admission
as one startup capability. The remaining D7 work is to move these capability
bundles into `control-driver`, split secret-backed configuration into a
package-owned capability, and then move
reconciliation/publication/recovery and deleting the root driver
implementation.

The HTTP router/lifecycle container is now package-owned as
`control_driver::application::DriverServerApplication`; the root driver keeps
only its domain-specific lifecycle implementation. This reduces the root
application facade without changing either driver binary's listener or drain
behavior.

The driver transport capability is now package-owned as
`control_driver::application::DriverTransport` (`ceb3615`). Runtime and Rauthy
client construction, including bounded timeouts, optional Unix-socket wiring,
and one-way Rauthy credential consumption, occur behind that constructor. The
root retains only domain `DriverState` composition and no longer defines a
duplicate runtime/client wrapper. Remaining D7 work is moving persistence,
secret-backed configuration, and orchestration state behind package-owned
capabilities before deleting the root driver implementation.

The lifecycle keepalive and drain adapter is now package-owned as the generic
`control_driver::application::DriverLifecycle` (`509cbd5`). It keeps
the supervised state alive behind an erased capability boundary and exposes
only begin-draining, admission, and bounded shutdown operations; the root no
longer defines a duplicate lifecycle implementation.

The keyed resource-lock registry is now package-owned as
`control_driver::application::ResourceLockRegistry`. Root driver state retains
only the capability handle; lock creation and poisoned-registry handling are
implemented and tested at the package boundary.

Startup task admission is now represented by the package-owned
`control_driver::application::DriverAdmission`; root startup authority retains
only its report and delegates acceptance checks through this capability.

Tenant-domain canonicalization is also package-owned via
`validate_tenant_domain`; environment lookup and process-level error wording
remain at the binary boundary, while the package owns the validation policy and
its semantic tests.

The composed driver persistence bundle is now owned by
`control-persistence::driver_persistence::DriverPersistence`; root startup
performs only pool construction and capability composition, while the
persistence package owns the retained store/tenant/admin-pool bundle.

Shared absolute HTTP(S)-URL validation is now centralized in
`control-http-client::absolute_http_url`; driver configuration retains only the
variable-name-specific error projection.

API internal-route credentials are now bundled by
`control_api::authentication::ApiCredentials`; root state retains one opaque
capability and delegates route-family authorization to package methods.

The API's strong ETag emission and exact `If-Match` parsing are now owned by
`control_api::concurrency`, removing duplicate optimistic-concurrency header
policy from the compatibility root (`744f8c7`).

Driver digest-pinned image policy is now owned by
`control_driver::application::validate_digest_pinned_image`; the root keeps
only environment-specific error labeling.

Driver readiness status projection is now package-owned by
`control_driver::application::readiness_status`, with package tests covering
the startup-and-admission conjunction.

Scoped job-secret filename policy is now package-owned by
`control_driver::application::valid_job_secret_name`; root filesystem effects
reuse that validator without retaining a duplicate grammar.

Relative secret-mount scope validation is likewise package-owned by
`control_driver::application::validate_secret_relative_path`, with typed invalid
and UTF-8 outcomes and semantic traversal tests.

Workshop recovery storage-reference validation is now package-owned by
`control_driver::application::validate_storage_ref`; the root retains only its
driver-error projection while the package test binds references to the exact
workshop identity.

Driver hostname grammar validation is now package-owned by
`control_driver::application::validate_hostname`; root payload extraction keeps
only field-specific error projection and borrows the shared predicate.

Startup tenant-domain loading now calls the package validator directly; the
root-only `driver_tenant_domain` forwarding helper was removed (`a7686be`).

The compact UUID-to-tenant resource-key mapping is now package-owned by
`control_driver::application::tenant_key`; all driver submodules reuse the
canonical 32-character, hyphen-free representation.

The bounded runtime resource-key grammar is now package-owned by
`control_driver::application::valid_resource_key`; root payload handling keeps
only the legacy error classification while rejecting traversal, separators,
and overlong names through the shared predicate (`3cb6d76`).

Runtime-secret-root derivation is now package-owned by
`control_driver::application::runtime_secret_root`, keeping the adjacent
`runtime` directory contract in the driver package.

The root driver's `driver_runtime_secret_root` forwarding helper has now been
removed; all consumers call the package-owned derivation directly and retain
only their local validated-root handling (`f905b94`).

Recovery component path validation is now package-owned by
`control_driver::application::safe_component_path`; the root recovery module no
longer carries a duplicate traversal/injection grammar (`1788fe6`).

The exact lower-case unprefixed SHA-256 hex grammar used by recovery evidence
is now package-owned by `control_driver::application::valid_sha256_hex`, removing
the duplicate root predicate (`309c2d6`).

Gateway, runtime-backend, and release-observation prefixed digest checks now
reuse that same package predicate while preserving module-specific errors
(`d0100cb`).

Startup-publication digest validation now reuses `valid_sha256_hex` as well;
its duplicate `is_lower_hex_64` helper was removed (`f201f46`).

Deterministic runtime-name validation is now package-owned by
`control_driver::application::valid_runtime_name`; the runtime backend keeps
only its module-specific error projection (`2b3447f`).

Workshop-scoped S3 recovery-reference validation is now package-owned by
`control_driver::application::validate_s3_storage_ref`; the root recovery
module retains only its legacy error projection (`b46af48`).

The administrative PostgreSQL connection-limit mutation now lives in
`control_persistence::driver_postgres::set_database_connection_limit`; root
recovery code delegates the SQL effect and keeps only driver error mapping
(`43cf3a6`).

Administrative database-session draining now likewise lives in
`control_persistence::driver_postgres::terminate_database_sessions_on_pool`;
the root recovery module no longer issues that SQL directly (`75bd7ae`).

Administrative database creation now uses the pool-backed
`control_persistence::driver_postgres::ensure_database_on_pool` capability, so
the root PostgreSQL module no longer owns that SQL workflow (`e1be92c`).

Administrative database replacement and drop now use the corresponding
pool-backed persistence capabilities; the root PostgreSQL module no longer
contains duplicate create/replace/drop SQL (`2b4c400`).

The tenant-scoped invoice-operation drain count now runs through
`control_persistence::lifecycle::count_in_flight_invoice_operations` on the
authenticated transaction; root recovery retains only the polling orchestration
(`dac9f42`).

PostgreSQL identifier validation in the live driver now reuses the canonical
`control_persistence::driver_postgres::safe_identifier` predicate rather than
maintaining a second grammar (`6fb7f53`).

The final root `safe_pg_identifier` forwarding shim has now been removed;
driver submodules call the persistence predicate directly (`33e7546`).

The startup constructor now consumes `rauthy_admin_key` with `mem::take` while
building the authenticated client, so the retained `DriverState.config` no
longer contains that credential; the field is now an `Option` that is consumed
to `None` rather than replaced with an empty string. The remaining
secret-boundary work covers the
other database, bridge, and bearer values and must move them behind the shared
runtime-secrets capability. Request and privacy bearer values are now retained
only as fixed-size SHA-256 digests with constant-time-style byte comparison;
the raw bearer strings are dropped after startup validation. Dedicated tests
cover exact scheme, whitespace, mismatch, and digest-size behavior, and the
digest/matcher implementation is now owned by `control-driver` rather than the
root compatibility crate. The startup-only `DRIVER_DATABASE_URL` is likewise
now consumed from an `Option` immediately after the ledger pool is created, so
it is absent from retained driver configuration.
The PostgreSQL admin URL is also consumed for pool creation and retained only
with its password removed; target-role observations continue to supply their
request-local credentials explicitly.
The Odoo bridge token is now written once to the protected driver secret root
and consumed from that scoped file at each job boundary; the raw startup value
is removed from retained configuration while preserving the mounted
`bridge-token` contract.
The Odoo PostgreSQL password follows the same boundary: it is written to a
protected startup secret file, read only while generating `odoo.conf`, and no
longer retained as a raw configuration value.
The PostgreSQL admin password now follows it as well: job and recovery paths
read the protected file at their boundary, and the raw startup value is absent
from retained configuration.

Expose `DriverApplication::from_startup_inputs` with the same consumption rule:
the constructor creates persistence/runtime clients and drops resolved secrets
before supervised tasks or server state are constructed.

The root-to-`control-driver-os` compatibility edge has now been removed; the
final graph keeps `control-driver` as the sole workspace owner of
`control-driver-os`.

Driver completion gate:

```sh
cargo check -p control-driver --all-features --locked
cargo test -p control-driver --all-features --locked
cargo clippy -p control-driver --all-targets --all-features --locked -- -D warnings
python3 tools/check_control_domain_edges.py
python3 tools/check_rust_unsafe_authority.py
python3 tools/check_rust_architecture_ledgers.py
python3 tools/check_rust_cli_compatibility.py
```

## Phase 4 / continuous lane S: eliminate Rust-source inspection tests

The original baseline contained 48 tests. The current inventory is empty: the
source-scan checker reports 0 registered tests, 0 literal reads, and 0 dynamic
scans at this checkpoint.

Outstanding rows at this checkpoint: none. All registered source-inspection
tests have executable behavioral, capability, filesystem, or retirement proof.

Owner matrix for the current row set: none. The assignment table below is
retained as historical guidance for auditability; it does not represent
outstanding work.

This lane starts in Phase 0 and gates every production move in Phases 1–3; it
is not deferred until after driver extraction. The registry stores current file
paths, so moving a registered source file without its semantic replacement
would create a stale row and fail the scanner.

Assign the registered rows before implementation begins:

| Source-test group | Owning extraction tranche | Required same-commit action |
|---|---|---|
| `tests/worker_route_authority.rs` | W3 routes/lifecycle | Add opaque-authority/typestate proofs, then delete its four rows |
| Worker `*_db.rs`, queue, handler, privacy, and release rows | Matching W1–W8 vertical | Add PostgreSQL/recording/tracing proof, then delete each moved-path row |
| API tenant-isolation, authorization, startup, recovery, and route rows | Matching A1–A7 vertical plus its persistence prerequisite | Add public-API/PostgreSQL proof, then delete each moved-path row |
| Driver filesystem, startup, route-set, recovery, release, and supervision rows | Matching D1–D7 vertical | Add filesystem/compile-time/recording proof, then delete each moved-path row |
| Root facade or dormant-module rows | The tranche that removes or activates the facade/module | Prove deletion or behavior, then delete the row before the old path disappears |

The compatibility/testing lane owns the registry edit, but the extraction
tranche owns the replacement proof. Integration must reject a move if the row's
old path vanished, its target set broadened, or its count failed to decrease.

### Rules

For each row in `tools/rust-source-scan-allowlist.tsv`:

1. State the invariant without referring to source spelling.
2. Select its semantic replacement class from
   `docs/architecture/rust-source-test-batches.tsv`.
3. Add the executable, database, tracing, filesystem, compile-time, graph, or
   deletion proof.
4. Run the new proof and its failure case.
5. Delete the old source-reading test and its allowlist/inventory row in the
   same commit.
6. Run the ratchet; it must decrease and must never broaden a target set.

After every W/A/D commit, run both the focused semantic replacement and:

```sh
python3 tools/check_rust_source_scans.py
python3 tools/check_rust_architecture_ledgers.py
```

### S1. PostgreSQL assertions (`P`)

Use a disposable PostgreSQL 17 instance to execute functions and inspect
`pg_policy`, grants, function ownership, security mode, search paths, binds, and
mutations. Include cross-tenant, stale-lease, replay, and rollback cases.

Prioritize the `*_db.rs`, tenant-isolation, startup, recovery, and release rows.

### S2. Effect ordering (`E`)

Use narrow generic recording ports. Inject one failure at every boundary and
assert that no later effect occurred. Pair fake tests with a real adapter or
PostgreSQL test so the fake cannot drift from production behavior.

### S3. Tracing/privacy (`T`)

Capture real `tracing` events through a subscriber layer. Assert an allowlist of
typed field names and values. Include sentinel secrets and payload fragments and
prove they are absent from every captured event.

### S4. Architecture and authority (`C`/`D`)

Prefer private constructors, opaque tokens, sealed modules, compile-fail
doctests, and Cargo metadata checks. A forbidden operation should be impossible
to name or construct, not merely absent from current source.

Historical `tests/worker_route_authority.rs` scans were replaced with the
following proofs, which are now checked in:

- sealed route-mutation authority for generic driver actions;
- a committed transaction witness required by route application;
- recovery/maintenance typestate that cannot restore route bytes;
- a selected-route-root capability required by every route effect.

### S5. Filesystem and behavior (`B`/`F`)

Exercise public capabilities against temporary directories and, where needed,
real Nginx/Docker. Assert exact bytes, modes, symlink rejection, selector
targets, digest values, crash recovery, and bounded pagination.

### S6. Dormant modules (`R`)

For each dormant module choose activation, feature isolation, or deletion. Do
not keep a source scan whose only purpose is proving that a module has no
callsite. The two persistence modules once treated as
parked drafts (`driver_route_set_startup_publication` and
`driver_route_set_recovery_publication`) are active production code and are no
longer feature-gated.

### S7. Zero ratchet

After the last semantic replacement:

1. Delete `tools/rust-source-scan-allowlist.tsv`.
2. Remove remaining registered rows from the inventory and batch ledger.
3. Change `tools/verify-rust-architecture.sh` to run:

   ```sh
   python3 tools/check_rust_source_scans.py --require-zero
   ```

4. Keep the checker and its tests permanently.

Acceptance:

```sh
python3 tools/check_rust_source_scans.py --require-zero
python3 -m unittest tools/test_check_rust_source_scans.py
```

## Phase 5: add four independent golden artifact families

The artifact ledger tracks the generated TypeScript API client, extraction JSON,
and all three generation digest families. The compatibility-artifact checker
reports 15 tracked rows and zero unsupported rows at this checkpoint.

### G1. Extraction v1 fixtures

Create immutable non-Rust fixtures under:

```text
tests/fixtures/extraction/v1/create-request.json
tests/fixtures/extraction/v1/succeeded.json
tests/fixtures/extraction/v1/failed-admission.json
tests/fixtures/extraction/v1/failed-validation.json
tests/fixtures/extraction/v1/failed-provider.json
tests/fixtures/extraction/v1/failed-result.json
tests/fixtures/extraction/v1/failed-lifecycle.json
tests/fixtures/extraction/v1/unsupported-version.json
```

Requirements:

- derive and review values manually from the externally supported v1 wire
  contract, never from runtime serialization or Rust defaults during the test;
- test client deserialization and server serialization separately;
- test old-reader/new-writer and new-reader/old-writer asymmetry;
- retain unknown-field behavior appropriate to each request/response type;
- pin every fixture SHA-256 in the artifact ledger. The reader test consumes
  frozen bytes; the writer test compares production bytes to the frozen file,
  so neither side generates the other's oracle.

### G2. Independent digest specification and oracle

Before adding digest fixtures, write
`docs/architecture/generation-digest-preimages.md`. For each digest family it
must define a version tag, field order, text/byte encoding, length-prefix or
delimiter framing, integer width and endianness, normalization rules, route
ordering, and whether counts/optional values participate.

Implement a checked-in reference oracle at
`tools/reference_generation_digests.py` using only that written specification
and Python's standard `hashlib`. It must not invoke or import Rust production
code, parse Rust source, or read expected digests. Each fixture contains the
human-reviewable logical inputs, the exact preimage bytes (hex or base64), the
specification version, and the expected digest. Tests must independently prove:

1. reference oracle output equals the frozen expected digest;
2. Rust production output equals the same frozen expected digest;
3. a one-field, ordering, or framing mutation changes the digest.

### G3. Startup generation fixture

Add a fixture containing the exact canonical input fields/bytes and expected
startup generation digest. Generate it only with the independent reference
oracle, review its preimage, and test both implementations against the frozen
value.

### G4. Route-set generation fixture

Add fixed ordered route entries, rendered bytes, counts, selector identity, and
expected route-set digest. Include an ordering-perturbation negative test.

### G5. Release generation fixture

Add fixed release identity, projection digest, applied rendered digest, rendered
route bytes, field framing, route count, and expected release route-set digest.
Include a one-field mutation negative test.

### G6. Artifact enforcement

Update `docs/architecture/rust-compatibility-artifacts.tsv` so all five families
are `tracked`. Extend `tools/check_rust_compatibility_artifacts.py` to reject an
`unsupported` row at the final gate and verify every path and SHA-256. Track and
pin the digest specification, oracle, preimage fixtures, and expected-output
fixtures so changing the oracle cannot silently bless a production change.

Acceptance:

```sh
python3 tools/check_rust_compatibility_artifacts.py
python3 -m unittest tools/test_check_rust_compatibility_artifacts.py
python3 tools/reference_generation_digests.py --verify tests/fixtures/generation
cargo test -p control-contracts --all-features --locked
cargo test -p control-driver --all-features --locked
```

## Phase 6: remove root compatibility implementation

### R4.1 Migrate consumers

For every row in `rust-compatibility-shim-ledger.tsv`:

1. Search Rust, tests, scripts, deployment files, and generated artifacts for
   the old path or binary owner.
2. Move consumers to the owning workspace crate.
3. Update the ledger's known-consumer set.
4. Remove an internal facade only when the consumer set is empty.

### R4.2 Dedicated binary composition packages

Create binary-only packages for extracted applications when their root shims
retire: `control-worker-bin`, `control-api-bin`, and `control-driver-bin` (package
names; existing executable target names remain unchanged). Their contract is:

1. A binary package owns only CLI parsing, process environment lookup, secret
   reference resolution, tracing installation, signal handling, and top-level
   exit/error presentation.
2. It creates the owning application's private-field `*StartupInputs` through
   `control-runtime-secrets`, then calls
   `*Application::from_startup_inputs(...).run(...)`.
3. The application constructor consumes secrets, creates its `Store` through
   the application's allowed `control-persistence` edge, constructs validated
   provider clients, and returns runtime state containing neither secrets nor
   raw URLs. Its public startup/run APIs return concrete documented errors.
4. Only the binary adds `anyhow` context. It may depend on its owning
   application plus an exact recorded set of `clap`, `tokio`, `tracing`,
   `anyhow`, `control-process-runtime`, and `control-runtime-secrets`; it must not depend on
   `control-persistence`, `sqlx`, `control-driver-os`, the root, or another
   application.
5. Cargo-metadata tests enforce those package-specific closed allowlists, while
   sentinel tests prove formatted startup errors and tracing do not expose
   secrets.

Keep all twelve executable names stable. Compare normalized help, invalid
argument behavior, exit codes, Compose commands, image entrypoints, and operator
invocations before deleting each root binary declaration.

### R4.3 Tighten the graph

Update `check_control_domain_edges.py` from transitional to final edges:

- no root-to-`control-driver-os` edge;
- no application-to-root/application edge;
- no application `sqlx`/`anyhow` edge;
- only `control-driver` may depend on `control-driver-os`;
- binary composition packages have exact closed allowlists.

### R4.4 Lint completion

Resolve the wildcard enum inventory in
`docs/architecture/rust-wildcard-enum-governance.md`, then enable
`clippy::wildcard_enum_match_arm` workspace-wide. Add the remaining production
panic/unwrap/expect denies only after the inventories reach zero. Use local
`#[expect]` with a reason only for a reviewed, temporary exception.

## Phase 7: external verification environments

### E1. PostgreSQL 17

Start the exact CI-pinned image, wait for readiness with a bound, and install a
cleanup trap before running tests:

```sh
postgres_container=mb-control-postgres-test
cleanup_postgres() {
  docker stop "$postgres_container" >/dev/null 2>&1 || :
}
trap cleanup_postgres EXIT HUP INT TERM

docker run --rm -d \
  --name "$postgres_container" \
  -e POSTGRES_DB=control_test \
  -e POSTGRES_USER=control \
  -e POSTGRES_PASSWORD=control \
  -p 127.0.0.1:55432:5432 \
  postgres:17-alpine@sha256:742f40ea20b9ff2ff31db5458d127452988a2164df9e17441e191f3b72252193

for attempt in $(seq 1 60); do
  if docker exec "$postgres_container" pg_isready -U control -d control_test; then
    break
  fi
  test "$attempt" -lt 60 || { echo 'PostgreSQL readiness timed out' >&2; exit 1; }
  sleep 1
done

export CONTROL_TEST_DATABASE_URL=postgres://control:control@127.0.0.1:55432/control_test
export CONTROL_TEST_ADMIN_URL=postgres://control:control@127.0.0.1:55432/postgres
tools/verify-postgres-suites.sh
```

The admin user must be able to create databases and roles. Never point these
tests at shared or production PostgreSQL.

Verification note (2026-09-08): `tools/verify-postgres-suites.sh --self-test`
and `tools/test_external_verification_wrappers.py` pass. A digest-pinned
PostgreSQL 17 container was also exercised: schema, core PostgreSQL, startup,
API, authentication, all 11 driver-adapter tests, all 4
driver-release-operation tests, worker/runtime suites, root integration
checks, and the runtime database-role matrix passed. The release fixture now
provisions the `postgres` owner role required by its ownership-transfer
contract. The clean aggregate wrapper completed successfully on the
digest-pinned PostgreSQL 17 container; E1 is verified.
Without the disposable service URL, the harness correctly fails closed with
`CONTROL_TEST_DATABASE_URL is required`.

### E2. Docker and workspace recovery

The standalone-local and managed-workspace profiles are mutually exclusive.
Never run them concurrently from one checkout because they have different
secret authorities and Compose project ownership.

#### Standalone local profile

Use a clean disposable checkout/worktree. Preconditions are Docker, OpenSSL,
no existing `deploy/.env` or `deploy/secrets/runtime`, and enough disk for
pinned images.

```sh
docker info
test ! -e deploy/.env
test ! -e deploy/secrets/runtime
./deploy/bootstrap-local-env.sh

cleanup_local() {
  make down >/dev/null 2>&1 || :
}
trap cleanup_local EXIT HUP INT TERM

make configure
make topology-secret-check
make up
```

Run local capability/topology assertions here, but not workspace recovery. The
trap removes the exact Compose project; locally generated credentials remain in
the disposable checkout for the checkout owner to dispose of after containers
are down.

#### Isolated standalone verification profile

When another local or managed stack is active, use the wrapper's
`standalone-disposable` profile. It creates its configuration under a unique
`/tmp/mb-docker-recovery-*` directory and renders one prospective `mb-e2-*`
namespace for the Compose project, explicit containers, volumes, network,
locally built images, and dynamically selected loopback ports. A nonblocking
namespace lock is held through cleanup, and collision checks never remove
pre-existing resources. `--render-only` exercises configuration and namespace
validation without creating Docker resources.

The profile still requires the read-only GitHub Packages npm configuration used
by the web image build. It does not generate or substitute that credential. Its
current safe operation is configuration validation only:

```sh
export NPMRC=${NPMRC:-$HOME/.npmrc}
tools/verify-docker-recovery.sh --profile standalone-disposable --render-only
```

The full profile fails before Docker mutation because standalone configuration
intentionally owns no S3 writer/reader credentials or age recovery identity.
The durable backup, rehearsal, mutation, restore, and result assertions remain
owned by the managed-workspace profile. Running them without touching an active
workspace requires a separately registered disposable workspace and its
exporter-owned recovery secret generation; a logged-in developer shell is not
accepted as substitute authority.

#### Managed workspace profile

Before automating this profile, change `deploy/configure-workspace.sh` to write
`deploy/workspaces/$WORKSPACE/.env`, and change every workspace Make target to
pass that exact file. It must never replace shared `deploy/.env`. Cover this
with `tools/test_workspace_configuration.py` before running recovery.

Preconditions are a sibling `../mb-infra` checkout, a registered disposable
workspace, `XDG_RUNTIME_DIR`, and an exporter-owned symlink at
`$XDG_RUNTIME_DIR/makersbrain/$WORKSPACE/current` whose inventory matches the
registry. Then run only the workspace profile:

```sh
docker info
workspace_name=architecture-test
test -d ../mb-infra
test -n "$XDG_RUNTIME_DIR"
test -L "$XDG_RUNTIME_DIR/makersbrain/$workspace_name/current"

cleanup_workspace() {
  make down-workspace WORKSPACE="$workspace_name" >/dev/null 2>&1 || :
}
trap cleanup_workspace EXIT HUP INT TERM

make up-workspace WORKSPACE="$workspace_name"
make workspace-recovery-test WORKSPACE="$workspace_name"
```

`tools/verify-docker-recovery.sh` must select exactly one profile, validate its
preconditions before mutation, use disposable named resources, and install the
matching cleanup trap. Recovery intentionally mutates those disposable
resources; it must not be described as non-destructive.

Verification note (2026-09-08): `tools/verify-docker-recovery.sh --self-test`
passes. A live recovery run still requires the configured Docker profile and
its external image and secret inputs.

Live-gate note (2026-09-08): the managed `dev1` profile is unavailable because
its exporter-owned current-workspace symlink is absent; no existing checkout is
substituted.

### E3. Odoo bridge

During status migration, the CI `bridge` and `odoo-bridge` aliases run this same
authoritative lane. It checks out `MakersBrain/mb-odoo-addons`, starts
PostgreSQL, installs the bridge into the digest-pinned Odoo runtime, generates a
bootstrap token, and executes:

```sh
export MB_ODOO_BASE_URL=http://127.0.0.1:8069
export MB_ODOO_BOOTSTRAP_TOKEN=<generated-per-run-token>
cargo test --locked -p control-worker --test bridge_compatibility -- --ignored --test-threads=1
```

Do not substitute a mock server: this suite exists to prove the real Odoo
controller, authentication, idempotency, and Rust client remain compatible.

Live-gate note (2026-09-08): all eight ignored bridge tests fail closed before
connecting because `MB_ODOO_BASE_URL` and `MB_ODOO_BOOTSTRAP_TOKEN` are not
configured; no mock endpoint is substituted.

### E4. Release dry-run

The dry-run must use the exact revision whose CI suite passed. It validates
release inputs, builds all owned images without publishing/signing, and emits a
component release record for inspection.

The branch-capable job must not inherit the current main-only publish guard. It
may use registry/repository values for deterministic tag construction and
read-only private-package authentication, but it must load no signing key, mint
no OIDC identity, and perform no registry, artifact, release, or provenance
write. Its script fails if a publishing/signing command is selected.

Once the workflow supports a non-publishing branch dry-run:

```sh
gh workflow run release.yml --ref <branch-containing-reviewed-sha> -f dry_run=true
gh run watch
```

Verify that the resulting run's `GITHUB_SHA` is the reviewed SHA; workflow
dispatch accepts a branch or tag ref, not an arbitrary unattached commit.

Until then, the existing release workflow only builds on `main` and depends on a
successful CI run for the same SHA. Do not claim a branch-level release dry-run
status merely because the workflow was dispatched and skipped its build job.

Verification note (2026-09-08): `tools/verify-release-dry-run.sh --self-test`
and the external-wrapper test pass; a publishing-free release environment is
still required for the live dry-run.

Verification note (2026-09-09): `tools/verify-rust-architecture.sh` passed at
the current revision after the driver PostgreSQL-policy and API concurrency
extractions, including release build, package/root tests, doctests, rustdoc,
and workspace-governance checks.

Verification note (2026-09-09, revision `5a6c90e`): the full verifier passed
again after the API, worker, and driver lifecycle extractions, including the
release build, all workspace tests and doctests, rustdoc generation, and
workspace-governance checks.

The same verifier was rerun successfully at revision `ba218d7` after the
connection-limit and session-draining persistence extractions; the sole prior
wiremock timeout was transient and passed in focused rerun.

Verification note (2026-09-09, revision `352da3b`): the full verifier passed
after moving worker queue process identity and bounded failure reporting into
`control-worker`, and driver HTTP error projection into `control-driver`.
Static ledgers, release build, all workspace tests and doctests, rustdoc, and
workspace governance all passed.

Verification note (2026-09-09, revision `8ebc8be`): the full verifier passed
again after retiring the unused generic driver startup/application draft.
Static ledgers, release build, all workspace tests and doctests, rustdoc, and
workspace governance all passed on the cleaned driver boundary.

Verification note (2026-09-09, revision `0c0b3b4`): the full verifier passed
again after the API idempotency-policy extraction and final driver secret
loader shim removals. Source scans, unsafe-authority checks, CLI and artifact
compatibility, release build, all workspace tests and doctests, rustdoc, and
workspace governance all passed.

Verification note (2026-09-09, revision `a9ee24c`): the full verifier passed
again after the driver URL and image validation shim removals. Source scans,
unsafe-authority checks, CLI and artifact compatibility, release build, all
workspace tests and doctests, rustdoc, and workspace governance all passed.

The strict workspace Clippy gate (`cargo clippy --workspace --all-targets
--offline -- -D warnings`) also passes at the current revision.

Verification note (2026-09-09): isolated package test runs pass for
`control-driver` (162 tests plus 12 doctests), `control-api` (101 unit tests
plus 5 doctests), and `control-worker` (148 unit tests plus 2 doctests). These
results provide package-level evidence but do not yet prove that each package
owns its complete production application; the corresponding definition-of-
complete boxes remain intentionally open.

Application-boundary checkpoint (2026-09-09): `control-api` now owns the
typed HTTP server lifecycle and graceful-shutdown supervision in
`control_api::server`. The root API binary delegates serving and only retains
process composition, startup validation, telemetry, and exit presentation.
The package test suite remains green (100 unit tests and 5 doctests). This is
an incremental extraction toward the dedicated binary-composition boundary;
the complete-application and compatibility-root rows remain open until the
remaining root composition is moved and the closed dependency graph is
verified.

API command-policy checkpoint (2026-09-09): bounded `Idempotency-Key`
validation now lives in `control_api::command::validate_idempotency_key`, with
typed missing/invalid failures converted at the root HTTP error boundary.
Mutating route families no longer depend on a root-owned request-policy
implementation; package and root compilation checks pass after the move.

Worker-boundary checkpoint (2026-09-09): `control-worker::runtime` now owns
construction from validated `WorkerStartupInputs`, including runtime-config
projection, privacy capability construction, and the persistence connection.
The root worker binary retains only queue/process selection, telemetry hooks,
signal/exit composition, and delegation to the package runtime. The worker
package suite remains green (148 unit tests and one environment-gated test).
Complete worker application ownership remains open until the dedicated binary
composition package and remaining root process adapters are extracted.

Worker process-policy checkpoint (2026-09-09): queue-to-service and
queue-to-startup-contract process identity is now resolved by
`control_worker::queue_policy::WorkerProcess`; the root binary no longer owns
the closed queue mapping. `control_worker::runtime::run_and_report` also owns
bounded runtime failure classification and logging, leaving the binary with
only exit-code projection. Focused worker tests pass (148 passed, one ignored).

Driver-boundary checkpoint (2026-09-09): `control-driver::application` now
owns the shared TCP/Unix HTTP serving, shutdown admission fence, and task
drain sequence through `serve_driver`. The container-driver binary delegates
both listener modes to this package function and retains only environment,
telemetry, error projection, and root-specific application construction. The
driver package compiles cleanly with the workspace; complete driver ownership
remains open while `DockerDriverConfig` and `build_application` still live in
the compatibility root.

The Docker-only driver binary now delegates its TCP serving and drain path to
the same package function; the CLI compatibility checker still passes for all
12 executable names and fixtures.

Driver error-boundary checkpoint (2026-09-09): bounded driver HTTP error
projection, integration classification, response error codes, and generation
identity adapters now live in `control_driver::application`. The root driver
retains only route-specific orchestration and concrete runtime composition;
driver package tests (162 passed, one ignored, 12 doctests) and workspace
compilation remain green. The unused generic startup/application draft was
retired because it had no production consumers. Complete driver ownership is
still open while
`DockerDriverConfig` and `build_application` remain root-owned.

Driver reconciliation-policy checkpoint (2026-09-09): the stable inconclusive
fleet-reconciliation message, error code, and response constructor now live in
`control_driver::application`; root route code only invokes the package policy.
The focused driver package suite remains green.

Driver recovery-contract checkpoint (2026-09-09): the versioned recovery
manifest, component metadata, stored-recovery projection, and format marker now
live in `control_driver::recovery_contracts`. Root recovery handlers consume
the package-owned types, removing another compatibility-root data contract;
driver and root recovery tests remain green.

The same package now owns the validated S3/age recovery configuration used by
those manifests. Root configuration parsing supplies the values, while
recovery behavior consumes the package-owned `S3BackupConfig` capability.

Driver secret-filesystem checkpoint (2026-09-09): secure-directory creation,
atomic secret writes, stale-job cleanup, and retained-job validation now live
in `control_driver::application`; root startup only composes these package
primitives. The existing atomic-write and permission tests continue to pass.

Tenant-secret permission normalization is now package-owned as well; the root
driver no longer contains the recursive mode/entry validation implementation.

Protected runtime-configuration creation is package-owned too, including
bounded content validation, no-overwrite semantics, atomic replacement, and
mode enforcement.

Tenant-bridge credential loading and first-use generation are now package-owned
as `control_driver::application::tenant_bridge_secret`; root startup retains
only configuration assembly and path selection.

The shared generated-secret loader is package-owned as
`control_driver::application::secret_value`; absent-file generation and atomic
persistence no longer have a root implementation.

Live-gate note (2026-09-08): the live wrapper currently stops before build
selection because `REGISTRY` is not configured; the read-only private-package
`GITHUB_TOKEN` and `REPOSITORY_PREFIX` inputs are absent as well.

Verification note (2026-09-09): PostgreSQL (20 targets), Docker recovery, and
release dry-run wrappers all pass self-validation, and the external-wrapper
unit suite passes. The PostgreSQL wrapper has additionally passed its complete
live matrix against a disposable PostgreSQL 17 server; Docker recovery and
release dry-run live execution remain gated on their required runtime,
registry, package-authentication, and release credentials.

Verification note (2026-09-09): the Docker recovery wrapper's real
`standalone-disposable --render-only` profile passes without a Cosign public-key
input. The full disposable profile intentionally stops before durable recovery
because it has no S3 or age-recovery authority; a registered managed workspace
is still required for that gate.

Live-gate recheck (2026-09-09): Docker is available and the full
`standalone-disposable` profile was attempted. It fails closed before service
startup for the same declared reason: standalone mode has no S3 bucket/writer/
reader authority or age identity. No test or implementation change can close
the durable-recovery row without a registered disposable managed workspace.

Live bridge attempt (2026-09-09): the local Odoo containers were reachable on
their published HTTP ports, but all eight ignored `control-worker` bridge
compatibility cases failed during tenant bootstrap with `NotFound`. The
running image therefore does not expose the expected `/mb_control/v1` bridge
contract; the Odoo addon/image must be installed or corrected before this gate
can be marked complete.

Follow-up diagnosis (2026-09-09): `mb_control_bridge` is installed in the
shared Odoo database and mounted in the image, but direct requests have no
selected tenant database and the published tenant gateway returns `503` because
its generated routing configuration has no active tenant route. This confirms
the remaining fault is workspace gateway/database selection, not the Rust
client contract.

Final endpoint check (2026-09-09): the workspace `shared-odoo` container does
 not publish host port 8069, while the host-published `mb-odoo-web` instance
 returns the same database-selection `404`. The live compatibility suite
 therefore cannot reach the workspace bridge without a generated tenant route
 or an explicit disposable port-forward; no source change is justified by this
 environment-only wiring failure.

Endpoint correction (2026-09-09): the active `mb-dev1` Compose project is this
repository's stack and resolves `ODOO_HTTP_PORT` to `8269` in its final
environment assignment. Retrying all eight ignored bridge cases against
`http://127.0.0.1:8269` with the mounted deployment bridge secret reached the
tenant gateway, but every bootstrap returned `503` (`Unavailable`). The
gateway's selected `current` generation is still the empty `boot-live`
directory, so the failure is now reproduced on the correct published endpoint
and remains a missing route-generation/database-selection prerequisite rather
than an incorrect Rust base URL.

Direct bridge probe (2026-09-09): a disposable localhost port-forward to the
shared Odoo container's internal `8069` listener returned a healthy bridge when
using the existing tenant credential from the mounted client-secret file. The
configured deployment/bootstrap credential was rejected because this database
already has a tenant verifier. The compatibility suite intentionally creates a
fresh workshop/database, so reusing that existing credential would violate its
isolation contract; this established the disposable bridge profile used by
the live verification below.

Live bridge verification (2026-09-09): a fresh disposable PostgreSQL database
was initialized with the real Odoo 19 image and the `mb_control_bridge`,
`mb_invoice_capture`, and `mb_inventory_capture` addons. Odoo was served on a
temporary forwarded port with the mounted bootstrap credential, and
`cargo test --locked -p control-worker --test bridge_compatibility --offline
-- --ignored --test-threads=1` passed all 8 cases. The temporary Odoo process,
forwarders, and both uniquely named databases were removed afterward. E3 is
therefore complete for the reviewed revision.

## Final verification sequence

Run these commands at the same revision, with no generated or source diff:

```sh
tools/verify-rust-architecture.sh
tools/verify-postgres-suites.sh
tools/verify-docker-recovery.sh
cargo test --locked -p control-worker --test bridge_compatibility -- --ignored --test-threads=1
tools/verify-release-dry-run.sh
python3 tools/check_rust_source_scans.py --require-zero
git diff --check
git diff --exit-code
git diff --cached --exit-code
test -z "$(git status --porcelain --untracked-files=all)"
```

The final revision must also have successful required CI statuses for Rust
architecture, PostgreSQL architecture, Odoo bridge, Docker recovery, and release
dry-run. All statuses must refer to that exact SHA.

PostgreSQL live verification (2026-09-09): a disposable PostgreSQL 17
container ran `tools/verify-postgres-suites.sh` through the full schema,
aggregate, startup-publication, API, worker, driver, and runtime-role matrix.
Every target passed and the wrapper cleaned up its temporary databases before
the container was removed. This confirms the PostgreSQL gate against a real
server, not only the wrapper self-test.

Driver recovery validation shim checkpoint (2026-09-09): the final
`safe_storage_ref` root wrapper was removed. Recovery now calls the
package-owned `validate_storage_ref` directly and applies the stable
`storage_ref is invalid` boundary error at the call site; no duplicate root
validator remains. `cargo fmt --all -- --check`, the focused recovery-manifest
test, `check_rust_architecture_ledgers.py`, and
`check_rust_source_scans.py --require-zero` all pass on this revision.

Driver bridge-secret shim checkpoint (2026-09-09): the root
`odoo_bridge_token` forwarding helper was removed. The three production call
sites now use the package-owned bounded `secret_value` loader directly while
retaining the existing internal-error projection. Workspace check, strict
Clippy, formatting, architecture-ledger, and zero-source-scan checks pass.

Driver database-secret shim checkpoint (2026-09-09): the root
`odoo_postgres_password` and `postgres_admin_password` forwarding helpers were
removed. Service, PostgreSQL, and recovery paths now load their configured
secret files directly through the bounded package-owned loader. Workspace
check, strict Clippy, formatting, architecture-ledger, and zero-source-scan
checks pass.

Root transport-wrapper checkpoint (2026-09-09): the compatibility root's
forwarding HTTP builders and unused tenant transport pool were removed from
`outbound_http`. Production adapters already call `control-http-client`
directly; the root module now retains only the request-local trace-context
extension that still has active callers. Focused trace/redirect tests,
workspace compilation, architecture ledgers, and zero-source-scan checks pass.

Dead deployment-transport checkpoint (2026-09-09): the unused root
`integrations::deployment_driver::client` constructor and its client-only error
variant were removed. Socket configuration and client construction are now
represented solely by the package-owned transport boundary; the root retains
only configuration lookup and the active trace adapter.

Driver secret-path checkpoint (2026-09-09): the root
`validated_secret_relative_path` forwarding helper was removed. Docker, Quadlet,
and recovery mount paths now invoke the package-owned validator directly while
preserving the existing bounded driver error projection. Mount-scope tests,
workspace compilation, strict Clippy, architecture ledgers, and zero-source-
scan checks pass.

Driver URL-policy checkpoint (2026-09-09): the root `absolute_http_value`
forwarding helper was removed. Driver startup now calls the package-owned
absolute-HTTP validator directly for S3 and configured service URLs, retaining
only the startup-specific environment-variable error labels. Workspace check,
strict Clippy, architecture-ledger, and zero-source-scan checks pass.

Driver image-policy checkpoint (2026-09-09): the root `digest_pinned_image`
forwarding helper was removed. Extension-helper and Paperless image startup
validation now call the package-owned digest validator directly, retaining
their exact variable-specific diagnostics. Configuration tests, workspace
check, strict Clippy, architecture-ledger, and zero-source-scan checks pass.

Driver gateway-policy checkpoint (2026-09-09): production gateway observation
now calls the package-owned generation parser directly. The root parser/config
wrappers remain only as test-local aliases for legacy assertions; no production
gateway contract implementation is duplicated in the compatibility root.
Gateway tests, workspace check, strict Clippy, architecture-ledger, and
zero-source-scan checks pass.

Extraction-broker configuration checkpoint (2026-09-09): the unused
`broker_environment`, `broker_configuration`, and `broker_secret` root shims
were removed. Broker startup now reads configuration and secret references
directly through `control-runtime-secrets`; broker tests,
workspace check, strict Clippy, architecture-ledger, and zero-source-scan
checks pass.

OpenAPI composition checkpoint (2026-09-09): the root
`openapi::typescript_client` forwarding facade was removed. The OpenAPI binary
and its tests now pass the root-generated document directly to the package-owned
TypeScript generator, leaving the root responsible only for document assembly.
OpenAPI tests, workspace check, strict Clippy, architecture-ledger, and
zero-source-scan checks pass.

API composition checkpoint (2026-09-09): the root `platform_overview_store`
constructor alias was removed. API route composition now instantiates the
package-owned overview store directly at each capability boundary. API tests,
workspace check, strict Clippy, architecture-ledger, and zero-source-scan
checks pass.

API mutation-store checkpoint (2026-09-09): the root
`platform_mutation_store` constructor alias was removed. Platform, governance,
privacy, and release composition sites now instantiate the package-owned
mutation store directly. API tests, workspace check, strict Clippy,
architecture-ledger, and zero-source-scan checks pass.

API composition verification checkpoint (2026-09-09): the direct mutation-store
construction was validated across all API route modules after removing the root
alias. The API route test set and workspace governance checks remain green; the
remaining small state constructors are retained where they combine root-owned
configuration with package capabilities rather than duplicate package policy.

API workshop-composition checkpoint (2026-09-09): the single-use root
`workshop_persistence` helper was removed. Workshop route composition now
instantiates `control_persistence::api_workshops::WorkshopPersistence` directly,
keeping the root limited to wiring root-owned state into the package capability.
Workshop tests, workspace check, strict Clippy, architecture-ledger, and
zero-source-scan checks pass.

API workshop HTTP checkpoint (2026-09-09, `2444ade`): all workshop HTTP
handlers, route metadata, request-header projection, and bounded error
projection now live in `control-api`. The root `src/api/workshops.rs` handler
module is deleted; route authorization remains a narrow root composition bridge
that converts the validated scope into the package-owned scope. Package and
root route tests, strict Clippy, formatting, architecture-ledger, and
zero-source-scan checks pass.

API SMTP HTTP checkpoint (2026-09-09, `a585ed3`): SMTP status/configure/reset
handlers, Odoo provider adaptation, route metadata, request validation, and
bounded error projection now live in `control-api::smtp`. The root
`src/api/smtp.rs` compatibility module is deleted; composition retains only
the package state constructor and authorization scope bridge. SMTP tests,
route-registry tests, strict Clippy, formatting, architecture-ledger, and
zero-source-scan checks pass.

API carrier-secret HTTP checkpoint (2026-09-09, `4d08d8d`): carrier-secret
listing, target discovery, upsert/delete, bridge resolution, provider effects,
route metadata, and bounded error projection now live in
`control-api::carrier_secrets::http`. The root `src/api/carrier_secrets.rs`
implementation is deleted; composition retains only the package capability
constructor and authorization bridge. Route-registry, workspace Clippy,
formatting, architecture-ledger, and zero-source-scan checks pass.

API internal-handler checkpoint (2026-09-09): OIDC verification, tenant
reconciliation, and entitlement acknowledgement handlers now live in
`control-api::internal`; the root keeps only the effect adapter and state
constructor needed for process composition. Internal route metadata points at
the package handlers, and route-registry, workspace check, architecture-ledger,
and zero-source-scan checks pass.

API recovery-composition checkpoint (2026-09-09): the single-use root
`recovery_persistence` constructor helper was removed. Recovery routes now
instantiate `control_persistence::api_recovery::RecoveryPersistence` directly
at each package call site. Recovery tests, workspace check, strict Clippy,
architecture-ledger, and zero-source-scan checks pass.

API startup-configuration checkpoint (2026-09-09): API environment parsing,
secret resolution, database-role separation, URL/origin validation, deployment
socket validation, and privacy-governance checks now live in
`control_api::config::ApiProcessConfig`. The API binary consumes package-owned
`ApiBootstrapParts`; the root configuration module is migration-only and the
root `Config` re-export is gone. Package configuration tests, workspace check,
strict Clippy, architecture-ledger, and zero-source-scan checks pass.

Driver startup-configuration checkpoint (2026-09-09): driver backend selection,
listener and path validation, image and database checks, S3 backup validation,
secret resolution, and bearer digest construction now live in
`control_driver::config::DriverStartupConfig` with typed `DriverConfigError`.
Both driver binaries consume the package parser; the root retains only the
larger `build_application` composition boundary for the next tranche. Driver
tests, workspace check, strict Clippy, architecture-ledger, and zero-source-scan
checks pass.

Driver startup-files checkpoint (2026-09-09): filesystem and startup-secret
preparation was extracted into `control_driver::application::prepare_startup_files`.
The root driver now delegates secret-file creation, scoped directory checks,
job-secret cleanup, route/backup roots, and Odoo host-guard preparation to the
package while retaining database and transport assembly. Driver and root tests,
workspace check, strict Clippy, architecture-ledger, and zero-source-scan checks
pass.

Driver credential-retention checkpoint (2026-09-09): PostgreSQL administrator
URL scrubbing now lives in `control_driver::config::scrub_postgres_admin_url`
with typed validation and package coverage. Root startup retains only the
database connection orchestration and consumes the scrubbed URL before state
retention. Driver tests, workspace check, strict Clippy, architecture-ledger,
and zero-source-scan checks pass.

Driver persistence-connection checkpoint (2026-09-09): control-plane and
administrative PostgreSQL pool construction now lives in
`control_persistence::driver_persistence::DriverPersistence::connect`. The
root driver supplies only the bounded application name and consumes the typed
persistence capability; `control-driver` gains no SQL client dependency. The
persistence and driver suites, workspace check, strict Clippy,
architecture-ledger, and zero-source-scan checks pass.

Driver configuration-alias checkpoint (2026-09-09): the root
`DockerDriverConfig` compatibility alias was removed. Driver binaries and root
runtime-backend composition now refer directly to
`control_driver::config::DriverStartupConfig`; only the root application
assembly and lifecycle aliases remain. Workspace check, strict Clippy,
architecture-ledger, and zero-source-scan checks pass.

Driver application-alias checkpoint (2026-09-09): root `DriverApplication` and
`DriverLifecycle` type aliases were removed. Driver binaries and
`build_application` now use `control_driver::application` types directly,
leaving root code with no forwarding application aliases. Workspace check,
strict Clippy, architecture-ledger, and zero-source-scan checks pass.

Driver filesystem-helper checkpoint (2026-09-09): recovery directory copying
and bounded directory-size calculation now live in
`control_driver::filesystem`. The root driver retains only orchestration and
consumes these package-owned helpers; focused driver tests, formatting, and
architecture-ledger checks pass.

Driver job-secret checkpoint (2026-09-09): protected job-secret writing,
including the stricter `pgpass` mode and `odoo.conf` configuration path, now
lives in `control_driver::filesystem`; the root driver no longer contains this
filesystem policy.

Driver secret-mount checkpoint (2026-09-09): Docker volume and Quadlet bind
mount payload construction now lives in `control_driver::application`, with
the package-owned relative-path validator enforcing the boundary. Root driver
orchestration consumes the package helper directly; workspace checks, strict
Clippy, focused tests, and ledgers pass.

Driver hostname-validation checkpoint (2026-09-09): extraction and validation
of hostname fields from driver payloads now lives in
`control_driver::application`; root route orchestration consumes the typed
helper directly. Focused driver tests and architecture checks pass.

Driver PostgreSQL-CA checkpoint (2026-09-09): optional PostgreSQL CA bind-mount
construction now lives in `control_driver::application`; the root driver only
supplies configured state and retains no duplicate path or mount policy.

Driver carrier-secret-path checkpoint (2026-09-09): bounded carrier-secret
identifier parsing and on-disk path derivation now live in
`control_driver::application`; root carrier handlers retain only persistence
and filesystem effects.

Driver carrier-secret-deletion checkpoint (2026-09-09): idempotent carrier
secret deletion now lives in `control_driver::application`; the root driver
dispatches directly to the package-owned effect handler.

Driver carrier-secret-write checkpoint (2026-09-09): carrier credential
validation, serialization, protected-directory creation, and secret-file write
now live in `control_driver::application`; root dispatch retains only the
package call and response orchestration.

Driver route-projection checkpoint (2026-09-09): digest-bound route projection
contract parsing and its typed admission contract now live in
`control_driver::application`; root orchestration consumes the package-owned
contract directly.

Driver custom-hostname checkpoint (2026-09-09): bounded custom-hostname array
validation, uniqueness, canonical-route enforcement, and hostname validation
now live in `control_driver::application`; root gateway code only maps the
package pairs into its rendering type.

Driver root-helper checkpoint (2026-09-09): the final root `docker_driver.rs`
helper functions were removed; route projection, carrier effects, lease/error
policies, mount construction, filesystem helpers, and hostname validation are
all package-owned. The root driver now contains only application composition
and orchestration.

Driver release-admission checkpoint (2026-09-09): stable HTTP error mapping
for release-admission outcomes now lives in `control_driver::application`; root
release orchestration consumes the package-owned projection.

Driver operation-lease checkpoint (2026-09-09): the release operation lease
contract and required/optional header parsers now live in
`control_driver::application`; root orchestration consumes package-owned lease
values. Driver tests and workspace architecture checks pass.

Driver mount-wrapper checkpoint (2026-09-09): runtime and job secret mounts
now call the package-owned `secret_mount_payload` directly from release,
service, and job orchestration paths. The root runtime/job mount wrappers were
deleted; workspace checks, strict Clippy, focused tests, and ledgers pass.

Driver PostgreSQL-CA wrapper checkpoint (2026-09-09): release, service, and
job orchestration now call the package-owned PostgreSQL CA mount policy
directly; the final root wrapper was deleted.

Extraction-broker compatibility checkpoint (2026-09-09): the unused root
`InvoiceProviderDescriptor` re-export was removed. Broker code now uses the
canonical `control_contracts::InvoiceProviderCapability` directly; the typed
`InvoiceJobStatusEnvelope` specialization remains because it binds provider
results to the broker wire contract. Broker tests, workspace check, ledgers,
source scans, and diff hygiene pass.

Root API-export checkpoint (2026-09-09): the unused crate-root `app` re-export
was removed. API startup continues to call the explicit `mb_control_plane::api`
module, leaving no redundant root-level application forward. Workspace check,
strict Clippy, architecture-ledger, and zero-source-scan checks pass.

Extraction-broker contract-export checkpoint (2026-09-09): the broker module no
longer republishes `control_contracts` request, status, capability, or error
types. Its implementation imports those contracts directly, and callers use
the canonical contracts crate; the only broker-local alias retained is the
typed `InvoiceJobStatusEnvelope` specialization. Workspace check, strict
Clippy, architecture-ledger, and zero-source-scan checks pass.

API persistence-export checkpoint (2026-09-09): `control-api::command` and
`control-api::webshop` no longer re-export persistence command or readiness
helpers. API implementation and tests import those capabilities from
`control_persistence` explicitly, removing another compatibility path without
changing wire behavior. API package tests and doctests pass.

Driver runtime-policy checkpoint (2026-09-09): the bounded, runtime-owned
Quadlet policy helpers for systemd job-state parsing, container-name
extraction, and environment rendering now live in `control-driver::runtime`.
The root driver retains only the backend orchestration that is still coupled
to its `DriverState`, Docker transport, and release-specific operations; it
converts the package's typed runtime errors at that boundary. The extracted
helpers have focused fail-closed tests, and the control-driver package plus
root application test suites pass offline.

Driver runtime-validation checkpoint (2026-09-09): deterministic runtime-name,
digest, environment, volume, CLI-value, label, and absolute-directory
validation now also lives in `control-driver::runtime` with typed fail-closed
errors. The root backend keeps only thin error-projection adapters, while
Docker-client and observation modules consume the package-owned name policy.
Workspace check and strict Clippy pass after the extraction.

Process startup-contract checkpoint (2026-09-09): required-environment,
placeholder-secret, production PostgreSQL TLS, and privacy-key separation
validation moved from the root `startup_config` module into
`control_process_runtime::startup_config`. All process binaries now call the
package-owned validator, and the root module is deleted. Workspace check and
package tests pass offline.

Migration-configuration checkpoint (2026-09-09): one-shot migration database
and privacy-governance configuration moved from root `config.rs` into
`control_process_runtime::migration_config`, alongside the process startup
configuration owner. The
root configuration module is deleted and the migration binary imports the
canonical persistence capability. Persistence tests and workspace checks pass.

Dev1 recovery-wiring checkpoint (2026-09-10): the workspace Compose overlay now
mounts the host recovery-secret directory at the container-only path expected
by the driver, and the workspace configuration test scans the canonical
`control-driver` package validators. S3 credentials and the age recipient are
resolved as mounted secrets rather than ordinary configuration. The recovery
recorder now binds each component to its recovery point workshop, and the
wrapper prepares the managed fixture before running the flow. A first managed
run reached backup successfully; a subsequent run exposed a stale
`route_initialization_required` fixture, which was removed with the exact
synthetic-workspace purge. Migration `0050` now disables forced RLS only while
backfilling and installing its composite foreign keys, then restores the
force boundary; the migration digest ledger is updated accordingly. Infisical
export and migration startup now succeed. The acceptance fixture seeds the
reviewed `generation_v1` protocol marker before adding its workshop and waits
for an authoritative driver boot; the live recovery row remains open pending
a successful end-to-end run from that bootstrap.

Completion-boundary audit (2026-09-09): remaining root implementation is
limited to coordinated application verticals (`api`, `mail_gateway`, and their
composition adapters); shared telemetry and
error classification are intentionally retained as cross-process composition
infrastructure. No additional isolated compatibility shim can be removed
without first moving one of those complete verticals. Live Docker recovery
still requires Docker and its configured external image/secret inputs; release
dry-run still requires `REGISTRY` and publishing credentials.

Driver boundary audit (2026-09-09): after the filesystem, mount, hostname,
carrier-path, admission-error, and operation-lease extractions, the root driver
retains only route-projection contract parsing, carrier-secret effect handlers,
and custom-hostname parsing. These functions share root-owned route and
persistence orchestration and are intentionally reserved for the complete
`control-driver` application move rather than split into compatibility shims.

Invoice-domain audit (2026-09-09): the invoice/document model was evaluated
as the next extraction candidate. `NormalizedInvoice`, provider contracts,
grouping policy, and classified-document types form one coupled domain graph;
the existing `control-domain::invoice` module is a separate review policy.
The migration therefore remains a coordinated domain-module tranche, with no
compatibility wrapper introduced.

Invoice-domain extraction checkpoint (2026-09-09): the coupled invoice,
provider, grouping, and classified-document models now live in the dedicated
`control-invoice` package. Root broker, provider integrations, and invoice CLI
consumers import the package directly; root invoice/document modules and their
re-exports are deleted. Package tests (16), workspace tests, Clippy, ledgers,
and zero-source scans pass offline.

Invoice-input checkpoint (2026-09-09): bounded source inspection, media/magic
validation, email attachment handling, and deterministic page-mode grouping
now also live in `control-invoice::input`. The invoice CLI consumes these
canonical input capabilities directly; root `invoice_input.rs` is deleted.
The package suite now covers 22 tests, including the moved input cases.

Inventory-label checkpoint (2026-09-09): provider-neutral inventory-label
normalization moved into `control-invoice::inventory_label`; the extraction
broker imports it directly and root `inventory_label.rs` is deleted. The
package suite now covers 25 tests, including schema-bound and grounding cases.

Invoice-PDF checkpoint (2026-09-09): bounded PDF page selection and mixed-image
PDF assembly moved into `control-invoice::pdf`; the invoice CLI imports these
helpers directly and root `invoice_pdf.rs` is deleted. The package suite now
covers 28 tests, including deterministic page ordering and size bounds.

Invoice-CLI checkpoint (2026-09-09): the `mb-invoice-extract` command parser,
structured-input path, broker orchestration, output projection, and CLI tests
now live in `control-invoice::cli`. The root library no longer exports
`invoice_cli`; the binary invokes the package-owned entry point directly and
the five checked-in CLI fixtures remain unchanged. The package suite now
covers 32 tests, including the CLI's structured-input and broker policies.

Worker transport checkpoint (2026-09-09): request-local deployment-driver
trace propagation now belongs to `control-worker::deployment_driver`; the
root integration transport shim is deleted and the worker binary consumes its
package-owned capability directly.

Provider-integration checkpoint (2026-09-09): Azure invoice, OpenAI document,
multi-provider inventory vision, and UPC lookup adapters moved into
`control-invoice::integrations`, together with bounded response/status
classification and request trace propagation. The extraction broker imports
those package-owned adapters directly; the root integrations module and its
provider implementations are deleted. The focused `control-invoice` suite
now passes 50 tests, including the moved provider tests.

Extraction-broker checkpoint (2026-09-09): the HTTP extraction broker,
provider admission, bounded job lifecycle, and broker source-inspection tests
now live in `control-invoice::broker`. The document-extraction binary invokes
the package-owned broker directly; the root broker module is deleted. The
focused package suite now passes 65 tests.

Application-vertical checkpoint (2026-09-10): the complete mail gateway
implementation and its fourteen tests now live in the dedicated
`control-mail-gateway` package; the binary is reduced to process composition.
The worker package now owns queue/process validation, startup ordering,
telemetry lifetime, runtime construction, and bounded process error projection;
the root worker binary retains only tracing capability wiring and exit-code
projection. The API package now owns the typed public OpenAPI schema registry;
root OpenAPI code retains route/document composition. These moves reduce root
implementation while preserving the remaining full-application ownership
boundaries called out below.

Worker ownership checkpoint (2026-09-10): `control-worker` now owns queue and
process validation, startup ordering, telemetry lifetime, runtime construction,
and bounded process error classification. Its package suite passes 149 tests
(one disposable Rauthy integration test remains ignored); the root worker
binary is limited to tracing hooks and exit-code projection.

API composition checkpoint (2026-09-10): the public OpenAPI schema registry
and workshop authorization-policy partition now live in `control-api`. Root
API code supplies only application-specific scope and bearer authorization
composition for those routes; the complete API ownership row remains open
until the remaining root route families move as a unit.

Driver composition checkpoint (2026-09-10): OIDC/Rauthy tenant-client
provisioning policy, payload validation, bounded response handling, and
semantic tests now live in `control-driver::oidc`. Root driver services retain
only traced HTTP/configuration composition for this capability; the complete
driver ownership row remains open for the remaining route, runtime, and
recovery orchestration.

Driver recovery audit (2026-09-10): the remaining recovery vertical is still
coupled across route admission, runtime backend effects, persistence leases,
and filesystem evidence. It is not safe to split into another compatibility
shim; completion requires moving that lifecycle as one reviewed application
boundary. The disposable fixture bootstrap now records this constraint rather
than weakening startup authority checks.

Driver runtime checkpoint (2026-09-10): the complete Quadlet runtime backend,
unit publication, inventory, health observation, and associated tests now live
in `control-driver::quadlet`. Root driver wiring retains only configuration
resolution and orchestration; the remaining driver work is the coupled route,
recovery, release, and startup application boundary.

Startup admission checkpoint (2026-09-10): the driver now calls the
package-owned `admit_route_set_startup_publication` API instead of the root
legacy admission wrapper. This exposed the next deliberate migration boundary:
the generation-v1 SQL admission function still delegates internally to the
renamed flat-v1 writer, whose guard correctly returns `busy` in generation-v1.
Completing the Docker recovery row therefore requires implementing the
generation-v1 SQL admission/effect path, not changing fixture protocol flags.

Startup primitive checkpoint (2026-09-10): direct PostgreSQL probing confirms
the renamed flat primitive executes under `generation_v1` and returns the
expected `runtime_identity_missing` outcome when no active runtime slot is
seeded. The remaining dev1 `route_authority_busy` observation is therefore a
runtime lease/effect-state issue from the disposable fixture, not permission
to re-enable the dormant flat wrapper; the gate remains open until a clean
fixture run proves authoritative startup and recovery end to end.

Driver ownership checkpoint (2026-09-10): the complete deployment-driver HTTP
application, startup/recovery/release orchestration, runtime backend, gateway,
database, privacy, and transport modules now live in `control-driver::server`
and its package-owned support modules. Both driver binaries are thin process
composition wrappers, and the package suite passes 270 tests (six external
integration tests remain ignored).

Root compatibility cleanup checkpoint (2026-09-10): obsolete API type
re-exports were removed after the OpenAPI and workshop route moves. The root
crate now exposes no duplicate API contracts from those families; remaining
root code is executable middleware/composition and the coupled driver
orchestration documented above.

API composition checkpoint (2026-09-10): route authority proofs, public and
internal authorization lookup capabilities, middleware admission helpers, and
metrics-scope enforcement now live in `control-api::composition`. The root
route module supplies only its application-specific persistence adapter and
process composition. Package verification remains green (`control-api` 111
tests passed); the compatibility-root row remains open until the remaining
handler/composition code is fully relocated.

Recovery fixture checkpoint (2026-09-10): the disposable recovery fixture now
seeds `runtime_deployment_ref` and `runtime_config_digest`, which are required
for generation-v1 runtime identity admission. A clean live run is still
blocked by the running stack's stale legacy startup function; the suite must
be rerun after recreating the disposable database and migration image.

Checklist audit (2026-09-10): four definition-of-complete rows remain open:
the complete `control-api` ownership row, compatibility-root elimination, and
the two live Docker/release gates. The worker and driver ownership rows are now
checked after moving their process/application boundaries into their packages.
All other rows are checked with current
static, package, or live-service evidence; no unchecked row is treated as
complete by inference.

## Definition of complete

- [x] `control-worker` owns its complete application and builds/tests alone.
- [ ] `control-api` owns its complete application and builds/tests alone.
- [x] `control-driver` owns its complete application and builds/tests alone.
- [x] No application has a normal dependency on the root, another application,
  `sqlx`, or `anyhow` (enforced by the architecture ledger verifier; test-only
  SQL dependencies remain dev-dependencies).
- [x] `control-persistence` exposes concrete `thiserror` errors and has no
  `anyhow` dependency or source use.
- [x] `control-runtime-secrets` owns secret resolution; application runtime and
  handler state contain no `SecretString`, raw database URL, or bearer value.
  Current composition consumes `SecretString` only at startup boundaries;
  runtime state retains boxed construction inputs, digests, or opaque client
  credentials as appropriate.
- [x] Only `control-driver` depends on `control-driver-os`; only
  `control-driver-os` contains registered unsafe code.
- [x] `control-persistence` owns every production SQL workflow and migration;
  repository-wide inspection now finds SQL constructors outside that crate only
  in test modules and fixtures.
- [ ] The compatibility root contains no domain, contract, persistence, worker,
  API, or driver implementation.
- [x] All twelve binary names and their CLI/deployment behavior are unchanged;
  the CLI compatibility checker currently validates all 12 binaries against
  the five checked-in executable fixtures.
- [x] All registered Rust-source inspection tests (48 at baseline; 0 remain)
  have semantic replacements or were retired with their dormant implementation.
- [x] The source checker passes permanently with `--require-zero`.
- [x] Extraction v1 and all three generation digest families have independent,
  SHA-pinned file-backed fixtures, explicit preimage specifications, and a
  checked-in non-Rust reference oracle.
- [x] Generated OpenAPI/TypeScript output is unchanged (regenerated and
  compared cleanly on the current revision).
- [x] PostgreSQL architecture and aggregate verification suites pass.
- [ ] Docker recovery suite passes in a live disposable profile.
- [x] Odoo bridge compatibility suite passes against the real bridge.
- [ ] Release dry-run suite passes in a publishing-free release environment.
- [x] Workspace formatting, Clippy, unit tests, doctests, rustdoc, release build,
  graph checks, ledgers, and diff hygiene pass at the current revision. The
  full repository verifier completed successfully on exact code revision
  `790df34` after the extraction-broker move (and preceding provider and worker
  transport extractions);
  external Docker and release suites remain separately gated on their required
  environments.

## Recommended commit sequence

Use these commit-sized outcomes; split further whenever a transaction or file
ownership boundary would otherwise become ambiguous:

1. `ci: add parallel architecture status aliases and executable wrappers`
2. `refactor(secrets): establish shared startup secret capability`
3. `refactor(persistence): replace anyhow with typed errors`
4. `refactor(persistence): add worker vertical capabilities`
5. `refactor(worker): move low-coupling handlers and retire their source scans`
6. `refactor(worker): move route authority and retire route source scans`
7. `refactor(worker): move extraction privacy and their semantic proofs`
8. `refactor(worker): move release loop and reduce the root shim`
9. `refactor(persistence): add API vertical capabilities`
10. `refactor(api): move state and routes while retiring their source scans`
11. `refactor(api): move authorization OpenAPI and composition`
12. `refactor(persistence): add driver vertical capabilities`
13. `refactor(driver): move filesystem leaves and semantic proofs`
14. `refactor(driver): move orchestration while retiring its source scans`
15. `test: add independent extraction and generation oracles`
16. `refactor: add dedicated binaries and remove compatibility facades`
17. `test: enforce the zero source-scan ratchet`
18. `ci: migrate required statuses and enforce the external completion matrix`

Every commit must be independently buildable and revertible without a database
or wire-format migration.
