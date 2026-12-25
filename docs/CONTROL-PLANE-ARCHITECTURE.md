# MakersBrain control-plane architecture

Status: current state
Last verified: 2026-08-14
Normative scope: `control-plane/`, `addons/mb_control_bridge/` and the local
deployment contract consumed by `mb-infra`

This document describes the implementation that exists in this repository, not
intended future work.

Accepted architecture decisions are recorded under
`docs/adr/`.

## 1. Boundaries

The control plane owns workshop identity and authority, desired service state,
durable operations, deployment-driver commands, capability activation, paired
Odoo/Paperless recovery, extraction admission and the artisan/operator web
application.

Odoo owns workshop business records. Paperless owns source documents. Rauthy
owns human credentials and sessions. The extraction broker owns provider
credentials and normalizes provider responses. The infrastructure repository
owns the hosts, tunnels, DNS, mail domains, buckets and the secrets it writes
into each host's deploy directory.

Catalogue synchronization, the scraper webservice, supplier acquisition and
proxy configuration are outside this architecture. They integrate only through
their existing contracts.

## 2. Executable topology

The Compose topology, the same in development, staging and production,
contains:

- `control-api`: Axum HTTP API, authentication and command admission, plus the
  Scaleway mail gateway on its own listener on servers;
- one `control-worker` process running every durable queue (tenant and
  membership provisioning, invoice and inventory capture, email delivery,
  tenant reconciliation and lifecycle, release adoption, privacy operations)
  and the nightly backup scheduler;
- `control-migrate`: one-shot SQLx migration runner;
- `docker-driver`: the only process with the container socket, an
  authenticated deployment driver with a persistent idempotency ledger;
- `document-extraction-broker`: private provider boundary;
- `control-web`: SvelteKit artisan and operator frontend;
- shared PostgreSQL, Rauthy, Redis, Odoo and exact-host tenant gateway services;
- dynamically created Paperless containers and tenant resources.

`deploy/configuration-spec.json` declares every process's settings and secret
mounts; `tools/validate_contract.py` checks the Compose files against it.
Servers layer `compose.cloudflare.yml`, `compose.backup.yml` and
`compose.server.yml` over `compose.yml` through `deploy/server.sh`.

The worker dispatcher owns leasing, heartbeats and terminal outcome mapping.
Dedicated private modules own email delivery, release adoption, privacy work,
lifecycle/recovery behavior, and invoice/inventory extraction. The lifecycle
module contains restore fencing, erasure replay, recovery-component persistence
and terminal state repair. The extraction module contains provider throttling,
usage reservation, normalized checkpoint handling and tenant-bound delivery.
Neither module owns queue admission or provider credentials.

## 3. Tenant model, routing and releases

One workshop maps to one opaque Odoo PostgreSQL database named `mb_<uuid>`.
Workshop slugs and hostnames are never database identifiers. A shared Odoo
runtime serves all databases. The gateway discards any client database header
and writes the exact database mapping registered for the requested host. Odoo's
database manager/list is disabled and the server filter accepts only opaque
identifiers.

Paperless is process- and database-isolated per enabled workshop: its own
container, its own small Redis container, one PostgreSQL role and database, and
dedicated data, media and consume volumes. Its long-lived container mounts only
the workshop's `paperless-runtime` subpath from a driver-only secret volume that
API and worker containers do not mount. Native `_FILE` settings keep its
database, Redis, Django, OIDC and admin credentials out of Docker metadata, and
post-consume events authenticate with a workshop-bound bridge credential rather
than the global internal API token.

Worker-facing integration credentials are separated again: the tenant volume
contains a distinct high-entropy Odoo bridge token per workshop, while a
dedicated read-only Paperless client volume is mounted only by the worker. Odoo
stores only the token's SHA-256 verifier in the selected tenant database.
Fresh provisioning uses the process bootstrap credential for the single initial
tenant-bootstrap request that installs the new tenant verifier. A retry with an
already-created tenant credential authenticates directly as that tenant;
authentication failures are never retried with the process credential.

**Routing.** `control.gateway_routes` derives every route from the current
workshop, database, Paperless and webshop-domain rows, custom shop domains
included. After each change the driver renders the whole set into a fresh
directory, swaps the gateway's `current` symlink to it, tests the nginx
configuration and reloads; a rejected configuration swaps the symlink back.
Because the map can be regenerated at any time, there is no route history,
generation or recovery protocol. Workshops in maintenance get a maintenance
response instead of their route.

**Releases.** An application release is one Odoo image with the MakersBrain
addons baked in, published by its digest and source commit through the
internal release route. Adopting a release puts every workshop in maintenance,
snapshots each database (`CREATE DATABASE ... TEMPLATE`) and filestore, runs
`odoo --update=all` per database on the new image, starts the runtime and
checks each workshop's bridge health. Any failure restores every snapshot and
restarts the previous image. A `fleet-maintenance` marker keeps maintenance on
across a driver restart, and stays on if the rollback itself fails
([runbook](runbooks/failed-release-adoption.md)). The runtime container's image
is the authority for what runs; without one, the active release decides.
Provisioning a workshop requires an active release.

## 4. Identity and authorization

Rauthy is the human identity provider. The API verifies OIDC tokens, links an
immutable `(issuer, subject)` to one internal user and reads workshop authority
from control PostgreSQL for each request. Workshop roles are viewer, artisan,
accountant, studio manager and owner. A deferred database trigger prevents the
last active owner from being removed.

Platform authority is stored as versioned technical-administrator, release,
privacy, security and audit role assignments. `CONTROL_OPERATOR_EMAILS` is a
one-time initial technical-administrator bootstrap and cannot grant authority
after bootstrap closes. Platform mutation transactions share-lock the actor's
current active grants and re-evaluate the route-authorized permission before
admitting a command, so concurrent revocation cannot create a stale-authority
write. Sensitive grants, revocations, deletion, restore, retention and fleet
actions require recent strong OIDC authentication. A
separately registered production operator OIDC client remains an infrastructure
deployment requirement.

## 5. Control data and operations

One curated base migration creates the control schema. Principal records
include users and external identities, workshops and memberships, invitations,
service instances, desired membership targets, ownership transfers,
entitlements, capability state, usage reservations/counters, the email outbox,
audit events, Odoo database lifecycle, recovery sets, retained
deletion state, product lookup cache and durable operation checkpoints.

External mutations run as durable operations. Operations have one named queue,
bounded attempts, due time, leases, heartbeat renewal, fencing by worker and
attempt, safe failure classes, dead letters and an explicit
`awaiting_reconciliation` state for unknown external outcomes. The Docker
driver records action IDs and results in its own persistent ledger.

Fleet privacy retention is a database-owned, fixed-size capability rather than
an unbounded worker query. A run freezes a cutoff and monotonic per-dataset
high-water marks once, persists phase cursors and evidence counters after every
batch, rechecks legal holds transactionally, and authenticates its exact live
operation attempt before mutation and completion. Concurrent rows beyond the
snapshot and held rows are deferred to a future run.

A generic
worker's handler and terminal compensation share one structured heartbeat
scope: renewal requires the existing exact lease to remain unexpired, lease
loss cancels the handler before further compensation or finalization, and
handler completion cancels the heartbeat before the exact terminal update.
Checkpoint and final writes authenticate the same unexpired tuple. Cancellation
cannot retract an outbound mutation already accepted by a provider; those
attempts still enter the operation kind's idempotent observation/reconciliation
path rather than assuming that dropping a Rust future undid the effect.

Periodic webshop-domain work is admitted by a bounded database claim that
atomically creates and tenant-binds each operation. Once leased, the feature
uses a transaction-only workshop capability, takes coherent repeatable-read
snapshots, commits before external I/O, and fences every result mutation to the
exact live attempt. Ambiguous Cloudflare create or delete sends stay
reconcilable, and a changed domain re-renders the gateway routes.

All persisted public lifecycle mutations use centralized RFC 8785 command
admission, identical replay and payload-mismatch rejection. Mutable resources
use strong version ETags and compare-and-set writes. Identity linking is the
pre-authentication, intrinsically idempotent exception; validation and download
capability responses do not mutate control state.

Public route declarations own their handler, method and security classification
once. The same declarations construct the Axum router and OpenAPI path set, so
the executable contract no longer depends on a duplicated list or source-text
regex. Public mutation responses use closed schemas, including explicit replay
and in-progress variants; downloads declare binary media and versioned writes
declare their ETag response. Generated TypeScript models are checked for
freshness against the executable OpenAPI document, whose success statuses are
limited to responses the handlers can return.

## 6. Secrets and process privileges

Four PostgreSQL roles: `control` owns the schema and runs migrations;
`control_app` serves the API's own queries, the worker and the scheduler;
`control_tenant_api` serves tenant-scoped API queries under row-level security
on the eleven tenant tables; `control_driver` holds the driver's ledger and
route grants. Credential issuance and rotation are in
`docs/database-identities.md`. PostgreSQL shares the host's private network
with the other containers; TLS to it is optional (a CA in the driver's runtime
secret volume enables it), because tenant containers run without Linux
capabilities.

Compose passes only bounded `@/run/secrets/...` references and mounts each
provider or database secret into the processes named by the runtime-environment
matrix in `configuration-spec.json`; a rendered-configuration canary test
detects value interpolation. Every executable validates its process-specific
environment against the embedded specification before opening a listener or
starting queue work. Missing values and placeholder secrets fail startup and
the error names the setting, never its value; the worker also refuses one key
for both privacy lookup and export encryption.

Dynamic Docker jobs receive per-job UUID volume subpaths. PostgreSQL password
files, Odoo bridge and runtime credentials, S3 access keys, age recipients and
encrypted-manifest inputs therefore stay out of Docker `Env` and `Cmd` values.
Long-lived Paperless and release-runtime secrets use versioned, read-only
subpaths in the driver-only volume.

Planned export-key rotation keeps only still-live previous keys in an optional,
API-only decryption key ring. The ring is bounded to 16 keys and 64 KiB, cannot
contain the active encryption key, and each entry is removed no later than the
seven-day export expiry. A suspected compromise never uses this overlap: the
affected key is revoked and outstanding exports are recorded and reissued.

The driver is the only process that mounts the container socket and the only
writer of tenant secret files, in development, staging and production alike. It
makes the control services' user the owner of the Odoo bridge and carrier
credentials, which the API compares or resolves. Everything else in that volume,
the database administrator password included, is readable by the root group
only, and the API never joins that group. A separate privacy-driver credential
exposes only the authenticated subject-export route. Tenant bootstrap runs
inside the idempotent provisioning driver operation, so the worker receives only
its driver token. The backup helper receives portable-backup credentials and age
material; application processes do not.

Inside the driver, raw Docker Engine calls live in `docker_client`, PostgreSQL
administration and short-lived PostgreSQL jobs in `postgres`, releases in
`release`, recovery sets, encrypted manifests, restore and erasure replay in
`recovery`, Paperless, Redis, Rauthy and Odoo provisioning in `services`, and
route rendering in `gateway`.

## 7. Invitations and audit

Invitation rows store generation and expiry state but no usable capability.
Generation-pinned outbox events contain only non-secret signing metadata. The
email worker constructs an Ed25519 compact JWS and fragment-delivered acceptance
URL in memory after proving the event is still current. Email startup validates
the exact private gateway route, trusted public origin and absolute signing-ring
path before telemetry, and builds one credential-safe HTTP transport for the
process. Each invitation reloads that validated ring so atomic key rotation can
retain the key named by an already queued row. The API has public verification
keys only; validation and acceptance receive the token in a POST body. The fresh
base schema contains only generation-pinned invitation and outbox contracts; no
earlier link format is accepted.

Audit events are inserted alongside commands and are not exposed with secret
payloads. A database trigger rejects every audit-row update or delete, and the
CI role-matrix proves runtime identities cannot mutate them.

## 8. Capabilities and extraction

The versioned capability registry maps user-visible bundles to internal Odoo
modules and optional services. Migration startup materializes the signed
embedded registry as immutable `(registry_version, capability_key)` entries;
workshop activation pins the registry, application release, entitlement version
and resolved implementation. It includes ceramics workflow, dependency edges,
kiln/firing requirements, entitlement and active-tenant-release checks, and a
database-enforced activation state machine. The JSON registry keys and the Rust
definitions are checked against each other in CI.
The tenant-reconciliation worker continuously compares every enabled capability
with its pinned active entitlement and tenant release. Drift first moves the
capability to fail-closed `restricting`, then invokes its allowlisted adapter:
Odoo write rules for addon-owned models, a read-only Paperless gateway policy,
or the existing control-API gate for broker capabilities. Historical reads stay
available, and the database accepts `restricted` only with non-empty enforcement
evidence; adapter failure remains visibly `restricting` and cannot reopen access.

Invoice and inventory capture are admitted per workshop. Provider credentials
remain inside the extraction broker. Structured invoices can be processed
locally. Usage reservations, rate limits, normalized responses and safe errors
are persisted without source document bodies in control PostgreSQL.

The extraction broker parses its network configuration before binding or
building provider clients. `BROKER_LISTEN` is a required socket address.
`BROKER_AZURE_API_VERSION` defaults to `2024-11-30`, and
`BROKER_AZURE_POLL_INTERVAL_MS` defaults to 2000 milliseconds and accepts
values from 2000 through 300000. Present malformed or out-of-range values stop
startup instead of silently falling back.

## 9. Recovery

Workshop lifecycle operations serialize snapshots, encrypted portable backups,
restore and non-routable duplicate creation. A recovery set pairs the Odoo
database and filestore with Paperless database and volumes when Paperless is
enabled. Destructive restoration first creates a safety recovery point.

The scheduler admits one portable backup per workshop each night. Restoring a
real backup by hand is a quarterly drill (`runbooks/backup-drill.md`). Erasure tombstones
are idempotent and workshop-scoped. A restore predating a tombstone stays behind
a maintenance route while a lifecycle worker decrypts its tombstone-bound
processor lookup, invokes idempotent Odoo and Paperless anonymization through
the tenant-scoped deployment driver, and records every restored location in a
durable replay ledger. The driver refuses to resume routing until that ledger
is complete. Missing keys, lookup data or acknowledgements fail closed.
Retained quarterly production disaster-recovery evidence remains required.

## 10. API, UI and observability

The API exposes health, identity, workshop, membership, invitation, capability,
integration, recovery, operation, internal event and platform-operator routes.
Recovery handlers and their lifecycle serialization helpers live in a private
API module; deletion, release adoption and capability activation share only its
crate-internal locking primitives. This keeps recovery state transitions out of
the general transport composition layer. Workshop, invitation, membership and
ownership-transfer handlers form a second private authority module; shared
command admission and append-only audit helpers remain in the API composition
layer. Platform operator views, workshop repair/deletion and application-release
publication/adoption form a third module, separate from member-facing authority.
Processor-facing Paperless events, inventory capture/lookups, cache-fill leases,
tenant reconciliation and entitlement acknowledgements form a fourth private
internal module excluded from the browser contract.
`openapi.json` describes every public router operation, and a source-parity test
fails on route or method drift. Deterministic operation IDs and command-header
semantics generate the browser fetch client during CI. Every response consumed
by the browser—including identity, workshop, membership, invitation,
capability, recovery, release, platform and privacy views—is typed once in Rust
and reused by the web application. Mutation request bodies are derived from the
same Rust inputs, bodyless commands advertise no fictional payload, and the
bounded operator query parameters are explicit. Public responses not consumed
by the browser still need the same treatment. CI regenerates the browser client
and rejects generated-source drift. The retained bridge integration lane checks
the current control-plane client against the current external Odoo provider.

Structured JSON logs, durable worker heartbeats, privacy-safe HTTP counters and
latency sums, queue/dead-letter/lease metrics, release adoption status, backup
freshness, fleet views, Prometheus alert rules and
operator runbooks exist. Bounded Odoo, Paperless and Rauthy health series make
processor availability alertable without tenant labels. The private document-extraction broker additionally
exports authenticated provider request and latency sums with bounded,
privacy-safe labels. Every executable supports opt-in OTLP/HTTP traces with a
stable service name; exported spans are limited to templated HTTP routing and
internal durable-operation attributes, and uncontrolled log events are never
exported. W3C trace parent/state fields continue the span through durable queue
storage without copying headers, tokens or request payloads.

`CONTROL_DATA_MODE` is explicit. Synthetic development is allowed locally; in
personal mode the mandatory pre-migration process refuses to complete until
bounded evidence references identify the controller, processing record,
retention approval, processor register and DPIA approval, and the exact region
is Paris, Azure France Central or Azure West Europe. Every active application
processor—including Rauthy, Odoo, extraction, workers, driver and gateway—has a
successful-gate dependency. PostgreSQL and Redis may start as passive storage,
but the processing topology cannot start. Approval is an external governance
action and cannot be self-issued through the blocked deployment.

## 11. Verification

CI runs Rust formatting, strict Clippy, unit tests, clean PostgreSQL integration
tests, the runtime role matrix, Svelte checks/builds, contract/link/privacy
inventory validation, addon validation, translations and Odoo server/browser
suites. Release and GDPR state-machine coverage is present. Provider adapter
tests lock the shared HTTP failure taxonomy and critical Rauthy, Odoo and
Paperless outcomes, including authorization failures, throttling, unavailability,
contract drift and idempotent absence where applicable. A browser test
creates a workshop through the UI on the full development stack with the real
driver and fails unless it reaches trial.

## 12. Privacy operations

The machine-readable inventory, Article 30 processing-record draft, retention
policy, processor register and DPIA record deliberately keep production
personal data blocked while the legal controller and approvals are unknown.
The deployment preflight and versioned database records both enforce the
production gate. Privacy reviewers manage rights decisions, scoped legal holds
and processor evidence; security responders record incident discovery,
controller awareness and assessments with the calculated 72-hour deadline.

Retention is a durable dry-run/live operation and refuses live deletion without
an approved policy containing explicit durations. Scoped holds exclude only
matching datasets, workshops and subjects. Rights requests cover access,
rectification, erasure, restriction, portability and objection, with controller
review, deadlines, processing holds, processor tasks and idempotent erasure
tombstones. Automatic restore replay has Odoo and Paperless adapters and a
maintenance fence, but ordinary data-subject completion still requires explicit
processor acknowledgements. Encrypted single-use access/portability exports
combine control-plane records with tenant-bound Odoo records, related
attachments, Paperless account and OCR metadata, and original documents.
Processor bodies bypass control PostgreSQL and are immediately encrypted into a
dedicated private artifact volume; download verifies AEAD and SHA-256 integrity,
then consumption or expiry deletes the file. Planned key rotation preserves
only the decryption ability needed by still-live artifacts; compromise rotation
invalidates and reissues them. Additional production processor
adapters and retained live-topology evidence remain deployment gates.

## 13. Normative references

- `deploy/configuration-spec.json`: process settings and secret mounts;
- `deploy/compose.yml`: the topology, with overlays for development, the
  tunnel, backups and servers;
- `migrations/`: current control schema;
- `src/domain.rs`: operation kinds and queues;
- `BACKUP-RESTORE.md`: current recovery procedure.

## History

The control plane was extracted from a predecessor monolith into this repository; the
proposal that described that extraction, and the improvement programme that
turned the result into a release-managed platform, are both complete. Their
superseded specifications remain available in Git history.
