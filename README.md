# MakersBrain control plane

This directory is the self-contained control-plane package. It owns the Rust
API and queue workers, the artisan Members frontend, the control PostgreSQL
schema, Rauthy verification, Paperless/Azure/Odoo adapters, container builds,
and the machine-readable deployment contract. It does not import source code
or runtime files from sibling repositories.

See the [current architecture](docs/CONTROL-PLANE-ARCHITECTURE.md) and the
[database identity runbook](docs/database-identities.md). The reconstructed
[hardening baseline and tenant-isolation threat model](docs/CONTROL-PLANE-HARDENING-BASELINE.md)
links the drift-checked public/internal route inventory.

## Verify

```sh
make check
make test
make build
make compose-config
```

Rust requires 1.98 and Node requires 22. Generated files and dependency trees
are ignored. `Cargo.lock` and `web/package-lock.json` are committed. The SQLx
migration ledger is explicitly fixed at `public._sqlx_migrations`; never make
it search-path-dependent because the database role and application schema are
both named `control`.

After two synthetic workshops have been provisioned in a staging topology, run
the black-box Odoo isolation gate with the gateway origin, each exact host,
workshop UUID and opaque database reference, plus absolute mode-0600 token-file
paths:

```sh
CONTROL_TOPOLOGY_GATEWAY_ORIGIN=https://gateway.example.test \
CONTROL_TOPOLOGY_A_HOST=one.example.test \
CONTROL_TOPOLOGY_A_WORKSHOP=00000000-0000-4000-8000-000000000001 \
CONTROL_TOPOLOGY_A_DATABASE=mb_00000000000040008000000000000001 \
CONTROL_TOPOLOGY_A_TOKEN_FILE=/secure/one-token \
CONTROL_TOPOLOGY_B_HOST=two.example.test \
CONTROL_TOPOLOGY_B_WORKSHOP=00000000-0000-4000-8000-000000000002 \
CONTROL_TOPOLOGY_B_DATABASE=mb_00000000000040008000000000000002 \
CONTROL_TOPOLOGY_B_TOKEN_FILE=/secure/two-token \
make topology-odoo-isolation-check
```

The gate forges the other database header on each request, proves the exact host
wins, rejects the other workshop's credential, and rejects an unknown host. It
never prints or passes a token as a command-line argument.

## Development stack

`make dev` runs the whole stack locally with the real driver: Postgres, Rauthy,
the API, the web UI, the worker, the Docker driver and the tenant gateway.
Workshops run on `mb-odoo:dev`, which `make odoo-image` builds from
`../mb-odoo-addons` (set `ODOO_ADDONS=/path` to use another checkout).

```sh
./deploy/bootstrap-local-env.sh   # once; leaves PUBLIC_DOMAIN empty unless exported
make dev                          # build mb-odoo:dev, configure, start the stack
make dev-logs
make dev-down                     # stop; make dev-reset also drops the volumes
```

The bootstrap writes non-secret configuration and only `@/run/secrets/...`
references to `deploy/.env`; credential values are read-only files inside the
mode-0700 `deploy/secrets/runtime` directory. Rendered Compose output is covered
by a recognizable secret-canary test. Never replace a reference with plaintext
in `.env`.

Personal mode is intentionally unavailable with the repository defaults. A
production deployment must set all six governance settings documented beside
`CONTROL_DATA_MODE` in `.env.example`. The five evidence values must be bounded,
non-placeholder references to controller-approved records; the region must be
`paris`, `azure-france-central`, or `azure-west-europe`. The mandatory migration
gate runs before every active processor, so missing governance evidence prevents
Rauthy, Odoo, extraction, workers, the driver, and tenant routing from starting.

After creating a workshop with slug `atelier`, the driver publishes Odoo at
`http://atelier.localhost:8169` and its Paperless instance at
`http://docs-atelier.localhost:8169`. The `.localhost` name resolves to loopback
in modern browsers.

`make dev BACKUP=1` adds nightly encrypted S3 backups (`deploy/compose.backup.yml`)
against a real bucket, such as the development Scaleway bucket: set the
`BACKUP_S3_*`, `RESTORE_S3_*`, `BACKUP_AGE_RECIPIENT` and
`BACKUP_ENCRYPTION_KEY_ID` settings in `deploy/.env` and point
`WORKSPACE_RECOVERY_SECRET_SOURCE` at a 0700 directory holding the age identity
as `BACKUP_AGE_IDENTITY`.

The `dev-seed` job inserts one active application release that points at
`mb-odoo:dev` (`deploy/dev/seed-release.sql`), so no release has to be
published. Log in at `http://localhost:4175` as `CONTROL_OPERATOR_EMAILS`
(default `owner@example.test`; the password is in
`deploy/secrets/runtime/rauthy_bootstrap_admin_password`) and create a
workshop. It reaches `trial` once its Odoo database is initialised, which takes
a few minutes the first time.

`make dev-e2e [SLUG=name]` does the same through a headless browser and fails
unless the workshop reaches `trial`. It needs `CHROME=/path/to/chromium` on
systems where the Playwright-managed browser cannot run (for example NixOS).
[docs/runbooks/restore-test.md](docs/runbooks/restore-test.md) backs up and
restores a workshop on staging the same way.

No mail gateway runs locally, so the worker leaves the email-delivery queue off:
messages wait in the outbox and the operator console lists them under email
deliveries.

The same frontend contains a permission-separated platform operator console at
`http://localhost:4175/platform`. Only verified accounts listed, comma
separated, in `CONTROL_OPERATOR_EMAILS` receive the operator navigation or API
access. Workshop ownership never grants platform authority. The console shows
fleet and account directories, per-workshop service health, signed entitlement
state and metering, durable operation progress and safe failure classes, queue
and recovery evidence, email delivery metadata, retry and reconciliation
controls, and the append-only audit journal; it never returns operation or
email payloads, signed tokens, or credentials.

### HTTPS workspace through Cloudflare Tunnel

`../mb-infra/environments/development/developer-tunnels` owns the
remotely managed tunnel, DNS, exact service routes, and the development-only
workshop wildcard. After that state
has been applied, put only the allocated domain in the ignored `deploy/.env`
and import the connector token from a separately protected file:

```dotenv
PUBLIC_DOMAIN=dev1.makersbrain.net
```

```sh
# from mb-infra: read the token from the developer-tunnels state and install it
scripts/developer-tunnel-token-deliver.sh --workspace dev1 --install-into ../mb-control-plane
# or from any protected file
./deploy/install-tunnel-token.sh --from-file /secure/path/to/cloudflare-token
```

Then run `make dev-tunnel`. This regenerates the Rauthy clients with exact HTTPS
callbacks, writes the web runtime configuration for the public URLs, starts
Rauthy with its exact WebAuthn RP ID, and publishes:

- `control.dev1.makersbrain.net` — members UI
- `control-api.dev1.makersbrain.net` — Rust API
- `auth.dev1.makersbrain.net` — Rauthy
- `<workshop-slug>.dev1.makersbrain.net` — that workshop's database on the
  shared Odoo service (for example `atelier.dev1.makersbrain.net`; there is no
  `odoo-` prefix)
- `docs-<workshop-slug>.dev1.makersbrain.net` — that workshop's Paperless

The connector token is written inside the ignored mode-0700 secret directory and passed to
`cloudflared` with `--token-file`, not as a command argument. This workspace is
strictly for synthetic test data. Stop it with `make dev-down`.

The hostname is a routing attribute, not an Odoo database name. Every workshop
uses an opaque physical identifier (`mb_<uuid>`). The gateway replaces any
client-supplied database header with the exact registered mapping and the
server-wide Odoo filter accepts only that opaque identifier. One Odoo process
and filestore volume are shared, while PostgreSQL databases remain isolated.
Odoo's native database list/manager is disabled.

Paperless is process-isolated per workshop: the driver creates one container,
its own small Redis container, one PostgreSQL role/database, and dedicated
data, media, and consume volumes.

The owner-only **Workshop recovery** page exposes snapshots, portable backups,
restore, and non-routable duplicate requests. These are durable
`tenant.lifecycle` operations with typed slug confirmation, serialization,
audit events, retry status, and an automatic encrypted S3 safety backup. The
Docker driver operations are authenticated and persist their idempotency
outcomes. Tenant idempotency is scoped by workshop, action, and key; release
operations use a separate global scope and a database-backed singleton lease
for the shared runtime. Lease expiry or an unknown release outcome quarantines
that runtime for explicit reconciliation rather than allowing another replica
to take it over. Privileged database identifiers are resolved from
workshop-owned ledger rows rather than request JSON. The driver owns tenant databases, volumes, Redis ACLs, Rauthy clients,
Paperless containers, and gateway routes. Lifecycle operations treat Odoo and,
when active, Paperless PostgreSQL plus the data/media/consume volumes as one
recovery unit. The shared Odoo process remains available to other workshops
while the selected workshop receives maintenance responses.

The worker's backup scheduler queues one full workshop backup per 24-hour
window. Restoring a real backup by hand is a quarterly drill
([docs/runbooks/backup-drill.md](docs/runbooks/backup-drill.md)). The control
and Rauthy databases are backed up daily by the `platform-backup` service
([docs/runbooks/restore-platform-databases.md](docs/runbooks/restore-platform-databases.md)).
Portable backups require the complete `BACKUP_S3_*`, `RESTORE_S3_*`, and
`BACKUP_AGE_*` configuration declared in `deploy/.env.example`; snapshots remain
available without S3. The dedicated helper image performs streaming zstd + age
encryption and AWS CLI multipart transfers. Application workers never receive
those credentials or the restore identity.

Rauthy is the only human credential authority. Odoo and Paperless use tenant
OIDC clients. The control API links a verified `(issuer, subject)` once and
reads workshop authority from PostgreSQL on every request. Local self-signup is
enabled only by the Compose harness; production should omit
`CONTROL_ALLOW_SELF_SIGNUP` and pre-provision or invite users.

The API publishes `/openapi.json`. Run `control-migrate` as a one-shot job
before the API or workers; the supplied Compose topology enforces that
dependency on every clean start.

## Servers

Staging and production run the same Compose files as development, from images
tagged with the commit SHA. CI publishes them on main: "Signup to trial" pushes
the images it has just tested, and "Publish images" tags them with the SHA once
every job passed, so a tagged commit is one whose whole CI was green. A host keeps one directory holding `deploy/` from the commit it runs plus
its own `deploy/.env` and `deploy/secrets/`, which mb-infra writes from
Infisical. `deploy/server.sh` does the rest:

```sh
deploy/server.sh up SHA            # pull SHA's images by digest, migrate, restart
deploy/server.sh publish-odoo SHA  # publish mb-odoo:SHA as an application release
deploy/server.sh status
```

A host runs Debian 13 with Debian's own Docker Engine and Compose packages;
the driver speaks Docker API 1.45, which Docker 26.0 and later serve.

`up` layers `compose.cloudflare.yml` (public hostnames through the tunnel),
`compose.backup.yml` (nightly S3 backups) and `compose.server.yml` (registry
images, the Scaleway mail gateway, Rauthy's SMTP) over `compose.yml`, and fails
unless the API becomes ready and no service keeps restarting. It refuses to
start without an SMTP password in `rauthy_config.toml`. A published Odoo
release reaches workshops once an operator adopts it on Platform -> Releases,
which snapshots every workshop, upgrades them, and restores the snapshots and
the previous image if anything fails.

## Queues

One `control-worker` process runs every durable queue and the nightly backup
scheduler. Operations use leases, fencing, bounded exponential retry, dead
letters, and an explicit unknown-outcome state. Tenant credentials are
referenced in PostgreSQL and resolved from the shared, read-only
`CONTROL_SECRET_ROOT` mount. The driver is the only process with write access
to that volume. Without a mail gateway the email-delivery queue stays off and
the worker logs a warning; without an extraction provider, invoice capture
reports itself unavailable.

## Azure Document Intelligence

Paperless, invoice capture, and Azure extraction are enable-only workshop
modules. Enable them in that order from the control UI. New workshops provision
only Odoo and identity. The fresh control-plane schema contains no historical
Paperless enablement backfill.

Azure credentials are optional at process startup and are read only after a
workshop enables `azure-invoice-extraction`. Enabling that module fails safely
when `CONTROL_AZURE_ENDPOINT` or `CONTROL_AZURE_KEY` is absent. Infrastructure
may publish the key to
`mb-runtime/dev/invoice-capture/AZURE_DOCUMENT_KEY` with
`../mb-infra/scripts/azure-document-key.sh`; the key is never read
from OpenTofu state by this package.

The invoice worker protects the trial subscription at three layers:

- structured UBL/Factur-X is parsed locally and consumes no Azure request;
- page reservations are transactional and idempotent per operation, with the
  monthly per-workshop ceiling set by `CONTROL_AZURE_MONTHLY_PAGE_LIMIT`
  (1,000 by default);
- analyze submissions are paced across all worker replicas through PostgreSQL
  (`CONTROL_AZURE_ANALYZE_MIN_INTERVAL_MS`, 1100 ms by default).

The invoice and inventory workers parse those limits and the Azure interval at
startup. Limits must be between 0 and 1,000,000,000; the interval must be
between 100 and 60,000 milliseconds. The inventory Azure-image limit defaults
to 500, as does the inventory AI-image limit when Compose does not override it.
`CONTROL_PAPERLESS_CAPTURED_TAG_IDS` is optional and, when configured, must be a
comma-separated list of at most 100 positive integer tag IDs. Invalid explicit
values fail worker startup rather than silently falling back.

### Operator invoice extraction CLI

`mb-invoice-extract` extracts PDF, PNG, and JPEG batches into versioned JSON
without writing to Odoo or Paperless. Provider credentials stay in the private
document-extraction broker. Provider-backed runs require
`CONTROL_EXTRACTION_BROKER_URL` and the scoped
`CONTROL_INVOICE_CLI_BROKER_TOKEN`; locally structured Factur-X/UBL/CII-only
runs do not contact the broker.

Inspect the maximum provider-page usage before submitting paid work:

```sh
mb-invoice-extract extract scans/ --group auto --dry-run
```

Then explicitly authorize the metered run:

```sh
mb-invoice-extract extract scans/ --group auto --yes --output invoices.json
```

The container image exposes the same operator tool through the opt-in Compose
profile. Mount input read-only and keep output on a separate writable mount:

```sh
docker compose --env-file deploy/.env -f deploy/compose.yml --profile tools run --rm \
  -v "$PWD/scans:/inputs:ro" -v "$PWD/out:/output" mb-invoice-extract \
  extract /inputs --group auto --yes --output /output/invoices.json
```

Use `--group file` when every file is already one invoice, `--group page` for
one invoice per page/image, or `--manifest docs/examples/invoice-groups.json`
for deterministic groups. Automatic mode probes every page and may analyze an
accepted two-page group again. Safe provider fallback can increase the dry-run
upper bound. A broker restart while provider acceptance is unresolved produces
`unknown_outcome`; the CLI never creates replacement work automatically.
`--concurrency` is bounded to 1–16 and defaults to one; broker admission and its
instance-local page budget remain authoritative across all CLI processes.

The stable aggregate contract is published at
[`docs/invoice-extraction-output.schema.json`](docs/invoice-extraction-output.schema.json).
Source bytes, raw OCR text, provider envelopes, credentials, and business
identifiers are excluded from logs and tracing fields.

Polling never runs faster than two seconds. Azure's successful-analyze and 429
`Retry-After` values take precedence; a throttled POST is returned to the queue
and its persisted `next_attempt_at` honors the provider delay (bounded to one
  hour) as well as exponential backoff. This prevents a restart or duplicate
  delivery from consuming the page allowance again.

With invoice capture enabled but Azure disabled, structured UBL, CII, and
Factur-X invoices continue to import locally. Unstructured documents remain in
Paperless for manual handling and do not consume an Azure request.

See [BACKUP-RESTORE.md](docs/BACKUP-RESTORE.md) for paired recovery,
[`CONTROL-PLANE-ARCHITECTURE.md`](docs/CONTROL-PLANE-ARCHITECTURE.md) for
verified current state.
