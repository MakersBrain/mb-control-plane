# Backup and restore contract

The control UI replaces Odoo's native database manager. Only a workshop owner
can request lifecycle actions, and callers never submit or see a physical
database name, filesystem path, bucket name, or object key. The deployment
driver resolves an authenticated recovery ID against control-plane state. A
download request returns only a ten-minute, read-only signed URL for the
verified portable archive.

The API supports:

- A local snapshot for fast environment-local rollback.
- An encrypted, remotely verified portable backup.
- Restore from a ready, unexpired and verified recovery point.
- An isolated Odoo duplicate with no hostname or public route.

Requests are serialized per workshop, idempotent, queued and audited. During a
lifecycle operation the gateway returns maintenance responses only for the
target workshop, the invoice worker stops admitting work for its database, and
the driver drains active invoice capture. The shared Odoo process remains
available to unrelated workshops.

## Recovery boundary

Every version-2 recovery set contains the Odoo PostgreSQL database and matching
filestore. When `documents` was active at creation time it also contains the
Paperless PostgreSQL database and its `data`, `media`, and `consume` volumes.
The driver stops that workshop's Paperless container while capturing the set.
Redis is deliberately excluded because it is derived queue/cache state.

The component scope is immutable. A full restore requires the current workshop
to have the same Paperless scope; restore never silently activates, disables,
or wipes an optional service. Only the complete
`mb-workshop-recovery-v2` format is accepted; recovery artifacts from
the disposable pre-release schema epoch are not retained or restorable.

The manifest records component checksums, source release, and exact Paperless
image. A Paperless restore is rejected until the recorded image version is
configured, so schema migration happens as a separate upgrade after recovery.

Control-plane and Rauthy data are not part of a workshop's recovery set: the
`platform-backup` service stores both databases once a day (see "Control and
Rauthy databases"). Azure Business is an external integration and has
no local dataset in the recovery set. Secret values are never backed up;
infrastructure restores secret references from the approved secret manager.

## Portable backup

A snapshot is an environment-local recovery point optimized for quick rollback.
It depends on the current deployment and is not downloadable. A backup is the
portable form: the server-side lifecycle worker creates one
`mb-workshop-backup.tar` containing the encrypted components, encrypted
manifest and completion marker, uploads it to S3, and verifies it before making
the Download action available. Requesting a download never sends S3 credentials
to the API or browser; the isolated driver signs the verified archive for ten
minutes using its read-only identity.

The backup helper streams PostgreSQL dumps and tar archives through zstd and age
before writing a local ciphertext staging object. It then uses AWS CLI managed
multipart transfers to the environment's private Scaleway S3 bucket. Every
ciphertext is read back and SHA-256 verified before `complete.json` is uploaded
last. An incomplete prefix has no commit marker and is never restorable.

The routine writer uses a public age recipient and S3 credentials without
delete or bucket-administration permissions. Restore uses a separate read
credential and the age identity. Production objects are versioned and held
under 35-day governance Object Lock; local ciphertext staging is removed only
after remote verification succeeds.

For a key rotation, generate and escrow the new age identity outside the
runtime, add both old and new identities to the isolated restore identity file,
then deploy the new public recipient and key ID to the writer. Keep every old
private identity until its last recovery set has expired and a drill using
the new identity has succeeded. Only then remove the old identity. Never put a
private identity or S3 secret in control-plane PostgreSQL, an operation payload,
an image layer, or an application-worker environment.

Owners restore their workshop themselves, at any time, so the restore
credential reads every backup below `workshops/` permanently: set
`reader_application_id` for the environment in `mb-infra`'s
`shared/backup-buckets`. It can write and delete nothing. The routine writer is
not a substitute live-restore credential.

The worker's backup scheduler queues one portable backup for every due workshop
in each 24-hour window. Owners can create additional snapshots or backups before
upgrades and destructive maintenance. Once a quarter an operator restores one
real backup by hand into a scratch database, following
[runbooks/backup-drill.md](runbooks/backup-drill.md). On staging,
[runbooks/restore-test.md](runbooks/restore-test.md) restores a workshop
through the control panel with one command.

The scheduler parses its complete immutable configuration before telemetry,
PostgreSQL, or deployment-driver initialization. Scheduling is disabled by
default (`CONTROL_BACKUP_SCHEDULER_ENABLED=false`) and its poll interval defaults
to 3,600 seconds. Explicit enablement accepts only `true` or `false`; an explicit
interval must be an integer between 60 and 86,400 seconds. Database and driver
URLs, the release identity, and the optional absolute Unix-socket path are
validated at that same startup boundary, so malformed tuning never silently
falls back.

Lifecycle progress is persisted on the operation as phase, message and
percentage. The control UI refreshes active operations once per second, so
capture, encryption, packaging, S3 upload and verification remain visible after
a page reload. Percentages are phase-based because the helper intentionally does
not expose S3 transfer internals or credentials to application workers.

## Control and Rauthy databases

`platform-backup` runs `deploy/platform-backup.sh` from the backup helper image.
Once a day, and whenever a deploy recreates it, it dumps `mb_control` and
`rauthy` as their owners, encrypts them for the same age recipient, uploads them
to `platform/<time>/`, reads them back, and writes `complete.json` last. It
retries every 15 minutes after a failure, and its container turns unhealthy when
the newest good backup is over 26 hours old; nothing sends an alert yet. Up to a
day of changes can be lost. Restoring is
[runbooks/restore-platform-databases.md](runbooks/restore-platform-databases.md).

## Restore

Every restore first creates and remotely verifies a complete S3 safety backup.
The selected recovery is then downloaded with reader credentials. The driver
validates the commit marker, authenticates and decrypts the manifest, verifies
every ciphertext and plaintext checksum, and fully decrypts and
compression-tests all components before replacing live data.

Odoo and Paperless databases and files are cut over while the workshop remains
in maintenance. If a failure happens after replacement begins, the driver
automatically restores the verified safety backup. The workshop route is not
reopened until the selected restore or rollback finishes.

A restore that failed before replacing anything, or that was undone, ends as
failed: the workshop reopens as it was and the owner is told to start a new
restore. The ready safety backup proves nothing about the restore itself; only
the driver's own answer completes the operation. A failed rollback
leaves the database in `restoring` state and the crash-safe maintenance route in
place for operator intervention; driver startup does not reopen such a route.

Automated validation checks Odoo and Paperless schema presence, Paperless
document checksum metadata, and every Odoo invoice-capture link to a restored
Paperless document ID. It runs against disposable databases during preflight
and again against the live targets before routes reopen. Paperless container
health is also required.

## Operations

Alert on failed recovery rows and on backups older than 24 hours. Scheduler and
driver failures are emitted as structured error logs;
`workshop_recovery_points.verification_state` is the durable monitoring source. Prefixes
without `complete.json` are incomplete and can be investigated but never
restored. The quarterly drill also reads back a platform backup.

`tests/backup-s3-smoke.sh` runs in CI on main; run it after changing the helper
image, the S3 client or `deploy/platform-backup.sh`. Against a throwaway S3
server it exercises encrypted upload and download, proves that a wrong age key
and modified ciphertext are rejected, and restores a platform backup onto a
fresh PostgreSQL.

A restore is successful only when:

1. Odoo opens the company and attachments with the restored filestore.
2. When Documents is enabled, Paperless returns the same document IDs and
   original SHA-256 digests.
3. Service endpoints remain valid and membership reconciliation reaches every
   desired epoch.
4. Replaying the last invoice operation creates no duplicate capture or bill.
5. A Rauthy subject can sign in to the control UI, Odoo, and enabled Paperless,
   while a subject from another workshop is denied.

The quarterly drill ([runbooks/backup-drill.md](runbooks/backup-drill.md))
checks the backup half of this list by hand.
