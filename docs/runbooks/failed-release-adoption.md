# Failed release adoption

Publishing an application release automatically schedules durable readiness
checks. Existing candidates are picked up by the release worker. The platform
release page refreshes while checks or deployment run; closing it does not stop
server work. When ready, choose **Deploy release** and confirm the release and
workshop scope once. Recent strong authentication remains required. Deployment
revalidates readiness against current fleet facts; stale readiness schedules
fresh checks and requires a new deployment confirmation when they pass.

Rauthy provides `amr` and `auth_time` in the ID token. The browser sends its
current paired ID token in `X-Control-Authentication-Proof`, alongside the access
token bearer. The API verifies its signature, issuer, client, subject, expiry and
`at_hash` binding before applying the recent-MFA policy. Access-token roles alone
do not establish MFA. If deployment asks for authentication again, use that
button and complete a fresh passkey/MFA login; token refresh does not extend the
authentication window. Do not copy tokens into logs or support requests.

For the first release, activate the prepared runtime before creating a workshop.
A legacy workshop rejected before provisioning can remain in place when the
platform proves that no tenant database or route was initialized. Explicit first
activation certifies that exact failed attempt; its normal operation Retry can
then resume it once. This exception does not reopen general failed deployments.

The release list and detail show the current eligible workshop count before
deployment and the frozen deployment scope after a fleet run starts. Expand
technical details for artifact identity, compatibility and internal states.
**Needs attention** means the operation or fleet needs investigation. Open the
release operation in platform operations for its bounded failure class. Recovery
remains operator-led: the failed-tenant retry API is currently closed by recovery
policy, so there is no one-click retry until that policy supports safe admission.
The operation's **Retry safely** action can admit the certified whole-fleet
recovery described below; it does not retry an individual tenant upgrade.

For a failed readiness operation before deployment, a technical administrator or
release operator can retry the latest operation through its normal retry action.
The retry preserves the operation and driver idempotency keys and restores the
release to readiness checking atomically. It does not authorize deployment.
Initial-runtime recovery can restart an attempt that failed before any durable
preparation began; an existing preparation record or uncertain runtime effect
keeps the runtime quarantined for reconciliation.

For an empty fleet, reconciliation can also resume a candidate that Docker
created but never started. The driver holds the exclusive host lock while it
checks the candidate's image, configuration, secret mounts and verified
extension, then records a forward-recovery receipt and obtains a new fence.
This does not mark the release ready: normal runtime preparation must still
complete. Running, previously started or mismatched candidates are excluded.

An existing fleet can automatically resume the exact first attempt when every
tenant adoption remains at its original `pending` boundary. The driver verifies
the unchanged active runtime, extension mount, selected gateway identity and
applied route hashes under its host lock. A single immutable recovery record
binds the old and new fences to the same operation and fleet. Any tenant that
entered isolation, any backup or activation evidence, or changed runtime or
route facts prevents this recovery. The normal worker must still complete the
deployment; recovery does not mark it successful.

Fleet upgrades publish and observe a separate immutable maintenance generation
before stopping the exact previous shared runtime. Disabling its restart policy
and confirming it stopped is required even for extension-only releases that use
the same PostgreSQL runtime role. The candidate generation is published after
database verification and runtime smoke checks. Previously selected route files
are retained unchanged. A failed tenant rollback cannot restart the previous
shared runtime until compatibility has been verified for the whole fleet.

Activation also queues normal tenant reconciliation in the same transaction.
This refreshes internal service endpoints to the new active runtime while
preserving document-service mode and custom hostnames.

The release driver records the verified backup receipt and its component hashes
before advancing to database upgrade. A completed upload alone does not satisfy
that barrier. Recording the same receipt again is safe while the exact release
lease and tenant preparation remain current.

A certified recovery can restore the previous fleet when durable evidence shows
that no upgrade was dispatched, including mixed pending and backup phases. It
requires unchanged route ownership and the exact retained runtime. If any upgrade
may have started, recovery instead requires every tenant's independently verified
backup from the previous release. All backups are captured before the first
upgrade, so a partially upgraded fleet has one complete restore boundary.

Before restoration, the driver verifies upgrade executors are quiescent and stops
the exact candidate runtime if it was started for smoke testing. Database and
filestore contents are verified and restored, then every tenant is checked against
the retained runtime. Only after the previous gateway generation is observed does
recovery release the fence. A full workshop backup may include Paperless; release
recovery verifies that archive but restores only Odoo, which this release changed.
The failed release remains failed and tenant adoptions become rolled back.

Backup restoration must not hold the control operation's SQL row lock across
external work: the worker needs that row to renew its lease. Admission commits
before restoration; the host guard and concurrent claim renewal retain authority,
and recording receipts checks the current fence again. A retry refuses to overlap
a still-running restore helper. Runtime database connections remain disabled until
the restored database is verified.

If the operation exhausted retries, its normal **Retry safely** action admits one
additional certified recovery attempt and preserves the attempt counter. A changed
runtime, unknown executor, unverified backup or changed routes keeps quarantine.

New Docker fleet deployments first run the actual upgrade command on disposable
PostgreSQL and filestore copies in an isolated network namespace. Optional addons
remain disabled; verification uses target versions of the tenant's installed
addons, frozen before any upgrade. A failed rehearsal cancels the deployment while
the selected routes remain intact. The artifact-readiness result alone does not
claim that a live upgrade or canary ran. Quadlet fleet deployments currently fail
before maintenance if isolated rehearsal cannot be provided.

Long jobs use short status polls with a separate six-hour executor deadline.
Failed or unobservable containers are retained; inspect the named executor and
`/backups/job-diagnostics/<container>.json`. Do not delete an executor whose state
is unknown: recovery must establish quiescence before restoring its database.
The panel distinguishes the selected release from runtime availability and
shows **Recovery required** while the shared runtime is quarantined.

1. Keep the fleet activation fence in place and inspect the release matrix.
   Do not activate the candidate while any routed tenant is incompatible.
2. Identify the failed tenant phase and its tenant-specific verified recovery
   point. Never reuse the canary recovery point for another tenant.
3. For class A, a retained runtime switch is sufficient only when no database
   mutation occurred. For class B, require the manifest's exact directional
   read/write compatibility and two-image verification. Class C requires
   forward repair or verified restore.
4. If the gateway action outcome is unknown, observe the active configuration
   digest before issuing the same stable action ID again.
5. Re-enable route, cron, and long-poll processing only after the database and
   selected runtime are proven compatible.
6. Retain the manifest, signature/provenance result, recovery evidence,
   activation digest, operator decision, and safe failure class.

Do not use shell SQL to force an adoption state or perform image-only rollback
for a class C release.
