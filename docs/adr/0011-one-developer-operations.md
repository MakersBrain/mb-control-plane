# ADR 0011: Operations one developer can run

- Status: accepted
- Date: 2026-12-23
- Supersedes: ADR 0002, ADR 0005, ADR 0009

## Context

The control plane carried machinery sized for a platform team: signed release
manifests with staging qualification evidence, blue/green runtime slots and
per-tenant adoption state, generational route projections with recovery
protocols, nine single-queue workers, seventeen database roles, a separate
Podman/systemd production driver that did not exist yet, and a 21-root
infrastructure repository. One developer has to build, run and repair all of
it. Every user-facing feature stays: signup, SSO and passkeys, the operator
console, feature activation, Paperless, owner backup and restore, AI capture,
GDPR exports, custom shop domains, staging and automatic rollback on upgrade.

## Decision

- **Releases.** A release is one Odoo image with the addons baked in, pinned by
  digest. Adoption snapshots every workshop, upgrades them in maintenance and
  restores everything on any failure (replaces ADR 0002).
- **Routing.** The driver regenerates the whole nginx route map from the
  database after each change and swaps it atomically, so there is no route
  history to order or recover (replaces ADR 0009).
- **Driver.** The Docker driver runs in every environment, on stock Debian with
  Docker Engine. It stays the only process with the socket and the only writer
  of tenant secrets; tenant containers run without Linux capabilities. There is
  no separate production driver (replaces ADR 0005).
- **Processes and roles.** One worker runs every queue; four database logins
  (`control`, `control_app`, `control_tenant_api`, `control_driver`) replace
  seventeen. Tenant row-level security stays.
- **Deployment.** Staging and production run the development Compose files plus
  `compose.server.yml`, from SHA-tagged registry images, through
  `deploy/server.sh`. mb-infra provisions hosts and writes each host's
  `deploy/.env` and secrets from one Infisical folder per environment.
- **Backups.** Nightly encrypted S3 backups stay automatic. Restore rehearsals
  became a quarterly manual drill.

## Consequences

Release provenance is the image digest; there is no signature verification.
PostgreSQL TLS is optional because the database shares a private host network
with capability-less containers. A failed rollback leaves workshops in
maintenance for a manual restore from the release snapshots. Paperless media
is not snapshotted during an Odoo release because a release does not touch it.
