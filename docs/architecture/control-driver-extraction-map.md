# Control-driver extraction map

This map records the Phase 3 destination boundary. A destination being present
does not by itself retire its compatibility source; cutover is complete only
when the named semantic proof replaces the corresponding source-scan row.

| Plan item | Compatibility source | Declared destination | Required cutover proof |
|---|---|---|---|
| D2 runtime backend / Docker protocol | `src/docker_driver/runtime_backend.rs`, `src/docker_driver/docker_client.rs` | `control_driver::runtime` | Docker capability and disposable recovery suites use the package client |
| D2 executor and fleet observation | executor and fleet runtime transport adapters only | `control_driver::{executor_quiescence,fleet_reconciliation}` | package-owned ordering, timeout, and finalization tests, exact PostgreSQL adapter tests, and runtime transport tests; runtime transport remains at the root boundary |
| D2 route/generation filesystem | root gateway/generation modules | `control_driver::{route_generation_fs,route_projection,startup_generation_fs,route_set_generation_fs,release_generation_fs}` | descriptor-safe filesystem tests and frozen digest artifacts |
| D3 startup orchestration | `src/docker_driver/startup.rs` | `control_driver::startup_orchestration` | **active:** the production post-seal path delegates database seal, publication start, and local marker/selector publication to the package coordinator; recording and fault tests retain exact recovery ownership. Remaining admission, staging, and interrupted-recovery scans stay registered until those workflows move. |
| D4 route-set publication | active route writers and parked helper modules | `control_driver::route_set_orchestration`, `control_persistence::{driver_route_application,driver_route_set_startup_publication}` | **active partial cutover plus explicit retirement:** startup's live post-seal path binds the authenticated prior selector through the package coordinator, and the deployed flat writer uses its named persistence capability. The zero-consumer speculative coordinator and its 1,695-line root startup persistence helper are deleted together with their unreachable semantics, not migrated. `control_persistence::driver_route_set_startup_publication` remains parked and unactivated; it does not yet have adapter-level PostgreSQL proof or a closed application projection and is not claimed as a replacement. Other migration-0027 recovery and staging helpers remain isolated for explicit activation or deletion decisions. |
| D4 generation retention | retention coordinators | `control_driver::retention`, `control_persistence::{driver_route_set_retention,driver_release_retention}` | **parked glue removed:** the unregistered root scheduler and both zero-consumer concrete coordinators are deleted. Canonical bounded retention orchestration, persistence-owned discovery/claim/renew/finalize capabilities, and one-generation descriptor-safe filesystem effects remain package-owned for any future explicit supervised service activation. |
| D5 recovery | root recovery and route-recovery modules | `control_driver::recovery_orchestration` | composite identity, opaque maintenance admission, digest authentication, and finalize-before-exit |
| D6 release | root release and release-route modules | `control_driver::release_orchestration`, `control_persistence::driver_release_operation` | **active partial cutover:** production release admission, heartbeat renewal, closed finalization, fleet materialization, runtime-role preparation, tenant preparation phase/failure recording, tenant database isolation, rollback privilege restoration/proof/evidence, activation publication, tenant Odoo database identity verification, and the fenced extension-volume preparation/verification/garbage-collection lifecycle use persistence-owned capabilities. Root `release.rs` retains 0 SQL sites; release-route SQL remains in the compatibility root. |
| D7 supervision | `src/docker_driver/task_supervisor.rs` | `control_driver::task_supervision` | admission/drain race, capacity release, failure/panic aggregation |
| D7 startup/listener composition | root driver constructor and two root binaries | `control_driver::application` | PostgreSQL startup, consumed-secret sentinel, TCP and inherited-socket server suites |

The root `mb_control_plane::docker_driver` facade and the executable names
`control-docker-driver` and `control-container-driver` remain compatibility
surfaces until their consumers in `rust-compatibility-shim-ledger.tsv` reach
zero.
