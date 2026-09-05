# Wildcard enum-match governance

The workspace-wide `clippy::wildcard_enum_match_arm` deny is intentionally
deferred. The original `IntegrationError::retry_after_seconds` blocker was
expanded exhaustively, but a complete all-target, all-feature audit on
2026-09-05 then exposed 39 further wildcard arms. The production occurrences
are:

- `src/api/routes.rs:292`; `src/api_error.rs:90`;
- `src/docker_driver/generation_retention_scheduler.rs:793`;
- `crates/control-driver/src/release_generation_fs.rs:1854`,
  `release_route_recovery_db.rs:2042`, and
  `release_runtime_observation.rs:713,729`;
- `crates/control-driver/src/route_generation_fs.rs:188`,
  `crates/control-driver/src/route_set_generation_fs.rs:2363`,
  `route_set_recovery_db.rs:799,875,1110,1178`;
- `src/docker_driver/route_set_publication.rs:1387,1847,1969,1999,2006,2026,2036,2447,2454,2461,2470,2479`;
- `src/docker_driver/startup.rs:1026`,
  `startup_publication.rs:1104,1414`, and `task_supervisor.rs:68`;
- `src/docker_driver.rs:842`, `src/extraction_broker.rs:1286,1678`,
  `src/integrations/azure.rs:313`,
  `src/integrations/inventory_vision.rs:81`, and
  `src/invoice_cli.rs:1601,1623`.

The three test-only occurrences are `src/api/routes.rs:970,1104` and
`src/docker_driver/route_set_startup_publication_db.rs:1510`. These locations
must be expanded or receive narrow, reasoned local expectations before the
workspace lint can become an inherited deny. The audit also remained blocked
under the existing `-D warnings` policy by the unrelated unused
`OperationOutcome` import at `src/worker.rs:19`.

The permanent narrow gate is
`tools/check_rust_durable_error_classifiers.py`. Its manifest records the three
Wave 1 classifier boundaries. The checker reads the live enum definitions and
requires every current variant to be named in its classifier block, rejects a
bare wildcard arm there, and therefore rejects a newly added variant until its
durable policy is explicit. This supplements the local Clippy deny already on
`operation_disposition`; it does not claim that lexical validation replaces
compiler exhaustiveness.

Re-audit the workspace-wide deny with:

```sh
cargo clippy --workspace --all-targets --all-features --locked -- \
  -D warnings -D clippy::wildcard_enum_match_arm
```

Once the registered occurrences have local documented expectations (or are
exhaustively expanded), the workspace lint can move to inherited `deny` and
this targeted gate should remain as explicit architecture evidence.
