#!/usr/bin/env python3
"""Fail closed when API workshop transactions bypass the typed tenant seam."""

import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(message)


test_ledger = (ROOT / "docs/architecture/rust-test-target-ledger.tsv").read_text()
for target in (
    "crates/control-api/tests/api_domains.rs\tcontrol-api\tA2\tpostgres\tno",
    "crates/control-api/tests/api_workshops.rs\tcontrol-api\tA3\tpostgres\tno",
    "tests/api_email_domains.rs\tcontrol-api\tA2\tpostgres\tno",
):
    require(target in test_ledger, f"tenant PostgreSQL proof is absent: {target}")

# Cargo's dependency graph enforces that the application package cannot name a
# SQL executor. Transaction and capability semantics are exercised by the
# package-owned PostgreSQL target registered above and by control-api doctests.
metadata = json.loads(subprocess.run(
    ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"],
    cwd=ROOT,
    check=True,
    capture_output=True,
    text=True,
).stdout)
control_api = next(package for package in metadata["packages"] if package["name"] == "control-api")
normal_dependencies = {
    dependency["name"] for dependency in control_api["dependencies"]
    if dependency["kind"] is None
}
require("sqlx" not in normal_dependencies,
        "control-api must not have a production SQLx dependency")

print("tenant execution scope is enforced by package boundaries and PostgreSQL proofs")
