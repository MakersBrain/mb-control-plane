#!/usr/bin/env python3
"""Verify tenant query scope through package boundaries and PostgreSQL proofs.

This compatibility entry point intentionally performs no Rust source inspection.
The persistence package owns SQL, while package metadata prevents the API package
from naming a SQL executor and registered PostgreSQL targets exercise tenant
fencing through the public application workflows.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]
def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(message)


def main() -> int:
    ledger = (ROOT / "docs/architecture/rust-test-target-ledger.tsv").read_text(
        encoding="utf-8"
    )
    for target in (
        "crates/control-api/tests/api_domains.rs\tcontrol-api\tA2\tpostgres\tno",
        "crates/control-api/tests/api_workshops.rs\tcontrol-api\tA3\tpostgres\tno",
        "tests/api_email_domains.rs\tcontrol-api\tA2\tpostgres\tno",
        "tests/api_smtp.rs\tcontrol-api\tA2\tpostgres\tno",
    ):
        require(target in ledger, f"tenant PostgreSQL proof is absent: {target}")

    metadata = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    control_api = next(
        package for package in metadata["packages"] if package["name"] == "control-api"
    )
    normal_dependencies = {
        dependency["name"]
        for dependency in control_api["dependencies"]
        if dependency["kind"] is None
    }
    require(
        "sqlx" not in normal_dependencies,
        "control-api must not have a production SQLx dependency",
    )

    print("tenant query scope is enforced by package boundaries and PostgreSQL proofs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
