#!/usr/bin/env python3
"""Enforce the exact workspace dependency direction during Rust extraction."""

import json
from pathlib import Path
import subprocess
import sys
import tomllib


metadata = json.loads(
    subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"], text=True
    )
)
packages = {package["name"]: package for package in metadata["packages"]}
workspace_members = set(metadata["workspace_members"])
for package in metadata["packages"]:
    if package["id"] not in workspace_members:
        continue
    manifest = tomllib.loads(Path(package["manifest_path"]).read_text())
    if manifest.get("lints", {}).get("workspace") is not True:
        sys.exit(f'{package["name"]} must inherit the workspace lint policy')
domain = packages.get("control-domain")
contracts = packages.get("control-contracts")
persistence = packages.get("control-persistence")
worker = packages.get("control-worker")
api = packages.get("control-api")
driver = packages.get("control-driver")
driver_os = packages.get("control-driver-os")
process_runtime = packages.get("control-process-runtime")
runtime_secrets = packages.get("control-runtime-secrets")
root = packages.get("mb-control-plane")
required = (
    domain,
    contracts,
    persistence,
    worker,
    api,
    driver,
    driver_os,
    process_runtime,
    runtime_secrets,
    root,
)
if any(package is None for package in required):
    sys.exit(
        "workspace must contain all foundational, application, driver-os, and root packages"
    )


def dependency_names(package, *, include_dev=True):
    return {
        dependency["name"]
        for dependency in package["dependencies"]
        if include_dev or dependency["kind"] != "dev"
    }

expected_binaries = {
    "control-api",
    "control-backup-scheduler",
    "control-container-driver",
    "control-docker-driver",
    "control-extension-helper",
    "control-fixture",
    "control-mail-gateway",
    "control-migrate",
    "control-openapi",
    "control-worker",
    "document-extraction-broker",
    "mb-invoice-extract",
}
actual_binaries = {
    target["name"] for target in root["targets"] if "bin" in target["kind"]
}
if actual_binaries != expected_binaries:
    sys.exit(
        "root binary contract changed: " + ", ".join(sorted(actual_binaries))
    )

domain_dependencies = dependency_names(domain)
expected = {
    "serde",
    "serde_jcs",
    "serde_json",
    "sha2",
    "thiserror",
    "time",
    "uuid",
}
if domain_dependencies != expected:
    sys.exit(
        "control-domain dependencies must remain dependency-light: "
        + ", ".join(sorted(domain_dependencies))
    )
if "control-domain" not in dependency_names(root):
    sys.exit("mb-control-plane must depend on control-domain")

contract_dependencies = dependency_names(contracts)
expected_contract_dependencies = {"serde", "serde_json"}
if contract_dependencies != expected_contract_dependencies:
    sys.exit(
        "control-contracts dependencies must remain dependency-light: "
        + ", ".join(sorted(contract_dependencies))
    )
if "control-contracts" not in dependency_names(root):
    sys.exit("mb-control-plane must depend on control-contracts")

persistence_dependencies = dependency_names(persistence)
expected_persistence_dependencies = {
    "async-trait",
    "control-domain",
    "serde",
    "serde_json",
    "serde_jcs",
    "sha2",
    "sqlx",
    "thiserror",
    "time",
    "tokio",
    "url",
    "uuid",
}
if persistence_dependencies != expected_persistence_dependencies:
    sys.exit(
        "control-persistence dependencies violated the allowed edge set: "
        + ", ".join(sorted(persistence_dependencies))
    )
if "control-persistence" not in dependency_names(root):
    sys.exit("mb-control-plane must depend on control-persistence")

runtime_secret_dependencies = dependency_names(runtime_secrets)
if runtime_secret_dependencies != {"thiserror"}:
    sys.exit(
        "control-runtime-secrets dependencies must remain dependency-light: "
        + ", ".join(sorted(runtime_secret_dependencies))
    )

process_runtime_dependencies = dependency_names(process_runtime)
expected_process_runtime_dependencies = {
    "anyhow",
    "control-runtime-secrets",
    "serde",
    "serde_json",
    "thiserror",
    "tokio",
    "tracing",
    "url",
}
if process_runtime_dependencies != expected_process_runtime_dependencies:
    sys.exit(
        "control-process-runtime dependencies violated the allowed edge set: "
        + ", ".join(sorted(process_runtime_dependencies))
    )

application_names = {"control-worker", "control-api", "control-driver"}
foundational_names = {
    "control-domain",
    "control-contracts",
    "control-persistence",
    "control-process-runtime",
    "control-runtime-secrets",
}
workspace_names = application_names | foundational_names | {
    "control-driver-os",
    "mb-control-plane",
}
for application in (worker, api, driver):
    all_dependencies = dependency_names(application)
    normal_dependencies = dependency_names(application, include_dev=False)
    forbidden_workspace = all_dependencies & (application_names | {"mb-control-plane"})
    forbidden_workspace.discard(application["name"])
    forbidden_normal = normal_dependencies & {"sqlx", "anyhow"}
    if forbidden_workspace or forbidden_normal:
        sys.exit(
            f'{application["name"]} has forbidden dependencies: '
            + ", ".join(sorted(forbidden_workspace | forbidden_normal))
        )
    allowed_workspace_dependencies = set(foundational_names)
    if application["name"] == "control-driver":
        allowed_workspace_dependencies.add("control-driver-os")
    unexpected = (normal_dependencies & workspace_names) - allowed_workspace_dependencies
    if unexpected:
        sys.exit(
            f'{application["name"]} violates the allowed workspace edge set: '
            + ", ".join(sorted(unexpected))
        )

for foundational in (
    domain,
    contracts,
    persistence,
    driver_os,
    process_runtime,
    runtime_secrets,
):
    forbidden = dependency_names(foundational) & (
        application_names | {"mb-control-plane"}
    )
    if forbidden:
        sys.exit(
            f'{foundational["name"]} points toward an application or root: '
            + ", ".join(sorted(forbidden))
        )

root_workspace_dependencies = dependency_names(root, include_dev=False) & workspace_names
allowed_root_dependencies = foundational_names | application_names
unexpected = root_workspace_dependencies - allowed_root_dependencies
if unexpected:
    sys.exit(
        "mb-control-plane has an unexpected workspace edge: "
        + ", ".join(sorted(unexpected))
    )
if "control-driver-os" in root_workspace_dependencies:
    sys.exit("mb-control-plane must not depend directly on control-driver-os")
