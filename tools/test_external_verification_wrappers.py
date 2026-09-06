#!/usr/bin/env python3
"""Non-service tests for external verification wrapper ownership and safety."""

import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]
DOCKER = ROOT / "tools/verify-docker-recovery.sh"
RELEASE = ROOT / "tools/verify-release-dry-run.sh"
CI = ROOT / ".github/workflows/ci.yml"
RELEASE_WORKFLOW = ROOT / ".github/workflows/release.yml"


def run(*arguments: str) -> str:
    completed = subprocess.run(
        arguments,
        cwd=ROOT,
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return completed.stdout


def main() -> int:
    run("sh", "-n", str(DOCKER))
    run("sh", "-n", str(RELEASE))
    run(str(DOCKER), "--self-test")
    run(str(RELEASE), "--self-test")
    docker_profiles = run(str(DOCKER), "--list").splitlines()
    if (
        len(docker_profiles) != 2
        or not docker_profiles[0].startswith("standalone:")
        or not docker_profiles[1].startswith("workspace:")
        or not all("mutates" in line for line in docker_profiles)
    ):
        raise SystemExit("Docker wrapper profile inventory drifted")
    release_builds = run(str(RELEASE), "--list").splitlines()
    if sum(line.startswith("image ") for line in release_builds) != 5:
        raise SystemExit("release wrapper does not own exactly five images")
    release_source = RELEASE.read_text(encoding="utf-8")
    forbidden = ("docker " + "push", "oras " + "push", "cosign " + "sign")
    selected = [command for command in forbidden if command in release_source]
    if selected:
        raise SystemExit(f"release dry-run selects write/sign commands: {selected}")
    workflow = CI.read_text(encoding="utf-8")
    for job in (
        "control-plane",
        "rust-architecture",
        "postgres-architecture",
        "bridge",
        "odoo-bridge",
        "docker-recovery",
        "release-dry-run",
    ):
        if f"  {job}:\n" not in workflow:
            raise SystemExit(f"CI status migration omits job: {job}")
    bridge_job = workflow.split("  bridge:\n", 1)[1].split("  odoo-bridge:\n", 1)[0]
    bridge_command = (
        "cargo test --locked -p control-worker --test bridge_compatibility "
        "-- --ignored --test-threads=1"
    )
    if bridge_job.count(bridge_command) != 1:
        raise SystemExit(
            "authoritative bridge job must invoke the control-worker integration target"
        )
    metadata = json.loads(
        run("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1")
    )
    worker = next(
        (package for package in metadata["packages"] if package["name"] == "control-worker"),
        None,
    )
    if worker is None:
        raise SystemExit("Cargo metadata omits the control-worker package")
    bridge_targets = [
        target
        for target in worker["targets"]
        if target["name"] == "bridge_compatibility" and "test" in target["kind"]
    ]
    expected_source = (
        ROOT / "crates/control-worker/tests/bridge_compatibility.rs"
    ).resolve()
    if (
        len(bridge_targets) != 1
        or Path(bridge_targets[0]["src_path"]).resolve() != expected_source
    ):
        raise SystemExit(
            "control-worker does not own exactly one bridge_compatibility integration target"
        )
    dry_run_job = workflow.split("  release-dry-run:\n", 1)[1].split(
        "  control-plane:\n", 1
    )[0]
    for forbidden_permission in ("id-token: write", "packages: write"):
        if forbidden_permission in dry_run_job:
            raise SystemExit(
                f"release dry-run has forbidden permission: {forbidden_permission}"
            )
    if "actions/upload-artifact" in dry_run_job:
        raise SystemExit("release dry-run must not write a workflow artifact")

    release_workflow = RELEASE_WORKFLOW.read_text(encoding="utf-8")
    if "  release-dry-run:\n" not in release_workflow or "  build:\n" not in release_workflow:
        raise SystemExit("release workflow lacks separate dry-run and publishing jobs")
    branch_dry_run_job = release_workflow.split("  release-dry-run:\n", 1)[1].split(
        "  build:\n", 1
    )[0]
    required_dry_run_fragments = (
        "needs: verify-ci",
        "if: ${{ inputs.dry_run }}",
        "RELEASE_REVISION: ${{ github.sha }}",
        "test \"$(git rev-parse HEAD)\" = \"$GITHUB_SHA\"",
        "run: tools/verify-release-dry-run.sh",
    )
    for fragment in required_dry_run_fragments:
        if fragment not in branch_dry_run_job:
            raise SystemExit(f"release workflow dry-run omits: {fragment}")
    for forbidden_permission in (
        "id-token: write",
        "packages: write",
        "contents: write",
        "actions: write",
    ):
        if forbidden_permission in branch_dry_run_job:
            raise SystemExit(
                f"release workflow dry-run has forbidden permission: {forbidden_permission}"
            )
    forbidden_dry_run_commands = (
        "docker " + "login",
        "docker " + "push",
        "oras " + "push",
        "cosign " + "sign",
        "actions/upload-artifact",
        "gh release",
    )
    selected = [
        command for command in forbidden_dry_run_commands if command in branch_dry_run_job
    ]
    if selected:
        raise SystemExit(
            f"release workflow dry-run selects write/sign commands: {selected}"
        )
    publishing_job = release_workflow.split("  build:\n", 1)[1]
    if "if: ${{ !inputs.dry_run && github.ref == 'refs/heads/main' }}" not in publishing_job:
        raise SystemExit("publishing job is not excluded from dry-run and non-main refs")
    print("external verification wrappers passed non-service tests")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
