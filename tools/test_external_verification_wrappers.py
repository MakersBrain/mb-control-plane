#!/usr/bin/env python3
"""Non-service tests for external verification wrapper ownership and safety."""

from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]
DOCKER = ROOT / "tools/verify-docker-recovery.sh"
RELEASE = ROOT / "tools/verify-release-dry-run.sh"
CI = ROOT / ".github/workflows/ci.yml"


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
    print("external verification wrappers passed non-service tests")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
