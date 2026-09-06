#!/usr/bin/env python3
"""Non-service tests for external verification wrapper ownership and safety."""

import copy
import fcntl
import json
import os
from pathlib import Path
import subprocess
import tempfile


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
        len(docker_profiles) != 3
        or not docker_profiles[0].startswith("standalone:")
        or not docker_profiles[1].startswith("standalone-disposable:")
        or not docker_profiles[2].startswith("workspace:")
        or not all("mutates" in line for line in docker_profiles)
    ):
        raise SystemExit("Docker wrapper profile inventory drifted")
    docker_source = DOCKER.read_text(encoding="utf-8")
    if '"NPMRC=$npmrc"' in docker_source or 'export NPMRC="$npmrc"' not in docker_source:
        raise SystemExit("standalone-disposable writes the npm configuration path through dotenv")
    with tempfile.TemporaryDirectory(prefix="mb-fake-docker-") as directory:
        fake_docker = Path(directory) / "docker"
        fake_docker.write_text(
            '#!/bin/sh\ntest "${1:-}" = info && exit 0\nexit 99\n',
            encoding="utf-8",
        )
        fake_docker.chmod(0o700)
        environment = os.environ | {"PATH": f"{directory}:{os.environ['PATH']}"}
        environment.pop("TRUSTED_COSIGN_PUBLIC_KEY", None)
        missing_key = subprocess.run(
            (
                str(DOCKER),
                "--profile", "standalone-disposable",
                "--run-id", "missing-key-contract",
                "--render-only",
            ),
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
        )
        if (
            missing_key.returncode == 0
            or "TRUSTED_COSIGN_PUBLIC_KEY must name the reviewed public key"
            not in missing_key.stderr
        ):
            raise SystemExit("standalone-disposable profile does not fail closed on trust key")
        trusted_key = Path(directory) / "reviewed-cosign.pub"
        trusted_key.write_text("test-only-public-key\n", encoding="utf-8")
        npmrc = Path(directory) / "npmrc"
        npmrc.write_text("test-only-npm-config\n", encoding="utf-8")
        lock_path = Path("/tmp/mb-docker-recovery-mb-e2-lock-contract.lock")
        with lock_path.open("a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            contention_environment = environment | {
                "TRUSTED_COSIGN_PUBLIC_KEY": str(trusted_key),
                "NPMRC": str(npmrc),
            }
            contention = subprocess.run(
                (
                    str(DOCKER),
                    "--profile", "standalone-disposable",
                    "--run-id", "lock-contract",
                    "--render-only",
                ),
                cwd=ROOT,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=contention_environment,
            )
            if (
                contention.returncode == 0
                or "another Docker recovery run holds namespace: mb-e2-lock-contract"
                not in contention.stderr
            ):
                raise SystemExit("standalone-disposable namespace lock permits contention")
        lock_path.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix="mb-inherited-env-") as directory:
        npmrc_path = Path(directory) / "npm config # literal\nINJECTED=value"
        npmrc_path.write_text("test-only-npm-config\n", encoding="utf-8")
        inherited_environment = os.environ | {
            # This checked-in public-key fixture only satisfies render-only file
            # plumbing; the test performs no signature or recovery operation.
            "TRUSTED_COSIGN_PUBLIC_KEY": str(
                ROOT / "test-fixtures/invitation-public.pem"
            ),
            "NPMRC": str(npmrc_path),
            "BACKUP_S3_BUCKET": "live-backup-bucket",
            "BACKUP_S3_ENDPOINT": "https://live-storage.example.invalid",
            "BACKUP_S3_ACCESS_KEY_ID": "must-not-render",
            "BACKUP_S3_SECRET_ACCESS_KEY": "must-not-render",
            "CONTROL_CLOUDFLARE_ZONE_ID": "must-not-render",
            "CONTROL_CLOUDFLARE_API_TOKEN": "must-not-render",
            "CONTROL_MAIL_SCW_PROJECT_ID": "must-not-render",
            "CONTROL_MAIL_SCW_SECRET_KEY": "must-not-render",
            "OTEL_EXPORTER_OTLP_ENDPOINT": "https://live-telemetry.example.invalid",
            "AZURE_DOCUMENT_ENDPOINT": "https://live-provider.example.invalid",
            "AZURE_DOCUMENT_KEY": "must-not-render",
            "WORKSPACE_SECRET_ROOT": "/run/user/1000/makersbrain/dev1/current/compose",
            "WORKSPACE_RECOVERY_SECRET_SOURCE": "/run/user/1000/makersbrain/dev1/current/recovery",
            "WORKSPACE_INVITATION_PUBLIC_KEYS_FILE": "/run/user/1000/makersbrain/dev1/current/public.json",
            "WORKSPACE_INVITATION_PRIVATE_KEYS_FILE": "/run/user/1000/makersbrain/dev1/current/private.json",
            "WORKSPACE_RAUTHY_CLIENTS_FILE": "/run/user/1000/makersbrain/dev1/current/clients.json",
            "WORKSPACE_RAUTHY_API_KEYS_FILE": "/run/user/1000/makersbrain/dev1/current/api-keys.json",
        }
        inherited = subprocess.run(
            (
                str(DOCKER),
                "--profile", "standalone-disposable",
                "--run-id", "inherited-env-contract",
                "--render-only",
            ),
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=inherited_environment,
        )
        if inherited.returncode != 0:
            raise SystemExit(
                "standalone-disposable did not neutralize inherited external environment: "
                + inherited.stderr
            )
        blocked_namespace = "mb-e2-recovery-authority-contract"
        blocked = subprocess.run(
            (
                str(DOCKER),
                "--profile", "standalone-disposable",
                "--run-id", "recovery-authority-contract",
            ),
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=inherited_environment,
        )
        if (
            blocked.returncode == 0
            or "standalone-disposable cannot exercise durable recovery"
            not in blocked.stderr
        ):
            raise SystemExit("standalone-disposable falsely reports durable recovery")
        leaked = run(
            "docker", "ps", "-aq", "--filter",
            f"label=com.docker.compose.project={blocked_namespace}",
        ).strip()
        if leaked:
            raise SystemExit("blocked standalone recovery mutated Docker containers")
    disposable_namespace = "mb-e2-wrapper-contract"
    disposable_root = Path("/tmp/mb-e2-wrapper-contract-root")
    assigned_ports = (41001, 41002, 41003, 41004)
    injected_npmrc = "/tmp/npm config # literal\nINJECTED=value"
    disposable_environment = os.environ | {
        "COMPOSE_PROJECT_NAME": disposable_namespace,
        "WORKSPACE_DOCKER_NAMESPACE": disposable_namespace,
        "DISPOSABLE_CONTROL_IMAGE": f"{disposable_namespace}-control:local",
        "DISPOSABLE_WEB_IMAGE": f"{disposable_namespace}-web:local",
        "DISPOSABLE_PAPERLESS_IMAGE": f"{disposable_namespace}-paperless:local",
        "DISPOSABLE_BACKUP_IMAGE": f"{disposable_namespace}-backup:local",
        "CONTROL_API_PORT": str(assigned_ports[0]),
        "CONTROL_WEB_PORT": str(assigned_ports[1]),
        "RAUTHY_HTTP_PORT": str(assigned_ports[2]),
        "ODOO_HTTP_PORT": str(assigned_ports[3]),
        "PUBLIC_DOMAIN": "",
        "NPMRC": injected_npmrc,
        "WORKSPACE_SECRET_ROOT": str(disposable_root / "secrets/runtime"),
        "WORKSPACE_RECOVERY_SECRET_SOURCE": f"/var/empty/{disposable_namespace}-recovery-secrets",
        "WORKSPACE_INVITATION_PUBLIC_KEYS_FILE": str(disposable_root / "secrets/invitation/public-keys.json"),
        "WORKSPACE_INVITATION_PRIVATE_KEYS_FILE": str(disposable_root / "secrets/invitation/private-keys.json"),
        "WORKSPACE_RAUTHY_CLIENTS_FILE": str(disposable_root / "secrets/rauthy/clients.json"),
        "WORKSPACE_RAUTHY_API_KEYS_FILE": str(disposable_root / "secrets/rauthy/api_keys.json"),
        "BACKUP_S3_BUCKET": "",
        "BACKUP_S3_ENDPOINT": "",
        "BACKUP_S3_REGION": "",
        "CONTROL_BACKUP_SCHEDULER_ENABLED": "false",
        "CONTROL_CLOUDFLARE_ZONE_ID": "",
        "CONTROL_MAIL_SCW_PROJECT_ID": "",
        "CONTROL_MAIL_SNS_TOPIC_ARN": "",
        "OTEL_EXPORTER_OTLP_ENDPOINT": "",
    }
    rendered = subprocess.run(
        (
            "docker", "compose",
            "--project-name", disposable_namespace,
            "--env-file", "deploy/.env.example",
            "-f", "deploy/compose.yml",
            "-f", "deploy/compose.disposable.yml",
            "config", "--format", "json",
        ),
        cwd=ROOT,
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=disposable_environment,
    ).stdout
    rendered_model = json.loads(rendered)
    if rendered_model["secrets"]["npmrc"]["file"] != injected_npmrc:
        raise SystemExit("NPMRC process environment path was parsed as dotenv content")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as model:
        model.write(rendered)
        model.flush()
        run(
            "python3",
            str(ROOT / "tools/validate_disposable_compose.py"),
            model.name,
            disposable_namespace,
            *(str(port) for port in assigned_ports),
            str(disposable_root),
            injected_npmrc,
        )

        def must_reject(label: str, mutation) -> None:
            escaped = copy.deepcopy(rendered_model)
            mutation(escaped)
            model.seek(0)
            model.truncate()
            json.dump(escaped, model)
            model.flush()
            rejected = subprocess.run(
                (
                    "python3",
                    str(ROOT / "tools/validate_disposable_compose.py"),
                    model.name,
                    disposable_namespace,
                    *(str(port) for port in assigned_ports),
                    str(disposable_root),
                    injected_npmrc,
                ),
                cwd=ROOT,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            if rejected.returncode == 0:
                raise SystemExit(f"disposable Compose validator accepted {label}")

        must_reject(
            "a shared volume",
            lambda item: item["volumes"][next(iter(item["volumes"]))].update(
                name="mb-control-shared"
            ),
        )
        must_reject(
            "a non-loopback port",
            lambda item: item["services"]["control-api"]["ports"][0].update(
                host_ip="0.0.0.0"
            ),
        )
        must_reject(
            "a substituted published port",
            lambda item: item["services"]["control-api"]["ports"][0].update(
                published="8080"
            ),
        )
        must_reject(
            "a live development domain",
            lambda item: item["services"]["docker-driver"]["environment"].update(
                DRIVER_TENANT_DOMAIN="dev1.makersbrain.net"
            ),
        )
        for setting, service in (
            ("BACKUP_S3_BUCKET", "docker-driver"),
            ("BACKUP_S3_ENDPOINT", "docker-driver"),
            ("CONTROL_CLOUDFLARE_ZONE_ID", "worker-reconciliation"),
            ("CONTROL_MAIL_SCW_PROJECT_ID", "worker-reconciliation"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "control-api"),
        ):
            must_reject(
                f"inherited external setting {setting}",
                lambda item, key=setting, owner=service: item["services"][owner][
                    "environment"
                ].update({key: "https://live.example.invalid"}),
            )
        for setting in (
            "DRIVER_WORKSPACE_NAMESPACE",
            "DRIVER_RUNTIME_NETWORK",
            "DRIVER_ODOO_VOLUME",
            "DRIVER_BACKUP_VOLUME",
            "DRIVER_RUNTIME_SECRET_SOURCE",
            "DRIVER_GATEWAY_CONTAINER",
        ):
            must_reject(
                f"shared driver target {setting}",
                lambda item, key=setting: item["services"]["docker-driver"][
                    "environment"
                ].update({key: "mb-control-shared"}),
            )
        must_reject(
            "an alternate Docker socket",
            lambda item: next(
                mount
                for mount in item["services"]["docker-driver"]["volumes"]
                if mount.get("target") == "/var/run/docker.sock"
            ).update(source="/tmp/shared-docker.sock"),
        )
        must_reject(
            "an inherited Compose secret root",
            lambda item: item["secrets"]["control_database_url"].update(
                file="/run/user/1000/makersbrain/dev1/current/control_database_url"
            ),
        )
        must_reject(
            "an inherited invitation public-key path",
            lambda item: next(
                mount
                for mount in item["services"]["control-api"]["volumes"]
                if mount.get("target") == "/run/mb-invitation/public-keys.json"
            ).update(source="/run/user/1000/makersbrain/dev1/current/public.json"),
        )
        must_reject(
            "an inherited invitation private-key path",
            lambda item: next(
                mount
                for mount in item["services"]["worker-email"]["volumes"]
                if mount.get("target") == "/run/mb-invitation/private-keys.json"
            ).update(source="/run/user/1000/makersbrain/dev1/current/private.json"),
        )
        must_reject(
            "an inherited Rauthy path",
            lambda item: next(
                mount
                for mount in item["services"]["rauthy-bootstrap"]["volumes"]
                if mount.get("target") == "/source/api_keys.json"
            ).update(source="/run/user/1000/makersbrain/dev1/current/api-keys.json"),
        )
        must_reject(
            "an inherited recovery-secret source",
            lambda item: item["services"]["docker-driver"]["environment"].update(
                DRIVER_RECOVERY_SECRET_SOURCE="/run/user/1000/makersbrain/dev1/current/recovery"
            ),
        )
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
