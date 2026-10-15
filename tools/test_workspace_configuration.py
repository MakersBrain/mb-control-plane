#!/usr/bin/env python3
"""Static workspace Compose and Docker namespace boundary checks."""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = (ROOT / "deploy/compose.yml").read_text(encoding="utf-8")
OVERLAY = (ROOT / "deploy/compose.workspace.yml").read_text(encoding="utf-8")
CLOUDFLARE = (ROOT / "deploy/compose.cloudflare.yml").read_text(encoding="utf-8")
CONFIGURE = (ROOT / "deploy/configure-workspace.sh").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")
GATEWAY = (ROOT / "deploy/gateway.conf").read_text(encoding="utf-8")
ACCEPTANCE = (ROOT / "tools/workspace_recovery_acceptance.py").read_text(encoding="utf-8")
DRIVER = "\n".join(
    path.read_text(encoding="utf-8")
    for path in [ROOT / "crates/control-driver/src/server.rs", *sorted((ROOT / "crates/control-driver/src/server").glob("*.rs"))]
)
DRIVER_PACKAGE = "\n".join(
    path.read_text(encoding="utf-8")
    for path in (
        ROOT / "crates/control-driver/src/application.rs",
        ROOT / "crates/control-driver/src/config.rs",
    )
)


def main() -> int:
    for marker in (
        "WORKSPACE_DOCKER_NAMESPACE",
        "WORKSPACE_SECRET_ROOT",
        "WORKSPACE_RECOVERY_SECRET_SOURCE",
        "DRIVER_WORKSPACE_NAMESPACE",
    ):
        if marker not in COMPOSE:
            raise SystemExit(f"base Compose omits workspace parameter: {marker}")
    for marker in (
        "minio:",
        "minio-init:",
        "mb-workspace-writer",
        "mb-workspace-reader",
        "WORKSPACE_EXPORT_ROOT",
    ):
        if marker not in OVERLAY and marker not in (ROOT / "deploy/minio-init.sh").read_text():
            raise SystemExit(f"workspace profile omits local S3 marker: {marker}")
    for marker in (
        "docker_resource(",
        '"mb.workspace"',
        "DRIVER_WORKSPACE_NAMESPACE",
    ):
        if marker not in DRIVER and marker not in DRIVER_PACKAGE:
            raise SystemExit(f"Docker driver omits workspace boundary: {marker}")
    for marker in (
        'install -m 0444 "$source"',
        'install -m 0444 "$resolved_root/recovery/BACKUP_AGE_IDENTITY"',
        'chmod 0555 "$recovery_secrets" "$public_files"',
        "WORKSPACE_SECRET_ROOT=$compose_secrets",
        "WORKSPACE_RECOVERY_SECRET_SOURCE=$recovery_secrets",
        'workspace_env="$workspace_config/.env"',
        'mv "$temporary" "$workspace_env"',
    ):
        if marker not in CONFIGURE:
            raise SystemExit(f"workspace configuration omits safe container secret view: {marker}")
    if 'mv "$temporary" "$SCRIPT_DIR/.env"' in CONFIGURE:
        raise SystemExit("workspace configuration still replaces the shared deploy/.env")
    workspace_env = 'deploy/workspaces/$(WORKSPACE)/.env'
    for target in ("up-workspace:", "down-workspace:", "workspace-status:"):
        start = MAKEFILE.find(target)
        if start < 0:
            raise SystemExit(f"Makefile omits workspace target: {target}")
        end = MAKEFILE.find("\n\n", start)
        body = MAKEFILE[start:] if end < 0 else MAKEFILE[start:end]
        if workspace_env not in body or "deploy/.env" in body:
            raise SystemExit(f"{target} does not use its workspace-specific environment")
    if "LISTEN_SCHEME: http_https" not in CLOUDFLARE:
        raise SystemExit("Cloudflare profile disables Rauthy's internal HTTP discovery listener")
    if "server_names_hash_bucket_size 128" not in GATEWAY:
        raise SystemExit("tenant gateway cannot represent workspace-qualified tenant hostnames")
    for marker in (
        '"HostConfig": {"NetworkMode":state.config.docker_network',
        '--role=odoo',
        '--role=\\"$PAPERLESS_DATABASE\\"',
    ):
        if marker not in DRIVER:
            raise SystemExit(f"recovery jobs omit runtime requirement: {marker}")
    for command in ("seed", "backup", "rehearse", "mutate", "restore", "verify"):
        if f'"{command}"' not in ACCEPTANCE:
            raise SystemExit(f"recovery acceptance omits command: {command}")
    if 'DEPLOY / "workspaces" / workspace / ".env"' not in ACCEPTANCE:
        raise SystemExit("recovery acceptance does not use its workspace environment")
    if 'DEPLOY / ".env"' in ACCEPTANCE:
        raise SystemExit("recovery acceptance still consumes the shared environment")
    print("workspace Compose and dynamic Docker resources are namespace-scoped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
