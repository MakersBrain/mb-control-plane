#!/usr/bin/env python3
"""Fail closed unless a rendered E2 Compose model owns unique mutable names."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]


def confined(path: Path, root: Path) -> bool:
    try:
        path.absolute().relative_to(root.absolute())
        if path.exists():
            path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def main() -> int:
    if len(sys.argv) != 9:
        raise SystemExit(
            "usage: validate_disposable_compose.py RENDERED_JSON NAMESPACE API_PORT WEB_PORT RAUTHY_PORT ODOO_PORT DISPOSABLE_ROOT NPMRC"
        )
    model = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    namespace = sys.argv[2]
    expected_ports = {
        "control-api": int(sys.argv[3]),
        "control-web": int(sys.argv[4]),
        "rauthy": int(sys.argv[5]),
        "tenant-gateway": int(sys.argv[6]),
    }
    disposable_root = Path(sys.argv[7])
    npmrc = Path(sys.argv[8])
    if not disposable_root.is_absolute() or not npmrc.is_absolute():
        raise SystemExit("disposable root and NPMRC must be absolute paths")
    if len(set(expected_ports.values())) != len(expected_ports) or any(
        port < 1024 or port > 65535 for port in expected_ports.values()
    ):
        raise SystemExit("disposable loopback ports must be distinct and dynamically assignable")
    if model.get("name") != namespace:
        raise SystemExit("rendered Compose project is not the disposable namespace")

    for kind in ("networks", "volumes"):
        for resource in model.get(kind, {}).values():
            name = resource.get("name", "")
            if not name.startswith(f"{namespace}-"):
                raise SystemExit(f"{kind[:-1]} escapes disposable namespace: {name}")

    expected_images = {
        f"{namespace}-control:local",
        f"{namespace}-web:local",
        f"{namespace}-paperless:local",
        f"{namespace}-backup:local",
    }
    for service_name, service in model.get("services", {}).items():
        container_name = service.get("container_name")
        if container_name and not container_name.startswith(f"{namespace}-"):
            raise SystemExit(
                f"service {service_name} container escapes disposable namespace: {container_name}"
            )
        if "build" in service and service.get("image") not in expected_images:
            raise SystemExit(
                f"service {service_name} build image is not disposable: {service.get('image')}"
            )

    for service_name, expected_port in expected_ports.items():
        ports = model["services"][service_name].get("ports", [])
        if len(ports) != 1:
            raise SystemExit(f"service {service_name} must publish exactly one port")
        port = ports[0]
        if port.get("host_ip") != "127.0.0.1" or int(port.get("published", 0)) != expected_port:
            raise SystemExit(f"service {service_name} does not use its assigned loopback port")

    encoded = json.dumps(model, sort_keys=True)
    if re.search(r"dev[1-4]\.makersbrain\.net", encoded, re.IGNORECASE):
        raise SystemExit("disposable Compose model references a live/shared development domain")
    disabled_external_settings = {
        "AZURE_DOCUMENT_ENDPOINT",
        "DOCUMENT_OPENAI_ENDPOINT",
        "INVENTORY_OPENAI_ENDPOINT",
        "INVENTORY_AZURE_MULTIMODAL_ENDPOINT",
        "INVENTORY_GEMINI_ENDPOINT",
        "INVENTORY_CLAUDE_ENDPOINT",
        "INVENTORY_UPCITEMDB_ENDPOINT",
        "BACKUP_S3_BUCKET",
        "BACKUP_S3_ENDPOINT",
        "BACKUP_S3_REGION",
        "CONTROL_CLOUDFLARE_ZONE_ID",
        "CONTROL_MAIL_SCW_PROJECT_ID",
        "CONTROL_MAIL_SNS_TOPIC_ARN",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "DRIVER_POSTGRES_CA_SOURCE",
    }
    for service_name, service in model.get("services", {}).items():
        environment = service.get("environment", {})
        for setting in disabled_external_settings:
            if environment.get(setting) not in (None, ""):
                raise SystemExit(
                    f"service {service_name} inherited external capability {setting}"
                )
    scheduler = model["services"]["backup-scheduler"]["environment"]
    if scheduler.get("CONTROL_BACKUP_SCHEDULER_ENABLED") not in (False, "false"):
        raise SystemExit("standalone-disposable backup scheduler is externally enabled")
    email_worker = model["services"]["worker-email"]["environment"]
    if email_worker.get("CONTROL_MAIL_WEBHOOK_URL") != "http://integration-fixture:8080/v1/mail":
        raise SystemExit("standalone-disposable mail webhook is not the local fixture")
    if model["services"]["control-api"]["environment"].get("CONTROL_DATA_MODE") != "synthetic":
        raise SystemExit("standalone-disposable data mode is not synthetic")

    driver = model["services"]["docker-driver"]
    driver_environment = driver["environment"]
    for setting in (
        "DRIVER_EXTENSION_HELPER_IMAGE",
        "DRIVER_PAPERLESS_IMAGE",
        "DRIVER_BACKUP_AGENT_IMAGE",
    ):
        if driver_environment.get(setting) not in expected_images:
            raise SystemExit(f"docker-driver {setting} is not disposable")
    exact_driver_targets = {
        "DRIVER_WORKSPACE_NAMESPACE": namespace,
        "DRIVER_RUNTIME_NETWORK": f"{namespace}-runtime",
        "DRIVER_ODOO_VOLUME": f"{namespace}-odoo-data",
        "DRIVER_BACKUP_VOLUME": f"{namespace}-backups",
        "DRIVER_RUNTIME_SECRET_SOURCE": f"{namespace}-backup-secrets",
        "DRIVER_GATEWAY_CONTAINER": f"{namespace}-tenant-gateway",
        "DRIVER_RECOVERY_SECRET_SOURCE": f"/var/empty/{namespace}-recovery-secrets",
        "DRIVER_TENANT_DOMAIN": "localhost",
    }
    for setting, expected in exact_driver_targets.items():
        if driver_environment.get(setting) != expected:
            raise SystemExit(f"docker-driver {setting} escapes disposable topology")
    socket_mounts = [
        mount
        for mount in driver.get("volumes", [])
        if mount.get("target") == "/var/run/docker.sock"
    ]
    if len(socket_mounts) != 1 or socket_mounts[0].get("source") != "/var/run/docker.sock":
        raise SystemExit("docker-driver runtime socket is not the reviewed host socket")

    for secret_name, secret in model.get("secrets", {}).items():
        source = Path(secret.get("file", ""))
        if secret_name == "npmrc":
            if source != npmrc:
                raise SystemExit("Compose npmrc source differs from the explicit NPMRC path")
        elif not source.is_absolute() or not confined(source, disposable_root):
            raise SystemExit(f"Compose secret {secret_name} escapes disposable root: {source}")

    reviewed_static_binds = {
        (ROOT / "deploy/reconcile-database-identities.sh").resolve(),
        (ROOT / "deploy/gateway-route-reset.sh").resolve(),
        (ROOT / "deploy/init-databases.sh").resolve(),
        (ROOT / "deploy/rauthy").resolve(),
        (ROOT / "deploy/gateway.conf").resolve(),
        (ROOT.parent / "mb-odoo-addons/addons").resolve(),
    }
    expected_disposable_binds = {
        ("control-api", "/run/mb-invitation/public-keys.json"):
            disposable_root / "secrets/invitation/public-keys.json",
        ("worker-email", "/run/mb-invitation/private-keys.json"):
            disposable_root / "secrets/invitation/private-keys.json",
        ("rauthy-bootstrap", "/source/clients.json"):
            disposable_root / "secrets/rauthy/clients.json",
        ("rauthy-bootstrap", "/source/api_keys.json"):
            disposable_root / "secrets/rauthy/api_keys.json",
    }
    seen_disposable_binds: set[tuple[str, str]] = set()
    for service_name, service in model.get("services", {}).items():
        for mount in service.get("volumes", []):
            if mount.get("type") != "bind":
                continue
            source = Path(mount.get("source", ""))
            target = mount.get("target", "")
            if source == Path("/var/run/docker.sock") and target == "/var/run/docker.sock":
                continue
            expected = expected_disposable_binds.get((service_name, target))
            if expected is not None:
                seen_disposable_binds.add((service_name, target))
                if source != expected:
                    raise SystemExit(f"service {service_name} inherited bind source for {target}")
            if not mount.get("read_only"):
                raise SystemExit(f"service {service_name} has writable host bind: {target}")
            if not confined(source, disposable_root) and source.resolve() not in reviewed_static_binds:
                raise SystemExit(f"service {service_name} bind escapes reviewed sources: {source}")
    missing_binds = set(expected_disposable_binds) - seen_disposable_binds
    if missing_binds:
        raise SystemExit(f"disposable Compose model omits pinned binds: {sorted(missing_binds)}")
    print(f"disposable Compose model is confined to {namespace}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
