#!/usr/bin/env python3
"""Prove recognizable secret canaries never enter rendered Compose output."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path


CONTROL = Path(__file__).resolve().parents[1]
DEPLOY = CONTROL / "deploy"
CANARY_PREFIX = "MB_SECRET_CANARY_DO_NOT_RENDER_"


def canary_environment() -> str:
    specification = json.loads((DEPLOY / "configuration-spec.json").read_text())
    secrets = set(specification["secrets"])
    output: list[str] = []
    for line in (DEPLOY / ".env.example").read_text().splitlines():
        match = re.match(r"^([A-Z][A-Z0-9_]*)=", line)
        if match and match.group(1) in secrets:
            line = f"{match.group(1)}={CANARY_PREFIX}{match.group(1)}"
        elif match and match.group(1) == "PUBLIC_DOMAIN":
            line = "PUBLIC_DOMAIN=dev1.makersbrain.net"
        output.append(line)
    # Server-only settings, so the full server model renders.
    output.extend(
        [
            "CONTROL_IMAGE=registry.example/mb-control@sha256:" + "0" * 64,
            "CONTROL_WEB_IMAGE=registry.example/mb-web@sha256:" + "1" * 64,
            "PAPERLESS_IMAGE=registry.example/mb-paperless@sha256:" + "2" * 64,
            "BACKUP_IMAGE=registry.example/mb-backup@sha256:" + "3" * 64,
            "DRIVER_ENVIRONMENT=staging",
            "WORKSPACE_RECOVERY_SECRET_SOURCE=/srv/recovery",
            "CONTROL_MAIL_SCW_PROJECT_ID=00000000-0000-0000-0000-000000000000",
            "MAIL_SCW_DOMAIN_ID=00000000-0000-0000-0000-000000000000",
            "MAIL_FROM_EMAIL=noreply@notify.staging.makersbrain.net",
            "CONTROL_MAIL_SNS_TOPIC_ARN=arn:scw:sns:fr-par:project-0:topic",
        ]
    )
    return "\n".join(output) + "\n"


MODELS = {
    "base": ["compose.yml"],
    "tunnel": ["compose.yml", "compose.cloudflare.yml"],
    "server": ["compose.yml", "compose.cloudflare.yml", "compose.backup.yml", "compose.server.yml"],
}


def render(environment: Path, files: list[str]) -> str:
    command = ["docker", "compose", "--env-file", str(environment)]
    for name in files:
        command.extend(["-f", str(DEPLOY / name)])
    command.append("config")
    result = subprocess.run(
        command,
        cwd=CONTROL,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def main() -> int:
    with tempfile.NamedTemporaryFile("w", prefix="mb-canary-", suffix=".env") as env:
        env.write(canary_environment())
        env.flush()
        for mode, files in MODELS.items():
            if CANARY_PREFIX in render(Path(env.name), files):
                raise SystemExit(f"secret canary leaked into rendered {mode} Compose output")
    print("rendered Compose models contain no recognizable secret canaries")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
