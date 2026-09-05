#!/usr/bin/env python3
"""Validate existing independent R0 compatibility artifacts without rewriting them."""

from __future__ import annotations

import argparse
import csv
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile


FIELDS = ("family", "status", "path", "sha256", "producer", "reason")
REQUIRED_FAMILIES = {
    "openapi-typescript",
    "extraction-v1-json",
    "generation-digest-preimage-spec",
    "generation-digest-oracle",
    "startup-generation-digest",
    "route-set-generation-digest",
    "release-generation-digest",
}
REQUIRED_PATHS = {
    "openapi-typescript": {"web/src/lib/generated/control-api.ts"},
    "extraction-v1-json": {
        "tests/fixtures/extraction/v1/create-request.json",
        "tests/fixtures/extraction/v1/succeeded.json",
        "tests/fixtures/extraction/v1/succeeded-newer-optional.json",
        "tests/fixtures/extraction/v1/failed-admission.json",
        "tests/fixtures/extraction/v1/failed-validation.json",
        "tests/fixtures/extraction/v1/failed-provider.json",
        "tests/fixtures/extraction/v1/failed-result.json",
        "tests/fixtures/extraction/v1/failed-lifecycle.json",
        "tests/fixtures/extraction/v1/unsupported-version.json",
    },
    "generation-digest-preimage-spec": {
        "docs/architecture/generation-digest-preimages.md"
    },
    "generation-digest-oracle": {"tools/reference_generation_digests.py"},
    "startup-generation-digest": {"tests/fixtures/generation/startup-v1.json"},
    "route-set-generation-digest": {"tests/fixtures/generation/route-set-v1.json"},
    "release-generation-digest": {"tests/fixtures/generation/release-v1.json"},
}
ALLOWED_PRODUCERS = {
    "control-openapi-typescript",
    "independent-hashlib-oracle",
    "reviewed-byte-specification",
    "reviewed-frozen-json",
}


class ArtifactError(RuntimeError):
    """The artifact manifest, checked-in bytes, or producer output differs."""


def read_manifest(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as source:
        lines = [line for line in source if line.strip() and not line.startswith("#")]
    reader = csv.DictReader(lines, delimiter="\t")
    if tuple(reader.fieldnames or ()) != FIELDS:
        raise ArtifactError(f"{path}: expected header {FIELDS!r}")
    entries = list(reader)
    for number, entry in enumerate(entries, 2):
        if any(not entry[field].strip() for field in FIELDS):
            raise ArtifactError(f"{path}:{number}: empty field")
    return entries


def validate_manifest(entries: list[dict[str, str]]) -> None:
    families = [entry["family"] for entry in entries]
    if set(families) != REQUIRED_FAMILIES:
        raise ArtifactError(
            f"compatibility artifact families differ: {set(families)!r} != {REQUIRED_FAMILIES!r}"
        )
    identities = [(entry["family"], entry["path"]) for entry in entries]
    if len(identities) != len(set(identities)):
        raise ArtifactError("compatibility artifact manifest contains duplicate artifacts")
    if any(entry["status"] != "tracked" for entry in entries):
        raise ArtifactError("final compatibility artifact manifest contains unsupported rows")
    for entry in entries:
        if entry["status"] == "tracked":
            if entry["path"] == "-" or entry["sha256"] == "-" or entry["producer"] == "-":
                raise ArtifactError(f"tracked artifact is incomplete: {entry['family']}")
            if entry["reason"] != "-":
                raise ArtifactError(f"tracked artifact has an unsupported reason: {entry['family']}")
            if entry["producer"] not in ALLOWED_PRODUCERS:
                raise ArtifactError(f"unreviewed artifact producer: {entry['producer']}")
    paths_by_family = {
        family: {entry["path"] for entry in entries if entry["family"] == family}
        for family in REQUIRED_PATHS
    }
    for family, expected in REQUIRED_PATHS.items():
        if paths_by_family[family] != expected:
            raise ArtifactError(
                f"compatibility artifact paths differ for {family}: "
                f"{paths_by_family[family]!r} != {expected!r}"
            )


def reproduce_openapi_typescript(root: Path) -> bytes:
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary) / "control-api.ts"
        result = subprocess.run(
            [
                "cargo", "run", "--quiet", "--locked", "--bin", "control-openapi", "--",
                "--typescript", str(output),
            ],
            cwd=root,
            capture_output=True,
            timeout=120,
        )
        if result.returncode != 0:
            stderr = result.stderr.decode("utf-8", errors="replace").strip()
            raise ArtifactError(f"control-openapi producer failed: {stderr}")
        return output.read_bytes()


def check(root: Path, manifest: Path, *, reproduce: bool) -> tuple[int, int]:
    entries = read_manifest(manifest)
    validate_manifest(entries)
    tracked = 0
    openapi_reproduced: bytes | None = None
    oracle_verified = False
    for entry in entries:
        if entry["status"] != "tracked":
            continue
        tracked += 1
        artifact = root / entry["path"]
        content = artifact.read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        if digest != entry["sha256"]:
            raise ArtifactError(f"checked-in artifact digest differs: {entry['family']}")
        if reproduce and entry["producer"] == "control-openapi-typescript":
            if openapi_reproduced is None:
                openapi_reproduced = reproduce_openapi_typescript(root)
            if openapi_reproduced != content:
                raise ArtifactError(f"producer output differs: {entry['family']}")
        if reproduce and entry["producer"] == "independent-hashlib-oracle" and not oracle_verified:
            result = subprocess.run(
                [
                    sys.executable,
                    "tools/reference_generation_digests.py",
                    "--verify",
                    "tests/fixtures/generation",
                ],
                cwd=root,
                capture_output=True,
                timeout=30,
            )
            if result.returncode != 0:
                stderr = result.stderr.decode("utf-8", errors="replace").strip()
                raise ArtifactError(f"generation digest oracle failed: {stderr}")
            oracle_verified = True
    return tracked, len(entries) - tracked


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--manifest-only", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    manifest = args.manifest or root / "docs" / "architecture" / "rust-compatibility-artifacts.tsv"
    try:
        tracked, unsupported = check(root, manifest, reproduce=not args.manifest_only)
    except (ArtifactError, OSError, UnicodeError, subprocess.SubprocessError) as error:
        print(f"Rust compatibility artifact check failed: {error}", file=sys.stderr)
        return 1
    mode = "manifest" if args.manifest_only else "manifest and producer"
    print(f"Rust compatibility artifacts match: {tracked} tracked, {unsupported} unsupported ({mode})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
