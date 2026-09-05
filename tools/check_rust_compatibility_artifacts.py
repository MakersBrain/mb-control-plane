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
    "startup-generation-digest",
    "route-set-generation-digest",
    "release-generation-digest",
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
    if len(families) != len(set(families)):
        raise ArtifactError("compatibility artifact manifest contains duplicate families")
    if set(families) != REQUIRED_FAMILIES:
        raise ArtifactError(
            f"compatibility artifact families differ: {set(families)!r} != {REQUIRED_FAMILIES!r}"
        )
    for entry in entries:
        if entry["status"] == "tracked":
            if entry["path"] == "-" or entry["sha256"] == "-" or entry["producer"] == "-":
                raise ArtifactError(f"tracked artifact is incomplete: {entry['family']}")
            if entry["reason"] != "-":
                raise ArtifactError(f"tracked artifact has an unsupported reason: {entry['family']}")
            if entry["producer"] != "control-openapi-typescript":
                raise ArtifactError(f"unreviewed artifact producer: {entry['producer']}")
        elif entry["status"] == "unsupported":
            if any(entry[field] != "-" for field in ("path", "sha256", "producer")):
                raise ArtifactError(f"unsupported artifact claims canonical bytes: {entry['family']}")
            if entry["reason"] == "-":
                raise ArtifactError(f"unsupported artifact lacks a reason: {entry['family']}")
        else:
            raise ArtifactError(f"invalid artifact status: {entry['status']}")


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
    for entry in entries:
        if entry["status"] != "tracked":
            continue
        tracked += 1
        artifact = root / entry["path"]
        content = artifact.read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        if digest != entry["sha256"]:
            raise ArtifactError(f"checked-in artifact digest differs: {entry['family']}")
        if reproduce:
            generated = reproduce_openapi_typescript(root)
            if generated != content:
                raise ArtifactError(f"producer output differs: {entry['family']}")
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
