#!/usr/bin/env python3
"""Validate the R0 binary names and safe CLI parser compatibility fixtures."""

from __future__ import annotations

import argparse
import csv
import json
import os
from pathlib import Path
import re
import subprocess
import sys


FIELDS = (
    "binary", "source", "owner", "long_running", "shutdown_signals", "parser",
    "help_status", "help_exit", "help_stdout", "help_stderr", "help_reason",
    "invalid_status", "invalid_exit", "invalid_stdout", "invalid_stderr", "invalid_reason",
)
SAFE_INVOCATIONS = {
    ("mb-invoice-extract", "help"): ("--help",),
    ("mb-invoice-extract", "invalid"): ("--definitely-invalid",),
    ("control-worker", "invalid"): ("--definitely-invalid",),
    ("control-extension-helper", "invalid"): ("--definitely-invalid",),
    ("control-openapi", "invalid"): ("--definitely-invalid",),
}
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


class CliContractError(RuntimeError):
    """The checked-in CLI contract and executable behavior differ."""


def read_manifest(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as source:
        lines = [line for line in source if line.strip() and not line.startswith("#")]
    reader = csv.DictReader(lines, delimiter="\t")
    if tuple(reader.fieldnames or ()) != FIELDS:
        raise CliContractError(f"{path}: expected header {FIELDS!r}")
    entries = list(reader)
    for number, entry in enumerate(entries, 2):
        if any(not entry[field].strip() for field in FIELDS):
            raise CliContractError(f"{path}:{number}: empty field")
    return entries


def cargo_targets(root: Path) -> dict[str, str]:
    result = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    metadata = json.loads(result.stdout)
    package = next(
        (package for package in metadata["packages"] if package["name"] == "mb-control-plane"),
        None,
    )
    if package is None:
        raise CliContractError("cargo metadata has no mb-control-plane package")
    return {
        target["name"]: Path(target["src_path"]).relative_to(root).as_posix()
        for target in package["targets"]
        if "bin" in target["kind"]
    }


def normalize(output: bytes, root: Path) -> str:
    text = output.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    text = ANSI.sub("", text).replace(str(root), "<REPOSITORY>")
    normalized = "\n".join(line.rstrip() for line in text.splitlines())
    return normalized + ("\n" if text.endswith("\n") else "")


def fixture(root: Path, value: str) -> str:
    if value == "-":
        return ""
    return normalize((root / value).read_bytes(), root)


def validate_entry(entry: dict[str, str]) -> None:
    if entry["long_running"] not in {"yes", "no"}:
        raise CliContractError(f"invalid long_running value for {entry['binary']}")
    if entry["shutdown_signals"] not in {"yes", "no"}:
        raise CliContractError(f"invalid shutdown_signals value for {entry['binary']}")
    if entry["parser"] not in {"clap", "manual", "none"}:
        raise CliContractError(f"invalid parser value for {entry['binary']}")
    for surface in ("help", "invalid"):
        status = entry[f"{surface}_status"]
        if status == "fixture":
            if (entry["binary"], surface) not in SAFE_INVOCATIONS:
                raise CliContractError(
                    f"unsafe or unreviewed executable fixture: {entry['binary']} {surface}"
                )
            try:
                int(entry[f"{surface}_exit"])
            except ValueError as error:
                raise CliContractError(
                    f"invalid fixture exit code for {entry['binary']} {surface}"
                ) from error
            if entry[f"{surface}_reason"] != "-":
                raise CliContractError(f"fixture surface has an N/A reason: {entry['binary']}")
        elif status == "not-applicable":
            if any(entry[f"{surface}_{field}"] != "-" for field in ("exit", "stdout", "stderr")):
                raise CliContractError(f"N/A surface has fixture fields: {entry['binary']}")
            if entry[f"{surface}_reason"] == "-":
                raise CliContractError(f"N/A surface lacks a reason: {entry['binary']}")
        else:
            raise CliContractError(f"invalid {surface} status for {entry['binary']}")


def run_fixture(root: Path, entry: dict[str, str], surface: str) -> None:
    arguments = SAFE_INVOCATIONS[(entry["binary"], surface)]
    environment = os.environ.copy()
    environment.update({"CARGO_TERM_COLOR": "never", "NO_COLOR": "1"})
    result = subprocess.run(
        ["cargo", "run", "--quiet", "--locked", "--bin", entry["binary"], "--", *arguments],
        cwd=root,
        capture_output=True,
        timeout=60,
        env=environment,
    )
    expected_exit = int(entry[f"{surface}_exit"])
    if result.returncode != expected_exit:
        raise CliContractError(
            f"{entry['binary']} {surface} exit changed: {result.returncode} != {expected_exit}"
        )
    for stream, output in (("stdout", result.stdout), ("stderr", result.stderr)):
        actual = normalize(output, root)
        expected = fixture(root, entry[f"{surface}_{stream}"])
        if actual != expected:
            raise CliContractError(f"{entry['binary']} {surface} {stream} fixture changed")


def check(root: Path, manifest: Path, *, execute: bool) -> tuple[int, int]:
    entries = read_manifest(manifest)
    binaries = [entry["binary"] for entry in entries]
    if len(binaries) != len(set(binaries)):
        raise CliContractError("CLI manifest contains duplicate binaries")
    targets = cargo_targets(root)
    recorded = {entry["binary"]: entry["source"] for entry in entries}
    if recorded != targets:
        raise CliContractError(f"binary target manifest differs: {recorded!r} != {targets!r}")
    fixture_count = 0
    for entry in entries:
        validate_entry(entry)
        for surface in ("help", "invalid"):
            if entry[f"{surface}_status"] == "fixture":
                fixture_count += 1
                if execute:
                    run_fixture(root, entry, surface)
    return len(entries), fixture_count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--metadata-only", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    manifest = args.manifest or root / "docs" / "architecture" / "rust-cli-compatibility.tsv"
    try:
        binaries, fixtures = check(root, manifest, execute=not args.metadata_only)
    except (CliContractError, OSError, UnicodeError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        print(f"Rust CLI compatibility check failed: {error}", file=sys.stderr)
        return 1
    suffix = "metadata" if args.metadata_only else "metadata and executable fixtures"
    print(f"Rust CLI compatibility matches: {binaries} binaries, {fixtures} fixtures ({suffix})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
