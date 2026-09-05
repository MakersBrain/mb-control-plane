#!/usr/bin/env python3
"""Verify the exact reviewed unsafe authority in control-driver-os."""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
from pathlib import Path
import re
import sys


EXPECTATION = re.compile(
    r'#\[expect\(\s*unsafe_code\s*,\s*reason\s*=\s*"(?P<reason>[^"]+)"\s*\)\]'
    r"\s*(?:pub(?:\([^)]*\))?\s+)?(?P<kind>fn|mod)\s+"
    r"(?P<scope>[A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)
UNSAFE_BLOCK = re.compile(r"\bunsafe\s*\{")
OTHER_UNSAFE = re.compile(r"\bunsafe\s+(?:fn|impl|trait)\b")


class AuthorityError(RuntimeError):
    """The reviewed unsafe authority and source differ."""


@dataclass(frozen=True, order=True)
class Authority:
    source: str
    scope: str
    kind: str
    unsafe_blocks: int
    reason: str


def matching_brace(source: str, opening: int) -> int:
    depth = 0
    for offset in range(opening, len(source)):
        if source[offset] == "{":
            depth += 1
        elif source[offset] == "}":
            depth -= 1
            if depth == 0:
                return offset
    raise AuthorityError("unsafe expectation scope has no matching closing brace")


def observed_authority(root: Path, source_path: str) -> set[Authority]:
    path = root / source_path
    source = path.read_text(encoding="utf-8")
    if re.search(r"#\[allow\(\s*unsafe_code\s*\)\]", source):
        raise AuthorityError(f"{source_path}: unsafe_code must use a reasoned expectation")
    if OTHER_UNSAFE.search(source):
        raise AuthorityError(f"{source_path}: unsafe fn/impl/trait authority is not registered")

    observed: set[Authority] = set()
    covered: set[int] = set()
    for expectation in EXPECTATION.finditer(source):
        opening = source.find("{", expectation.end())
        if opening == -1:
            raise AuthorityError(f"{source_path}:{expectation.group('scope')}: missing body")
        closing = matching_brace(source, opening)
        blocks = list(UNSAFE_BLOCK.finditer(source, opening, closing + 1))
        for block in blocks:
            covered.add(block.start())
        observed.add(
            Authority(
                source_path,
                expectation.group("scope"),
                "function" if expectation.group("kind") == "fn" else "module",
                len(blocks),
                expectation.group("reason"),
            )
        )

    all_blocks = list(UNSAFE_BLOCK.finditer(source))
    uncovered = [block.start() for block in all_blocks if block.start() not in covered]
    if uncovered:
        line = source.count("\n", 0, uncovered[0]) + 1
        raise AuthorityError(f"{source_path}:{line}: unsafe block lacks registered expectation")
    for block in all_blocks:
        line_start = source.rfind("\n", 0, block.start())
        preceding = source[:line_start].splitlines()[-6:]
        following = source[block.end() :].splitlines()[:3]
        adjacent = preceding + following
        if not any(line.lstrip().startswith("// SAFETY:") for line in adjacent):
            line = source.count("\n", 0, block.start()) + 1
            raise AuthorityError(f"{source_path}:{line}: unsafe block lacks adjacent SAFETY argument")
    return observed


def registered_authority(manifest: Path) -> tuple[set[Authority], set[str]]:
    with manifest.open(encoding="utf-8", newline="") as source:
        lines = [line for line in source if line.strip() and not line.startswith("#")]
    reader = csv.DictReader(lines, delimiter="\t")
    fields = ("source", "scope", "kind", "unsafe_blocks", "reason", "purpose", "owner")
    if tuple(reader.fieldnames or ()) != fields:
        raise AuthorityError(f"{manifest}: expected header {fields!r}")
    registered: set[Authority] = set()
    sources: set[str] = set()
    for number, row in enumerate(reader, 2):
        if any(not row[field].strip() for field in fields):
            raise AuthorityError(f"{manifest}:{number}: empty field")
        try:
            count = int(row["unsafe_blocks"])
        except ValueError as error:
            raise AuthorityError(f"{manifest}:{number}: invalid unsafe block count") from error
        authority = Authority(row["source"], row["scope"], row["kind"], count, row["reason"])
        if authority in registered:
            raise AuthorityError(f"{manifest}:{number}: duplicate authority")
        registered.add(authority)
        sources.add(row["source"])
    return registered, sources


def check(root: Path, manifest: Path) -> tuple[int, int]:
    registered, sources = registered_authority(manifest)
    expected_source = "crates/control-driver-os/src/lib.rs"
    if sources != {expected_source}:
        raise AuthorityError(
            "unsafe authority must remain confined to crates/control-driver-os/src/lib.rs"
        )
    observed = observed_authority(root, expected_source)
    if observed != registered:
        missing = sorted(observed - registered)
        stale = sorted(registered - observed)
        raise AuthorityError(f"unsafe authority differs: missing={missing!r}, stale={stale!r}")
    return len(registered), sum(authority.unsafe_blocks for authority in registered)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    manifest = args.manifest or root / "docs" / "architecture" / "rust-unsafe-authority.tsv"
    try:
        expectations, blocks = check(root, manifest)
    except (AuthorityError, OSError, UnicodeError) as error:
        print(f"Rust unsafe-authority check failed: {error}", file=sys.stderr)
        return 1
    print(f"Rust unsafe authority matches: {expectations} expectations and {blocks} unsafe blocks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
