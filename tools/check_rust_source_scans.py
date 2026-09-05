#!/usr/bin/env python3
"""Reject drift in the temporary Rust-source-inspection test registry."""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from pathlib import Path


TEST_ATTRIBUTE = re.compile(r"#\[(?:tokio::)?test(?:\([^]]*\))?\]")
FUNCTION = re.compile(r"^\s*(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)
RUST_INCLUDE = re.compile(
    r'include_str!\s*\(\s*"([^"\n]*\.rs)"\s*\)', re.MULTILINE
)
READ_TO_STRING_ALIAS = re.compile(
    r"\buse\s+(?:std::)?fs::read_to_string\s+as\s+([A-Za-z_][A-Za-z0-9_]*)\s*;"
)
FS_ALIAS = re.compile(
    r"\buse\s+(?:std::)?fs\s+as\s+([A-Za-z_][A-Za-z0-9_]*)\s*;"
)


def dynamic_source_reads(source: str) -> list[int]:
    """Return offsets of dynamic Rust-source reads, including import aliases."""
    callables = [r"(?:std::)?fs::read_to_string"]
    callables.extend(re.escape(alias) for alias in READ_TO_STRING_ALIAS.findall(source))
    callables.extend(
        rf"{re.escape(alias)}::read_to_string" for alias in FS_ALIAS.findall(source)
    )
    call = "(?:" + "|".join(callables) + ")"
    reads = re.compile(
        rf"let\s+source\s*=\s*{call}\s*\(\s*(?P<argument>\"[^\"\n]*\"|[^,\n)]+)",
        re.MULTILINE,
    )
    offsets: list[int] = []
    for source_read in reads.finditer(source):
        argument = source_read.group("argument").strip()
        if argument.startswith('"') and not argument.endswith('.rs"'):
            continue
        offsets.append(source_read.start())
    return offsets


def test_functions(source: str) -> list[tuple[int, str]]:
    """Return source offsets and names for functions immediately marked as tests."""
    tests: list[tuple[int, str]] = []
    for function in FUNCTION.finditer(source):
        prefix = source[: function.start()]
        previous_line = prefix.rsplit("\n", 2)[-2:] if "\n" in prefix else [prefix]
        nearby = "\n".join(previous_line)
        if TEST_ATTRIBUTE.search(nearby):
            tests.append((function.start(), function.group(1)))
    return tests


def observed_scans(root: Path) -> Counter[tuple[str, str, tuple[str, ...]]]:
    observed: Counter[tuple[str, str, tuple[str, ...]]] = Counter()
    for directory in (root / "src", root / "tests"):
        for path in sorted(directory.rglob("*.rs")):
            source = path.read_text(encoding="utf-8")
            functions = test_functions(source)
            grouped: dict[str, list[str]] = {}
            for include in RUST_INCLUDE.finditer(source):
                owners = [name for offset, name in functions if offset < include.start()]
                owner = owners[-1] if owners else "<outside-test>"
                grouped.setdefault(owner, []).append(include.group(1))
            for source_read in dynamic_source_reads(source):
                owners = [name for offset, name in functions if offset < source_read]
                if owners:
                    grouped.setdefault(owners[-1], []).append("<dynamic Rust source path>")
            relative = path.relative_to(root).as_posix()
            for owner, targets in grouped.items():
                observed[(relative, owner, tuple(sorted(targets)))] += 1
    return observed


def registered_scans(path: Path) -> Counter[tuple[str, str, tuple[str, ...]]]:
    registered: Counter[tuple[str, str, tuple[str, ...]]] = Counter()
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw or raw.startswith("#"):
            continue
        fields = raw.split("\t")
        if len(fields) != 3:
            raise ValueError(f"{path}:{line_number}: expected three tab-separated fields")
        source_path, test_name, targets = fields
        registered[(source_path, test_name, tuple(sorted(targets.split(","))))] += 1
    return registered


def describe(entries: Counter[tuple[str, str, tuple[str, ...]]]) -> list[str]:
    return [
        f"  {path}::{test} -> {', '.join(targets)}"
        for (path, test, targets), count in sorted(entries.items())
        for _ in range(count)
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="repository root (defaults to the parent of tools/)",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        help="registry path (defaults to tools/rust-source-scan-allowlist.tsv)",
    )
    parser.add_argument(
        "--require-zero",
        action="store_true",
        help="fail on every observed scan without reading an allowlist",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    allowlist = args.allowlist or root / "tools/rust-source-scan-allowlist.tsv"

    try:
        observed = observed_scans(root)
        registered = Counter() if args.require_zero else registered_scans(allowlist)
    except (OSError, UnicodeError, ValueError) as error:
        print(f"rust source-scan ratchet: {error}", file=sys.stderr)
        return 2

    additions = observed - registered
    stale = registered - observed
    if additions:
        heading = (
            "Rust-source inspection scans remain in zero-tolerance mode:"
            if args.require_zero
            else "unregistered Rust-source inspection scans:"
        )
        print(heading, file=sys.stderr)
        print("\n".join(describe(additions)), file=sys.stderr)
    if stale and not args.require_zero:
        print(
            "stale Rust-source scan registry entries; remove them so the allowlist shrinks:",
            file=sys.stderr,
        )
        print("\n".join(describe(stale)), file=sys.stderr)
    if additions or (stale and not args.require_zero):
        return 1

    scan_count = sum(len(targets) for _, _, targets in observed)
    dynamic_count = sum(
        target == "<dynamic Rust source path>"
        for _, _, targets in observed
        for target in targets
    )
    print(
        f"Rust source-scan registry matches: {scan_count - dynamic_count} literal calls "
        f"and {dynamic_count} dynamic scan in {len(observed)} tests"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
