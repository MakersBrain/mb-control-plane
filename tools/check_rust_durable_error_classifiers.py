#!/usr/bin/env python3
"""Require explicit policy coverage for the three durable error enums."""

from __future__ import annotations

import csv
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "docs" / "architecture" / "rust-durable-error-classifiers.tsv"
FIELDS = ("enum", "definition", "classifier", "classifier_anchor")


class ClassifierError(RuntimeError):
    """Deterministic classifier-governance failure."""


def manifest_rows(path: Path = MANIFEST) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as source:
        lines = [line for line in source if line.strip() and not line.startswith("#")]
    reader = csv.DictReader(lines, delimiter="\t")
    if tuple(reader.fieldnames or ()) != FIELDS:
        raise ClassifierError(f"{path}: expected header {FIELDS!r}")
    result = list(reader)
    if len(result) != 3:
        raise ClassifierError(f"{path}: expected exactly three durable classifiers")
    names = [row["enum"] for row in result]
    if len(names) != len(set(names)) or any(not row[field] for row in result for field in FIELDS):
        raise ClassifierError(f"{path}: duplicate enum or empty field")
    return result


def balanced_block(source: str, anchor: str) -> str:
    start = source.find(anchor)
    if start < 0:
        raise ClassifierError(f"missing classifier anchor {anchor!r}")
    opening = source.find("{", start + len(anchor))
    if opening < 0:
        raise ClassifierError(f"classifier anchor {anchor!r} has no body")
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[opening : index + 1]
    raise ClassifierError(f"classifier anchor {anchor!r} has an unclosed body")


def enum_variants(source: str, name: str) -> set[str]:
    body = balanced_block(source, f"pub enum {name}")
    variants = set(re.findall(r"(?m)^\s{4}([A-Z][A-Za-z0-9_]*)\b", body))
    if not variants:
        raise ClassifierError(f"enum {name} has no parsed variants")
    return variants


def check(root: Path = ROOT, manifest: Path | None = None) -> None:
    manifest = manifest or root / "docs" / "architecture" / "rust-durable-error-classifiers.tsv"
    for row in manifest_rows(manifest):
        name = row["enum"]
        definition = (root / row["definition"]).read_text(encoding="utf-8")
        classifier = (root / row["classifier"]).read_text(encoding="utf-8")
        variants = enum_variants(definition, name)
        body = balanced_block(classifier, row["classifier_anchor"])
        if re.search(r"(?m)^\s*_\s*(?:if\b[^=]*)?=>", body):
            raise ClassifierError(f"{name} classifier contains a wildcard arm")
        covered = {
            variant
            for variant in variants
            if re.search(rf"\b(?:{re.escape(name)}|Self)::{re.escape(variant)}\b", body)
        }
        missing = sorted(variants - covered)
        if missing:
            raise ClassifierError(f"{name} classifier omits variants: {missing!r}")


def main() -> int:
    try:
        check()
    except (ClassifierError, OSError) as error:
        print(f"durable error classifier check failed: {error}", file=sys.stderr)
        return 1
    print("durable error classifiers explicitly cover every current variant")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
