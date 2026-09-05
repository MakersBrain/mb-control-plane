#!/usr/bin/env python3
"""Focused self-tests for the R0 compatibility-artifact checker."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


CHECKER = Path(__file__).with_name("check_rust_compatibility_artifacts.py")
SPEC = importlib.util.spec_from_file_location("rust_compatibility_artifacts", CHECKER)
assert SPEC is not None and SPEC.loader is not None
artifacts = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = artifacts
SPEC.loader.exec_module(artifacts)


class CompatibilityArtifactTests(unittest.TestCase):
    def entries(self) -> list[dict[str, str]]:
        return artifacts.read_manifest(
            CHECKER.parents[1] / "docs" / "architecture" / "rust-compatibility-artifacts.tsv"
        )

    def test_current_manifest_and_checked_in_digest_match(self) -> None:
        root = CHECKER.parents[1]
        manifest = root / "docs" / "architecture" / "rust-compatibility-artifacts.tsv"
        self.assertEqual(artifacts.check(root, manifest, reproduce=False), (15, 0))

    def test_final_manifest_rejects_unsupported_rows(self) -> None:
        entries = self.entries()
        entries[1]["status"] = "unsupported"
        with self.assertRaisesRegex(artifacts.ArtifactError, "contains unsupported rows"):
            artifacts.validate_manifest(entries)

    def test_required_fixture_path_cannot_be_omitted(self) -> None:
        entries = self.entries()
        entries.pop(1)
        with self.assertRaisesRegex(artifacts.ArtifactError, "paths differ"):
            artifacts.validate_manifest(entries)

    def test_unreviewed_producer_is_rejected(self) -> None:
        entries = self.entries()
        entries[0]["producer"] = "arbitrary-command"
        with self.assertRaisesRegex(artifacts.ArtifactError, "unreviewed"):
            artifacts.validate_manifest(entries)

    def test_duplicate_artifact_is_rejected(self) -> None:
        entries = self.entries()
        entries.append(entries[1].copy())
        with self.assertRaisesRegex(artifacts.ArtifactError, "duplicate artifacts"):
            artifacts.validate_manifest(entries)


if __name__ == "__main__":
    unittest.main()
