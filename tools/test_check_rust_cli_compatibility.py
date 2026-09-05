#!/usr/bin/env python3
"""Focused self-tests for the Rust CLI compatibility checker."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


CHECKER = Path(__file__).with_name("check_rust_cli_compatibility.py")
SPEC = importlib.util.spec_from_file_location("rust_cli_compatibility", CHECKER)
assert SPEC is not None and SPEC.loader is not None
rust_cli = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = rust_cli
SPEC.loader.exec_module(rust_cli)


class RustCliCompatibilityTests(unittest.TestCase):
    def test_normalization_removes_terminal_and_machine_specific_noise(self) -> None:
        output = b"\x1b[31merror\x1b[0m at /workspace/project  \r\n"
        self.assertEqual(
            rust_cli.normalize(output, Path("/workspace/project")),
            "error at <REPOSITORY>\n",
        )

    def test_service_binary_cannot_be_changed_to_an_executable_fixture(self) -> None:
        entry = rust_cli.read_manifest(
            CHECKER.parents[1] / "docs" / "architecture" / "rust-cli-compatibility.tsv"
        )[0].copy()
        entry.update(
            help_status="fixture",
            help_exit="0",
            help_stdout="-",
            help_stderr="-",
            help_reason="-",
        )
        with self.assertRaisesRegex(rust_cli.CliContractError, "unreviewed"):
            rust_cli.validate_entry(entry)

    def test_not_applicable_surface_requires_a_reason(self) -> None:
        entry = rust_cli.read_manifest(
            CHECKER.parents[1] / "docs" / "architecture" / "rust-cli-compatibility.tsv"
        )[0].copy()
        entry["help_reason"] = "-"
        with self.assertRaisesRegex(rust_cli.CliContractError, "lacks a reason"):
            rust_cli.validate_entry(entry)

    def test_checked_in_manifest_matches_all_cargo_binary_targets(self) -> None:
        root = CHECKER.parents[1]
        manifest = root / "docs" / "architecture" / "rust-cli-compatibility.tsv"
        self.assertEqual(rust_cli.check(root, manifest, execute=False), (12, 5))


if __name__ == "__main__":
    unittest.main()
