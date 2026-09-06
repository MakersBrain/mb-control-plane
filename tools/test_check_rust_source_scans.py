#!/usr/bin/env python3
"""Regression tests for Rust source-inspection scan discovery."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest


CHECKER = Path(__file__).with_name("check_rust_source_scans.py")
SPEC = importlib.util.spec_from_file_location("rust_source_scans", CHECKER)
assert SPEC is not None and SPEC.loader is not None
rust_source_scans = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rust_source_scans)


class RustSourceScanDiscoveryTests(unittest.TestCase):
    def observed(self, body: str):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "tests" / "inspection.rs").write_text(body, encoding="utf-8")
            return rust_source_scans.observed_scans(root)

    def test_literal_rust_include_is_observed(self) -> None:
        observed = self.observed(
            '#[test]\nfn pins_source() {\n let _ = include_str!("../src/policy.rs");\n}\n'
        )
        self.assertEqual(
            list(observed),
            [("tests/inspection.rs", "pins_source", ("../src/policy.rs",))],
        )

    def test_dynamic_reads_through_function_and_module_aliases_are_observed(self) -> None:
        observed = self.observed(
            "use std::fs::read_to_string as load;\n"
            "use std::fs as filesystem;\n"
            "#[test]\nfn pins_aliases() {\n"
            " let path = std::path::Path::new(\"src/policy.rs\");\n"
            " let source = load(path).unwrap();\n"
            " let source = filesystem::read_to_string(path).unwrap();\n"
            " drop(source);\n}\n"
        )
        self.assertEqual(
            list(observed),
            [
                (
                    "tests/inspection.rs",
                    "pins_aliases",
                    ("<dynamic Rust source path>", "<dynamic Rust source path>"),
                )
            ],
        )

    def test_non_rust_fixture_reads_are_clean(self) -> None:
        observed = self.observed(
            '#[test]\nfn reads_fixture() {\n'
            ' let _ = include_str!("fixture.json");\n'
            ' let source = std::fs::read_to_string("fixture.json").unwrap();\n'
            ' drop(source);\n}\n'
        )
        self.assertFalse(observed)

    def test_declared_package_sources_are_observed_with_package_qualified_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "src").mkdir()
            package = root / "crates" / "example"
            (package / "src").mkdir(parents=True)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/example"]\n', encoding="utf-8"
            )
            (package / "src" / "inspection.rs").write_text(
                '#[test]\nfn pins_source() {\n let _ = include_str!("policy.rs");\n}\n',
                encoding="utf-8",
            )
            (package / "src" / "lib.rs").write_text(
                "mod inspection;\n", encoding="utf-8"
            )
            observed = rust_source_scans.observed_scans(root)
            self.assertEqual(
                list(observed),
                [("crates/example/src/inspection.rs", "pins_source", ("policy.rs",))],
            )

    def test_undeclared_package_drafts_are_not_added_to_the_registry(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "src").mkdir()
            package = root / "crates" / "example"
            (package / "src" / "parked").mkdir(parents=True)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/example"]\n', encoding="utf-8"
            )
            (package / "src" / "lib.rs").write_text("", encoding="utf-8")
            (package / "src" / "parked" / "draft.rs").write_text(
                '#[test]\nfn lexical_draft() { let _ = include_str!("old.rs"); }\n',
                encoding="utf-8",
            )
            self.assertFalse(rust_source_scans.observed_scans(root))


if __name__ == "__main__":
    unittest.main()
