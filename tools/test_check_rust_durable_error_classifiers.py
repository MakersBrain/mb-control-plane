#!/usr/bin/env python3
"""Focused tests for durable error classifier governance."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest


CHECKER = Path(__file__).with_name("check_rust_durable_error_classifiers.py")
SPEC = importlib.util.spec_from_file_location("durable_classifiers", CHECKER)
assert SPEC is not None and SPEC.loader is not None
durable_classifiers = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(durable_classifiers)


class DurableClassifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        for relative in (
            "docs/architecture/rust-durable-error-classifiers.tsv",
            "crates/control-persistence/src/lib.rs",
            "crates/control-worker/src/operation_policy.rs",
        ):
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(durable_classifiers.ROOT / relative, destination)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_live_classifier_fixture_passes(self) -> None:
        durable_classifiers.check(self.root)

    def test_new_variant_requires_policy(self) -> None:
        source = self.root / "crates/control-persistence/src/lib.rs"
        source.write_text(
            source.read_text(encoding="utf-8").replace(
                "pub enum OperationStoreError {",
                "pub enum OperationStoreError {\n    AuthorityExpired,",
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(durable_classifiers.ClassifierError, "AuthorityExpired"):
            durable_classifiers.check(self.root)

    def test_wildcard_classifier_is_rejected(self) -> None:
        source = self.root / "crates/control-worker/src/operation_policy.rs"
        source.write_text(
            source.read_text(encoding="utf-8").replace(
                "OperationStoreError::LeaseLost => Self::LeaseLost,",
                "_ => Self::LeaseLost,",
                1,
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(durable_classifiers.ClassifierError, "wildcard"):
            durable_classifiers.check(self.root)


if __name__ == "__main__":
    unittest.main()
