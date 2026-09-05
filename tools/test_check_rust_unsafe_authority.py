#!/usr/bin/env python3
"""Focused mutation tests for the unsafe-authority checker."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import shutil
import sys
import tempfile
import unittest


CHECKER = Path(__file__).with_name("check_rust_unsafe_authority.py")
SPEC = importlib.util.spec_from_file_location("rust_unsafe_authority", CHECKER)
assert SPEC is not None and SPEC.loader is not None
rust_unsafe_authority = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = rust_unsafe_authority
SPEC.loader.exec_module(rust_unsafe_authority)


class UnsafeAuthorityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        source = self.root / "crates" / "control-driver-os" / "src"
        source.mkdir(parents=True)
        shutil.copy2(
            CHECKER.parents[1] / "crates" / "control-driver-os" / "src" / "lib.rs",
            source / "lib.rs",
        )
        manifest_directory = self.root / "docs" / "architecture"
        manifest_directory.mkdir(parents=True)
        self.manifest = manifest_directory / "rust-unsafe-authority.tsv"
        shutil.copy2(
            CHECKER.parents[1] / "docs" / "architecture" / "rust-unsafe-authority.tsv",
            self.manifest,
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_current_authority_matches(self) -> None:
        rust_unsafe_authority.check(self.root, self.manifest)

    def test_unregistered_block_is_rejected(self) -> None:
        source = self.root / "crates" / "control-driver-os" / "src" / "lib.rs"
        source.write_text(
            source.read_text(encoding="utf-8") + "\nfn extra() { unsafe { libc::geteuid(); } }\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(rust_unsafe_authority.AuthorityError, "lacks registered"):
            rust_unsafe_authority.check(self.root, self.manifest)

    def test_missing_safety_argument_is_rejected(self) -> None:
        source = self.root / "crates" / "control-driver-os" / "src" / "lib.rs"
        text = source.read_text(encoding="utf-8")
        source.write_text(text.replace("// SAFETY:", "// EXPLANATION:", 1), encoding="utf-8")
        with self.assertRaisesRegex(rust_unsafe_authority.AuthorityError, "SAFETY"):
            rust_unsafe_authority.check(self.root, self.manifest)

    def test_stale_block_count_is_rejected(self) -> None:
        text = self.manifest.read_text(encoding="utf-8")
        self.manifest.write_text(
            text.replace("\thost_lock\tmodule\t6\t", "\thost_lock\tmodule\t5\t"),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(rust_unsafe_authority.AuthorityError, "authority differs"):
            rust_unsafe_authority.check(self.root, self.manifest)


if __name__ == "__main__":
    unittest.main()
