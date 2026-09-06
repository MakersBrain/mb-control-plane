#!/usr/bin/env python3
"""Focused tests for the R0 architecture-ledger validator."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest


CHECKER = Path(__file__).with_name("check_rust_architecture_ledgers.py")
SPEC = importlib.util.spec_from_file_location("architecture_ledgers", CHECKER)
assert SPEC is not None and SPEC.loader is not None
architecture_ledgers = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(architecture_ledgers)


class MigrationManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "docs" / "architecture").mkdir(parents=True)
        (self.root / "crates" / "control-persistence" / "src").mkdir(parents=True)
        shutil.copytree(
            architecture_ledgers.ROOT / "migrations", self.root / "migrations"
        )
        shutil.copy2(
            architecture_ledgers.ARCH / "rust-migration-manifest.tsv",
            self.root / "docs" / "architecture" / "rust-migration-manifest.tsv",
        )
        shutil.copy2(
            architecture_ledgers.ROOT
            / "crates"
            / "control-persistence"
            / "src"
            / "lib.rs",
            self.root / "crates" / "control-persistence" / "src" / "lib.rs",
        )
        self.old_root = architecture_ledgers.ROOT
        self.old_arch = architecture_ledgers.ARCH
        architecture_ledgers.ROOT = self.root
        architecture_ledgers.ARCH = self.root / "docs" / "architecture"

    def tearDown(self) -> None:
        architecture_ledgers.ROOT = self.old_root
        architecture_ledgers.ARCH = self.old_arch
        self.temporary.cleanup()

    def test_current_manifest_reproduces(self) -> None:
        architecture_ledgers.check_migrations()

    def test_changed_migration_bytes_are_rejected(self) -> None:
        migration = self.root / "migrations" / "0001_control_plane_base.sql"
        migration.write_bytes(migration.read_bytes() + b"\n-- drift\n")
        with self.assertRaisesRegex(architecture_ledgers.LedgerError, "digest differs"):
            architecture_ledgers.check_migrations()

    def test_added_migration_is_rejected_until_manifest_and_release_advance(self) -> None:
        (self.root / "migrations" / "0054_unregistered.sql").write_text(
            "select 1;\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(architecture_ledgers.LedgerError, "filename set"):
            architecture_ledgers.check_migrations()

    def test_schema_release_drift_is_rejected(self) -> None:
        persistence = (
            self.root / "crates" / "control-persistence" / "src" / "lib.rs"
        )
        persistence.write_text(
            persistence.read_text(encoding="utf-8").replace(
                'EMBEDDED_SCHEMA_RELEASE: &str = "0053_route_projection_parent_tenant_rls"',
                'EMBEDDED_SCHEMA_RELEASE: &str = "0052_provider_deletion_evidence_tenant_rls"',
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(architecture_ledgers.LedgerError, "schema release"):
            architecture_ledgers.check_migrations()


class WorkerQueueLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        files = (
            "docs/architecture/rust-worker-queues.tsv",
            "crates/control-worker/src/config.rs",
            "crates/control-worker/src/lib.rs",
            "crates/control-worker/src/queue_policy.rs",
            "src/worker.rs",
            "src/worker_config.rs",
            "src/bin/control-worker.rs",
            "deploy/compose.yml",
            "deploy/configuration-spec.json",
        )
        for relative in files:
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(architecture_ledgers.ROOT / relative, destination)
        self.old_root = architecture_ledgers.ROOT
        self.old_arch = architecture_ledgers.ARCH
        architecture_ledgers.ROOT = self.root
        architecture_ledgers.ARCH = self.root / "docs" / "architecture"

    def tearDown(self) -> None:
        architecture_ledgers.ROOT = self.old_root
        architecture_ledgers.ARCH = self.old_arch
        self.temporary.cleanup()

    def test_canonical_policy_and_package_consumer_match(self) -> None:
        architecture_ledgers.check_worker_queues()

    def test_canonical_policy_drift_is_rejected(self) -> None:
        policy = self.root / "crates/control-worker/src/queue_policy.rs"
        policy.write_text(
            policy.read_text(encoding="utf-8").replace(
                '    "invoice-capture",', '    "inventory-capture",', 1
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(architecture_ledgers.LedgerError, "queue ownership"):
            architecture_ledgers.check_worker_queues()

    def test_legacy_root_consumer_metadata_is_rejected(self) -> None:
        ledger = self.root / "docs/architecture/rust-worker-queues.tsv"
        ledger.write_text(
            ledger.read_text(encoding="utf-8").replace(
                "# production_consumer=crates/control-worker/src/config.rs",
                "# root_consumer=src/worker_config.rs",
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            architecture_ledgers.LedgerError, "ownership metadata differs"
        ):
            architecture_ledgers.check_worker_queues()

    def test_package_must_consume_every_canonical_policy_decision(self) -> None:
        consumer = self.root / "crates/control-worker/src/config.rs"
        source = consumer.read_text(encoding="utf-8")
        for function in (
            "validate_queue",
            "requires_tenant_domain",
            "requires_invoice_extraction",
            "requires_inventory_extraction",
            "requires_extraction_broker",
            "requires_rauthy",
            "requires_email_delivery",
            "requires_deployment_driver",
            "requires_privacy_driver",
            "requires_custom_hostname_provider",
            "requires_release_provenance",
            "requires_privacy_lookup_crypto",
            "requires_privacy_export_crypto",
            "requires_email_domain_provider",
        ):
            with self.subTest(function=function):
                consumer.write_text(
                    source.replace(
                        f"queue_policy::{function}(queue)",
                        "false" if function.startswith("requires_") else "Ok(())",
                        1,
                    ),
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(
                    architecture_ledgers.LedgerError,
                    f"does not consume queue policy decision {function}",
                ):
                    architecture_ledgers.check_worker_queues()
        consumer.write_text(source, encoding="utf-8")

    def test_root_must_not_consume_canonical_policy_in_production(self) -> None:
        consumer = self.root / "src/worker_config.rs"
        consumer.write_text(
            "fn forbidden(queue: &str) -> bool {\n"
            "    control_worker::queue_policy::requires_tenant_domain(queue)\n"
            "}\n"
            + consumer.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            architecture_ledgers.LedgerError,
            "root consumes canonical queue policy in production",
        ):
            architecture_ledgers.check_worker_queues()

    def test_root_must_not_duplicate_canonical_policy(self) -> None:
        consumer = self.root / "src/worker_config.rs"
        consumer.write_text(
            'const QUEUES: [&str; 1] = ["invoice-capture"];\n'
            + consumer.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            architecture_ledgers.LedgerError, "root duplicates canonical queue policy"
        ):
            architecture_ledgers.check_worker_queues()


if __name__ == "__main__":
    unittest.main()
