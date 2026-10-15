#!/usr/bin/env python3
"""Focused tests for the R0 architecture-ledger validator."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import shutil
import re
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
        source = persistence.read_text(encoding="utf-8")
        current = re.search(r'EMBEDDED_SCHEMA_RELEASE: &str = "([^"]+)"', source)
        self.assertIsNotNone(current)
        persistence.write_text(
            source.replace(current.group(0), 'EMBEDDED_SCHEMA_RELEASE: &str = "0001_drifted"'),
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
        consumer = self.root / "src/worker.rs"
        consumer.parent.mkdir(parents=True, exist_ok=True)
        consumer.write_text(
            "fn forbidden(queue: &str) -> bool {\n"
            "    control_worker::queue_policy::requires_tenant_domain(queue)\n"
            "}\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            architecture_ledgers.LedgerError,
            "root consumes canonical queue policy in production",
        ):
            architecture_ledgers.check_worker_queues()

    def test_root_must_not_duplicate_canonical_policy(self) -> None:
        consumer = self.root / "src/worker.rs"
        consumer.write_text(
            'const QUEUES: [&str; 1] = ["invoice-capture"];\n',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            architecture_ledgers.LedgerError, "root duplicates canonical queue policy"
        ):
            architecture_ledgers.check_worker_queues()



class ApplicationBoundaryTests(unittest.TestCase):
    PACKAGES = (
        "control-worker",
        "control-api",
        "control-driver",
        "control-driver-os",
        "control-domain",
        "control-contracts",
        "control-extraction-client",
        "control-odoo-client",
        "control-paperless-client",
        "control-persistence",
        "control-process-runtime",
    )

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "docs" / "architecture").mkdir(parents=True)
        (self.root / "src").mkdir()
        for package in self.PACKAGES:
            target = self.root / "crates" / package
            target.mkdir(parents=True)
            shutil.copy2(
                architecture_ledgers.ROOT / "crates" / package / "Cargo.toml",
                target / "Cargo.toml",
            )
        (self.root / "crates" / "control-driver" / "src").mkdir()
        shutil.copy2(
            architecture_ledgers.ARCH / "rust-sql-ownership-ledger.tsv",
            self.root / "docs" / "architecture" / "rust-sql-ownership-ledger.tsv",
        )
        self.old_root = architecture_ledgers.ROOT
        self.old_arch = architecture_ledgers.ARCH
        architecture_ledgers.ROOT = self.root
        architecture_ledgers.ARCH = self.root / "docs" / "architecture"

    def tearDown(self) -> None:
        architecture_ledgers.ROOT = self.old_root
        architecture_ledgers.ARCH = self.old_arch
        self.temporary.cleanup()

    def test_current_manifests_satisfy_the_edge_policy(self) -> None:
        architecture_ledgers.check_package_edges()

    def test_driver_may_not_depend_on_sqlx_in_production(self) -> None:
        manifest = self.root / "crates" / "control-driver" / "Cargo.toml"
        text = manifest.read_text(encoding="utf-8")
        manifest.write_text(
            text.replace("[dependencies]\n", '[dependencies]\nsqlx = "0.9"\n', 1),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            architecture_ledgers.LedgerError, "control-driver has forbidden normal dependencies"
        ):
            architecture_ledgers.check_package_edges()

    def test_driver_keeps_sqlx_only_as_a_development_dependency(self) -> None:
        import tomllib

        manifest = tomllib.loads(
            (self.root / "crates" / "control-driver" / "Cargo.toml").read_text(
                encoding="utf-8"
            )
        )
        self.assertNotIn("sqlx", manifest["dependencies"])
        self.assertIn("sqlx", manifest["dev-dependencies"])
        architecture_ledgers.check_package_edges()

    def test_driver_production_sql_is_rejected_but_test_fixtures_are_not(self) -> None:
        source = self.root / "crates" / "control-driver" / "src" / "queries.rs"
        source.write_text(
            'fn read() { let _ = sqlx::query("select 1"); }\n', encoding="utf-8"
        )
        with self.assertRaisesRegex(architecture_ledgers.LedgerError, "SQL source ledger differs"):
            architecture_ledgers.check_sql()
        source.write_text(
            "fn read() {}\n#[cfg(test)]\nmod tests {\n"
            '    fn fixture() { let _ = sqlx::query("select 1"); }\n}\n',
            encoding="utf-8",
        )
        (self.root / "src" / "api").mkdir()
        (self.root / "src" / "api" / "routes.rs").write_text(
            'fn fixture() { let _ = sqlx::query("select 1"); }\n', encoding="utf-8"
        )
        architecture_ledgers.check_sql()


if __name__ == "__main__":
    unittest.main()
