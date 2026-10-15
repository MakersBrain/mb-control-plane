"""Development snapshot integrity and offline admission serialization tests."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch, MagicMock
import urllib.error
import types

SPEC = importlib.util.spec_from_file_location("builder", Path(__file__).with_name("local_release_builder.py"))
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "repository"
        self.source.mkdir()
        subprocess.run(["git", "init", "-q", str(self.source)], check=True)
        for directory in builder.SOURCE_ROOTS:
            (self.source / directory).mkdir()
        (self.source / "deploy/Odoo.Dockerfile").write_text("FROM scratch\n")
        (self.source / "addons/example.py").write_text("original\n")
        subprocess.run(["git", "-C", str(self.source), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.source), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture"], check=True)

    def test_dirty_and_new_sources_are_frozen_and_hashed(self):
        (self.source / "addons/example.py").write_text("changed\n")
        (self.source / "addons/new.py").write_text("new\n")
        frozen = self.root / "snapshot"
        identity = builder.snapshot(self.source, frozen)
        self.assertTrue(identity["dirty"])
        self.assertEqual(len(identity["base_commit"]), 40)
        self.assertEqual((frozen / "addons/new.py").read_text(), "new\n")
        (self.source / "addons/example.py").write_text("later\n")
        self.assertEqual((frozen / "addons/example.py").read_text(), "changed\n")
        second = builder.snapshot(self.source, self.root / "second")
        self.assertNotEqual(identity["snapshot_digest"], second["snapshot_digest"])

    def test_secrets_caches_and_outside_roots_are_excluded(self):
        for name in ("addons/.env", "addons/.env.local", "addons/signing.key", "addons/secret.pem", "addons/infisical.env", "addons/__pycache__/a.pyc", "addons/secrets/token.txt", "untracked-secret.txt", "deploy/credentials.json", "tools/private/token.json"):
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("do not include")
        destination = self.root / "snapshot"
        builder.snapshot(self.source, destination)
        self.assertEqual(sorted(p.relative_to(destination).as_posix() for p in destination.rglob("*") if p.is_file()), ["addons/example.py", "deploy/Odoo.Dockerfile"])

    def test_ignored_untracked_credentials_are_excluded(self):
        (self.source / ".gitignore").write_text("addons/credentials.json\n")
        (self.source / "addons/credentials.json").write_text("private")
        destination = self.root / "snapshot"
        builder.snapshot(self.source, destination)
        self.assertFalse((destination / "addons/credentials.json").exists())

    def test_symlink_cannot_escape_source(self):
        (self.source / "addons/link.py").symlink_to("/etc/passwd")
        with self.assertRaises(OSError):
            builder.snapshot(self.source, self.root / "snapshot")

    def test_symlink_build_root_cannot_escape_source(self):
        (self.source / "contracts").rmdir()
        (self.source / "contracts").symlink_to("/etc", target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "build input roots"):
            builder.snapshot(self.source, self.root / "snapshot")

    def test_executable_mode_is_part_of_snapshot_identity(self):
        first = builder.snapshot(self.source, self.root / "one")
        (self.source / "addons/example.py").chmod(0o755)
        second = builder.snapshot(self.source, self.root / "two")
        self.assertNotEqual(first["snapshot_digest"], second["snapshot_digest"])

    def test_repeat_snapshot_of_unchanged_inputs_is_identical(self):
        first = builder.snapshot(self.source, self.root / "one")
        second = builder.snapshot(self.source, self.root / "two")
        self.assertEqual(first, second)
        self.assertFalse(first["dirty"])

    def test_canonical_order_uses_utf16_and_rejects_floats(self):
        value = {"\ue000": 1, "\U00010000": 2, "a": "é"}
        self.assertEqual(builder.canonical(value), '{"a":"é","\U00010000":2,"\ue000":1}')
        self.assertEqual(json.loads(builder.canonical(value)), value)
        with self.assertRaises(ValueError):
            builder.canonical({"float": 1.5})


class PublicationTests(unittest.TestCase):
    def test_ambiguous_response_retries_exact_signed_payload_and_key(self):
        success = MagicMock()
        success.__enter__.return_value.status = 201
        responses = [TimeoutError(), urllib.error.HTTPError("http://api", 503, "unavailable", {}, None), success]
        with patch.object(builder.Path, "read_text", return_value="test-token"), patch.dict(builder.os.environ, {"CONTROL_LOCAL_RELEASE_PUBLISH_TOKEN_FILE": "/token", "CONTROL_LOCAL_RELEASE_API_URL": "http://api"}), patch.object(builder.urllib.request, "urlopen", side_effect=responses) as request, patch.object(builder.time, "sleep") as sleep:
            retry = MagicMock()
            builder.publish({"release_id": "unchanged"}, "stable-job", retry)
        self.assertEqual(retry.call_count, 2)
        self.assertEqual(sleep.call_count, 2)
        submitted = [call.args[0] for call in request.call_args_list]
        self.assertTrue(all(req is submitted[0] for req in submitted))
        self.assertEqual(submitted[0].get_header("Idempotency-key"), "local-build:stable-job")
        self.assertEqual(json.loads(submitted[0].data), {"release_id": "unchanged"})

    def test_permanent_rejection_does_not_retry_or_expose_body(self):
        error = urllib.error.HTTPError("http://api/private", 403, "sensitive upstream message", {}, None)
        with patch.object(builder.Path, "read_text", return_value="test-token"), patch.dict(builder.os.environ, {"CONTROL_LOCAL_RELEASE_PUBLISH_TOKEN_FILE": "/token", "CONTROL_LOCAL_RELEASE_API_URL": "http://api"}), patch.object(builder.urllib.request, "urlopen", side_effect=error), patch.object(builder.time, "sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, r"^release publication rejected \(HTTP 403\)$"):
                builder.publish({}, "job")
        sleep.assert_not_called()

    def test_signed_checkpoint_is_atomic(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "application-release.json"
            with patch.object(builder.Path, "replace", side_effect=OSError("interrupted")):
                with self.assertRaises(OSError):
                    builder.write_json(destination, {"complete": True})
            self.assertFalse(destination.exists())

    def test_rejected_recovered_checkpoint_does_not_block_next_job(self):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        def execute(sql, params=None):
            result = MagicMock()
            if "pg_try_advisory_lock" in sql:
                result.fetchone.return_value = (True,)
            elif sql.startswith("SELECT id"):
                result.fetchall.return_value = [("interrupted-job",)]
            elif "RETURNING id" in sql:
                raise StopIteration("next queue claim reached")
            return result
        connection.execute.side_effect = execute
        psycopg = types.SimpleNamespace(connect=MagicMock(return_value=connection))
        environment = {"CONTROL_LOCAL_RELEASE_BUILDS_ENABLED": "true", "CONTROL_DATA_MODE": "synthetic", "CONTROL_LOCAL_RELEASE_DATABASE_URL_FILE": "/database-url", "CONTROL_LOCAL_RELEASE_BUILD_ROOT": "/builds", "CONTROL_WORKSPACE": "test"}
        def read(path):
            return "postgresql://test" if path.name == "database-url" else '{"release_id":"existing-release"}'
        with patch.dict("sys.modules", {"psycopg": psycopg}), patch.dict(builder.os.environ, environment), patch.object(builder.Path, "is_file", return_value=True), patch.object(builder.Path, "read_text", read), patch.object(builder, "publish", side_effect=RuntimeError("release publication rejected (HTTP 403)")):
            with self.assertRaisesRegex(StopIteration, "next queue claim reached"):
                builder.main()
        failed = [call for call in connection.execute.call_args_list if "status='failed'" in call.args[0]]
        self.assertEqual(len(failed), 1)
        self.assertIn("HTTP 403", failed[0].args[1][0])


if __name__ == "__main__":
    unittest.main()
