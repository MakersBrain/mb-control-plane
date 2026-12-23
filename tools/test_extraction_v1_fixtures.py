#!/usr/bin/env python3
"""Structural tests for the independent frozen extraction-v1 JSON corpus."""

from __future__ import annotations

import json
from pathlib import Path
import unittest


FIXTURES = Path(__file__).parents[1] / "tests" / "fixtures" / "extraction" / "v1"
EXPECTED_FILES = {
    "create-request.json",
    "succeeded.json",
    "succeeded-newer-optional.json",
    "failed-admission.json",
    "failed-validation.json",
    "failed-provider.json",
    "failed-result.json",
    "failed-lifecycle.json",
    "unsupported-version.json",
}
REQUEST_KEYS = {
    "schema_version", "job_key", "source_sha256", "task", "mimetype",
    "source_base64", "pages", "provider_policy",
}
ENVELOPE_KEYS = {
    "schema_version", "broker_instance_id", "job_key", "state", "retryable",
    "retry_after_seconds", "error", "result",
}
ERROR_KEYS = {"stage", "class", "retryable"}


class ExtractionV1FixtureTests(unittest.TestCase):
    def test_corpus_is_complete_and_every_document_has_only_contract_keys(self) -> None:
        self.assertEqual({path.name for path in FIXTURES.glob("*.json")}, EXPECTED_FILES)
        request = json.loads((FIXTURES / "create-request.json").read_text(encoding="utf-8"))
        self.assertEqual(set(request), REQUEST_KEYS)
        for name in EXPECTED_FILES - {"create-request.json"}:
            envelope = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
            allowed = ENVELOPE_KEYS | (
                {"provider_receipt"}
                if name == "succeeded-newer-optional.json"
                else set()
            )
            self.assertLessEqual(set(envelope), allowed)
            if "error" in envelope:
                self.assertEqual(set(envelope["error"]), ERROR_KEYS)

    def test_v1_corpus_covers_success_and_every_frozen_failure_stage(self) -> None:
        succeeded = json.loads((FIXTURES / "succeeded.json").read_text(encoding="utf-8"))
        self.assertEqual((succeeded["schema_version"], succeeded["state"]), (1, "succeeded"))
        stages = set()
        for path in FIXTURES.glob("failed-*.json"):
            envelope = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual((envelope["schema_version"], envelope["state"]), (1, "failed"))
            stages.add(envelope["error"]["stage"])
        self.assertEqual(stages, {"admission", "validation", "provider", "result", "lifecycle"})

    def test_unsupported_version_fixture_is_outside_v1_gate(self) -> None:
        future = json.loads((FIXTURES / "unsupported-version.json").read_text(encoding="utf-8"))
        self.assertEqual(future["schema_version"], 2)
        self.assertNotEqual(future["schema_version"], 1)


if __name__ == "__main__":
    unittest.main()
