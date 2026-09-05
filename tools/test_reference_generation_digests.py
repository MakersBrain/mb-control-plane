#!/usr/bin/env python3
"""Behavioral tests for the independent generation-digest oracle."""

from __future__ import annotations

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import sys
import unittest


ORACLE = Path(__file__).with_name("reference_generation_digests.py")
SPEC = importlib.util.spec_from_file_location("reference_generation_digests", ORACLE)
assert SPEC is not None and SPEC.loader is not None
digests = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = digests
SPEC.loader.exec_module(digests)
FIXTURES = ORACLE.parents[1] / "tests" / "fixtures" / "generation"


def load(name: str) -> dict[str, object]:
    value = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


class GenerationDigestOracleTests(unittest.TestCase):
    def test_all_frozen_preimages_and_digests_verify(self) -> None:
        for path in sorted(FIXTURES.glob("*.json")):
            with self.subTest(path=path.name):
                digests.verify_fixture(path)

    def test_oracle_computes_each_frozen_digest_from_logical_inputs(self) -> None:
        for path in sorted(FIXTURES.glob("*.json")):
            fixture = load(path.name)
            with self.subTest(path=path.name):
                self.assertEqual(digests.digest(fixture), fixture["expected_digest"])

    def test_route_order_perturbation_is_rejected(self) -> None:
        fixture = load("route-set-v1.json")
        fixture["routes"] = list(reversed(fixture["routes"]))
        with self.assertRaisesRegex(digests.FixtureError, "strictly workshop ordered"):
            digests.digest(fixture)

    def test_one_logical_field_mutation_changes_release_digest(self) -> None:
        fixture = load("release-v1.json")
        mutated = deepcopy(fixture)
        mutated["routes"][0]["projection_generation"] += 1
        self.assertNotEqual(digests.digest(mutated), digests.digest(fixture))

    def test_non_preimage_identity_metadata_does_not_change_digest(self) -> None:
        fixture = load("startup-v1.json")
        mutated = deepcopy(fixture)
        mutated["selector_identity"]["generation_name"] = "different-name"
        self.assertEqual(digests.digest(mutated), digests.digest(fixture))


if __name__ == "__main__":
    unittest.main()
