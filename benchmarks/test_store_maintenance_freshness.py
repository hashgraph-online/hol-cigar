"""Finite-cap proofs refuse rejuvenation even if normalized evidence agrees."""

from contextlib import closing
import copy
from pathlib import Path
import sqlite3
import tempfile
import unittest

from store_freshness_fixture import reseal
from store_maintenance_freshness import conserved, semantic, witness
from store_state_evidence import InvalidEvidence, read_state, sha
from test_store_state_evidence import create


DOCUMENT = {
    "id": "finite-doc",
    "source": "finite",
    "text": "Freshness fixture.\r\nCafé control.\n",
    "start_line": 9,
}
PROVENANCE = {
    "authority": "synthetic-freshness-host",
    "upstream_revision": "finite-1",
    "observed_at_ms": 1,
    "valid_until_ms": 10_000_000_000_000,
    "origin": "host",
    "derived_from": [],
}


def state():
    return {
        "domain": "synthetic-freshness-fixture",
        "prior_epoch": "a" * 64,
        "captured_at_ms": 100,
        "graph_revision": 2,
        "sources": [
            {
                "source": "finite",
                "version": 1,
                "provenance": copy.deepcopy(PROVENANCE),
                "remaining_ms": 300_000,
            }
        ],
        "documents": [copy.deepcopy(DOCUMENT)],
        "edges": {},
        "edge_owners": {},
    }


def cap(capture, remaining, audit, until=1000):
    return {
        "semantic_sha256": "a" * 64,
        "projection": {
            "recovery_clock_compatible": True,
            "audit_recovery_at_ms": audit,
            "sources": [
                {
                    "finite": True,
                    "source_sha256": sha(b"finite"),
                    "declared_valid_until_ms": until,
                    "saved_remaining_ms": remaining,
                    "source_captured_at_ms": capture,
                    "restored_remaining_upper_bound_ms": min(
                        max(0, until - audit), max(0, remaining - (audit - capture))
                    ),
                }
            ],
        },
    }


class FiniteMaintenanceTests(unittest.TestCase):
    def test_transfer_uses_common_clock_instead_of_earlier_observation(self):
        before = cap(100, 100, 110)
        conserved(before, cap(150, 50, 160))
        # Both caps are smaller than the earlier observation's90ms, but a60ms
        # recapture at150 would extend the original cap by10ms.
        with self.assertRaisesRegex(InvalidEvidence, "FiniteCapRejuvenated"):
            conserved(before, cap(150, 60, 160))

    def test_one_millisecond_extension_is_not_rounded_away(self):
        with self.assertRaisesRegex(InvalidEvidence, "FiniteCapRejuvenated"):
            conserved(cap(100, 100, 110), cap(150, 51, 160))

    def test_absolute_expiry_and_stored_caps_both_bound_transfer(self):
        conserved(cap(100, 1000, 110, until=170), cap(150, 1000, 160, until=170))
        altered = cap(150, 1000, 160, until=171)
        with self.assertRaisesRegex(InvalidEvidence, "FiniteIdentityChanged"):
            conserved(cap(100, 1000, 110, until=170), altered)

    def test_expired_cap_cannot_become_live_even_with_future_declared_expiry(self):
        before = cap(100, 0, 110)
        conserved(before, cap(150, 0, 160))
        with self.assertRaisesRegex(InvalidEvidence, "FiniteCapRejuvenated"):
            conserved(before, cap(160, 1, 160))

    def test_incompatible_or_regressed_clocks_and_different_evidence_fail(self):
        before = cap(100, 100, 110)
        for field, invalid in (
            ("recovery_clock_compatible", False),
            ("recovery_clock_compatible", 1),
            ("audit_recovery_at_ms", 109),
        ):
            after = cap(150, 50, 160)
            after["projection"][field] = invalid
            with self.subTest(field=field), self.assertRaises(InvalidEvidence):
                conserved(before, after)
        after = cap(150, 50, 160)
        after["semantic_sha256"] = "b" * 64
        with self.assertRaisesRegex(InvalidEvidence, "FiniteSemanticChanged"):
            conserved(before, after)

    def test_projection_identity_and_integer_caps_are_strict(self):
        before = cap(100, 100, 110)
        for field, value in (
            ("source_sha256", sha(b"other")),
            ("finite", False),
            ("restored_remaining_upper_bound_ms", True),
            ("restored_remaining_upper_bound_ms", -1),
        ):
            after = cap(150, 50, 160)
            after["projection"]["sources"][0][field] = value
            with self.subTest(field=field), self.assertRaises(InvalidEvidence):
                conserved(before, after)

    def test_semantic_comparison_keeps_full_expiry_provenance_documents_and_lines(self):
        value = state()
        projected = semantic(value, DOCUMENT, PROVENANCE)
        self.assertEqual(
            projected["sources"][0]["provenance"]["valid_until_ms"],
            PROVENANCE["valid_until_ms"],
        )
        for action in ("until", "authority", "line", "text", "version", "owner"):
            altered = state()
            if action == "until":
                altered["sources"][0]["provenance"]["valid_until_ms"] += 1
            elif action == "authority":
                altered["sources"][0]["provenance"]["authority"] = "other"
            elif action == "line":
                altered["documents"][0]["start_line"] = 1
            elif action == "text":
                altered["documents"][0]["text"] = "changed"
            elif action == "version":
                altered["sources"][0]["version"] = True
            else:
                altered["edge_owners"] = {"finite-doc": "finite"}
            with self.subTest(action=action), self.assertRaises(InvalidEvidence):
                semantic(altered, DOCUMENT, PROVENANCE)

    def test_bounded_fixture_reseals_both_codecs_without_changing_absolute_expiry(self):
        for version in (1, 3):
            with (
                self.subTest(version=version),
                tempfile.TemporaryDirectory() as temporary,
            ):
                path = Path(temporary).resolve() / "broker.sqlite3"
                create(path, state(), version)
                reseal(path, "bounded-cap", 100)
                with closing(
                    sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
                ) as connection:
                    actual, _ = read_state(connection)
                self.assertEqual(actual["sources"][0]["remaining_ms"], 180_000)
                self.assertEqual(actual["sources"][0]["provenance"], PROVENANCE)
                before = path.read_bytes()
                receipt = witness(path, DOCUMENT, PROVENANCE)
                self.assertEqual(receipt["status"], "verified-development-evidence")
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(receipt["inputs"], receipt["inputs_after"])


if __name__ == "__main__":
    unittest.main()
