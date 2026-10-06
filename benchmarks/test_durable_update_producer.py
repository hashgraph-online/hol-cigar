"""Producer framing/normalization checks; not an SDK performance study."""

from __future__ import annotations

import copy
import unittest

from durable_update_evidence import DURABILITY, validate_plan
from durable_update_producer import (
    canonical_evidence,
    document_digest,
    fixture,
    intents,
    project,
    sha,
)


def observed():
    return {
        "documents": [
            {
                "text": "Actual native text",
                "citation": {
                    "node_id": "one",
                    "source": "corpus",
                    "document_digest": document_digest(
                        "one", "corpus", "Actual native text", 1
                    ),
                    "start_line": 1,
                    "end_line": 1,
                },
            }
        ],
        "sources": {
            source: {
                "revision": {"epoch": "b" * 64, "version": "1"},
                "provenance": None,
            }
            for source in ("corpus", "small")
        },
    }


class ProducerTests(unittest.TestCase):
    def test_citation_semantics(self):
        for key, invalid in (
            ("node_id", "bad id"),
            ("node_id", "x" * 129),
            ("source", "private"),
            ("start_line", True),
            ("start_line", 0),
            ("end_line", 0),
            ("document_digest", "A" * 64),
        ):
            value = observed()
            value["documents"][0]["citation"][key] = invalid
            with self.assertRaises(ValueError):
                canonical_evidence(value)

    def test_provenance_semantics(self):
        valid = {
            "authority": "durable-fixture",
            "upstream_revision": "one",
            "observed_at_ms": 1,
            "valid_until_ms": None,
            "origin": "host",
            "derived_from": [],
        }
        for key, invalid in (
            ("authority", ""),
            ("authority", "bad\nlabel"),
            ("observed_at_ms", True),
            ("observed_at_ms", -1),
            ("valid_until_ms", 1),
            ("valid_until_ms", True),
            ("origin", "reviewed_proposal"),
        ):
            value = observed()
            value["sources"]["corpus"]["provenance"] = {**valid, key: invalid}
            with self.assertRaises(ValueError):
                canonical_evidence(value)

    def test_transient_epoch_still_validated(self):
        for invalid in ("bad", "A" * 64, 1):
            value = observed()
            value["sources"]["corpus"]["revision"]["epoch"] = invalid
            with self.assertRaises(ValueError):
                canonical_evidence(value)

    def test_full_multiline_digest_framing(self):
        value = observed()
        text = "first\r\nsecond\n\n"
        value["documents"][0]["text"] = text
        citation = value["documents"][0]["citation"]
        citation["end_line"] = 3
        citation["document_digest"] = document_digest("one", "corpus", text, 1)
        canonical_evidence(value)

    def test_epoch_only_normalization(self):
        left = observed()
        right = copy.deepcopy(left)
        right["sources"]["corpus"]["revision"]["epoch"] = "c" * 64
        self.assertEqual(sha(canonical_evidence(left)), sha(canonical_evidence(right)))
        right["sources"]["corpus"]["revision"]["version"] = "2"
        self.assertNotEqual(
            sha(canonical_evidence(left)), sha(canonical_evidence(right))
        )

    def test_text_and_citation_are_bound(self):
        left = observed()
        for key, value in (
            ("document_digest", "d" * 64),
            ("end_line", 2),
        ):
            right = copy.deepcopy(left)
            right["documents"][0]["citation"][key] = value
            with self.assertRaises(ValueError):
                canonical_evidence(right)
        right = copy.deepcopy(left)
        right["documents"][0]["text"] += "changed"
        right["documents"][0]["citation"]["document_digest"] = document_digest(
            "one", "corpus", right["documents"][0]["text"], 1
        )
        self.assertNotEqual(
            sha(canonical_evidence(left)), sha(canonical_evidence(right))
        )

    def test_duplicate_citation_rejected(self):
        value = observed()
        value["documents"] *= 2
        with self.assertRaises(ValueError):
            canonical_evidence(value)

    def test_unknown_authority_fields_rejected(self):
        for target in ("documents", "sources"):
            value = observed()
            if target == "documents":
                value["documents"][0]["ticket"] = "private"
            else:
                value["sources"]["private"] = {}
            with self.assertRaises(ValueError):
                canonical_evidence(value)

    def test_lineage_is_not_silently_stripped(self):
        value = observed()
        value["sources"]["corpus"]["provenance"] = {
            "authority": "host",
            "upstream_revision": "one",
            "observed_at_ms": 1,
            "valid_until_ms": None,
            "origin": "host",
            "derived_from": [{"source": "other"}],
        }
        with self.assertRaises(ValueError):
            canonical_evidence(value)

    def test_source_precondition_stays_exact_decimal(self):
        for version in (1, True, "", "-1", "１２", "01", str(2**64)):
            value = observed()
            value["sources"]["corpus"]["revision"]["version"] = version
            with self.assertRaises(ValueError):
                canonical_evidence(value)

    def test_fixture_and_intent_bounds(self):
        documents = fixture(100)
        changes = intents(documents, "one-percent", 12)
        self.assertEqual(len(changes), 38)
        self.assertTrue(all(len(change["upserts"]) == 1 for change in changes))
        self.assertEqual([change["phase"] for change in changes].count("steady"), 12)
        self.assertEqual(documents, fixture(100))
        for invalid in (0, 1001, True):
            with self.assertRaises(ValueError):
                fixture(invalid)

    def test_projection_remains_incomplete(self):
        plan = validate_plan(
            {
                "schema": "cigar.durable-update-plan.v1",
                "id": "unit",
                "purpose": "development",
                "seed": 0,
                "cohorts": 1,
                "document_counts": [1],
                "runtimes": ["python", "node"],
                "workloads": ["small-source", "one-percent"],
                "updates_per_phase": 12,
                "warmup_updates": 2,
                "min_reads_per_phase": 32,
                "variants": {
                    name: {
                        "worker_sha256": digit * 64,
                        "sdk_sha256": {
                            runtime: "a" * 64 for runtime in ("python", "node")
                        },
                        "store_mode": mode,
                    }
                    for name, digit, mode in (
                        ("reference", "b", "sqlite-checkpoint.v1"),
                        ("candidate", "c", "sqlite-rows.v1"),
                    )
                },
                "fixtures": {"1": "d" * 64},
                "durability": DURABILITY,
                "environment_sha256": "e" * 64,
            }
        )
        from durable_update_evidence import first_variant

        cell = (1, "python", "small-source", 0)
        variant = first_variant(plan, cell)
        raw = {
            "process_identity": "1:birth",
            "updates": [],
            "reads": [],
            "restore": None,
        }
        row = project(raw, cell, variant, plan, 0, "f" * 64)
        self.assertEqual(row["status"], "error")
        self.assertEqual(row["error_code"], "IndependentPhaseWitnessesPending")
        self.assertIsNone(row["peak_rss_bytes"])


if __name__ == "__main__":
    unittest.main()
