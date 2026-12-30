"""Offline fixture/oracle refusal tests; no native or benchmark process is run."""

from __future__ import annotations

import copy
from pathlib import Path
import tempfile
import unittest

from store_graph_fixture import (
    journal_witness,
    sdk_closure,
    specification,
    validate_readback,
)
from store_state_evidence import InvalidEvidence, encoded, expected_projection, sha


def readback(expected):
    result = {"status": "ok", "error_code": None, "owner_closed": True, "sources": {}}
    for item in expected["state"]["sources"]:
        provenance = copy.deepcopy(item["provenance"])
        provenance["derived_from"] = [
            {
                "source": dep["source"],
                "revision": {"epoch": "a" * 64, "version": str(dep["version"])},
            }
            for dep in provenance["derived_from"]
        ]
        result["sources"][item["source"]] = {
            "revision": {"epoch": "a" * 64, "version": str(item["version"])},
            "provenance": provenance,
        }
    return result


class GraphFixtureTests(unittest.TestCase):
    def test_pruned_chains_require_advancing_anchor_and_one_resume(self):
        before = {"sequence": 15, "anchor_sequence": 12, "journal_records": 3}
        after = {"sequence": 16, "anchor_sequence": 13, "journal_records": 3}
        witness = journal_witness(before, after, 3)
        self.assertTrue(witness["journal_pruning_verified"])
        self.assertFalse(witness["physical_space_reclamation_verified"])
        self.assertFalse(witness["pressure_verified"])
        for change in (
            {"sequence": 15, "anchor_sequence": 12},
            {"anchor_sequence": 0},
            {"journal_records": 2},
            {"sequence": 17, "anchor_sequence": 14},
        ):
            with self.subTest(change=change), self.assertRaises(InvalidEvidence):
                journal_witness(before, {**after, **change}, 3)
        for bound in (0, True, 4097):
            with self.assertRaises(InvalidEvidence):
                journal_witness(before, after, bound)

    def test_registered_graph_has_full_withdrawn_ownership_and_historical_lineage(self):
        fixture = specification()
        state = expected_projection(fixture["expectation"])
        self.assertEqual(
            sha(encoded(state)),
            "c1860c9473aa0695a15905749eaddd9bc024c98c30f62dc54e84298fdfc182a7",
        )
        self.assertEqual(len(state["documents"]), 4)
        self.assertEqual(sum(len(value) for value in state["edges"].values()), 5)
        self.assertNotIn("retired", {doc["id"] for doc in state["documents"]})
        self.assertEqual(state["edge_owners"]["retired"], "archive")
        sources = {item["source"]: item for item in state["sources"]}
        self.assertEqual(sources["primary"]["version"], 5)
        self.assertEqual(
            sources["derived"]["provenance"]["derived_from"],
            [{"source": "primary", "version": 4}],
        )

    def test_noops_do_not_advance_registered_versions(self):
        operations = specification()["operations"]
        self.assertEqual(len(operations), 14)
        self.assertEqual(operations[9]["before"], {"counter": "3"})
        self.assertEqual(operations[9]["before"], operations[9]["after"])
        self.assertEqual(operations[11]["before"], {"support": "2"})
        self.assertEqual(operations[11]["before"], operations[11]["after"])

    def test_specs_do_not_share_mutable_state_between_studies(self):
        left, right = specification(), specification()
        left["operations"][0]["documents"][0]["text"] = "changed"
        self.assertNotEqual(left, right)
        self.assertEqual(right, specification())

    def test_readback_requires_closed_owner_current_exact_versions_and_provenance(self):
        expected = specification()["expectation"]
        raw = readback(expected)
        self.assertEqual(validate_readback(raw, expected), "a" * 64)
        for field, invalid in (
            ("status", "error"),
            ("owner_closed", False),
            ("error_code", "Transport"),
        ):
            value = copy.deepcopy(raw)
            value[field] = invalid
            with self.subTest(field=field), self.assertRaises(InvalidEvidence):
                validate_readback(value, expected)
        for version in (5, True, "05", "4"):
            value = copy.deepcopy(raw)
            value["sources"]["primary"]["revision"]["version"] = version
            with self.subTest(version=version), self.assertRaises(InvalidEvidence):
                validate_readback(value, expected)
        value = copy.deepcopy(raw)
        value["sources"]["support"]["provenance"]["upstream_revision"] = "old"
        with self.assertRaises(InvalidEvidence):
            validate_readback(value, expected)

    def test_rebound_lineage_cannot_use_old_or_rounded_handles(self):
        expected = specification()["expectation"]
        for field, invalid in (
            ("epoch", "b" * 64),
            ("version", 4),
            ("version", "04"),
            ("version", "5"),
        ):
            value = readback(expected)
            value["sources"]["derived"]["provenance"]["derived_from"][0]["revision"][
                field
            ] = invalid
            with (
                self.subTest(field=field, invalid=invalid),
                self.assertRaises(InvalidEvidence),
            ):
                validate_readback(value, expected)

    def test_partial_mixed_or_extra_source_readback_is_refused(self):
        expected = specification()["expectation"]
        for change in ("missing", "extra", "mixed"):
            value = readback(expected)
            if change == "missing":
                del value["sources"]["archive"]
            elif change == "extra":
                value["sources"]["private"] = {}
            else:
                value["sources"]["archive"]["revision"]["epoch"] = "b" * 64
            with self.subTest(change=change), self.assertRaises(InvalidEvidence):
                validate_readback(value, expected)

    def test_sdk_closure_includes_empty_files_and_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / "py.typed").write_bytes(b"")
            (root / "code.py").write_bytes(b"pass\n")
            closure = sdk_closure(root)
            self.assertEqual(set(closure["files"]), {"py.typed", "code.py"})
            (root / "alias.py").symlink_to(root / "code.py")
            with self.assertRaisesRegex(InvalidEvidence, "SdkSymlink"):
                sdk_closure(root)


if __name__ == "__main__":
    unittest.main()
