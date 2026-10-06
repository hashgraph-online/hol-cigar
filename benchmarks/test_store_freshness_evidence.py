"""Finite-cap arithmetic, mixed row captures and fail-closed audit controls."""

from contextlib import closing
import copy
from pathlib import Path
import sqlite3
import tempfile
import unittest

import store_freshness_evidence as subject
import store_freshness_fixture as native
import store_state_evidence as store
from test_store_state_evidence import create, fixture


class FreshnessTests(unittest.TestCase):
    def image(self, schema=3, capture=100, remaining=70, until=900):
        state = fixture()
        state["captured_at_ms"] = 150
        for item in state["sources"]:
            item["remaining_ms"] = remaining
            item["provenance"]["valid_until_ms"] = until
        captures = [
            {"kind": "checkpoint", "epoch_sha256": "a" * 64, "captured_at_ms": 150}
        ]
        if schema == 3:
            captures = [
                {
                    "kind": "source",
                    "source_sha256": store.sha(item["source"].encode()),
                    "epoch_sha256": "a" * 64,
                    "captured_at_ms": capture,
                }
                for item in state["sources"]
            ]
            captures.append(
                {"kind": "relation", "epoch_sha256": "b" * 64, "captured_at_ms": 150}
            )
        return state, {"sqlite_schema": schema, "captures": captures}

    def test_own_row_capture_beats_new_relation_capture(self):
        state, detail = self.image()
        result = subject.project(state, detail, 160)
        self.assertEqual(
            [row["restored_remaining_upper_bound_ms"] for row in result["sources"]],
            [10, 10],
        )
        self.assertFalse(result["source_usability_evaluated"])

    def test_checkpoint_capture_applies_to_every_source(self):
        state, detail = self.image(schema=1)
        self.assertEqual(
            subject.project(state, detail, 160)["sources"][0][
                "restored_remaining_upper_bound_ms"
            ],
            60,
        )

    def test_deadline_and_remaining_are_independent_upper_bounds(self):
        for remaining, until, expected in [
            (1000, 165, 5),
            (70, 900, 10),
            (70, 159, 0),
            (0, 900, 0),
            (1, 900, 0),
        ]:
            state, detail = self.image(remaining=remaining, until=until)
            row = subject.project(state, detail, 160)["sources"][0]
            self.assertEqual(row["restored_remaining_upper_bound_ms"], expected)
            self.assertEqual(row["cap_expired"], expected == 0)

    def test_boundary_and_u64_extremes(self):
        state, detail = self.image(remaining=2**64 - 1, until=2**64 - 1)
        self.assertEqual(
            subject.project(state, detail, 160)["sources"][0][
                "restored_remaining_upper_bound_ms"
            ],
            2**64 - 161,
        )
        self.assertEqual(
            subject.project(state, detail, 2**64 - 1)["sources"][0][
                "restored_remaining_upper_bound_ms"
            ],
            0,
        )

    def test_permanent_cap_is_explicit_not_finite_zero(self):
        state, detail = self.image(remaining=None, until=None)
        row = subject.project(state, detail, 160)["sources"][0]
        self.assertFalse(row["finite"])
        self.assertFalse(row["cap_expired"])
        self.assertIsNone(row["restored_remaining_upper_bound_ms"])

    def test_future_row_or_relation_refuses_entire_recovery(self):
        for index in range(3):
            state, detail = self.image()
            detail["captures"][index]["captured_at_ms"] = 200
            if index == 2:
                state["captured_at_ms"] = 200
            result = subject.project(state, detail, 160)
            self.assertFalse(result["recovery_clock_compatible"])
            self.assertEqual(result["expected_recovery_refusal"], "Stale")
            self.assertTrue(
                all(
                    row["restored_remaining_upper_bound_ms"] is None
                    for row in result["sources"]
                )
            )

    def test_bad_capture_coverage_is_not_silently_assumed(self):
        _, original = self.image()
        for transform in (
            lambda rows: rows.pop(0),
            lambda rows: rows.append(copy.deepcopy(rows[0])),
            lambda rows: rows[0].update(source_sha256="0" * 64),
            lambda rows: rows.pop(-1),
        ):
            state, detail = self.image()
            transform(detail["captures"])
            with self.assertRaises(store.InvalidEvidence):
                subject.project(state, detail, 160)
        self.assertEqual(len(original["captures"]), 3)

    def test_invalid_clocks_and_partial_finite_pairs_refuse(self):
        state, detail = self.image()
        for now in (True, -1, 2**64, 1.5):
            with self.assertRaises(store.InvalidEvidence):
                subject.project(state, detail, now)
        state["sources"][0]["remaining_ms"] = None
        with self.assertRaisesRegex(store.InvalidEvidence, "FreshnessPair"):
            subject.project(state, detail, 160)

    def test_closed_actual_formats_and_corruption_are_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            for version in (1, 3):
                database = Path(directory).resolve() / f"store-{version}.sqlite3"
                state, _ = self.image(schema=version)
                create(database, state, version)
                result = subject.evaluate(database, 160)
                self.assertEqual(
                    result["status"], "verified-development-evidence", result
                )
                self.assertTrue(result["input_stable"])
                self.assertFalse(result["release_qualified"])
                self.assertFalse(result["clock_authenticated"])
                self.assertNotIn("Café", str(result))
                expected = 60 if version == 1 else 0
                self.assertEqual(
                    result["projection"]["sources"][0][
                        "restored_remaining_upper_bound_ms"
                    ],
                    expected,
                )
                table, column = (
                    ("broker_meta", "checkpoint_digest")
                    if version == 1
                    else ("row_meta", "root_digest")
                )
                with closing(sqlite3.connect(database)) as connection:
                    connection.execute(f"UPDATE {table} SET {column}=?", ("0" * 64,))
                    connection.commit()
                refused = subject.evaluate(database, 160)
                self.assertEqual(refused["status"], "error")
                self.assertTrue(refused["input_stable"])

    def test_open_exclusive_owner_cannot_be_audited(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory).resolve() / "store.sqlite3"
            create(database, fixture(), 3)
            with closing(sqlite3.connect(database)) as owner:
                owner.execute("PRAGMA locking_mode=EXCLUSIVE")
                owner.execute("BEGIN EXCLUSIVE")
                result = subject.evaluate(database, 160)
                self.assertEqual(result["status"], "error")
                self.assertFalse(result["store_verified"])

    def test_controlled_fixture_edits_preserve_internal_integrity(self):
        with tempfile.TemporaryDirectory() as directory:
            for version in (1, 3):
                for case in native.CASES[1:]:
                    database = Path(directory).resolve() / f"{version}-{case}.sqlite3"
                    state = fixture()
                    state["domain"] = "synthetic-freshness-fixture"
                    state["sources"] = [
                        {
                            "source": "finite",
                            "version": 1,
                            "provenance": {
                                "authority": "fixture",
                                "upstream_revision": "1",
                                "observed_at_ms": 1,
                                "valid_until_ms": 9000,
                                "origin": "host",
                                "derived_from": [],
                            },
                            "remaining_ms": 8000,
                        }
                    ]
                    state["documents"] = [
                        {
                            "id": "finite-doc",
                            "source": "finite",
                            "text": "Freshness fixture.\r\nCafé control.\n",
                            "start_line": 9,
                        }
                    ]
                    state["edges"], state["edge_owners"] = {}, {}
                    create(database, state, version)
                    native.reseal(database, case, 2000)
                    result = subject.evaluate(database, 2000)
                    self.assertEqual(
                        result["status"], "verified-development-evidence", result
                    )
                    projection = result["projection"]
                    self.assertEqual(
                        projection["recovery_clock_compatible"],
                        not case.startswith("future-"),
                    )
                    if not case.startswith("future-"):
                        self.assertTrue(projection["sources"][0]["cap_expired"])
                    self.assertTrue(result["input_stable"])

    def test_resealing_refuses_other_domains(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory).resolve() / "user.sqlite3"
            create(database, fixture(), 3)
            before = database.read_bytes()
            with self.assertRaises(store.InvalidEvidence):
                native.reseal(database, "zero-cap", 2000)
            self.assertEqual(before, database.read_bytes())

    def test_transport_failure_is_not_stale_evidence(self):
        for error in ("Transport", "Timeout", "Integrity", None):
            receipt = {
                "family_gone": True,
                "watchdog_error": None,
                "returncode": 1,
                "raw": {
                    "owner_closed": True,
                    "status": "error",
                    "error_code": error,
                    "operations": [],
                    "sources": {},
                },
            }
            with self.assertRaisesRegex(store.InvalidEvidence, "FutureCaptureRefusal"):
                native.validate_actor(receipt, "future-source-capture", {})

    def test_successful_expired_compile_or_open_family_is_not_proof(self):
        receipt = {
            "family_gone": True,
            "watchdog_error": None,
            "returncode": 0,
            "raw": {
                "owner_closed": True,
                "status": "ok",
                "error_code": None,
                "operations": [
                    {
                        "stage": "compile",
                        "code": None,
                        "started_at_ms": 1,
                        "finished_at_ms": 2,
                        "documents": [],
                    }
                ],
                "sources": {},
            },
        }
        with self.assertRaisesRegex(
            store.InvalidEvidence, "ExpiredEvidenceBecameUsable"
        ):
            native.validate_actor(receipt, "zero-cap", {})
        receipt["family_gone"] = False
        with self.assertRaisesRegex(store.InvalidEvidence, "ActorFamilyOrWatchdog"):
            native.validate_actor(receipt, "zero-cap", {})


if __name__ == "__main__":
    unittest.main()
