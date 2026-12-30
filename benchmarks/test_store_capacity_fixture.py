"""Capacity controls reject known refusals, failed startup and invented ACKs."""

from pathlib import Path
import tempfile
import unittest

import store_capacity_fixture as subject
from store_state_evidence import InvalidEvidence, encoded, expected_projection
from test_store_state_evidence import create, fixture


def receipt(spec, count=1):
    operations = [
        {
            "index": i,
            "revisions": {
                spec["operations"][i]["source"]: {
                    "epoch": "a" * 64,
                    "version": str(i + 1),
                }
            },
        }
        for i in range(count)
    ]
    operations.append(
        {
            "index": count,
            "error_code": "Transport",
            "error_class": "LocalBrokerError",
            "dispatched": None,
        }
    )
    return {
        "family_gone": True,
        "watchdog_error": None,
        "returncode": 1,
        "raw": {
            "status": "error",
            "owner_closed": True,
            "error_code": "Transport",
            "sources": {},
            "operations": operations,
        },
    }


class CapacityTests(unittest.TestCase):
    def test_registered_limits_leave_graph_capacity_but_bound_the_store(self):
        for case in subject.CASES:
            spec = subject.specification(case)
            limits = spec["storage_options"]
            self.assertGreaterEqual(
                limits["max_database_bytes"], 2 * limits["max_checkpoint_bytes"] + 65536
            )
            self.assertLess(len(encoded(spec)), 768 * 1024)
            if case == "checkpoint-cap":
                self.assertGreater(
                    len(spec["operations"][1]["documents"][0]["text"].encode()),
                    limits["max_checkpoint_bytes"],
                )
            else:
                self.assertEqual(len(spec["operations"][0]["source"].encode()), 2048)
                self.assertEqual(len(spec["operations"]), 64)
                self.assertEqual(limits["max_database_bytes"] // 4096, 24)
                self.assertGreater(
                    spec["recovery_storage_options"]["max_database_bytes"],
                    limits["max_database_bytes"],
                )

    def test_each_ack_prefix_has_separate_registered_exact_evidence(self):
        spec = subject.specification("sqlite-page-cap")
        for prefix in (1, 2, 17, 63):
            state = expected_projection(subject.expectation(spec, prefix))
            self.assertEqual(state["sources"][0]["version"], prefix)
            self.assertEqual(
                state["documents"][0]["text"],
                f"Capacity intent {prefix - 1}.\r\nKeep acknowledged evidence.\n",
            )
            self.assertEqual(state["documents"][0]["start_line"], 7)
        for prefix in (0, True, 64):
            with self.assertRaises(InvalidEvidence):
                subject.expectation(spec, prefix)

    def test_mutation_failure_is_unknown_with_exact_successful_prefix(self):
        for case, count in (("checkpoint-cap", 1), ("sqlite-page-cap", 3)):
            spec = subject.specification(case)
            self.assertEqual(subject.failure_prefix(receipt(spec, count), spec), count)

    def test_known_refusal_timeout_and_missing_uncertainty_are_not_capacity_proof(self):
        spec = subject.specification("checkpoint-cap")
        for mutation in (
            {"error_code": "Quota", "dispatched": True},
            {"error_code": "Timeout"},
            {"dispatched": False},
            {"dispatched": "missing"},
            {"error_class": "Error"},
        ):
            value = receipt(spec)
            value["raw"]["operations"][-1].update(mutation)
            with self.subTest(mutation=mutation), self.assertRaises(InvalidEvidence):
                subject.failure_prefix(value, spec)

    def test_replayed_rounded_or_changed_epoch_ack_is_rejected(self):
        spec = subject.specification("sqlite-page-cap")
        source = spec["operations"][0]["source"]
        for mutation in (
            {"version": "01"},
            {"version": 1},
            {"epoch": "b" * 64},
            {"epoch": "not-an-epoch"},
        ):
            value = receipt(spec, 3)
            value["raw"]["operations"][0]["revisions"][source].update(mutation)
            with self.subTest(mutation=mutation), self.assertRaises(InvalidEvidence):
                subject.failure_prefix(value, spec)
        value = receipt(spec, 3)
        value["raw"]["operations"][1]["index"] = 0
        with self.assertRaises(InvalidEvidence):
            subject.failure_prefix(value, spec)

    def test_open_family_or_startup_failure_is_not_an_exercised_mutation(self):
        spec = subject.specification("checkpoint-cap")
        for field, value in (
            ("family_gone", False),
            ("watchdog_error", "Timeout"),
            ("returncode", 0),
        ):
            proof = receipt(spec)
            proof[field] = value
            with self.assertRaises(InvalidEvidence):
                subject.failure_prefix(proof, spec)
        proof = receipt(spec)
        proof["raw"]["operations"] = []
        with self.assertRaises(InvalidEvidence):
            subject.failure_prefix(proof, spec)

    def test_raw_sqlite_sizes_are_read_only_and_not_write_metrics(self):
        with tempfile.TemporaryDirectory() as directory:
            for version in (1, 3):
                database = Path(directory).resolve() / f"{version}.sqlite3"
                create(database, fixture(), version)
                before = database.read_bytes()
                sizes = subject.store_detail(database)
                self.assertEqual(sizes["database_bytes"], len(before))
                self.assertEqual(database.read_bytes(), before)
                self.assertGreater(sizes["current_evidence_bytes"], 0)
                self.assertNotIn("application_bytes_written", sizes)


if __name__ == "__main__":
    unittest.main()
