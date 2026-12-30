"""Prevent incomplete, pseudoreplicated or incomparable durability claims."""

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import durable_update_evidence as evidence


def sha(value):
    return hashlib.sha256(str(value).encode()).hexdigest()


def plan(counts=(5000,), cohorts=8, purpose="development"):
    return {
        "schema": "cigar.durable-update-plan.v1",
        "id": "synthetic-boundary-tests",
        "purpose": purpose,
        "seed": 42,
        "cohorts": cohorts,
        "document_counts": list(counts),
        "runtimes": list(evidence.RUNTIMES),
        "workloads": list(evidence.WORKLOADS),
        "updates_per_phase": 12,
        "warmup_updates": 2,
        "min_reads_per_phase": 32,
        "variants": {
            name: {
                "worker_sha256": sha(name),
                "sdk_sha256": {runtime: sha(name + runtime) for runtime in evidence.RUNTIMES},
                "store_mode": "sqlite-checkpoint.v1" if name == "reference" else "sqlite-rows.v1",
            }
            for name in evidence.VARIANTS
        },
        "fixtures": {str(n): sha(n) for n in counts},
        "durability": dict(evidence.DURABILITY),
        "environment_sha256": sha("test-only"),
    }


def rows(registration):
    result = []
    for count, runtime, workload, cohort in evidence.schedule(registration):
        first = evidence.first_variant(registration, (count, runtime, workload, cohort))
        for variant in (first, next(v for v in evidence.VARIANTS if v != first)):
            artifact = registration["variants"][variant]
            updates = []
            for index in range(38):
                phase = "warmup" if index < 2 else evidence.PHASES[(index - 2) // 12]
                updates.append(
                    {
                        "index": index,
                        "phase": phase,
                        "intent_sha256": sha((count, workload, index)),
                        "status": "ok",
                        "ack_ms": 10 if variant == "reference" else 4,
                        "started_ns": index * 100_000_000,
                        "finished_ns": index * 100_000_000 + (10_000_000 if variant == "reference" else 4_000_000),
                        "application_bytes": 10000 if variant == "reference" else 1000,
                        "physical_write_bytes": None,
                        "logical_byte_method": "native-logical"
                        if variant == "candidate"
                        else "independent-logical-trace",
                        "evidence_sha256": sha((count, workload, index, "state")),
                        "phase_us": dict.fromkeys(
                            (
                                "mutation_and_index",
                                "encode_and_hash",
                                "sqlite_statements",
                                "durable_commit",
                                "unattributed",
                            )
                        ),
                    }
                )
            result.append(
                {
                    "schema": "cigar.durable-update-cohort.v1",
                    "documents": count,
                    "runtime": runtime,
                    "workload": workload,
                    "cohort": cohort,
                    "variant": variant,
                    "launch_ordinal": 0
                    if variant == evidence.first_variant(registration, (count, runtime, workload, cohort))
                    else 1,
                    "process_identity": f"synthetic-{count}-{runtime}-{workload}-{cohort}-{variant}",
                    "worker_sha256": artifact["worker_sha256"],
                    "sdk_sha256": artifact["sdk_sha256"][runtime],
                    "store_mode": artifact["store_mode"],
                    "durability": dict(evidence.DURABILITY),
                    "fixture_sha256": sha(count),
                    "environment_sha256": sha("test-only"),
                    "status": "ok",
                    "error_code": None,
                    "updates": updates,
                    "reads": [
                        {
                            "phase": phase,
                            "status": "ok",
                            "duration_ms": 2,
                            "started_ns": (2 + phase_index * 12) * 100_000_000 + 1000,
                            "finished_ns": (2 + phase_index * 12) * 100_000_000 + 2_001_000,
                        }
                        for phase_index, phase in enumerate(evidence.PHASES)
                        for _ in range(32)
                    ],
                    "restore": {
                        "status": "ok",
                        "duration_ms": 10,
                        "evidence_sha256": updates[-1]["evidence_sha256"],
                        "fresh_authority": True,
                        "old_grant_refused": True,
                        "old_ticket_refused": True,
                    },
                    "peak_rss_bytes": 100000,
                    "proof_sha256": sha((count, runtime, workload, cohort, variant, "raw")),
                }
            )
    return result


class DurableEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.plan = plan()
        self.rows = rows(self.plan)
        # Keep most boundary tests fast; separately test the full inference protocol.
        self.bootstrap = patch.object(evidence, "BOOTSTRAPS", 100)
        self.bootstrap.start()
        self.addCleanup(self.bootstrap.stop)

    def report(self):
        return evidence.evaluate(self.plan, self.rows)

    def test_development_numbers_never_become_release_or_acceptance(self):
        result = self.report()
        self.assertTrue(result["primary_matrix_complete"])
        self.assertTrue(all(c["numeric_gates_passed"] for c in result["cells"].values()))
        self.assertFalse(result["numeric_gates_passed"])
        self.assertFalse(result["release_qualified"])

    def test_acceptance_requires_full_counts_runtimes_workloads_and_eight_process_pairs(self):
        for change in ("counts", "cohorts", "runtime", "workload"):
            registration = plan(evidence.COUNTS, 8, "acceptance")
            if change == "counts":
                registration["document_counts"] = [5000]
            elif change == "cohorts":
                registration["cohorts"] = 7
            else:
                registration["runtimes" if change == "runtime" else "workloads"].pop()
            with self.subTest(change=change), self.assertRaises(ValueError):
                evidence.validate_plan(registration)

    def test_full_synthetic_acceptance_passes_numbers_but_not_external_verification(self):
        registration = plan(evidence.COUNTS, 8, "acceptance")
        result = evidence.evaluate(registration, rows(registration))
        self.assertTrue(result["numeric_gates_passed"])
        for key in (
            "release_qualified",
            "independent_trace_verification",
            "artifact_build_verification",
            "environment_verification",
        ):
            self.assertFalse(result[key])

    def test_failed_missing_and_unknown_primary_attempts_cannot_be_dropped(self):
        original = copy.deepcopy(self.rows)
        for failure in ("missing", "error", "unknown"):
            self.rows = copy.deepcopy(original)
            if failure == "missing":
                self.rows.pop()
            else:
                self.rows[-1]["status"] = failure
                self.rows[-1]["error_code"] = "Transport"
            with self.subTest(failure=failure):
                result = self.report()
                self.assertFalse(result["primary_matrix_complete"])
                self.assertTrue(any(c["metrics"] is None for c in result["cells"].values()))

    def test_duplicate_retry_and_reused_process_birth_refused(self):
        for retry in (True, False):
            values = copy.deepcopy(self.rows)
            if retry:
                values.append(copy.deepcopy(values[-1]))
            else:
                values[-1]["process_identity"] = values[0]["process_identity"]
            with self.subTest(retry=retry), self.assertRaisesRegex(ValueError, "duplicate"):
                evidence.evaluate(self.plan, values)

    def test_equal_durability_and_exact_registered_artifacts_required(self):
        for field in (
            "durability",
            "sdk_sha256",
            "worker_sha256",
            "fixture_sha256",
            "environment_sha256",
            "store_mode",
            "launch_ordinal",
        ):
            values = copy.deepcopy(self.rows)
            values[0][field] = {**values[0][field], "synchronous": "off"} if field == "durability" else "unregistered"
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.evaluate(self.plan, values)

    def test_historical_full_label_and_unbound_fullfsync_are_not_promoted(self):
        for mode, sync in (("full", "on"), ("extra", "off"), ("extra", None), ("extra", 1)):
            registered = copy.deepcopy(self.plan)
            registered["durability"]["synchronous"] = mode
            if sync is None:
                del registered["durability"]["fullfsync"]
            else:
                registered["durability"]["fullfsync"] = sync
            with self.subTest(mode=mode, fullfsync=sync), self.assertRaisesRegex(ValueError, "durability"):
                evidence.validate_plan(registered)

    def test_changed_intent_or_evidence_makes_pair_inconclusive(self):
        for field in ("intent_sha256", "evidence_sha256"):
            values = copy.deepcopy(self.rows)
            values[0]["updates"][2][field] = sha("different")
            with self.subTest(field=field):
                result = evidence.evaluate(self.plan, values)
                self.assertFalse(result["primary_matrix_complete"])

    def test_unavailable_logical_bytes_are_not_estimated_from_physical_or_file_size(self):
        self.rows[0]["updates"][2].update(
            application_bytes=None, logical_byte_method="unavailable", physical_write_bytes=4096
        )
        result = self.report()
        self.assertFalse(result["primary_matrix_complete"])
        self.assertTrue(any("logical-write-measurement-unavailable" in str(c) for c in result["cells"].values()))

    def test_warmup_error_missing_maintenance_and_pressure_reads_remain_failures(self):
        original = copy.deepcopy(self.rows)
        for phase in ("warmup", "maintenance", "pressure"):
            self.rows = copy.deepcopy(original)
            if phase == "warmup":
                self.rows[0]["updates"][0]["status"] = "unknown"
                self.rows[0]["updates"][0]["ack_ms"] = None
            else:
                self.rows[0]["reads"] = [r for r in self.rows[0]["reads"] if r["phase"] != phase]
            with self.subTest(phase=phase):
                self.assertFalse(self.report()["primary_matrix_complete"])

    def test_restore_requires_same_evidence_and_fresh_authority(self):
        original = copy.deepcopy(self.rows)
        for field in ("evidence_sha256", "fresh_authority", "old_grant_refused", "old_ticket_refused"):
            self.rows = copy.deepcopy(original)
            self.rows[0]["restore"][field] = sha("wrong") if field == "evidence_sha256" else False
            with self.subTest(field=field):
                self.assertFalse(self.report()["primary_matrix_complete"])

    def test_periodic_large_writes_cannot_hide_behind_median_bytes(self):
        for row in self.rows:
            if row["variant"] == "candidate":
                row["updates"][-1]["application_bytes"] = 1_000_000
        result = self.report()
        for label, cell in result["cells"].items():
            if "small-source" in label:
                self.assertFalse(cell["write_benefit_passed"])
                self.assertLess(cell["metrics"]["application_bytes_median"]["median_paired_ratio"], 0.2)
                self.assertGreater(cell["metrics"]["application_bytes_per_update"]["median_paired_ratio"], 0.2)

    def test_pressure_read_tail_and_restore_regressions_fail_despite_fast_updates(self):
        for row in self.rows:
            if row["variant"] == "candidate":
                row["restore"]["duration_ms"] = 13
                for read in row["reads"]:
                    if read["phase"] == "pressure":
                        read["duration_ms"] = 3
                        read["finished_ns"] = read["started_ns"] + 3_000_000
        for cell in self.report()["cells"].values():
            self.assertFalse(cell["read_tails_passed"])
            self.assertFalse(cell["restore_time_passed"])
            self.assertFalse(cell["numeric_gates_passed"])

    def test_whole_pair_inference_not_call_count_weighting(self):
        result = evidence.ratio_summary([(1, 2)] * 7 + [(100, 100)], 42)
        self.assertEqual(result["median_paired_ratio"], 2)
        self.assertEqual(result["cohorts"], 8)
        self.assertIsNotNone(result["ratio_ci95"])
        self.assertIsNone(evidence.ratio_summary([(1, 2)] * 7, 42)["ratio_ci95"])

    def test_closed_bounded_jsonl_refuses_duplicates_nonfinite_and_truncation(self):
        for payload in (b'{"x":1,"x":2}', b'{"x":NaN}'):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                evidence.decode(payload)
        with tempfile.TemporaryDirectory() as temporary:
            journal = Path(temporary) / "cohorts.jsonl"
            journal.write_text(json.dumps(self.rows[0]), encoding="utf8")
            with self.assertRaisesRegex(ValueError, "truncated"):
                evidence.read_rows(journal, self.plan)

    def test_seeded_order_is_balanced_and_reproducible(self):
        order = evidence.schedule(self.plan)
        self.assertEqual(order, evidence.schedule(self.plan))
        assignments = [evidence.first_variant(self.plan, cell) for cell in order]
        self.assertEqual(assignments.count("reference"), assignments.count("candidate"))
        other = {**self.plan, "seed": 43}
        self.assertNotEqual(order, evidence.schedule(other))

    def test_sequential_reads_cannot_claim_reads_during_writes(self):
        for read in self.rows[0]["reads"]:
            read["started_ns"] += 100_000_000_000
            read["finished_ns"] += 100_000_000_000
        self.assertFalse(self.report()["primary_matrix_complete"])

    def test_inconsistent_wall_duration_is_not_a_monotonic_measurement(self):
        for operation in ("updates", "reads"):
            values = copy.deepcopy(self.rows)
            key = "ack_ms" if operation == "updates" else "duration_ms"
            values[0][operation][0][key] = 100
            with self.subTest(operation=operation), self.assertRaisesRegex(ValueError, "monotonic interval"):
                evidence.evaluate(self.plan, values)

    def test_posthoc_sorted_execution_cannot_replace_randomized_order(self):
        self.rows.sort(
            key=lambda row: (row["documents"], row["runtime"], row["workload"], row["cohort"], row["variant"])
        )
        with self.assertRaisesRegex(ValueError, "execution order"):
            self.report()

    def test_cli_retains_invalid_input_as_a_failing_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            registration, journal, output = (root / name for name in ("plan.json", "cohorts.jsonl", "result.json"))
            registration.write_text('{"schema":"wrong"}', encoding="utf8")
            journal.write_text("", encoding="utf8")
            command = [
                sys.executable,
                "-I",
                evidence.__file__,
                "--plan",
                str(registration),
                "--observations",
                str(journal),
                "--output",
                str(output),
            ]
            child = subprocess.run(command, capture_output=True, timeout=10)
            self.assertEqual(child.returncode, 1)
            result = json.loads(output.read_bytes())
            self.assertTrue(result["input_validation_failed"])
            self.assertFalse(result["numeric_gates_passed"])
            self.assertFalse(result["release_qualified"])
            self.assertIn("error", result)

    def test_paired_ratios_cannot_substitute_for_literal_treatment_medians(self):
        for row in self.rows:
            durations = (
                [1, 1, 1, 1, 100, 100, 100, 100]
                if row["variant"] == "reference"
                else [0.5, 0.5, 0.5, 100, 50, 50, 50, 50]
            )
            duration = durations[row["cohort"]]
            for update in row["updates"]:
                update["ack_ms"] = duration
                update["finished_ns"] = update["started_ns"] + int(duration * 1_000_000)
        for label, cell in self.report()["cells"].items():
            if "small-source" in label:
                self.assertEqual(cell["metrics"]["ack_median_ms"]["median_paired_ratio"], 0.5)
                self.assertGreater(cell["metrics"]["ack_median_ms"]["ratio_of_medians"], 0.5)
                self.assertFalse(cell["write_benefit_passed"])


if __name__ == "__main__":
    unittest.main()
