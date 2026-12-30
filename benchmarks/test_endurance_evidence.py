"""Forged/partial endurance evidence must never qualify a release candidate."""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import endurance_evidence as evidence


def plan(study="uninterrupted", purpose="acceptance"):
    artifacts = {key: "a" * 64 for key in evidence.ARTIFACTS}
    artifacts["reducer"] = hashlib.sha256(Path(evidence.__file__).read_bytes()).hexdigest()
    return evidence.configuration(study, purpose, "x86_64-unknown-linux-gnu", "b" * 40, artifacts)


def processes(worker=0, growth=0):
    return {role: {
        "pid": index + 1 + (worker * 100 if role == "worker" else 0),
        "birth_id": hashlib.sha256(f"{role}-{worker if role == 'worker' else 0}".encode()).hexdigest(),
        "rss_bytes": 20 * evidence.MIB + (growth if role == "node-0" else 0),
    } for index, role in enumerate(evidence.ROLES)}


def rows(study="uninterrupted", dedicated=True):
    duration = 72 * 3600 if study == "uninterrupted" else 24 * 3600
    yield {"kind": "start", "elapsed_seconds": 0, "processes": processes(),
           "dedicated_host": dedicated, "forced_gc": False}
    worker = 0
    periods = dict(evidence.PERIODS)
    if study == "recovery":
        periods["restart"] = 3600
    # Five-second samples test the registered maximum gap boundary. Full
    # duration is synthetic evidence in a validator unit test, never a soak.
    for tick in range(5, duration, 5):
        yield {"kind": "sample", "elapsed_seconds": tick, "processes": processes(worker)}
        offset = 0
        for phase, period in periods.items():
            if tick % period == 0:
                offset += 0.02
                yield {"kind": "maintenance-start", "elapsed_seconds": tick + offset,
                       "phase": phase, "number": tick // period}
                if phase == "restart":
                    worker += 1
                yield {"kind": "maintenance-end", "elapsed_seconds": tick + offset + 0.01,
                       "phase": phase, "number": tick // period, "processes": processes(worker)}
    yield {"kind": "complete", "elapsed_seconds": duration}
    yield {"kind": "final-verification", "elapsed_seconds": duration + 1}


class EnduranceEvidenceTests(unittest.TestCase):
    def replay(self, values, registration=None):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "observations.jsonl"
            with path.open("wb") as stream:
                for index, row in enumerate(values):
                    stream.write(json.dumps({"sequence": index, **row}, separators=(",", ":")).encode() + b"\n")
            result = evidence.replay(registration or plan(), path)
            self.assertEqual(result["observations_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
            return result

    def test_complete_uninterrupted_memory_and_cadence(self):
        result = self.replay(rows())
        self.assertTrue(result["memory_and_cadence_qualified"])
        self.assertTrue(result["api_and_authority_replay_required"])
        self.assertEqual(result["elapsed_seconds"], 259200)
        self.assertEqual(result["worker_replacements"], 0)
        self.assertEqual(len(result["memory"]["node-0"]["hourly_median_rss_bytes"]), 70)

    def test_recovery_does_not_claim_uninterrupted_memory_plateau(self):
        result = self.replay(rows("recovery"), plan("recovery"))
        self.assertTrue(result["memory_and_cadence_qualified"])
        self.assertEqual(result["worker_replacements"], 23)
        self.assertIsNone(result["memory_plateau_passed"])
        self.assertFalse(result["memory_plateau_applicable"])
        self.assertTrue(result["persistent_processes_plateau_passed"])

    def test_windows_mixed_is_a_separate_day_with_one_worker(self):
        registration = plan()
        registration["study"] = "windows-mixed"
        with self.assertRaisesRegex(ValueError, "Windows x64"):
            evidence.validate_plan(registration)
        registration["platform"] = evidence.WINDOWS
        result = self.replay(rows("windows-mixed"), registration)
        self.assertTrue(result["memory_and_cadence_qualified"])
        self.assertTrue(result["memory_plateau_applicable"])
        self.assertEqual(result["worker_replacements"], 0)
        self.assertEqual(result["elapsed_seconds"], 86400)
        self.assertEqual(len(result["memory"]["worker"]["hourly_median_rss_bytes"]), 22)
        self.assertEqual(result["maintenance"], {"mutation": 1439, "renewal": 719, "proposal": 287, "revocation": 143})
        with self.assertRaisesRegex(ValueError, "replacement"):
            self.replay([next(rows()), {"kind": "sample", "elapsed_seconds": 1, "processes": processes(1)}],
                        registration)

    def test_worker_restarts_do_not_mask_client_growth(self):
        def observations():
            for row in rows("recovery"):
                if "processes" in row:
                    hour = int(row["elapsed_seconds"] // 3600)
                    row["processes"]["node-0"]["rss_bytes"] += hour * evidence.MIB
                yield row

        result = self.replay(observations(), plan("recovery"))
        self.assertEqual(result["worker_replacements"], 23)
        self.assertEqual(result["memory"]["node-0"]["slope_mib_per_hour"], 1.0)
        self.assertFalse(result["persistent_processes_plateau_passed"])
        self.assertFalse(result["memory_and_cadence_qualified"])

    def test_diagnostic_and_contended_runs_never_qualify(self):
        result = self.replay(rows("recovery", dedicated=False), plan("recovery", "diagnostic"))
        self.assertFalse(result["memory_and_cadence_qualified"])

    def test_missing_artifact_or_changed_reducer_rejected(self):
        value = plan()
        del value["artifacts"]["worker"]
        with self.assertRaisesRegex(ValueError, "artifact identities"):
            evidence.validate_plan(value)
        value = plan()
        value["artifacts"]["reducer"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "reducer differs"):
            self.replay([], value)

    def test_process_replacement_and_pid_reuse_detected(self):
        start, sample = list(next_rows(2))
        for replacement in (processes(worker=1), processes()):
            if replacement["worker"]["pid"] == sample["processes"]["worker"]["pid"]:
                replacement["worker"]["birth_id"] = "f" * 64
            changed = copy.deepcopy(sample)
            changed["processes"] = replacement
            with self.assertRaisesRegex(ValueError, "unplanned process replacement"):
                self.replay([start, changed])

    def test_missing_partial_or_suspended_observations_rejected(self):
        start, sample = list(next_rows(2))
        with self.assertRaisesRegex(ValueError, "incomplete study transcript"):
            self.replay([start, sample])
        sample["elapsed_seconds"] = 6
        with self.assertRaisesRegex(ValueError, "observation gap"):
            self.replay([start, sample])
        sample["elapsed_seconds"] = 0.1
        with self.assertRaisesRegex(ValueError, "cadence below"):
            self.replay([start, sample])

    def test_unknown_fields_forced_gc_and_missing_processes_rejected(self):
        start = next(rows())
        changed = copy.deepcopy(start)
        changed["forced_gc"] = True
        with self.assertRaisesRegex(ValueError, "forced GC"):
            self.replay([changed])
        changed = copy.deepcopy(start)
        changed["query"] = "private data"
        with self.assertRaisesRegex(ValueError, "unexpected observation fields"):
            self.replay([changed])
        del start["processes"]["host"]
        with self.assertRaisesRegex(ValueError, "process role"):
            self.replay([start])

    def test_early_unpaired_or_missing_recovery_cannot_be_invented(self):
        start = next(rows())
        event = {"kind": "maintenance-start", "elapsed_seconds": 1,
                 "phase": "mutation", "number": 1}
        with self.assertRaisesRegex(ValueError, "outside registered schedule"):
            self.replay([start, event])
        event = {"kind": "maintenance-end", "elapsed_seconds": 1,
                 "phase": "restart", "number": 1, "processes": processes(worker=1)}
        with self.assertRaisesRegex(ValueError, "unpaired maintenance"):
            self.replay([start, event], plan("recovery"))
        event = {"kind": "complete", "elapsed_seconds": 1}
        with self.assertRaisesRegex(ValueError, "incomplete study duration"):
            self.replay([start, event])

    def test_sequence_and_row_framing_checked_without_trusting_success_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "observations.jsonl"
            for payload, error in ((b'{"passed":true}', "truncated observation"),
                                    (b"x" * (evidence.MAX_ROW_BYTES + 1), "truncated observation")):
                path.write_bytes(payload)
                with self.assertRaisesRegex(ValueError, error):
                    evidence.replay(plan(), path)
            start = {"sequence": 1, **next(rows())}
            path.write_text(json.dumps(start) + "\n")
            with self.assertRaisesRegex(ValueError, "sequence"):
                evidence.replay(plan(), path)

    def test_hourly_observation_window_cannot_be_omitted(self):
        memory = evidence.Memory(72 * 3600)
        memory.add(7200, processes())
        with self.assertRaisesRegex(ValueError, "missing hourly memory window"):
            memory.add(14400, processes())

    def test_memory_slope_uses_all_hours_and_growth_is_separate(self):
        memory = evidence.Memory(72 * 3600)
        for hour in range(2, 72):
            memory.add(hour * 3600, processes(growth=(hour - 2) * evidence.MIB))
        result = memory.finish()
        self.assertAlmostEqual(result["node-0"]["slope_mib_per_hour"], 1)
        self.assertFalse(result["node-0"]["passed"])
        self.assertTrue(result["python-0"]["passed"])
        # A step near the end can pass the slope but fail the separate growth gate.
        memory = evidence.Memory(72 * 3600)
        for hour in range(2, 72):
            memory.add(hour * 3600, processes(growth=17 * evidence.MIB if hour >= 70 else 0))
        result = memory.finish()["node-0"]
        self.assertLess(result["slope_mib_per_hour"], 0.25)
        self.assertFalse(result["passed"])

    def test_memory_limit_and_duplicate_json_cannot_be_bypassed(self):
        value = processes()
        value["node-0"]["rss_bytes"] = 2 * 1024**3
        with self.assertRaisesRegex(ValueError, "2 GiB"):
            evidence.processes(value)
        for payload in ('{"sequence":1,"sequence":2}', '{"elapsed_seconds":NaN}'):
            with self.assertRaises(ValueError):
                evidence.decode(payload)


def next_rows(count):
    values = rows()
    for _ in range(count):
        yield next(values)


if __name__ == "__main__":
    unittest.main()
