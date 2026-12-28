"""Clock-counter and cross-journal attacks, using explicitly synthetic witnesses."""

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import endurance_clock_evidence as clock


def fixture():
    plan = {
        "schema": "cigar.broker-endurance-plan.v1",
        "platform": "aarch64-apple-darwin",
        "host_clock": {
            "schema": "cigar.host-clock.v2",
            "continuous_source": "mach_continuous_time",
            "timebase_numer": 125,
            "timebase_denom": 3,
            "monotonic_implementation": "synthetic-mach-clock",
        },
        "configuration": {
            "purpose": "diagnostic",
            "study": "uninterrupted",
            "seconds": 60,
            "max_unexplained_gap_seconds": 5,
            "max_maintenance_seconds": 30,
        },
    }
    events = [
        ("start", 0),
        ("cycle", 0.01),
        ("cycle", 1),
        ("maintenance-start", 2),
        ("maintenance-end", 2.5),
        ("cycle", 2.6),
        ("cycle", 3.5),
        ("duration-complete", 60),
        ("final-verification", 60.2),
    ]
    actors = list(range(101, 113))
    processes = {"host": {"pid": 10}, "worker": {"pid": 100}}
    for index, pid in enumerate(actors):
        processes[("node" if index % 2 else "python") + "-" + str(index // 2)] = {"pid": pid}
    primary, projected = [], []
    for kind, elapsed in events:
        mono = 10**12 + round(elapsed * 10**9)
        row = {
            "sequence": len(primary),
            "kind": kind,
            "elapsed_seconds": elapsed,
            "host_clock": {
                "monotonic_ns": mono,
                "monotonic_end_ns": mono + 1000,
                "wall_time_ns": 10**18 + mono + 500,
                "boot_time_ns": mono + 10**9 + 500,
            },
        }
        if kind == "start":
            row.update(actor_pids=actors, worker_pid=100)
        elif kind == "cycle":
            row["worker_pid"] = 100
        if kind.startswith("maintenance-"):
            row.update(phase="mutation", number=1)
        primary.append(row)
        if elapsed in (0.01, 2.6):
            continue
        other = {
            "sequence": len(projected),
            "kind": "sample" if kind == "cycle" else "complete" if kind == "duration-complete" else kind,
            "elapsed_seconds": elapsed,
        }
        if kind.startswith("maintenance-"):
            other.update(phase="mutation", number=1)
        if kind in ("start", "cycle", "maintenance-end"):
            other["processes"] = copy.deepcopy(processes)
        projected.append(other)
    return plan, primary, projected


class ClockTests(unittest.TestCase):
    def test_windows_uses_distinct_active_and_continuous_clocks(self):
        api = Mock()
        ticks = iter((1000, 1004))
        api.QueryUnbiasedInterruptTimePrecise.side_effect = lambda p: setattr(p._obj, "value", next(ticks))
        api.QueryInterruptTimePrecise.side_effect = lambda p: setattr(p._obj, "value", 2001)
        with (patch.object(sys, "platform", "win32"),
              patch.object(clock.ctypes, "WinDLL", create=True, return_value=api)):
            observer = clock.ClockObserver()
            sample = observer.sample()
        self.assertEqual(sample["boot_time_ns"], 200100)
        self.assertEqual((sample["monotonic_ns"], sample["monotonic_end_ns"]), (100000, 100400))

        def windows(plan, rows, projected):
            plan.update(platform=clock.WINDOWS, host_clock=dict(observer.identity))
            plan["configuration"]["study"] = "windows-mixed"

        def suspended(plan, rows, projected):
            windows(plan, rows, projected)
            rows[-1]["host_clock"]["boot_time_ns"] += 10**9

        def substituted(plan, rows, projected):
            windows(plan, rows, projected)
            plan["host_clock"]["monotonic_implementation"] = "QueryPerformanceCounter"

        self.assertTrue(self.run_case(windows)["clock_consistency_passed"])
        with self.assertRaisesRegex(ValueError, "suspension"):
            self.run_case(suspended)
        with self.assertRaisesRegex(ValueError, "clock identity"):
            self.run_case(substituted)

    def run_case(self, mutate=None):
        plan, primary, projected = fixture()
        if mutate:
            mutate(plan, primary, projected)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "plan.json").write_text(json.dumps(plan))
            for name, values in (("observations.jsonl", primary), ("process-observations.jsonl", projected)):
                (directory / name).write_text("".join(json.dumps(row) + "\n" for row in values))
            return clock.replay(directory)

    def test_coherent_projection_never_qualifies_release_or_clock_authenticity(self):
        result = self.run_case()
        self.assertTrue(result["clock_consistency_passed"])
        self.assertEqual(result["primary_records"], 9)
        self.assertEqual(result["projected_process_records"], 7)
        self.assertFalse(result["host_suspend_audit_qualified"])
        self.assertFalse(result["clock_witness_authenticity_verified"])
        self.assertFalse(result["release_qualified"])

    def test_continuous_sleep_jump_cannot_hide_behind_monotonic_elapsed(self):
        def sleep(_plan, rows, _process):
            for row in rows[3:]:
                row["host_clock"]["boot_time_ns"] += 60 * 10**9

        with self.assertRaisesRegex(ValueError, "offset changed"):
            self.run_case(sleep)

    def test_elapsed_acceleration_rejected_even_when_both_journals_agree(self):
        def fake(_plan, rows, process):
            for row in rows:
                if row["elapsed_seconds"] >= 3.5:
                    row["elapsed_seconds"] *= 100
            for row in process:
                if row["elapsed_seconds"] >= 3.5:
                    row["elapsed_seconds"] *= 100

        with self.assertRaisesRegex(ValueError, "elapsed disagrees"):
            self.run_case(fake)

    def test_wall_steps_are_retained_for_review_instead_of_called_sleep(self):
        def correction(_plan, rows, _process):
            for row in rows[3:]:
                row["host_clock"]["wall_time_ns"] -= 120 * 10**9

        result = self.run_case(correction)
        self.assertTrue(result["wall_clock_reversed"])
        self.assertGreater(result["maximum_adjacent_wall_offset_change_ns"], 100 * 10**9)
        self.assertTrue(result["wall_clock_adjustment_review_pending"])
        self.assertFalse(result["host_suspend_audit_qualified"])

    def test_clock_brackets_account_for_non_simultaneous_reads(self):
        def delayed(_plan, rows, _process):
            for row in rows:
                row["host_clock"]["boot_time_ns"] += 900_000
                row["host_clock"]["monotonic_end_ns"] += 1_000_000

        self.assertTrue(self.run_case(delayed)["clock_consistency_passed"])

    def test_reverse_monotonic_or_long_clock_read_fails(self):
        for key, value in (("monotonic_end_ns", 1), ("monotonic_end_ns", 10**12 + 20 * 10**9)):

            def bad(_plan, rows, _process, key=key, value=value):
                rows[0]["host_clock"][key] = value

            with self.assertRaises(ValueError):
                self.run_case(bad)

    def test_missing_legacy_bracket_or_continuous_counter_fails(self):
        for key in ("monotonic_end_ns", "boot_time_ns"):

            def legacy(_plan, rows, _process, key=key):
                rows[0]["host_clock"].pop(key)

            with self.assertRaisesRegex(ValueError, "bracketed"):
                self.run_case(legacy)

    def test_null_boolean_and_negative_witnesses_fail(self):
        for value in (None, True, -1, 1.5):

            def bad(_plan, rows, _process, value=value):
                rows[0]["host_clock"]["boot_time_ns"] = value

            with self.assertRaisesRegex(ValueError, "witness"):
                self.run_case(bad)

    def test_clock_identity_or_shortened_acceptance_fails(self):
        for change in ({"continuous_source": "CLOCK_BOOTTIME"}, {"timebase_denom": 0}, {"timebase_numer": True}):

            def bad(plan, _rows, _process, change=change):
                plan["host_clock"].update(change)

            with self.assertRaisesRegex(ValueError, "identity"):
                self.run_case(bad)

        def short(plan, _rows, _process):
            plan["configuration"]["purpose"] = "acceptance"

        with self.assertRaisesRegex(ValueError, "shortened"):
            self.run_case(short)

    def test_exact_projection_detects_missing_extra_or_changed_records(self):
        def remove(_plan, _rows, process):
            process.pop(2)

        def extra(_plan, _rows, process):
            process.append({"sequence": len(process), "kind": "complete", "elapsed_seconds": 61})

        def change(_plan, _rows, process):
            process[2]["number"] = 2

        def elapsed(_plan, _rows, process):
            process[1]["elapsed_seconds"] += 0.01

        for mutate in (remove, extra, change, elapsed):
            with self.assertRaises(ValueError):
                self.run_case(mutate)

    def test_worker_and_actor_pid_disagreement_fails(self):
        for role in ("worker", "node-0", "python-5"):

            def bad(_plan, _rows, process, role=role):
                process[1]["processes"][role]["pid"] = 9999

            with self.assertRaisesRegex(ValueError, "PID differs"):
                self.run_case(bad)

    def test_missing_final_or_records_after_final_fail(self):
        def missing(_plan, rows, _process):
            rows.pop()

        def after(_plan, rows, _process):
            last = copy.deepcopy(rows[-1])
            last["sequence"] += 1
            rows.append(last)

        for mutate in (missing, after):
            with self.assertRaises(ValueError):
                self.run_case(mutate)

    def test_maintenance_clock_exceeds_thirty_seconds_despite_forged_elapsed(self):
        def pause(_plan, rows, _process):
            for row in rows[4:]:
                for key in row["host_clock"]:
                    row["host_clock"][key] += 40 * 10**9

        with self.assertRaises(ValueError):
            self.run_case(pause)

    def test_duplicate_nonfinite_and_truncated_json_fail(self):
        for raw in (b'{"sequence":0,"sequence":0}', b'{"value":NaN}', b'{"value":1e309}'):
            with self.assertRaises(ValueError):
                clock.decode(raw)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "journal.jsonl"
            path.write_bytes(b'{"sequence":0}')
            with self.assertRaisesRegex(ValueError, "truncated"):
                list(clock.rows(path, 1024))

    def test_input_drift_cannot_produce_success(self):
        real = clock.digest
        count = 0

        def changed(path):
            nonlocal count
            count += 1
            return "0" * 64 if count > 3 else real(path)

        with patch.object(clock, "digest", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "input drift"):
                self.run_case()

    def test_real_owned_clock_has_positive_continuous_counter_and_brackets(self):
        observer = clock.ClockObserver()
        first, second = observer.sample(), observer.sample()
        self.assertGreater(first["boot_time_ns"], 0)
        self.assertGreaterEqual(second["monotonic_ns"], first["monotonic_end_ns"])
        self.assertGreaterEqual(second["boot_time_ns"], first["boot_time_ns"])
        self.assertLessEqual(first["monotonic_ns"], first["monotonic_end_ns"])

    def test_cli_failure_is_retained_and_output_cannot_be_replaced(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "plan.json").write_text("{}")
            output = root / "result.json"
            command = [
                sys.executable,
                "-I",
                str(Path(clock.__file__).resolve()),
                "--directory",
                str(root),
                "--output",
                str(output),
            ]
            result = subprocess.run(command, capture_output=True)
            self.assertEqual(result.returncode, 1)
            receipt = output.read_bytes()
            self.assertFalse(json.loads(receipt)["clock_consistency_passed"])
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
            self.assertEqual(receipt, output.read_bytes())


if __name__ == "__main__":
    unittest.main()
