"""Check bounded diagnostic projection without treating samples as cohorts."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from node_memory_compare import summarize


def sample(index):
    return {
        "status": "ok",
        "elapsed_seconds": index * 0.1,
        "resources": {
            "schema": "cigar.node-resources.v1",
            "pid": 42,
            "harness": {"tickets": 0, "contexts": 0, "rendered_bytes": 0},
            "memory_bytes": {
                "rss": 100 + index,
                "heapUsed": 20 + index % 2,
                "heapTotal": 50,
                "external": 30,
                "arrayBuffers": 10,
            },
            "active_resources": {"PipeWrap": 2},
        },
    }


class NodeComparisonTests(unittest.TestCase):
    def project(self, rows, mode="cycle", active_seconds=None, rpc_interval=None):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "observations.jsonl"
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            return summarize(path, mode, active_seconds, rpc_interval)

    def test_natural_extrema_and_actual_cycles(self):
        result = self.project([sample(index) for index in range(8)])
        self.assertEqual(result["successful_cycles"], 7)
        self.assertEqual(result["natural_heap_decreases"], 3)
        self.assertEqual(result["metrics"]["rss"]["max_bytes"], 107)
        self.assertEqual(result["resource_maxima"], {"PipeWrap": 2})
        self.assertFalse(result["root_cause_confirmed"])
        self.assertFalse(result["independent_samples"])
        self.assertFalse(result["release_qualified"])

    def test_gc_pressure_forced_and_partial_observation_refused(self):
        for defect in ("forced", "observer_closed", "oversized_batches", "partial"):
            rows = [sample(index) for index in range(4)]
            for row in rows:
                row["resources"]["natural_gc"] = {
                    "schema": "cigar.node-natural-gc.v1",
                    "forced": 0,
                    "observer_closed": False,
                    "oversized_batches": 0,
                    "entries": 2,
                }
            if defect == "partial":
                del rows[-1]["resources"]["natural_gc"]
            else:
                rows[-1]["resources"]["natural_gc"][defect] = 1
            with self.assertRaises(ValueError):
                self.project(rows)

    def test_cooldown_counts_actual_traffic_and_refuses_resume(self):
        rows = [sample(index) for index in range(4)]
        for index, row in enumerate(rows):
            row.update(
                phase="active" if index < 2 else "cooldown",
                completed_cycles=min(index, 2),
                last_cycle=None
                if index == 0
                else {"started_seconds": 0.01, "completed_seconds": 0.02},
            )
        result = self.project(rows)
        self.assertEqual(result["successful_cycles"], 2)
        self.assertEqual(result["phases"]["cooldown"]["first_cycles"], 2)
        rows[-1]["completed_cycles"] = 3
        with self.assertRaises(ValueError):
            self.project(rows)
        rows[-1]["completed_cycles"] = 2
        rows[-1]["phase"] = "active"
        with self.assertRaises(ValueError):
            self.project(rows)

    def test_partial_and_impossible_traffic_intervals_refused(self):
        rows = [sample(index) for index in range(4)]
        rows[-1]["completed_cycles"] = 2
        with self.assertRaises(ValueError):
            self.project(rows)
        for index, row in enumerate(rows):
            row.update(
                phase="active",
                completed_cycles=index,
                last_cycle=None
                if index == 0
                else {"started_seconds": 0.01, "completed_seconds": 100},
            )
        with self.assertRaises(ValueError):
            self.project(rows)

    def test_idle_never_claims_cycles(self):
        self.assertEqual(
            self.project([sample(index) for index in range(4)], "idle")[
                "successful_cycles"
            ],
            0,
        )

    def test_process_replacement_rejected(self):
        rows = [sample(index) for index in range(4)]
        rows[-1]["resources"]["pid"] = 43
        with self.assertRaises(ValueError):
            self.project(rows)

    def test_retained_context_rejected(self):
        rows = [sample(index) for index in range(4)]
        rows[-1]["resources"]["harness"]["contexts"] = 1
        with self.assertRaises(ValueError):
            self.project(rows)

    def test_transport_requires_known_retention_then_acknowledged_release(self):
        rows = [sample(index) for index in range(4)]
        for index, row in enumerate(rows):
            released = index >= 2
            row.update(
                phase="cooldown" if released else "active",
                completed_cycles=min(index, 2),
                last_cycle=None
                if index == 0
                else {"started_seconds": 0.01, "completed_seconds": 0.02},
                transport_control={
                    "prepared": True,
                    "released": released,
                    "rendered_bytes": 100,
                },
            )
            if not released:
                row["resources"]["harness"] = {
                    "tickets": 1,
                    "contexts": 1,
                    "rendered_bytes": 100,
                }
        self.assertEqual(self.project(rows, "transport")["successful_cycles"], 2)
        for defect in ("retained", "uncertain", "unprepared", "payload"):
            broken = json.loads(json.dumps(rows))
            if defect == "retained":
                broken[-1]["resources"]["harness"]["tickets"] = 1
            if defect == "uncertain":
                broken[-1]["transport_control"]["released"] = False
            if defect == "unprepared":
                broken[0]["transport_control"]["prepared"] = False
            if defect == "payload":
                broken[0]["transport_control"]["rendered_bytes"] = 101
            with self.assertRaises(ValueError):
                self.project(broken, "transport")

    def test_missing_or_failed_samples_rejected(self):
        with self.assertRaises(ValueError):
            self.project([sample(0)])
        rows = [sample(index) for index in range(4)]
        rows[-1]["status"] = "error"
        with self.assertRaises(ValueError):
            self.project(rows)

    def test_registered_slots_bind_actual_count_clock_and_missed_admissions(self):
        rows = [sample(index) for index in range(4)]
        for index, row in enumerate(rows):
            count = min(index, 2)
            row.update(
                phase="active" if index < 2 else "cooldown",
                completed_cycles=count,
                last_cycle=None
                if count == 0
                else {
                    "started_seconds": (count - 1) * 0.1 + 0.001,
                    "completed_seconds": (count - 1) * 0.1 + 0.002,
                },
                rpc_schedule={
                    "period_seconds": 0.1,
                    "last_slot": count - 1,
                    "admitted": count,
                    "missed": 0,
                },
            )
        self.assertEqual(self.project(rows, "cycle", 0.2, 0.1)["successful_cycles"], 2)
        with self.assertRaises(ValueError):
            self.project(rows, "cycle", 0.2, None)
        for key in ("admitted", "missed", "last_slot", "period_seconds"):
            broken = json.loads(json.dumps(rows))
            broken[-1]["rpc_schedule"][key] += 1
            with self.assertRaises(ValueError):
                self.project(broken, "cycle", 0.2, 0.1)

    def test_clock_regression_rejected(self):
        rows = [sample(index) for index in range(4)]
        rows[-1]["elapsed_seconds"] = 0.0
        with self.assertRaises(ValueError):
            self.project(rows)


if __name__ == "__main__":
    unittest.main()
