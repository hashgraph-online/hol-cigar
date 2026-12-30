"""Execute paired actor snapshot admission without SDK or native startup."""

import json
from pathlib import Path
import subprocess
import unittest

from durable_update_actor import snapshot_label
from benchmark_test_executables import node_executable


ACTOR = Path(__file__).with_name("durable_update_actor.mjs")


class PhaseLabels(unittest.TestCase):
    def node(self, phases):
        return subprocess.run(
            [node_executable(), str(ACTOR), "--snapshot-label-test", json.dumps(phases)],
            input=b"", capture_output=True, timeout=5, check=False,
        )

    def test_phase_end_labels_match_registered_expectations(self):
        phases = ["steady", "maintenance", "pressure"]
        expected_keys = ["steady", "maintenance", "storage-pressure"]
        self.assertEqual([snapshot_label(phase) for phase in phases], expected_keys)
        observed = self.node(phases)
        self.assertEqual(observed.returncode, 0, observed.stderr)
        self.assertEqual(json.loads(observed.stdout), expected_keys)
        self.assertEqual(phases, ["steady", "maintenance", "pressure"])

    def test_final_closed_label_preserved(self):
        self.assertEqual(snapshot_label("restored-closed"), "restored-closed")
        observed = self.node(["restored-closed"])
        self.assertEqual(observed.returncode, 0, observed.stderr)
        self.assertEqual(json.loads(observed.stdout), ["restored-closed"])

    def test_unknown_warmup_and_non_string_refused(self):
        for phase in ("warmup", "storage-pressure", "unknown", "", None, True, 1, [], {}):
            with self.subTest(phase=phase):
                with self.assertRaisesRegex(ValueError, "UnknownSnapshotPhase"):
                    snapshot_label(phase)
                observed = self.node([phase])
                self.assertNotEqual(observed.returncode, 0)
                self.assertIn(b"UnknownSnapshotPhase", observed.stderr)
                self.assertEqual(observed.stdout, b"")

    def test_node_non_array_test_payload_refused(self):
        observed = self.node("pressure")
        self.assertNotEqual(observed.returncode, 0)
        self.assertIn(b"SnapshotLabelTestArrayRequired", observed.stderr)
        self.assertEqual(observed.stdout, b"")


if __name__ == "__main__":
    unittest.main()
