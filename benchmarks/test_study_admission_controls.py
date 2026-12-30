"""Metadata-only real-file tests; no process or work admission authority."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest

import durable_acceptance_resources as resources
import provider_actor_gate as gates


class StudyAdmissionControlTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.root.chmod(0o700)
        self.value = {"schema": "metadata-only", "payload": ["x" * 6000 for _ in range(3)]}
        self.path = self.root / "study-monitor-admission.json"
        gates.publish(self.path, self.value)

    def test_large_admission_retained_small_release_control(self) -> None:
        descriptor = resources.recorded_study_admission(self.root, time.monotonic() + 5)
        self.assertGreater(descriptor["bytes"], 16384)
        resources.publish(self.root / "study-monitor-input.json", {"admission": descriptor, "acceptance_authenticated": False}, private=True)
        value = json.loads((self.root / "study-monitor-input.json").read_bytes())
        self.assertEqual(value["admission"], descriptor)
        self.assertEqual(json.loads(self.path.read_bytes()), self.value)
        self.assertLess((self.root / "study-monitor-input.json").stat().st_size, 16384)

    def test_inline_admission_still_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "^ResourceControlBound$"):
            resources.publish(self.root / "oversized-control.json", {"admission": self.value}, private=True)
        self.assertFalse((self.root / "oversized-control.json").exists())

    def test_public_mode_admission_refused(self) -> None:
        os.chmod(self.path, 0o644)
        with self.assertRaisesRegex(ValueError, "^PrivateStudyAdmissionRecordRequired$"):
            resources.recorded_study_admission(self.root, time.monotonic() + 5)

    def test_expired_descriptor_deadline_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "InventoryDeadline"):
            resources.recorded_study_admission(self.root, time.monotonic() - 1)


if __name__ == "__main__":
    unittest.main()
