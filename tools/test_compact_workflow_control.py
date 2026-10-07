"""Private resource publication and profile admission; no native execution."""
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import compact_workflow_control as subject
from durable_acceptance_resources import monitor, publish


class PrivateControlTests(unittest.TestCase):
    def test_private_resource_publication_has_original_private_metadata(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary).resolve() / "response-0000.json"
            publish(target, {"status": "ok"}, private=True)
            self.assertEqual(target.read_bytes(), b'{"status":"ok"}\n')
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual(target.stat().st_nlink, 1)
            self.assertFalse(target.with_name(target.name + ".pending").exists())
            _, body = subject.read_bound(target, 16384, time.monotonic() + 5, body=True)
            self.assertEqual(body, b'{"status":"ok"}\n')
            with self.assertRaises(FileExistsError):
                publish(target, {"status": "replacement"}, private=True)
            self.assertEqual(target.read_bytes(), b'{"status":"ok"}\n')

    def test_default_resource_publication_preserves_legacy_mode_and_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary).resolve() / "legacy.json"
            previous = os.umask(0o022)
            try:
                publish(target, {"status": "ok"})
            finally:
                os.umask(previous)
            self.assertEqual(target.read_bytes(), b'{"status":"ok"}\n')
            self.assertEqual(target.stat().st_mode & 0o777, 0o644)
            self.assertEqual(target.stat().st_nlink, 1)

    def test_unknown_private_resource_profile_refuses_before_observation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            specification = {"interval_ns": 100000000, "max_gap_ns": 5000000000,
                "max_records": 10000, "max_bytes": 32 * 1024**2, "deadline_ns": 310000000000,
                "pressure": {}, "actor_pid": 123, "actor_executable": {},
                "private_control_profile": "unknown-profile"}
            publish(root / "monitor-config.json", specification, private=True)
            with patch("durable_acceptance_resources.ExecutableObserver") as observer:
                with self.assertRaisesRegex(ValueError, "PrivateResourceControlProfileRequired"):
                    monitor(root)
                observer.assert_not_called()
