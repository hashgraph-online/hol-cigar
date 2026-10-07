"""Synthetic admission negatives; no native owner or successful seal is claimed."""
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import compact_workflow_control as subject
from durable_acceptance_resources import monitor, publish


class ClosedSealTests(unittest.TestCase):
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

    def scenario(self, root):
        (root / "resources").mkdir(mode=0o700)
        (root / "source").mkdir(mode=0o700)
        database = root / "source/broker.sqlite3"
        subject.private_bytes(database, b"synthetic database admission bytes", 1024)
        terminal = {"operation": "terminal", "role": "native-initial", "pid": 123,
                    "birth_id": "synthetic-not-os-evidence", "returncode": -9}
        subject.private_bytes(root / "resources/request-0000.json", subject.encoded(terminal), 16384)
        subject.private_bytes(root / "resources/response-0000.json", subject.encoded({"status": "ok"}), 16384)
        arguments = {key: value for key, value in terminal.items() if key != "operation"}
        arguments["terminal_serial"] = 0
        value = {"output": str(root), "storage_bounds": {"max_database_bytes": 1024},
                 "recipe": {}, "domain": "synthetic"}
        return value, arguments, database, Path(str(database) + "-journal")

    def test_unsafe_sidecars_refuse_before_independent_copy(self):
        for kind in ("nonempty", "symlink", "hardlink", "permissions", "fifo", "wal", "shm"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                value, arguments, database, journal = self.scenario(root)
                if kind == "symlink":
                    journal.symlink_to(database)
                elif kind == "hardlink":
                    os.link(database, journal)
                elif kind == "fifo":
                    os.mkfifo(journal, 0o600)
                elif kind in ("wal", "shm"):
                    subject.private_bytes(Path(str(database) + "-" + kind), b"", 1)
                else:
                    subject.private_bytes(journal, b"x" if kind == "nonempty" else b"", 1)
                    if kind == "permissions":
                        journal.chmod(0o644)
                before = database.read_bytes()
                with patch.object(subject, "snapshot") as copied:
                    with self.assertRaises(ValueError):
                        subject.seal(value, arguments)
                    copied.assert_not_called()
                self.assertEqual(database.read_bytes(), before)
                self.assertTrue(os.path.lexists(journal) or kind in ("wal", "shm"))

    def test_wrong_original_terminal_refuses_before_database_read(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            value, arguments, database, journal = self.scenario(root)
            arguments["birth_id"] = "substituted-synthetic-birth"
            database.unlink()
            with self.assertRaisesRegex(ValueError, "OriginalTerminalAcknowledgementRequired"):
                subject.seal(value, arguments)
            self.assertFalse((root / "sealing").exists())

    def test_drift_during_copy_refuses_without_deleting_journal(self):
        for kind in ("journal", "database", "wal"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                value, arguments, database, journal = self.scenario(root)
                subject.private_bytes(journal, b"", 1)

                def changed_copy(config):
                    # Deliberate unqualified seam; never a successful-state proof.
                    if kind == "journal":
                        journal.write_bytes(b"x")
                    elif kind == "database":
                        database.write_bytes(b"changed synthetic database")
                    else:
                        subject.private_bytes(Path(str(database) + "-wal"), b"", 1)
                    return {"status": "verified-development-evidence", "decoder": {"sequence": 20}}

                with patch.object(subject, "expected_state", return_value={}), patch.object(subject, "snapshot", side_effect=changed_copy):
                    with self.assertRaises(ValueError):
                        subject.seal(value, arguments)
                self.assertTrue(journal.exists())
                self.assertTrue((root / "sealing/native-initial/before.json").exists())
                self.assertFalse((root / "sealing/native-initial/result.json").exists())
