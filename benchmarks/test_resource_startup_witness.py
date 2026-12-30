# Real original monitor startup/cleanup witnesses; POSIX only, no SDK/native work.
from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import tempfile
import time
from typing import Any
import unittest
from unittest.mock import patch

import durable_acceptance_resources as resources
from durable_acceptance import MAX_RUNTIME_FILE, binding
from process_observer import ProcessObserver


class ResourceStartupWitnessTests(unittest.TestCase):
    def setUp(self) -> None:
        records = os.environ.get("CIGAR_RESOURCE_STARTUP_RECORDS")
        if records is None:
            temporary = tempfile.TemporaryDirectory()
            self.addCleanup(temporary.cleanup)
            parent = Path(temporary.name).resolve()
        else:
            parent = Path(records)
            self.assertTrue(parent.is_absolute() and parent.resolve(strict=True) == parent)
            self.assertTrue(parent.is_dir() and not parent.is_symlink())
        self.root = Path(tempfile.mkdtemp(prefix="monitor-start-", dir=parent)).resolve()
        self.directory = self.root / "resources"
        self.python = str(resources.ExecutableObserver().executable(os.getpid()))
        self.executable = binding(Path(self.python), maximum=MAX_RUNTIME_FILE)
        self.original_spawn = subprocess.Popen
        self.handles: list[subprocess.Popen[bytes]] = []
        self.identities: list[dict[str, Any]] = []
        self.streams: list[Any] = []
        self.pause = False
        self.collide = False
        self.failure: resources.ResourceStartFailure | None = None

    def specification(self, interval_ns: int) -> dict[str, Any]:
        return {"interval_ns": interval_ns, "max_gap_ns": 5_000_000_000,
                "max_records": 10000, "max_bytes": 32 * 1024**2,
                "deadline_ns": 30_000_000_000, "actor_pid": os.getpid(),
                "actor_executable": self.executable,
                "pressure": {"specification": {"timeout_ns": 1_000_000_000},
                             "output": str(self.root / "unused-pressure")}}

    def observed_spawn(self, *args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        expected = [self.python, "-I", "-B", str(Path(resources.__file__).resolve()), "--monitor", str(self.directory)]
        self.assertEqual(args[0], expected)
        if self.collide:
            path = self.directory / "monitor-startup-failure.json"
            with path.open("xb") as stream:
                stream.write(b"Existing owned receipt conflict; do not overwrite.\n")
            path.chmod(0o600)
        child = self.original_spawn(*args, **kwargs)
        self.handles.append(child)
        self.streams.extend((kwargs["stdout"], kwargs["stderr"]))
        birth = ProcessObserver().birth(child.pid)
        self.identities.append({"pid": child.pid, "birth_id": birth, "command": expected})
        if self.pause:
            os.kill(child.pid, signal.SIGSTOP)
        return child

    def failed_client(self, interval_ns: int) -> resources.ResourceStartFailure:
        started = time.monotonic()
        with patch.object(subprocess, "Popen", self.observed_spawn):
            with self.assertRaises(resources.ResourceStartFailure) as observed:
                resources.ResourceClient(self.directory, self.specification(interval_ns), python=self.python, private_controls=True)
        self.failure = observed.exception
        self.assertGreaterEqual(time.monotonic() - started, 5)
        self.assertIsInstance(self.failure.__cause__, ValueError)
        self.assertEqual(str(self.failure.__cause__), "ResourceControlDeadline")
        self.assertEqual(self.failure.witness["error_class"], "ValueError")
        self.assertEqual(len(self.handles), 1)
        self.assertIsNotNone(self.handles[0].returncode)
        self.assertEqual(self.failure.witness["pid"], self.handles[0].pid)
        self.assertEqual(self.failure.witness["returncode"], self.handles[0].returncode)
        self.assertIs(self.failure.witness["cleanup_complete"], True)
        self.assertTrue(all(stream.closed for stream in self.streams))
        return self.failure

    def test_original_monitor_success_does_not_emit_failure_receipt(self) -> None:
        with patch.object(subprocess, "Popen", self.observed_spawn):
            client = resources.ResourceClient(self.directory, self.specification(100_000_000), python=self.python, private_controls=True)
        try:
            self.assertEqual(client.ready["monitor"]["pid"], self.handles[0].pid)
            self.assertEqual(client.ready["monitor"]["birth_id"], self.identities[0]["birth_id"])
        finally:
            outcome = client.close()
        self.assertTrue(outcome["observations_complete"])
        self.assertEqual(outcome["monitor_terminal"], {"pid": self.handles[0].pid, "returncode": 0})
        self.assertFalse((self.directory / "monitor-startup-failure.json").exists())
        self.assertTrue(all(stream.closed for stream in self.streams))

    def test_early_original_exit_witness_is_persisted_private(self) -> None:
        failure = self.failed_client(0)
        self.assertEqual(self.handles[0].returncode, 1)
        path = self.directory / "monitor-startup-failure.json"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(json.loads(path.read_bytes()), failure.witness)
        self.assertNotIn("birth_id", failure.witness)
        self.assertLessEqual(path.stat().st_size, 16 * 1024)

    def test_real_original_deadline_child_is_killed_reaped_and_recorded(self) -> None:
        self.pause = True
        failure = self.failed_client(100_000_000)
        self.assertEqual(self.handles[0].returncode, -signal.SIGKILL)
        self.assertEqual(json.loads((self.directory / "monitor-startup-failure.json").read_bytes()), failure.witness)
        self.assertNotIn("birth_id", failure.witness)

    def test_receipt_conflict_preserves_original_failure_and_existing_bytes(self) -> None:
        self.collide = True
        failure = self.failed_client(0)
        self.assertEqual(self.handles[0].returncode, 1)
        path = self.directory / "monitor-startup-failure.json"
        self.assertEqual(path.read_bytes(), b"Existing owned receipt conflict; do not overwrite.\n")
        self.assertEqual(failure.witness["receipt_write_error_class"], "FileExistsError")
        pending = path.with_name(path.name + ".pending")
        expected = {key: value for key, value in failure.witness.items() if key != "receipt_write_error_class"}
        self.assertEqual(json.loads(pending.read_bytes()), expected)
        self.assertEqual(stat.S_IMODE(pending.stat().st_mode), 0o600)

    def tearDown(self) -> None:
        required = False
        for child in self.handles:
            if child.poll() is None:
                required = True
                child.kill()
            child.wait(timeout=5)
        proof = {"case": self._testMethodName, "identities": self.identities, "terminals": [{"pid": child.pid, "returncode": child.returncode} for child in self.handles],
                 "fixture_cleanup_required": required,
                 "original_witness": None if self.failure is None else self.failure.witness,
                 "scope": "Observed live births belong only to synthetic test fixture; production witness invents no birth or cause"}
        raw = (json.dumps(proof, indent=2) + "\n").encode()
        self.assertLessEqual(len(raw), 16 * 1024)
        with (self.root / "fixture-original-terminal.json").open("xb") as stream:
            stream.write(raw)
        self.assertFalse(required, "Production original child cleanup was incomplete")


if __name__ == "__main__":
    unittest.main()
