"""Independent real-process guards for release command ownership and deadlines."""
from __future__ import annotations

import importlib.util
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parents[1] / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = load("development_sdk_archives")
qualification = load("installed_sdk_qualification")


@unittest.skipUnless(os.name == "posix", "POSIX private process-group checks")
class CommandOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.output = Path(self.temporary.name).resolve()
        self.owners = []
        self.signals = []
        self.private_groups = set()
        self.spawn = subprocess.Popen
        self.killpg = os.killpg

    def tearDown(self):
        # A test never leaves a process owner alive. Descendant fixtures also
        # terminate on their own within three seconds if an old runner fails.
        for owner in self.owners:
            if owner.returncode is None:
                if owner.pid in self.private_groups:
                    self.killpg(owner.pid, signal.SIGKILL)
                owner.wait(timeout=5)
        self.temporary.cleanup()

    def start(self, *args, **kwargs):
        self.assertIs(kwargs.get("start_new_session"), True)
        owner = self.spawn(*args, **kwargs)
        self.owners.append(owner)
        # Popen completes setsid before exec and before returning the owned
        # handle. A fast exited owner can already reject getpgid on Darwin.
        self.private_groups.add(owner.pid)
        try:
            self.assertEqual(os.getpgid(owner.pid), owner.pid)
        except ProcessLookupError:
            self.assertIsNone(owner.returncode)
        return owner

    def guarded_signal(self, group, requested_signal):
        self.assertEqual(len(self.owners), 1)
        owner = self.owners[0]
        # Observe the actual Popen state at the syscall boundary, rather than
        # inferring ownership from a stored PID or from a receipt alone.
        self.signals.append((group, owner.returncode))
        self.assertIsNone(owner.returncode, "runner signaled after reaping its owner")
        self.assertEqual(group, owner.pid)
        self.assertIn(group, self.private_groups)
        try:
            self.assertEqual(os.getpgid(owner.pid), owner.pid)
        except ProcessLookupError:
            # ESRCH for an unreaped exited leader does not release its PID or
            # the private group still held by its descendants. No wait/poll has
            # occurred; the launch-established witness remains reserved.
            self.assertIsNone(owner.returncode)
        return self.killpg(group, requested_signal)

    def command(self, code):
        return [str(Path(sys.executable).resolve()), "-I", "-B", "-c", code]

    def run_qualification(self, code, timeout=1):
        attempts = []
        with patch.object(subprocess, "Popen", side_effect=self.start), patch.object(os, "killpg", side_effect=self.guarded_signal):
            with self.assertRaises(qualification.QualificationError):
                qualification.run(self.command(code), self.output, qualification.clean_environment(self.output),
                                  self.output / "command.log", attempts, timeout=timeout)
        self.assertEqual(len(attempts), 1)
        self.assertIsNotNone(self.owners[0].returncode)
        self.assertEqual(attempts[0]["returncode"], self.owners[0].returncode)
        return attempts[0]

    def test_builder_nonzero_exit_never_signals_reaped_owner(self):
        receipt = {"commands": [], "release_qualified": False}
        runner = builder.Commands(self.output, receipt)
        with patch.object(subprocess, "Popen", side_effect=self.start), patch.object(os, "killpg", side_effect=self.guarded_signal):
            with self.assertRaises(builder.BuildError):
                runner.run("nonzero", self.command("print('retained'); raise SystemExit(7)"), self.output)
        self.assertEqual(self.signals, [])
        self.assertEqual(receipt["commands"][0]["exit_code"], 7)
        self.assertEqual((self.output / "nonzero.log").read_bytes(), b"retained\n")

    def test_inherited_stdout_obeys_total_deadline_before_owner_reap(self):
        # The leader exits immediately. Its child keeps the pipe open. The
        # runner must retain the zombie leader's PID reservation until cleanup.
        code = "import os,time; child=os.fork(); time.sleep(3) if child==0 else None; os._exit(0)"
        started = time.monotonic()
        result = self.run_qualification(code)
        self.assertLess(time.monotonic() - started, 2.5)
        self.assertTrue(result["timed_out"])
        self.assertEqual(len(self.signals), 1)
        self.assertIsNone(self.signals[0][1])

    def test_descendant_overflow_signals_before_reaping_exited_leader(self):
        code = (
            "import os,time; child=os.fork(); "
            "exec('time.sleep(0.15); os.write(1,b\"x\"*16384); time.sleep(1); os._exit(0)' "
            "if child==0 else 'os._exit(0)')"
        )
        with patch.object(qualification, "MAX_LOG", 64):
            result = self.run_qualification(code, timeout=2)
        self.assertTrue(result["log_overflow"])
        self.assertEqual((self.output / "command.log").stat().st_size, 64)
        self.assertEqual(len(self.signals), 1)
        self.assertIsNone(self.signals[0][1])
        self.assertEqual(result["reader_errors"], [])
        self.assertEqual(result["cleanup_errors"], [])

    def test_stdout_eof_does_not_reset_process_exit_deadline(self):
        result = self.run_qualification("import os,time; os.close(1); os.close(2); time.sleep(3)")
        self.assertTrue(result["timed_out"])
        self.assertEqual(len(self.signals), 1)
        self.assertLess(result["elapsed_seconds"], 2.5)

    def test_qualifier_nonzero_exit_keeps_raw_failure_without_signals(self):
        result = self.run_qualification("print('retained'); raise SystemExit(7)")
        self.assertEqual(result["returncode"], 7)
        self.assertEqual(self.signals, [])
        self.assertEqual((self.output / "command.log").read_bytes(), b"retained\n")


if __name__ == "__main__":
    unittest.main()
