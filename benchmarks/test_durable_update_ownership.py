"""Owned synthetic Python processes only; no SDK, worker or timing qualification."""

from __future__ import annotations

import json
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import durable_update_ownership as subject
import durable_update_producer as producer


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.owners = []
        self.signals = []
        self.original_spawn = subprocess.Popen
        self.original_signal = os.killpg

    def spawn(self, *args, **kwargs):
        self.assertIs(kwargs["start_new_session"], True)
        process = self.original_spawn(*args, **kwargs)
        self.owners.append(process)
        return process

    def signal_owned(self, group, value):
        owner = self.owners[-1]
        self.assertIsNone(owner.returncode, "no signal after owner was reaped")
        self.assertEqual(group, owner.pid)
        self.assertEqual(value, signal.SIGKILL)
        reserved = os.waitid(os.P_PID, owner.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        self.assertTrue(reserved is None or reserved.si_pid == owner.pid)
        self.signals.append((group, value))
        self.original_signal(group, value)

    def run_case(self, body, *, payload=b"{}", timeout=1, stdout_limit=65536):
        with (
            patch.object(subject.subprocess, "Popen", side_effect=self.spawn),
            patch.object(subject.os, "killpg", side_effect=self.signal_owned),
        ):
            return subject.run_actor(
                [sys.executable, "-I", "-B", "-c", body],
                payload,
                self.root,
                timeout=timeout,
                stdout_limit=stdout_limit,
            )

    def test_normal_and_nonzero_terminal_status_before_first_wait(self):
        result = self.run_case("import sys;sys.stdin.buffer.read();print('{}')")
        self.assertTrue(result["complete"], result)
        self.assertEqual(result["returncode"], 0)
        self.assertTrue(result["reservation_checked_before_signal"])
        self.assertEqual(result["actor_returncode"], 0)
        self.assertEqual(result["supervisor_returncode"], -signal.SIGKILL)
        self.assertIsNone(result["reservation_terminal_status"])
        self.assertNotEqual(result["actor_pid"], result["supervisor_pid"])
        # Every run owns a new directory; never overwrite prior raw evidence.
        self.root = self.root / "nonzero"
        self.root.mkdir()
        result = self.run_case(
            "import sys;sys.stdin.buffer.read();print('partial',flush=True);sys.exit(7)"
        )
        self.assertFalse(result["complete"])
        self.assertEqual(result["returncode"], 7)
        self.assertTrue(result["cleanup_complete"], result)
        self.assertEqual(result["primary_error"], "ActorExitNonzero")
        self.assertEqual(result["actor_returncode"], 7)
        self.assertEqual(result["supervisor_returncode"], -signal.SIGKILL)
        self.assertIn(b"partial", (self.root / "raw.json").read_bytes())

    def test_blocked_stdin_total_deadline_preserves_unknown(self):
        result = self.run_case(
            "import time;time.sleep(3)", payload=b"x" * 1024 * 1024, timeout=0.2
        )
        self.assertFalse(result["complete"])
        self.assertEqual(result["primary_error"], "ActorDeadlineExceeded")
        self.assertTrue(result["writer_complete"])
        self.assertTrue(result["reader_complete"])
        self.assertTrue(result["cleanup_complete"], result)
        self.assertFalse(result["mutation_retry"])
        self.assertFalse(result["mutation_outcome_inferred"])
        self.assertIsNone(result["owner_returncode_at_signal"])

    def test_output_overflow_keeps_bounded_partial_bytes(self):
        result = self.run_case(
            "import sys,time;sys.stdin.buffer.read();sys.stdout.buffer.write(b'x'*100000);sys.stdout.flush();time.sleep(3)",
            stdout_limit=32,
        )
        self.assertFalse(result["complete"])
        self.assertEqual(result["primary_error"], "ActorOutputExceeded")
        self.assertEqual((self.root / "raw.json").stat().st_size, 32)
        self.assertTrue(result["output_overflow"])

    def test_eof_does_not_extend_deadline_for_delayed_leader_exit(self):
        result = self.run_case(
            "import sys,os,time;sys.stdin.buffer.read();os.close(1);os.close(2);time.sleep(3)",
            timeout=0.2,
        )
        self.assertFalse(result["complete"])
        self.assertEqual(result["primary_error"], "ActorDeadlineExceeded")
        self.assertTrue(result["reader_complete"])

    def descendant(self, inherited):
        child = "import time;time.sleep(3)"
        options = (
            "" if inherited else ",stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL"
        )
        return (
            "import sys,subprocess,os,json;sys.stdin.buffer.read();"
            f"p=subprocess.Popen([sys.executable,'-I','-B','-c',{child!r}]{options});"
            "print(json.dumps({'child_pid':p.pid,'group':os.getpgrp()}),flush=True);os._exit(0)"
        )

    def assert_terminal_child(self, pid):
        # This is the real PID returned by the fixture's actual Popen, not a scan
        # or a native-PID guess. Never signal it after the original owner reaps.
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            status = subprocess.run(
                ["/bin/ps", "-p", str(pid), "-o", "stat="],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=1,
                check=False,
            )
            if status.returncode == 1 or status.stdout.strip().startswith(b"Z"):
                return
            time.sleep(0.01)
        self.fail("owned fixture child still executing after private-group cleanup")

    def test_descendant_holding_stdout_is_killed_before_owner_reap(self):
        result = self.run_case(self.descendant(True), timeout=0.2)
        self.assertFalse(result["complete"])
        self.assertEqual(result["primary_error"], "ActorDeadlineExceeded")
        child = json.loads((self.root / "raw.json").read_bytes())
        self.assertEqual(child["group"], result["supervisor_pid"])
        self.assert_terminal_child(child["child_pid"])

    def test_descendant_with_closed_output_is_not_missed_after_eof(self):
        result = self.run_case(self.descendant(False))
        self.assertTrue(result["complete"], result)
        self.assertEqual(result["returncode"], 0)
        self.assertTrue(result["group_signal_sent"])
        child = json.loads((self.root / "raw.json").read_bytes())
        self.assertEqual(child["group"], result["supervisor_pid"])
        self.assert_terminal_child(child["child_pid"])

    def test_signal_forbidden_for_reaped_or_consumed_reservation(self):
        process = SimpleNamespace(pid=123, returncode=0)
        with patch.object(subject.os, "killpg") as signal_group:
            with self.assertRaisesRegex(ValueError, "ReapedOwnerSignalForbidden"):
                subject.stop_owned(process, {"private_session_launch": True})
            process.returncode = None
            with patch.object(subject.os, "waitid", side_effect=ChildProcessError):
                with self.assertRaises(ChildProcessError):
                    subject.stop_owned(process, {"private_session_launch": True})
            signal_group.assert_not_called()

    def test_auto_reaper_and_input_bounds_refused_before_spawn(self):
        for handling in (signal.SIG_IGN, lambda *_: None):
            with (
                patch.object(subject.signal, "getsignal", return_value=handling),
                patch.object(subject.subprocess, "Popen") as spawn,
            ):
                with self.assertRaisesRegex(ValueError, "ExclusiveChildReaperRequired"):
                    subject.run_actor([], b"{}", self.root)
                spawn.assert_not_called()
        with patch.object(subject.subprocess, "Popen") as spawn:
            with self.assertRaisesRegex(ValueError, "ActorInputBound"):
                subject.run_actor([], b"x" * (4 * 1024 * 1024 + 1), self.root)
            spawn.assert_not_called()

    def test_thread_start_failure_keeps_original_and_reaches_wait(self):
        with patch.object(
            subject.threading.Thread,
            "start",
            side_effect=RuntimeError("registered thread start failure"),
        ):
            result = self.run_case("import time;time.sleep(3)")
        self.assertFalse(result["complete"])
        self.assertIn("registered thread start failure", result["primary_error"])
        self.assertNotIn("pre_work_disposal", result)
        self.assertFalse(result["cleanup_complete"])
        self.assertEqual(result["supervisor_returncode"], -signal.SIGKILL)
        self.assertEqual(result["started_threads"], 0)
        for stream in (
            self.owners[-1].stdin,
            self.owners[-1].stdout,
            self.owners[-1].stderr,
        ):
            self.assertTrue(stream.closed)

    def test_primary_deadline_survives_cleanup_failure(self):
        with patch.object(
            subject,
            "stop_owned",
            side_effect=PermissionError("registered cleanup refusal"),
        ):
            result = self.run_case("import time;time.sleep(0.5)", timeout=0.1)
        self.assertFalse(result["cleanup_complete"])
        self.assertEqual(result["primary_error"], "ActorDeadlineExceeded")
        self.assertFalse(result["complete"])
        self.assertTrue(
            any("PermissionError" in value for value in result["cleanup_errors"])
        )
        self.assertIsNone(result["supervisor_returncode"])
        self.assertEqual(self.signals, [])
        retained = (self.root / "actor-ownership.json").read_bytes()
        # The deliberately refused cleanup remains a failure. Reclaim only the
        # same still-owned original guardian after restoring real signaling.
        owner = self.owners[-1]
        try:
            subject.stop_owned(owner, {"private_session_launch": True})
        finally:
            owner.wait(timeout=2)
        self.assertEqual((self.root / "actor-ownership.json").read_bytes(), retained)

    def test_existing_output_refusal_preserves_historical_bytes(self):
        for name in (
            "actor-ownership.json",
            "raw.json",
            "stderr.log",
            "guardian-command.json",
            "guardian-birth.json",
            "guardian-terminal.json",
            "guardian-birth.json.pending",
            "guardian-terminal.json.pending",
        ):
            with self.subTest(name=name):
                directory = self.root / name.replace(".", "-")
                directory.mkdir()
                original = b"retained historical failure\n"
                (directory / name).write_bytes(original)
                with patch.object(subject.subprocess, "Popen") as spawn:
                    with self.assertRaisesRegex(
                        ValueError, "ExistingActorOutputsForbidden"
                    ):
                        subject.run_actor([sys.executable], b"{}", directory)
                    spawn.assert_not_called()
                self.assertEqual((directory / name).read_bytes(), original)
                self.assertEqual(list(directory.iterdir()), [directory / name])

    def test_typed_terminal_observation_and_private_group_mismatch(self):
        process = SimpleNamespace(pid=123, returncode=None)
        for field, value in (
            ("si_pid", 124),
            ("si_pid", True),
            ("si_code", True),
            ("si_code", 999),
            ("si_status", True),
            ("si_status", 256),
        ):
            status = {"si_pid": 123, "si_code": os.CLD_EXITED, "si_status": 0}
            status[field] = value
            with patch.object(
                subject.os, "waitid", return_value=SimpleNamespace(**status)
            ):
                with self.assertRaises(ValueError):
                    subject.terminal_unreaped(process)
        with (
            patch.object(subject.os, "waitid", return_value=None),
            patch.object(subject.os, "getpgid", return_value=456),
            patch.object(subject.os, "killpg") as signal_group,
        ):
            with self.assertRaisesRegex(ValueError, "PrivateGroupMismatch"):
                subject.stop_owned(process, {"private_session_launch": True})
            signal_group.assert_not_called()

    def coordinator_case(self, cleanup_complete):
        sdk = self.root / "synthetic-sdk"
        sdk.mkdir()
        (sdk / "identity.txt").write_text("synthetic closure; never imported")
        workers = {}
        for name in ("reference", "candidate"):
            worker = self.root / (name + "-synthetic-worker")
            worker.write_text("distinct synthetic worker: " + name)
            workers[name] = str(worker)
        bindings = self.root / "bindings.json"
        bindings.write_text(
            json.dumps(
                {
                    "python": sys.executable,
                    "node": sys.executable,
                    "variants": {
                        name: {
                            "worker": workers[name],
                            "python_sdk": str(sdk),
                            "node_sdk": str(sdk),
                        }
                        for name in ("reference", "candidate")
                    },
                }
            )
        )
        attempts = []

        def failed_actor(command, payload, directory, timeout):
            attempts.append(json.loads(payload))
            (directory / "raw.json").write_bytes(b"")
            (directory / "stderr.log").write_bytes(b"synthetic actor failure")
            witness = {
                "pid": 100 + len(attempts),
                "complete": False,
                "cleanup_complete": cleanup_complete,
                "primary_error": "SyntheticActorFailure",
            }
            (directory / "actor-ownership.json").write_text(json.dumps(witness))
            return witness

        destination = self.root / "coordinator-result"
        with patch.object(producer, "run_actor", side_effect=failed_actor):
            producer.run(bindings, destination, [1], 17)
        return attempts, json.loads((destination / "result.json").read_bytes())

    def test_unverified_cleanup_stops_fresh_cohort_launches(self):
        attempts, result = self.coordinator_case(False)
        self.assertEqual(len(attempts), 1)
        self.assertIsNotNone(result["cohort_launches_stopped_for_unverified_cleanup"])
        self.assertTrue(
            all(
                not cell["primary_updates_complete"]
                for cell in result["development_integrity"].values()
            )
        )

    def test_known_actor_failure_with_cleanup_continues_only_registered_cases(self):
        attempts, result = self.coordinator_case(True)
        self.assertEqual(len(attempts), 8)
        self.assertIsNone(result["cohort_launches_stopped_for_unverified_cleanup"])

    def controls(self):
        birth = {
            "schema": "cigar.durable-guardian-birth.v1",
            "supervisor_pid": 123,
            "actor_pid": 456,
            "launch_group": 123,
            "command_sha256": "a" * 64,
            "actor_private_session": False,
        }
        terminal = {
            "schema": "cigar.durable-guardian-terminal.v1",
            "supervisor_pid": 123,
            "actor_pid": 456,
            "returncode": 0,
            "actor_reaped": True,
            "birth_sha256": hashlib.sha256(subject.control_encoded(birth)).hexdigest(),
        }
        return birth, terminal

    def test_control_identity_and_returncode_counterfeits_refused(self):
        birth, terminal = self.controls()
        subject.validate_birth(birth, 123, "a" * 64)
        subject.validate_status(terminal, birth)
        for field, value in (
            ("supervisor_pid", True),
            ("actor_pid", True),
            ("actor_pid", 123),
            ("actor_pid", 0),
            ("launch_group", 456),
            ("command_sha256", "b" * 64),
            ("actor_private_session", 0),
        ):
            with self.subTest(birth_field=field, value=value):
                with self.assertRaises(ValueError):
                    subject.validate_birth({**birth, field: value}, 123, "a" * 64)
        for field, value in (
            ("supervisor_pid", True),
            ("actor_pid", True),
            ("actor_pid", 789),
            ("returncode", True),
            ("returncode", 256),
            ("returncode", -signal.NSIG),
            ("actor_reaped", 1),
            ("birth_sha256", "b" * 64),
        ):
            with self.subTest(terminal_field=field, value=value):
                with self.assertRaises(ValueError):
                    subject.validate_status({**terminal, field: value}, birth)
        for key in terminal:
            with self.assertRaises(ValueError):
                subject.validate_status(
                    {k: v for k, v in terminal.items() if k != key}, birth
                )

    def test_control_duplicate_symlink_and_oversize_refused(self):
        duplicate = self.root / "duplicate.json"
        duplicate.write_bytes(b'{"actor_pid":1,"actor_pid":2}')
        with self.assertRaisesRegex(ValueError, "DuplicateGuardianControlField"):
            subject.read_control(duplicate)
        link = self.root / "link.json"
        link.symlink_to(duplicate)
        with self.assertRaisesRegex(ValueError, "GuardianControlRegularFile"):
            subject.read_control(link)
        large = self.root / "large.json"
        large.write_bytes(b" " * (subject.CONTROL_LIMIT + 1))
        with self.assertRaisesRegex(ValueError, "GuardianControlBound"):
            subject.read_control(large)

    def test_atomic_control_publication_never_overwrites_destination(self):
        destination = self.root / "terminal.json"
        destination.write_bytes(b"retained prior terminal")
        with self.assertRaises(FileExistsError):
            subject.publish_control(destination, {"fresh": True})
        self.assertEqual(destination.read_bytes(), b"retained prior terminal")
        self.assertTrue(destination.with_name("terminal.json.pending").is_file())

    def test_guardian_publication_failure_cannot_leave_live_actor(self):
        # A frozen synthetic actor occupies the pending terminal file. The
        # guardian must terminate its own group on publication error, and the
        # parent must refuse this missing-status run rather than accept output.
        result = self.run_case(
            "import sys,pathlib;sys.stdin.buffer.read();"
            "pathlib.Path('guardian-terminal.json.pending').write_text('occupied');"
            "print('{}')"
        )
        self.assertFalse(result["complete"])
        self.assertIsNone(result["actor_returncode"])
        self.assertEqual(result["supervisor_returncode"], -signal.SIGKILL)
        self.assertTrue(
            result["controls"]["guardian-terminal.json.pending"]["complete_body"]
        )

    def test_guardian_internal_deadline_terminates_owned_group(self):
        command = [sys.executable, "-I", "-B", "-c", "import time;time.sleep(30)"]
        command_path = self.root / "guardian-command.json"
        command_path.write_bytes(
            subject.control_encoded(
                {
                    "schema": "cigar.durable-guardian-command.v1",
                    "command": command,
                    "command_sha256": hashlib.sha256(
                        subject.control_encoded({"command": command})
                    ).hexdigest(),
                    "timeout_seconds": 0.05,
                }
            )
        )
        owner = self.original_spawn(
            [
                sys.executable,
                "-I",
                "-B",
                str(Path(subject.__file__).resolve()),
                "--guardian",
                str(command_path),
            ],
            cwd=self.root,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            owner.wait(timeout=7)
        finally:
            if owner.returncode is None:
                subject.stop_owned(owner, {"private_session_launch": True})
                owner.wait(timeout=2)
        self.assertEqual(owner.returncode, -signal.SIGKILL)
        birth = subject.read_control(self.root / "guardian-birth.json")
        self.assertEqual(birth["supervisor_pid"], owner.pid)
        self.assert_terminal_child(birth["actor_pid"])
        self.assertFalse((self.root / "guardian-terminal.json").exists())


if __name__ == "__main__":
    unittest.main()
