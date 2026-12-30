"""Real child-process failure receipts and protected artifact verification."""
import hashlib
import importlib.util
import io
import json
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("development_sdk_archives", Path(__file__).parents[1] / "development_sdk_archives.py")
assert SPEC and SPEC.loader
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.output = Path(self.temporary.name)
        self.receipt = {"commands": [], "release_qualified": False}
        self.runner = builder.Commands(self.output, self.receipt)

    def tearDown(self):
        self.temporary.cleanup()

    def saved(self):
        return json.loads((self.output / "receipt.json").read_text())["commands"][-1]

    def test_success_persists_exit_and_exact_log(self):
        self.runner.run("ok", [sys.executable, "-c", "print('retained')"], self.output)
        self.assertEqual(self.saved()["exit_code"], 0)
        self.assertEqual((self.output / "ok.log").read_bytes(), b"retained\n")
        self.assertEqual(self.saved()["log"], builder.binding(self.output / "ok.log"))

    def test_nonzero_survives_exception(self):
        with self.assertRaises(builder.BuildError):
            self.runner.run("bad", [sys.executable, "-c", "print('fault'); raise SystemExit(7)"], self.output)
        self.assertEqual(self.saved()["exit_code"], 7)
        self.assertEqual(self.saved()["status"], "failed")

    def test_launch_failure_still_persists(self):
        with self.assertRaises(FileNotFoundError):
            self.runner.run("missing", [str(self.output / "no-executable")], self.output)
        self.assertEqual(self.saved()["error"], "FileNotFoundError")

    def test_timeout_reaps_process_and_retains_receipt(self):
        with self.assertRaises(builder.BuildError):
            self.runner.run("timeout", [sys.executable, "-c", "import time; time.sleep(10)"], self.output, timeout=.1)
        self.assertLess(self.saved()["exit_code"], 0)
        self.assertEqual(self.saved()["status"], "failed")

    def test_log_bound_exact_and_no_retry(self):
        with self.assertRaises(builder.BuildError):
            self.runner.run("large", [sys.executable, "-c", "print('x'*10000)"], self.output, log_limit=100)
        self.assertEqual((self.output / "large.log").stat().st_size, 100)
        self.assertEqual(len(self.receipt["commands"]), 1)

    def fake_command(self, mode, *, private_group=True, exited_owner=False):
        """No signal syscall; expose precise signal-before-reap ordering."""
        events = []
        owner = SimpleNamespace(pid=12345, stdout=io.BytesIO(), returncode=None)
        signaled = False

        def wait(timeout):
            events.append("wait")
            if mode == "nonzero":
                owner.returncode = 7
            elif signaled:
                owner.returncode = -9
            else:
                raise builder.subprocess.TimeoutExpired("fixture", timeout)
            return owner.returncode

        def group(pid):
            self.assertEqual(pid, owner.pid)
            self.assertIsNone(owner.returncode)
            events.append("group")
            if exited_owner:
                raise ProcessLookupError("synthetic Darwin zombie")
            return pid if private_group else pid + 1

        def kill(group_id, requested_signal):
            nonlocal signaled
            events.append("kill")
            self.assertEqual(group_id, owner.pid)
            self.assertEqual(requested_signal, builder.signal.SIGKILL)
            signaled = True

        owner.wait = wait
        owner.poll = lambda: owner.returncode
        observer = SimpleNamespace()
        key = SimpleNamespace(fd=99, fileobj=owner.stdout)
        remaining = {1: key}
        observer.register = lambda *_: None
        observer.get_map = lambda: remaining
        observer.select = lambda *_: [(key, None)]
        observer.unregister = lambda *_: remaining.clear()

        class Selection:
            def __enter__(self):
                return observer

            def __exit__(self, *_args):
                return None

        clock = [0, 2] if mode == "timeout" else [0, 0, 0]
        with (
            patch.object(builder.subprocess, "Popen", return_value=owner),
            patch.object(builder.selectors, "DefaultSelector", return_value=Selection()),
            patch.object(builder.time, "monotonic", side_effect=clock),
            patch.object(builder.os, "read", return_value=b"xx" if mode == "overflow" else b""),
            patch.object(builder.os, "getpgid", side_effect=group),
            patch.object(builder.os, "killpg", side_effect=kill) as signal_call,
            self.assertRaises(builder.BuildError) as caught,
        ):
            self.runner.run("fake", ["fixture"], self.output, timeout=1, log_limit=1)
        return events, signal_call.call_count, caught.exception, owner

    def test_reaped_nonzero_owner_never_receives_group_signal(self):
        events, calls, error, owner = self.fake_command("nonzero")
        self.assertEqual(str(error), "CommandFailed")
        self.assertEqual(calls, 0)
        self.assertNotIn("group", events)
        self.assertEqual(owner.returncode, 7)
        self.assertEqual(self.saved()["exit_code"], 7)

    def test_timeout_signals_unreaped_private_group_before_wait(self):
        events, calls, error, owner = self.fake_command("timeout")
        self.assertEqual(str(error), "CommandTimeout")
        self.assertEqual(events, ["group", "kill", "wait"])
        self.assertEqual(calls, 1)
        self.assertEqual(owner.returncode, -9)

    def test_log_overflow_signals_before_reaping(self):
        events, calls, error, owner = self.fake_command("overflow")
        self.assertEqual(str(error), "LogLimit")
        self.assertEqual(events, ["group", "kill", "wait"])
        self.assertEqual(calls, 1)
        self.assertEqual(owner.returncode, -9)
        self.assertEqual((self.output / "fake.log").read_bytes(), b"x")

    def test_private_group_refusal_preserves_original_error(self):
        events, calls, error, owner = self.fake_command("timeout", private_group=False)
        self.assertEqual(str(error), "CommandTimeout")
        self.assertEqual(calls, 0)
        self.assertEqual(events, ["group", "wait"])
        self.assertIsNone(owner.returncode)
        self.assertIn("PrivateProcessGroupRequired", self.saved()["cleanup_errors"])

    def test_exited_unreaped_private_owner_still_reserves_launch_group(self):
        events, calls, error, owner = self.fake_command("timeout", exited_owner=True)
        self.assertEqual(str(error), "CommandTimeout")
        self.assertEqual(events, ["group", "kill", "wait"])
        self.assertEqual(calls, 1)
        self.assertEqual(owner.returncode, -9)
        self.assertEqual(self.saved()["pgid_witness"], "private-launch-exited-owner")

    def test_finalizer_failure_does_not_rewrite_command(self):
        self.runner.run("ok", [sys.executable, "-c", "pass"], self.output)
        before = (self.output / "receipt.json").read_bytes()
        with self.assertRaises(builder.BuildError):
            builder.verify_archives(self.output, {"inputs": {}, "config": {}})
        self.assertEqual((self.output / "receipt.json").read_bytes(), before)

    def test_nearest_committed_lock_not_sdk_guess(self):
        self.assertEqual(builder.nearest_lock(["pnpm-lock.yaml"], "sdk/typescript", "pnpm-lock.yaml"), "pnpm-lock.yaml")
        self.assertEqual(builder.nearest_lock(["sdk/python/uv.lock", "uv.lock"], "sdk/python", "uv.lock"), "sdk/python/uv.lock")
        with self.assertRaises(builder.BuildError):
            builder.nearest_lock([], "sdk/typescript", "pnpm-lock.yaml")

    def test_input_escape_refused_before_read(self):
        with self.assertRaises(builder.BuildError):
            builder.verify_archives(self.output, {"inputs": {"../../secret": "fake"}})

    def test_binding_tamper_refused(self):
        path = self.output / "input"
        path.write_text("one")
        identity = builder.binding(path)
        path.write_text("two")
        with self.assertRaises(builder.BuildError):
            builder.check_binding(identity)

    def artifact_fixture(self):
        stage = self.output / "stage"
        files = {"sdk/python/src/cigar_sdk/broker.py": b"broker", "sdk/python/src/cigar_sdk/_json_frame.py": b"frame",
                 "sdk/typescript/dist/broker.js": b"broker-js", "sdk/typescript/dist/json-frame.js": b"frame-js"}
        for name, data in files.items():
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        archives = self.output / "archives"
        archives.mkdir()
        worker = b"fixture worker"
        wheel, npm = archives / "fixture.whl", archives / "fixture.tgz"
        with zipfile.ZipFile(wheel, "w") as archive:
            for name in ("broker.py", "_json_frame.py"):
                archive.writestr("cigar_sdk/" + name, files["sdk/python/src/cigar_sdk/" + name])
            archive.writestr("cigar_sdk/_native/fixture/cigar-context-worker", worker)
        with tarfile.open(npm, "w:gz") as archive:
            for name, data in {"package/dist/broker.js": b"broker-js", "package/dist/json-frame.js": b"frame-js",
                               "package/native/fixture/cigar-context-worker": worker}.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        receipt = {"inputs": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
                   "commands": [{"status": "completed", "exit_code": 0}],
                   "config": {"platform": "fixture", "worker": {"sha256": hashlib.sha256(worker).hexdigest()}},
                   "produced_archives": {"wheel": builder.binding(wheel), "npm": builder.binding(npm)},
                   "status": "failed", "error": "SyntheticFinalizerFailure"}
        return receipt, wheel

    def test_read_only_finalization_preserves_failed_history(self):
        receipt, _ = self.artifact_fixture()
        before = json.dumps(receipt)
        result = builder.verify_archives(self.output, receipt)
        self.assertEqual(set(result), {"wheel", "npm"})
        self.assertEqual(json.dumps(receipt), before)

    def test_changed_archive_cannot_be_promoted(self):
        receipt, wheel = self.artifact_fixture()
        with zipfile.ZipFile(wheel, "a") as archive:
            archive.writestr("changed-extra", b"changed")
        with self.assertRaises(builder.BuildError):
            builder.verify_archives(self.output, receipt)

    def test_unknown_or_failed_command_prevents_finalization(self):
        receipt, _ = self.artifact_fixture()
        receipt["commands"][0] = {"status": "failed", "exit_code": 7}
        with self.assertRaises(builder.BuildError):
            builder.verify_archives(self.output, receipt)


if __name__ == "__main__":
    unittest.main()
