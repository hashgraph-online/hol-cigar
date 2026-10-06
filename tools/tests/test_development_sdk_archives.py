"""Real child-process failure receipts and protected artifact verification."""
import importlib.util
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import tarfile
import unittest
import zipfile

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
