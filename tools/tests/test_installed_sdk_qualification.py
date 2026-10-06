"""Artifact-boundary and retained-failure tests; no registry or native execution."""

from __future__ import annotations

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

SOURCE = Path(__file__).resolve().parents[1] / "installed_sdk_qualification.py"
SPEC = importlib.util.spec_from_file_location("installed_sdk_qualification", SOURCE)
assert SPEC and SPEC.loader
qualification = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(qualification)


class ArtifactTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="cigar-installed-sdk-", dir="/private/tmp" if sys.platform == "darwin" else None)
        self.directory = Path(self.temporary.name).resolve()
        self.worker = b"a bounded synthetic native artifact"
        self.plan = {"platform": "darwin-arm64", "target": "aarch64-apple-darwin", "core_version": "0.14.0",
                     "protocol": "cigar.context-worker.v1", "python_version": "0.14.0", "node_version": "0.14.0",
                     "worker_sha256": hashlib.sha256(self.worker).hexdigest()}
        self.manifest = {"target": self.plan["target"], "core_version": self.plan["core_version"],
                         "protocol": self.plan["protocol"], "sha256": self.plan["worker_sha256"]}

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def wheel(self, name: str = "hol_cigar-0.14.0-py3-none-macosx_11_0_arm64.whl", *, extra: str | None = None,
              entrypoint: str = "cigar_sdk.store_cli:main") -> Path:
        result = self.directory / name
        with zipfile.ZipFile(result, "w") as archive:
            archive.writestr("hol_cigar-0.14.0.dist-info/METADATA", "Name: hol-cigar\nVersion: 0.14.0\n")
            archive.writestr("hol_cigar-0.14.0.dist-info/licenses/LICENSE", "Apache-2.0")
            archive.writestr("hol_cigar-0.14.0.dist-info/licenses/NOTICE", "CIGAR")
            archive.writestr("hol_cigar-0.14.0.dist-info/entry_points.txt", f"[console_scripts]\ncigar-store = {entrypoint}\n")
            archive.writestr("cigar_sdk/store_cli.py", "def main(): pass\n")
            archive.writestr("cigar_sdk/_native/darwin-arm64/manifest.json", json.dumps(self.manifest))
            archive.writestr("cigar_sdk/_native/darwin-arm64/cigar-context-worker", self.worker)
            archive.writestr("cigar_sdk/module.py", b"VALUE = 1\n")
            if extra:
                archive.writestr(extra, b"extra")
        return result

    def npm(self, *, special: bool = False, scripts: dict | None = None, entrypoint: str = "./dist/store-cli.js") -> Path:
        result = self.directory / "sdk.tgz"
        files = {"package/package.json": json.dumps({"name": "@hol-org/cigar", "version": "0.14.0", "license": "Apache-2.0", "scripts": scripts or {}, "bin": {"cigar-store": entrypoint}}).encode(),
                 "package/LICENSE": b"Apache-2.0", "package/NOTICE": b"CIGAR",
                 "package/dist/store-cli.js": b"console.log('synthetic');\n",
                 "package/native/darwin-arm64/manifest.json": json.dumps(self.manifest).encode(),
                 "package/native/darwin-arm64/cigar-context-worker": self.worker}
        with tarfile.open(result, "w:gz") as archive:
            for name, payload in files.items():
                item = tarfile.TarInfo(name)
                item.size = len(payload)
                archive.addfile(item, io.BytesIO(payload))
            if special:
                item = tarfile.TarInfo("package/link")
                item.type = tarfile.SYMTYPE
                item.linkname = "/outside"
                archive.addfile(item)
        return result

    def test_matching_wheel_and_npm_have_same_native_identity(self) -> None:
        python = qualification.inspect_wheel(self.wheel(), self.plan, sdk=True)
        node = qualification.inspect_npm(self.npm(), self.plan, sdk=True)
        self.assertEqual(python["manifest"], node["manifest"])

    def test_pinned_archive_hash_mismatch_prevents_use(self) -> None:
        wheel = self.wheel()
        with self.assertRaisesRegex(qualification.QualificationError, "hash mismatch"):
            qualification.verify({"path": str(wheel), "sha256": "0" * 64})

    def test_native_hash_mismatch_refuses_wheel(self) -> None:
        wheel = self.wheel()
        self.plan["worker_sha256"] = "0" * 64
        with self.assertRaisesRegex(qualification.QualificationError, "native identity"):
            qualification.inspect_wheel(wheel, self.plan, sdk=True)

    def test_wrong_target_refuses_npm(self) -> None:
        npm = self.npm()
        self.plan["target"] = "x86_64-unknown-linux-gnu"
        with self.assertRaisesRegex(qualification.QualificationError, "native identity"):
            qualification.inspect_npm(npm, self.plan, sdk=True)

    def test_wrong_python_console_target_is_refused_before_installation(self) -> None:
        with self.assertRaisesRegex(qualification.QualificationError, "entrypoint mismatch"):
            qualification.inspect_wheel(self.wheel(entrypoint="different_module:main"), self.plan, sdk=True)

    def test_npm_bin_cannot_redirect_outside_the_verified_implementation(self) -> None:
        with self.assertRaisesRegex(qualification.QualificationError, "entrypoint mismatch"):
            qualification.inspect_npm(self.npm(entrypoint="../../outside.js"), self.plan, sdk=True)

    def test_archive_traversal_and_case_aliases_refused(self) -> None:
        for index, name in enumerate(("../outside", "cigar_sdk/../outside", "CIGAR_SDK/MODULE.PY")):
            with self.subTest(name=name), self.assertRaises(qualification.QualificationError):
                qualification.inspect_wheel(self.wheel(f"bad-{index}.whl", extra=name), self.plan, sdk=True)

    def test_npm_symlink_refused(self) -> None:
        with self.assertRaisesRegex(qualification.QualificationError, "special member"):
            qualification.inspect_npm(self.npm(special=True), self.plan, sdk=True)

    def test_install_hook_refused_even_when_installer_skips_scripts(self) -> None:
        with self.assertRaisesRegex(qualification.QualificationError, "hooks forbidden"):
            qualification.inspect_npm(self.npm(scripts={"postinstall": "arbitrary"}), self.plan, sdk=True)

    def test_installed_bytes_must_match_archive(self) -> None:
        wheel = self.wheel()
        package = self.directory / "package"
        package.mkdir()
        with zipfile.ZipFile(wheel) as archive:
            for item in archive.infolist():
                if item.filename.startswith("cigar_sdk/"):
                    target = package / item.filename.removeprefix("cigar_sdk/")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(archive.read(item))
        self.assertEqual(qualification.verify_installed_files(wheel, package, "python"), 4)
        (package / "module.py").write_bytes(b"VALUE = 2\n")
        with self.assertRaisesRegex(qualification.QualificationError, "bytes differ"):
            qualification.verify_installed_files(wheel, package, "python")

    def test_duplicate_keys_and_nonfinite_json_refused(self) -> None:
        for payload in (b'{"x":1,"x":2}', b'{"x":NaN}', b'[]'):
            with self.subTest(payload=payload), self.assertRaises(qualification.QualificationError):
                qualification.strict_json(payload)

    def test_symlinked_input_is_not_bound(self) -> None:
        wheel = self.wheel()
        alias = self.directory / "alias.whl"
        alias.symlink_to(wheel)
        with self.assertRaisesRegex(qualification.QualificationError, "symlinks"):
            qualification.binding(alias)

    def test_failed_plan_retains_failing_receipt_and_cannot_claim_release(self) -> None:
        plan = self.directory / "plan.json"
        plan.write_text('{"schema":"wrong"}', encoding="utf8")
        output = self.directory / "attempt"
        result = qualification.qualify(plan, output)
        self.assertFalse(result["passed"])
        self.assertFalse(result["release_qualified"])
        self.assertEqual(json.loads((output / "result.json").read_bytes()), result)
        with self.assertRaisesRegex(qualification.QualificationError, "new"):
            qualification.qualify(plan, output)

    def test_clean_environment_excludes_broker_paths_credentials_and_source(self) -> None:
        environment = qualification.clean_environment(self.directory)
        for name in ("PYTHONPATH", "NODE_PATH", "NODE_OPTIONS", "CIGAR_TEST_WORKER", "AWS_ACCESS_KEY_ID", "OKTA_CLIENT_SECRET"):
            self.assertNotIn(name, environment)

    def probe(self) -> dict:
        prefix = self.directory / "install"
        package = prefix / "cigar_sdk"
        return {"schema": "cigar.installed-sdk-probe.v1", "runtime": "python", "package_root": str(package),
                "worker_path": str(package / "worker"), "package_version": "0.14.0", "runtime_version": "3.14.7",
                "tamper_refusal": "WorkerIntegrity", "worker_sha256": self.plan["worker_sha256"],
                "restored_sha256": self.plan["worker_sha256"], "optional_dependencies_absent": True,
                "isolated_telemetry": {"schema": "cigar.telemetry-consumer.v1", "state": "closed",
                                       "cleanup_complete": True, "recorded": 1, "submitted": 1,
                                       "partial": 0, "unknown": 0, "discarded": 0, "in_flight": 0},
                "capabilities": {"worker_source": "bundled", "worker_available": True,
                                 "platform": "darwin-arm64", "error_code": None},
                "manifest": self.manifest, "handshake": {"protocol": self.plan["protocol"], "core_version": "0.14.0"}}

    def test_checkout_import_or_worker_override_cannot_pass_probe(self) -> None:
        prefix = self.directory / "install"
        qualification.validate_probe(self.probe(), self.plan, "python", prefix)
        for key in ("package_root", "worker_path"):
            probe = self.probe()
            probe[key] = str(self.directory / "checkout-file")
            with self.subTest(key=key), self.assertRaises(qualification.QualificationError):
                qualification.validate_probe(probe, self.plan, "python", prefix)
        probe = self.probe()
        probe["capabilities"]["worker_source"] = "explicit"
        with self.assertRaisesRegex(qualification.QualificationError, "platform mismatch"):
            qualification.validate_probe(probe, self.plan, "python", prefix)

    def test_optional_dependency_or_unfinished_telemetry_cleanup_refused(self) -> None:
        prefix = self.directory / "install"
        for change in ("dependencies", "cleanup", "uncertain"):
            probe = self.probe()
            if change == "dependencies":
                probe["optional_dependencies_absent"] = False
            elif change == "cleanup":
                probe["isolated_telemetry"]["cleanup_complete"] = False
            else:
                probe["isolated_telemetry"]["unknown"] = 1
            with self.subTest(change=change), self.assertRaises(qualification.QualificationError):
                qualification.validate_probe(probe, self.plan, "python", prefix)

    def test_command_failure_keeps_returncode_and_output(self) -> None:
        log = self.directory / "failure.log"
        attempts = []
        with self.assertRaisesRegex(qualification.QualificationError, "command failed"):
            qualification.run([str(Path(sys.executable).resolve()), "-I", "-c", "print('retained failure'); raise SystemExit(7)"],
                              self.directory, qualification.clean_environment(self.directory), log, attempts)
        self.assertEqual(attempts[0]["returncode"], 7)
        self.assertIn(b"retained failure", log.read_bytes())

    def test_command_timeout_and_output_overflow_are_failures(self) -> None:
        for index, (code, timeout) in enumerate((("import time; time.sleep(5)", 1),
                                               (f"print('x' * {qualification.MAX_LOG + 1})", 10))):
            attempts = []
            log = self.directory / f"bounded-{index}.log"
            with self.subTest(index=index), self.assertRaises(qualification.QualificationError):
                qualification.run([str(Path(sys.executable).resolve()), "-I", "-c", code],
                                  self.directory, qualification.clean_environment(self.directory), log, attempts, timeout=timeout)
            self.assertTrue(attempts[0]["timed_out"] or attempts[0]["log_overflow"])
            self.assertLessEqual(log.stat().st_size, qualification.MAX_LOG)


class CommandDeadlineTests(unittest.TestCase):
    def exercise(self, *, wait_error: bool = False) -> dict:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            owner = SimpleNamespace(pid=12345, returncode=None, stdout=io.BytesIO(b"retained\n"))
            signals = []
            waits = []

            def wait(*, timeout):
                waits.append(timeout)
                if wait_error and len(waits) == 1:
                    raise OSError("synthetic wait failure")
                owner.returncode = -9 if signals else 0
                return owner.returncode

            def kill(group, signal):
                self.assertIsNone(owner.returncode)
                self.assertEqual(group, owner.pid)
                signals.append(signal)

            class Reader:
                def __init__(self, *, target, daemon):
                    self.target = target

                def start(self):
                    self.target()

                def is_alive(self):
                    return False

                def join(self, *, timeout):
                    pass

            owner.wait = wait
            attempts = []
            clocks = [0, 0.5, 1] if wait_error else [0, 2, 3]
            with patch.object(qualification.subprocess, "Popen", return_value=owner), \
                    patch.object(qualification.threading, "Thread", Reader), \
                    patch.object(qualification.time, "monotonic", side_effect=clocks), \
                    patch.object(qualification.os, "getpgid", return_value=owner.pid), \
                    patch.object(qualification.os, "killpg", side_effect=kill):
                with self.assertRaises(qualification.QualificationError):
                    qualification.run(["synthetic"], directory, {}, directory / "log", attempts, timeout=1)
            self.assertEqual(len(signals), 1)
            self.assertEqual((directory / "log").read_bytes(), b"retained\n")
            return attempts[0]

    def test_stdout_eof_after_deadline_never_grants_extra_success_time(self):
        record = self.exercise()
        self.assertTrue(record["timed_out"])
        self.assertEqual(record["returncode"], -9)

    def test_wait_oserror_retains_raw_log_and_cleanup_disposition(self):
        record = self.exercise(wait_error=True)
        self.assertEqual(record["cleanup_errors"], ["OSError"])
        self.assertTrue(record["reader_complete"])


if __name__ == "__main__":
    unittest.main()
