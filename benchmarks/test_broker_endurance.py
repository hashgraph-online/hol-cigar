"""Meaningful producer identity, binding and incomplete-evidence checks."""

import ctypes
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import broker_endurance as producer
import endurance_evidence as evidence
from broker_soak import Journal


class ProducerTests(unittest.TestCase):
    def test_windows_x64_profile_and_duration(self):
        with (patch.object(sys, "platform", "win32"),
              patch.object(producer.platform, "machine", return_value="AMD64"),
              patch.object(producer.sysconfig, "get_platform", return_value="win-amd64")):
            self.assertEqual(producer.host_profile(), evidence.WINDOWS)
            with patch.object(producer.sysconfig, "get_platform", return_value="win32"):
                with self.assertRaises(ValueError):
                    producer.host_profile()
            with patch.object(producer.platform, "machine", return_value="ARM64"):
                with self.assertRaises(ValueError):
                    producer.host_profile()
        config = producer.configuration("windows-mixed", "acceptance")
        self.assertEqual(config["seconds"], 86400)
        self.assertEqual(config["periods_seconds"], evidence.PERIODS)
        for invalid in (60, 86399, 86401):
            with self.assertRaises(ValueError):
                producer.configuration("windows-mixed", "acceptance", invalid)

    def test_windows_handle_liveness_creation_and_working_set(self):
        api = Mock()
        api.OpenProcess.return_value = 2**34
        api.WaitForSingleObject.return_value = 258
        api.CloseHandle.return_value = 1

        def times(handle, created, *other):
            self.assertEqual(handle, 2**34)
            created._obj.value = 2**55
            return 1

        def memory(handle, info, size):
            self.assertEqual((handle, size, info._obj.cb), (2**34, 72, 72))
            info._obj.working_set = 2**33
            return 1

        api.GetProcessTimes.side_effect = times
        api.K32GetProcessMemoryInfo.side_effect = memory
        with (patch.object(sys, "platform", "win32"), patch.object(ctypes, "WinDLL", return_value=api, create=True)):
            observer = producer.ProcessObserver()
            row = observer.sample(42)
            self.assertEqual(row["rss_bytes"], 2**33)
            self.assertEqual(row["birth_id"], observer.birth(42))
            self.assertNotEqual(row["birth_id"], observer.birth(43))
            api.WaitForSingleObject.side_effect = [258, 0]
            with self.assertRaisesRegex(ValueError, "exited"):
                observer.sample(42)
            api.WaitForSingleObject.side_effect = None
            api.K32GetProcessMemoryInfo.side_effect = None
            api.K32GetProcessMemoryInfo.return_value = 0
            with self.assertRaisesRegex(ValueError, "RSS"):
                observer.sample(42)
            self.assertEqual(api.CloseHandle.call_count, 5)
            api.OpenProcess.return_value = None
            with self.assertRaisesRegex(ValueError, "handle unavailable"):
                observer.sample(42)
            self.assertEqual(api.CloseHandle.call_count, 5)

    def test_windows_archive_aliases_refused_on_all_hosts(self):
        for name in ("C:/absolute", "dist/file:stream", "dist/a.", "aux.txt", "COM1", "LPT9.txt"):
            self.assertFalse(producer.safe_name(name))
        with tempfile.TemporaryDirectory() as temporary:
            path, _ = self.archive(Path(temporary), "node", {"dist/A.js": b"1", "dist/a.js": b"2"})
            with self.assertRaisesRegex(ValueError, "duplicate"):
                list(producer.archive_files(path, "node"))

    def test_profiles_cannot_change_required_duration_or_add_restarts(self):
        uninterrupted = producer.configuration("uninterrupted", "acceptance")
        recovery = producer.configuration("recovery", "acceptance")
        self.assertEqual(uninterrupted["seconds"], 72 * 3600)
        self.assertNotIn("restart", uninterrupted["periods_seconds"])
        self.assertEqual(recovery["seconds"], 24 * 3600)
        self.assertEqual(recovery["periods_seconds"]["restart"], 3600)
        self.assertEqual((recovery["seconds"] - 1) // 3600, 23)
        for study, duration in (("uninterrupted", 259200), ("recovery", 86400)):
            for wrong in (True, 59, duration - 1, duration + 1, 86400.0):
                with self.assertRaises(ValueError):
                    producer.configuration(study, "acceptance", wrong)
        diagnostic = producer.configuration("uninterrupted", "diagnostic", 60)
        self.assertEqual(diagnostic["mode"], "uninterrupted-diagnostic")
        self.assertEqual(diagnostic["periods_seconds"], evidence.PERIODS)
        self.assertEqual(
            producer.configuration("uninterrupted", "acceptance", storage_mode="sqlite-rows.v1")["storage_mode"],
            "sqlite-rows.v1",
        )
        with self.assertRaisesRegex(ValueError, "storage mode"):
            producer.configuration("uninterrupted", "acceptance", storage_mode="silent-fallback")

    def test_linux_process_start_parser_handles_parentheses_spaces_and_pid_reuse(self):
        # Fields 3..22: starttime is the twentieth item after the comm field.
        tail = "S " + "0 " * 18 + "12345 0 0"
        first = producer.linux_birth("42 (name with ) and spaces) " + tail, "boot", 42)
        second = producer.linux_birth("42 (changed name) " + tail, "boot", 42)
        self.assertEqual(first, second)
        self.assertNotEqual(
            first,
            producer.linux_birth("42 (name) " + tail.replace("12345", "12346"), "boot", 42),
        )
        self.assertNotEqual(first, producer.linux_birth("42 (name) " + tail, "next-boot", 42))
        for invalid in ("41 (name) " + tail, "42 (name) S 0", "42 no-comm"):
            with self.assertRaises(ValueError):
                producer.linux_birth(invalid, "boot", 42)

    def test_real_owned_process_birth_is_stable_and_dead_process_fails(self):
        observer = producer.ProcessObserver()
        first = observer.sample(os.getpid())
        second = observer.sample(os.getpid())
        self.assertEqual(first["birth_id"], second["birth_id"])
        self.assertEqual(first["pid"], os.getpid())
        self.assertGreater(first["rss_bytes"], 0)
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            observed = observer.sample(child.pid)
            self.assertNotEqual(observed["birth_id"], first["birth_id"])
            child.terminate()
            child.wait(timeout=5)
            with self.assertRaises((ValueError, OSError)):
                observer.sample(child.pid)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)

    @unittest.skipIf(sys.platform == "win32", "Windows holds one handle across the sample")
    def test_process_change_between_birth_and_rss_is_not_silently_sampled(self):
        observer = producer.ProcessObserver()
        with patch.object(observer, "birth", side_effect=["1" * 64, "2" * 64]):
            with self.assertRaisesRegex(ValueError, "process changed"):
                observer.sample(os.getpid())

    def archive(self, directory, kind, names=None):
        names = names or {"module.py" if kind == "python" else "dist/context-api.js": b"fixture"}
        installed = directory / "installed"
        installed.mkdir()
        for name, payload in names.items():
            if producer.safe_name(name):
                target = installed / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(payload)
        path = directory / ("fixture.whl" if kind == "python" else "fixture.tgz")
        if kind == "python":
            with zipfile.ZipFile(path, "w") as archive:
                for name, payload in names.items():
                    archive.writestr("cigar_sdk/" + name, payload)
        else:
            with tarfile.open(path, "w:gz") as archive:
                for name, payload in names.items():
                    info = tarfile.TarInfo("package/" + name)
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
        return path, installed

    def test_archive_bindings_reject_missing_changed_and_unarchived_runtime_files(self):
        for kind in ("python", "node"):
            with tempfile.TemporaryDirectory() as temporary:
                path, installed = self.archive(Path(temporary), kind)
                result = producer.bind_archive(path, installed, kind)
                self.assertEqual(list(result.values()), [hashlib.sha256(b"fixture").hexdigest()])
                member = installed / next(iter(result))
                member.write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "differs from archive"):
                    producer.bind_archive(path, installed, kind)
                member.unlink()
                with self.assertRaisesRegex(ValueError, "missing installed"):
                    producer.bind_archive(path, installed, kind)
                member.write_bytes(b"fixture")
                (installed / "shadow.py").write_bytes(b"not in package")
                with self.assertRaisesRegex(ValueError, "unarchived SDK file"):
                    producer.bind_archive(path, installed, kind)

    def test_traversal_duplicates_and_symlinked_installations_fail(self):
        for kind in ("python", "node"):
            for bad in ("../escape", "/absolute", "a/../b", "a\\b"):
                with tempfile.TemporaryDirectory() as temporary:
                    path, _ = self.archive(Path(temporary), kind, {bad: b"fixture"})
                    with self.assertRaises(ValueError):
                        list(producer.archive_files(path, kind))
            with tempfile.TemporaryDirectory() as temporary:
                path, installed = self.archive(Path(temporary), kind)
                target = Path(temporary) / "outside"
                target.mkdir()
                (installed / "shadow-directory").symlink_to(target, target_is_directory=True)
                with self.assertRaisesRegex(ValueError, "symlink"):
                    producer.bind_archive(path, installed, kind)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = directory / "duplicate.whl"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("cigar_sdk/a.py", b"1")
                archive.writestr("cigar_sdk/a.py", b"2")
            with self.assertRaisesRegex(ValueError, "duplicate"):
                list(producer.archive_files(path, "python"))

    def test_pairing_roles_cadence_maintenance_and_worker_birth(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            primary = Journal(directory / "api.jsonl", evidence.MAX_TRANSCRIPT_BYTES)
            process = producer.ProcessJournal(directory / "memory.jsonl", evidence.MAX_TRANSCRIPT_BYTES)
            sampler = SimpleNamespace(
                sample=lambda pid: {
                    "pid": pid,
                    "birth_id": hashlib.sha256(str(pid).encode()).hexdigest(),
                    "rss_bytes": 1024,
                }
            )
            paired = producer.PairedJournal(primary, process, sampler, False)
            paired.soak = SimpleNamespace(
                actors=[SimpleNamespace(process=SimpleNamespace(pid=100 + i)) for i in range(12)],
                broker=SimpleNamespace(_process=SimpleNamespace(pid=99)),
            )
            try:
                paired.append({"kind": "start", "elapsed_seconds": 0})
                paired.append({"kind": "cycle", "elapsed_seconds": 0.01})
                paired.append({"kind": "cycle", "elapsed_seconds": 1})
                paired.append(
                    {
                        "kind": "maintenance-start",
                        "elapsed_seconds": 3600,
                        "phase": "restart",
                        "number": 1,
                    }
                )
                paired.soak.broker._process.pid = 199
                paired.append(
                    {
                        "kind": "maintenance-end",
                        "elapsed_seconds": 3600.1,
                        "phase": "restart",
                        "number": 1,
                    }
                )
                paired.append({"kind": "duration-complete", "elapsed_seconds": 86400})
                paired.append({"kind": "final-verification", "elapsed_seconds": 86400.1})
            finally:
                primary.close()
                process.close()
            rows = [json.loads(line) for line in (directory / "memory.jsonl").read_bytes().splitlines()]
            self.assertEqual(
                [row["kind"] for row in rows],
                [
                    "start",
                    "sample",
                    "maintenance-start",
                    "maintenance-end",
                    "complete",
                    "final-verification",
                ],
            )
            self.assertEqual(set(rows[0]["processes"]), set(evidence.ROLES))
            self.assertEqual(rows[0]["processes"]["python-0"]["pid"], 100)
            self.assertEqual(rows[0]["processes"]["node-0"]["pid"], 101)
            self.assertNotEqual(rows[0]["processes"]["worker"], rows[3]["processes"]["worker"])
            self.assertFalse(rows[0]["dedicated_host"])
            self.assertEqual(primary.count, process.count + 1)
            first = json.loads((directory / "api.jsonl").read_text().splitlines()[0])
            self.assertGreater(first["host_clock"]["boot_time_ns"], 0)
            self.assertGreaterEqual(first["host_clock"]["monotonic_end_ns"], first["host_clock"]["monotonic_ns"])

    def test_failed_clock_retains_original_api_reply_without_clock_fallback(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            primary = Journal(directory / "api.jsonl", evidence.MAX_TRANSCRIPT_BYTES)
            process = producer.ProcessJournal(directory / "memory.jsonl", evidence.MAX_TRANSCRIPT_BYTES)
            paired = producer.PairedJournal(primary, process, None, False)
            try:
                with patch.object(paired.clock, "sample", side_effect=OSError("unavailable")):
                    with self.assertRaises(OSError):
                        paired.append({"kind": "cycle", "elapsed_seconds": 1, "status": "error"})
                self.assertEqual(primary.count, 1)
                self.assertEqual(process.count, 0)
            finally:
                primary.close()
                process.close()
            row = json.loads((directory / "api.jsonl").read_text())
            self.assertEqual(row["status"], "error")
            self.assertEqual(row["host_clock"], {"error": "OSError"})

    def test_failed_primary_evidence_retained_when_os_sample_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            primary = Journal(directory / "api.jsonl", evidence.MAX_TRANSCRIPT_BYTES)
            process = producer.ProcessJournal(directory / "memory.jsonl", evidence.MAX_TRANSCRIPT_BYTES)
            paired = producer.PairedJournal(primary, process, None, False)
            try:
                with self.assertRaises(ValueError):
                    paired.append({"kind": "cycle", "elapsed_seconds": 1, "status": "error"})
                self.assertEqual(primary.count, 1)
                self.assertEqual(process.count, 0)
            finally:
                primary.close()
                process.close()

    def test_quota_and_no_resume_enforced_before_record_write(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "memory.jsonl"
            journal = producer.ProcessJournal(path, evidence.MAX_TRANSCRIPT_BYTES)
            try:
                with self.assertRaisesRegex(ValueError, "row bound"):
                    journal.append({"oversize": "x" * evidence.MAX_ROW_BYTES})
                self.assertEqual(path.read_bytes(), b"")
            finally:
                journal.close()
            with self.assertRaises(FileExistsError):
                producer.ProcessJournal(path, evidence.MAX_TRANSCRIPT_BYTES)

    def test_freeze_binds_archive_and_loaded_helper_closure_and_rejects_drift(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            python_dir, node_dir = directory / "python", directory / "node"
            python_dir.mkdir()
            node_dir.mkdir()
            python_archive, python_sdk = self.archive(
                python_dir,
                "python",
                {
                    "broker.py": b"#synthetic SDK fixture\n",
                    "_native/fixture/worker": b"synthetic worker",
                },
            )
            node_archive, node_package = self.archive(
                node_dir,
                "node",
                {
                    "dist/context-api.js": b"//synthetic SDK fixture\n",
                    "native/fixture/worker": b"synthetic worker",
                    "package.json": b'{"type":"module"}',
                },
            )
            worker = python_sdk / "_native/fixture/worker"
            native = directory / "native-build.json"
            native.write_text(
                json.dumps(
                    {
                        "status": "native-tested",
                        "source_binding": {"commit": "1" * 40, "clean": True},
                        "worker": {"sha256": producer.file_hash(worker)},
                    }
                )
            )
            args = SimpleNamespace(
                study="uninterrupted",
                purpose="diagnostic",
                seconds=60,
                storage_mode="sqlite-checkpoint.v1",
                sdk_commit="1" * 40,
                worker=worker,
                native_build=native,
                python_archive=python_archive,
                node_archive=node_archive,
                python_sdk=python_sdk,
                node_package=node_package,
                node=Path(sys.executable).resolve(),
                directory=directory / "frozen",
                dedicated_host=False,
            )
            # Version is a synthetic fixture. No worker or Node runtime executes.
            with (
                patch.object(producer.subprocess, "check_output", return_value="v24.19.0\n"),
                patch.object(producer.platform, "platform", return_value="synthetic-host"),
            ):
                producer.freeze(args)
            plan = json.loads((args.directory / "plan.json").read_bytes())
            self.assertIn("harness/node_resources.mjs", plan["inputs"])
            self.assertIn("harness/endurance_clock_evidence.py", plan["inputs"])
            self.assertEqual(plan["host_clock"]["schema"], "cigar.host-clock.v2")
            self.assertEqual(plan["configuration"]["storage_mode"], "sqlite-checkpoint.v1")
            with self.assertRaisesRegex(ValueError, "frozen producer"):
                producer.validate_inputs(args.directory)
            command = [
                sys.executable,
                "-c",
                "import sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); "
                "import broker_endurance; broker_endurance.validate_inputs(Path(sys.argv[2]))",
                str(args.directory / "harness"),
                str(args.directory),
            ]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            copied = args.directory / "harness/broker_load.py"
            copied.write_text(copied.read_text() + "\n# unexpected helper drift\n")
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("frozen input drift", result.stderr)

    def test_acceptance_worker_source_mismatch_rejected_before_creating_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            worker = directory / "worker"
            worker.write_bytes(b"synthetic worker")
            native = directory / "native-build.json"
            native.write_text(
                json.dumps(
                    {
                        "status": "native-tested",
                        "source_binding": {"commit": "2" * 40, "clean": True},
                        "worker": {"sha256": producer.file_hash(worker)},
                    }
                )
            )
            args = SimpleNamespace(
                study="uninterrupted",
                purpose="acceptance",
                seconds=None,
                storage_mode="sqlite-checkpoint.v1",
                sdk_commit="1" * 40,
                worker=worker,
                native_build=native,
                directory=directory / "rejected",
            )
            with self.assertRaisesRegex(ValueError, "source commits differ"):
                producer.freeze(args)
            self.assertFalse(args.directory.exists())


if __name__ == "__main__":
    unittest.main()
