"""Synthetic stdio ownership/version contracts; no native or acceptance evidence."""
from __future__ import annotations

import hashlib
from pathlib import Path
from queue import Queue
from types import SimpleNamespace
import tempfile
import time
import unittest
from unittest.mock import patch

import durable_acceptance_compaction as subject
from durable_acceptance import binding, decode
from durable_acceptance_reduce import compactor_command_join
from durable_acceptance_rules import analysis_policy, COMPACT_PROFILE, STDIO_COMPACT_PROFILE, COMPACT_RULES_SHA256, RULES_SHA256


class Pipe:
    def __init__(self) -> None:
        self.values: Queue[bytes] = Queue()
    def read1(self, _maximum: int) -> bytes:
        return self.values.get(timeout=2)
    def close(self) -> None:
        pass


class StdioContractTests(unittest.TestCase):
    def spec(self, root: Path) -> dict:
        worker = root / "worker"
        worker.write_bytes(b"synthetic worker; never executed")
        return {"worker": binding(worker), "timeout_seconds": 1,
                "max_checkpoint_bytes": 1024, "max_cells": 100, "max_proof_bytes": 65536,
                "preflight_flag": "--broker-compact-capabilities-stdio-v2",
                "copy_flag": "--broker-compact-copy-stdio-v2",
                "completion_protocol": "owned-stdio-release-byte.v2"}

    def test_live_admission_rejects_legacy_and_mixed_without_invocation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            spec = self.spec(root)
            self.assertEqual(subject.admit_compactor(spec, 4096), spec)
            legacy = {**spec, "preflight_flag": "--broker-compact-capabilities-gated",
                      "copy_flag": "--broker-compact-copy-gated", "completion_protocol": "owned-fd-release-byte.v1"}
            self.assertEqual(subject.admit_compactor(legacy, 4096, historical=True), legacy)
            with self.assertRaisesRegex(ValueError, "LegacyCompactorExecutionUnavailable"):
                subject.admit_compactor(legacy, 4096)
            for changed in ({**spec, "copy_flag": legacy["copy_flag"]},
                            {**spec, "completion_protocol": legacy["completion_protocol"]}):
                with self.assertRaisesRegex(ValueError, "ObservedGatedCompactorRequired"):
                    subject.admit_compactor(changed, 4096)
            output = root / "no-output"
            with self.assertRaisesRegex(ValueError, "ClosedNativeCompactorCommandRequired"):
                subject.invoke_native(spec["worker"], legacy["copy_flag"], b"{}\n", output, None,
                                      until=time.monotonic() + 1, spawn=lambda *_a, **_k: self.fail("spawned legacy"))
            self.assertFalse(output.exists())

    def test_original_policy_hash_and_historical_fd_join_remain_exact(self) -> None:
        self.assertEqual(RULES_SHA256, "af8a3d700fab11f77ec278ba2b4308c8c181763639a785c6b101ab75514c376b")
        self.assertEqual(COMPACT_RULES_SHA256, "c13fa8516f36b3e585d816b0af008f8eba326764554c2aa7c6ba8a94f0fb57f9")
        old, old_hash = analysis_policy(COMPACT_PROFILE)
        new, new_hash = analysis_policy(STDIO_COMPACT_PROFILE)
        self.assertEqual(old["schema"], "cigar.acceptance-analysis-rules.v2")
        self.assertNotIn("completion_protocol", old)
        self.assertEqual(new["completion_protocol"], "owned-stdio-release-byte.v2")
        self.assertNotEqual(old_hash, new_hash)
        worker = {"path": "/synthetic/worker", "bytes": 1, "sha256": "1" * 64}
        argv = [worker["path"], "--broker-compact-capabilities-gated", "pipe", "3"]
        command = {"argv": argv, "worker": worker, "stdin_sha256": hashlib.sha256(b"").hexdigest()}
        compactor_command_join(command, {"argv": argv}, worker, argv[1], b"")

    def test_new_command_digest_operand_and_wire_bounds_are_independent_joins(self) -> None:
        worker = {"path": "/synthetic/worker", "bytes": 1, "sha256": "1" * 64}
        flag = "--broker-compact-copy-stdio-v2"
        body = b'{"padding":"' + b"x" * (65536 - len(b'{"padding":""}')) + b'"}\n'
        self.assertEqual(len(body), 65537)
        argv = [worker["path"], flag, "owned-stdio-release-byte.v2"]
        command = {"argv": argv, "worker": worker, "completion_protocol": "owned-stdio-release-byte.v2",
                   "stdin_sha256": hashlib.sha256(body).hexdigest()}
        compactor_command_join(command, {"argv": argv}, worker, flag, body)
        for malformed in (body + b"x", body[:-1], b"{}\n{}\n"):
            with self.assertRaisesRegex(ValueError, "OriginalStdioCompactorCommandRequired"):
                compactor_command_join(command, {"argv": argv}, worker, flag, malformed)
        with self.assertRaisesRegex(ValueError, "OriginalStdioCompactorCommandRequired"):
            compactor_command_join({**command, "argv": [worker["path"], flag, "owned-fd-release-byte.v1"]}, {"argv": argv}, worker, flag, body)
        with self.assertRaisesRegex(ValueError, "OriginalCompactorCommandReceiptJoin"):
            compactor_command_join({**command, "stdin_sha256": "2" * 64}, {"argv": argv}, worker, flag, body)

    def invocation(self, root: Path, *, failed_sample: bool, frame: bytes) -> tuple[dict, list[str]]:
        spec = self.spec(root)
        calls: list[str] = []
        handle = SimpleNamespace(pid=123, returncode=None, stdout=Pipe(), stderr=Pipe())
        terminal = SimpleNamespace(si_pid=123, si_status=0, si_code=subject.os.CLD_EXITED)
        class Input:
            def write(inner, body: bytes) -> int:
                value = bytes(body)
                if value == b"\x01":
                    calls.append("release")
                else:
                    calls.append("request")
                    handle.stdout.values.put(b'{"synthetic":true}\n')
                return len(value)
            def flush(inner) -> None:
                pass
            def close(inner) -> None:
                if handle.returncode is None:
                    handle.returncode = 0
                    handle.stdout.values.put(b"")
                    handle.stderr.values.put(b"")
        handle.stdin = Input()
        handle.wait = lambda **_options: handle.returncode
        def kill() -> None:
            handle.returncode = -9
            handle.stdout.values.put(b"")
            handle.stderr.values.put(b"")
        handle.kill = kill
        class Resources:
            identities: dict = {}
            def register(inner, role: str, actual: object, worker: dict) -> dict:
                self.assertIs(actual, handle)
                calls.append("register")
                inner.identities[role] = {}
                return {"pid": 123, "birth_id": "1" * 64, "executable": worker}
            def request(inner, _request: dict) -> dict:
                calls.append("sample")
                if failed_sample:
                    raise ValueError("SyntheticSampleFailure")
                return {"status": "ok", "observation": {}}
            def begin_terminal(inner, _role: str, actual: object) -> None:
                self.assertIs(actual, handle)
                calls.append("closing")
            def terminal(inner, role: str, _actual: object) -> None:
                calls.append("terminal")
                inner.identities.pop(role)
        def spawn(argv: list[str], **options: object) -> object:
            self.assertEqual(argv, [spec["worker"]["path"], spec["copy_flag"], spec["completion_protocol"]])
            self.assertNotIn("pass_fds", options)
            return handle
        output = root / "invocation"
        with patch.object(subject, "original_reservation", side_effect=lambda _handle: terminal if handle.returncode is not None else None):
            if failed_sample:
                with self.assertRaisesRegex(ValueError, "SyntheticSampleFailure"):
                    subject.invoke_native(spec["worker"], spec["copy_flag"], frame, output, Resources(),
                                          until=time.monotonic() + 1, spawn=spawn)
                receipt = decode((output / "terminal.json").read_bytes())
            else:
                receipt = subject.invoke_native(spec["worker"], spec["copy_flag"], frame, output, Resources(),
                                                until=time.monotonic() + 1, spawn=spawn)
        self.assertEqual((output / "stdin.json").read_bytes(), frame)
        return receipt, calls

    def test_python_original_writer_registers_samples_closes_then_releases(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            receipt, calls = self.invocation(Path(directory).resolve(), failed_sample=False, frame=b"{}\n")
            self.assertEqual(calls, ["register", "request", "sample", "closing", "release", "terminal"])
            self.assertEqual(receipt["status"], "ok")
            self.assertTrue(receipt["cleanup_complete"])

    def test_python_failed_completion_sample_wakes_writer_without_release(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            receipt, calls = self.invocation(Path(directory).resolve(), failed_sample=True, frame=b"{}\n")
            self.assertNotIn("release", calls)
            self.assertNotIn("closing", calls)
            self.assertEqual(receipt["primary_error_class"], "ValueError")
            self.assertTrue(receipt["cleanup_complete"])

    def test_python_maximum_body_keeps_complete_original_framed_input(self) -> None:
        body = b'{"padding":"' + b"x" * (65536 - len(b'{"padding":""}')) + b'"}\n'
        with tempfile.TemporaryDirectory() as directory:
            receipt, _calls = self.invocation(Path(directory).resolve(), failed_sample=False, frame=body)
            self.assertEqual(receipt["status"], "ok")
