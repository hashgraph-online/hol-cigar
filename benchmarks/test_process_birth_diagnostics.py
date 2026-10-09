"""Injected probe refusals and actual diagnostic serialization; no role grant."""
from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any
import tempfile
import unittest
from unittest.mock import patch

import process_observer as process
import provider_study_resource as study


class ProcessBirthDiagnosticTests(unittest.TestCase):
    def probe(self, *, returned: int | None = None, observed_pid: int = 1234,
              start: int = 1337, error_number: int = 0) -> tuple[process.ProcessObserver, list[tuple[int, int, int, int]]]:
        calls: list[tuple[int, int, int, int]] = []
        def read(pid: int, flavor: int, arg: int, output: Any, size: int) -> int:
            self.assertEqual(ctypes.get_errno(), 0)
            calls.append((pid, flavor, arg, size))
            info = ctypes.cast(output, ctypes.POINTER(process.BsdInfo)).contents
            info.words[3] = observed_pid
            info.names = b"private-name-must-not-be-emitted"
            info.start_seconds = start
            info.start_microseconds = 42
            ctypes.set_errno(error_number)
            return size if returned is None else returned
        observer = process.ProcessObserver.__new__(process.ProcessObserver)
        setattr(observer, "lib", SimpleNamespace(proc_pidinfo=read))
        return observer, calls

    def failure(self, **options: Any) -> tuple[ValueError, list[tuple[int, int, int, int]]]:
        observer, calls = self.probe(**options)
        with patch.object(sys, "platform", "darwin"), self.assertRaises(ValueError) as caught:
            observer.birth(1234)
        self.assertIs(type(caught.exception), ValueError)
        self.assertEqual(str(caught.exception), "OS process start unavailable")
        self.assertEqual(calls, [(1234, 3, 0, ctypes.sizeof(process.BsdInfo))])
        return caught.exception, calls

    def test_kernel_refusal_preserves_immediate_errno_and_one_original_probe(self) -> None:
        ctypes.set_errno(errno.EPERM)  # An older call's errno must not survive.
        error, calls = self.failure(returned=0, error_number=errno.ESRCH)
        details = process.birth_failure_details(error)
        self.assertIsNotNone(details)
        assert details is not None
        self.assertEqual(details["errno"], errno.ESRCH)
        self.assertEqual(details["pid"], 1234)
        self.assertEqual(details["returned_bytes"], 0)
        self.assertEqual(len(calls), 1)
        self.assertGreater(int(str(details["observed_ns"])), 0)
        details["errno"] = 999
        fresh = process.birth_failure_details(error)
        assert fresh is not None
        self.assertEqual(fresh["errno"], errno.ESRCH)

    def test_short_read_wrong_identity_and_missing_start_remain_refusals(self) -> None:
        for options, checks in [
            ({"returned": ctypes.sizeof(process.BsdInfo) - 1}, {"pid_matches": True, "start_time_present": True}),
            ({"observed_pid": 1235}, {"pid_matches": False, "start_time_present": True}),
            ({"start": 0}, {"pid_matches": True, "start_time_present": False}),
        ]:
            with self.subTest(options=options):
                error, _ = self.failure(**options)
                details = process.birth_failure_details(error)
                self.assertIsNotNone(details)
                assert details is not None
                self.assertEqual(details["errno"], 0)
                for name, expected in checks.items():
                    self.assertEqual(details[name], expected)

    def test_success_preserves_original_birth_digest(self) -> None:
        observer, calls = self.probe()
        with patch.object(sys, "platform", "darwin"):
            actual = observer.birth(1234)
        self.assertEqual(actual, hashlib.sha256(process.encoded(["darwin", 1234, 1337, 42])).hexdigest())
        self.assertEqual(len(calls), 1)

    def test_diagnostic_never_exposes_names_or_raw_start_identity(self) -> None:
        error, _ = self.failure(returned=0)
        raw = json.dumps(process.birth_failure_details(error))
        self.assertNotIn("private-name", raw)
        self.assertNotIn("start_seconds", raw)
        self.assertNotIn("start_microseconds", raw)
        self.assertNotIn("observed_pid", raw)

    def test_malformed_or_foreign_exception_metadata_is_omitted(self) -> None:
        error, _ = self.failure(returned=0)
        original = process.birth_failure_details(error)
        assert original is not None
        variants: list[Any] = [None, [], dict(original, extra="secret"), dict(original, pid=True),
                    dict(original, errno=-1), dict(original, observed_ns="0"),
                    dict(original, observed_ns="x" * 4096), dict(original, pid_matches=1),
                    dict(original, schema="foreign"), dict(original, expected_bytes=1)]
        for variant in variants:
            with self.subTest(variant=variant):
                setattr(error, "darwin_birth_failure", variant)
                self.assertIsNone(process.birth_failure_details(error))
        foreign = RuntimeError("OS process start unavailable")
        setattr(foreign, "darwin_birth_failure", original)
        self.assertIsNone(process.birth_failure_details(foreign))

    def test_root_retains_probe_details_without_changing_primary_or_authority(self) -> None:
        error, _ = self.failure(returned=0, error_number=errno.ESRCH)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            # Serialization fixture only: no constructor, actor, signature or role.
            case = study.RootStudyCase.__new__(study.RootStudyCase)
            setattr(case, "first_init", None)
            setattr(case, "first_init_reopens", {})
            setattr(case, "compactor_routes", {})
            setattr(case, "admission_stages", [])
            setattr(case, "admission_timeline_secondary", [])
            setattr(case, "errors", [error, ValueError("OtherFailure")])
            setattr(case, "session", SimpleNamespace(ledger=SimpleNamespace(registration={"fixture": True}), paged_ledger=False, protocol_admission=False))
            setattr(case, "ledger", case.session.ledger)
            setattr(case, "case", {"prepared_config": {"fixture": True}})
            setattr(case, "case_id", "serialization-fixture-only")
            setattr(case, "bootstrap", {"fixture": True})
            setattr(case, "exchanges", [])
            descriptor = case.retain(root)
            value = json.loads(Path(descriptor["path"]).read_bytes())
            self.assertEqual(value["failures"][0], {"class": "ValueError", "message": str(error),
                                                   "process_observation": process.birth_failure_details(error)})
            self.assertEqual(value["failures"][1], {"class": "ValueError", "message": "OtherFailure"})
            self.assertFalse(value["acceptance_authenticated"])
            self.assertFalse(value["numeric_acceptance"])
            self.assertFalse(value["release_qualified"])


if __name__ == "__main__":
    unittest.main()
