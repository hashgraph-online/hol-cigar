"""Metadata-only original-call diagnostics; no admission or process authority."""
from __future__ import annotations

import ctypes
import errno
import sys
import struct
import subprocess
import time
import unittest
from types import SimpleNamespace
from typing import Any, cast
from unittest import mock

import provider_process as process
import provider_study_resource as study


class NodeAdmissionDiagnosticTests(unittest.TestCase):
    def test_actual_syscall_arguments_errno_count_and_primary_are_retained(self) -> None:
        calls: list[tuple[int, int, int]] = []
        def syscall(mib: Any, count: int, output: Any, size: Any, new: Any, newsize: int) -> int:
            calls.append((mib[0], mib[1], mib[2]))
            self.assertEqual(count, 3)
            self.assertIsNone(new)
            self.assertEqual(newsize, 0)
            ctypes.cast(size, ctypes.POINTER(ctypes.c_size_t)).contents.value = 0
            ctypes.set_errno(3)
            return -1
        library = SimpleNamespace(sysctl=syscall)
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(ctypes, "CDLL", return_value=library):
            with self.assertRaises(ValueError) as caught:
                process.command(12345)
        self.assertIs(type(caught.exception), ValueError)
        self.assertEqual(str(caught.exception), "OriginalCommandObservationUnavailable")
        self.assertEqual(calls, [(1, 49, 12345)])
        value = process.command_failure_details(caught.exception)
        assert value is not None
        self.assertEqual(value["pid"], 12345)
        self.assertEqual(value["returncode"], -1)
        self.assertEqual(value["errno"], 3)
        self.assertEqual(value["returned_bytes"], 0)
        self.assertEqual(value["capacity_bytes"], 65536)
        self.assertLessEqual(int(value["started_ns"]), int(value["finished_ns"]))
        self.assertFalse(set(value) & {"argv", "environment", "raw", "key"})

    def test_success_rc_with_invalid_count_keeps_original_refusal(self) -> None:
        def syscall(mib: Any, count: int, output: Any, size: Any, new: Any, newsize: int) -> int:
            ctypes.cast(size, ctypes.POINTER(ctypes.c_size_t)).contents.value = 4
            return 0
        ctypes.set_errno(123)
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(ctypes, "CDLL", return_value=SimpleNamespace(sysctl=syscall)):
            with self.assertRaisesRegex(ValueError, "^OriginalCommandObservationUnavailable$") as caught:
                process.command(12345)
        value = process.command_failure_details(caught.exception)
        assert value is not None
        self.assertEqual((value["returncode"], value["returned_bytes"]), (0, 4))
        self.assertEqual(value["errno"], 0)

        for times in ([RuntimeError("first clock failed"), 2], [1, RuntimeError("second clock failed")]):
            calls = 0
            def refused(mib: Any, count: int, output: Any, size: Any, new: Any, newsize: int) -> int:
                nonlocal calls
                calls += 1
                ctypes.cast(size, ctypes.POINTER(ctypes.c_size_t)).contents.value = 0
                return -1
            with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(ctypes, "CDLL", return_value=SimpleNamespace(sysctl=refused)), mock.patch.object(time, "monotonic_ns", side_effect=times):
                with self.assertRaisesRegex(ValueError, "^OriginalCommandObservationUnavailable$") as captured:
                    process.command(12345)
            self.assertEqual(calls, 1)
            self.assertIsNone(process.command_failure_details(captured.exception))
            self.assertEqual(getattr(captured.exception, "darwin_command_diagnostic_secondary_class"), "RuntimeError")
        for times in ([RuntimeError("first clock failed"), 2], [1, RuntimeError("second clock failed")]):
            calls = 0
            def succeeded(mib: Any, count: int, output: Any, size: Any, new: Any, newsize: int) -> int:
                nonlocal calls
                calls += 1
                raw = struct.pack("=i", 1) + b"/synthetic/executable\0argument\0"
                ctypes.memmove(output, raw, len(raw))
                ctypes.cast(size, ctypes.POINTER(ctypes.c_size_t)).contents.value = len(raw)
                return 0
            with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(ctypes, "CDLL", return_value=SimpleNamespace(sysctl=succeeded)), mock.patch.object(time, "monotonic_ns", side_effect=times):
                self.assertEqual(process.command(12345), ["argument"])
            self.assertEqual(calls, 1)

    def test_closed_command_reader_refuses_foreign_fields_and_error(self) -> None:
        error = ValueError("OriginalCommandObservationUnavailable")
        setattr(error, "darwin_command_failure", {"argv": "must-not-be-retained"})
        self.assertIsNone(process.command_failure_details(error))
        self.assertIsNone(process.command_failure_details(ValueError("different")))

    def test_failing_stage_preserves_exact_primary_and_never_polls(self) -> None:
        guardian = SimpleNamespace(returncode=None, poll=mock.Mock(side_effect=AssertionError("poll forbidden")))
        case = cast(study.RootStudyCase, SimpleNamespace(reservation=SimpleNamespace(guardian=guardian)))
        primary = ValueError("OriginalGuardianAlreadyReaped")
        calls = 0
        def fail() -> None:
            nonlocal calls
            calls += 1
            raise primary
        with self.assertRaises(ValueError) as caught:
            study.RootStudyCase._admission_stage(case, "monitor-after-authorize", 12345, 1.0, fail)
        self.assertIs(caught.exception, primary)
        self.assertEqual(calls, 1)
        guardian.poll.assert_not_called()
        value = study.admission_stage_details(primary)
        assert value is not None
        self.assertEqual(value["requested_pid"], 12345)
        self.assertIsNone(value["guardian_returncode_observed"])
        self.assertEqual(value["original_end_ns"], "1000000000")
        self.assertFalse(set(value) & {"argv", "environment", "raw", "key"})

    def test_stage_reader_rejects_added_fields_and_no_failure_on_success(self) -> None:
        case = cast(study.RootStudyCase, SimpleNamespace(reservation=None))
        self.assertEqual(study.RootStudyCase._admission_stage(case, "delegate-observe", 1, 1.0, lambda: 7), 7)
        calls = 0
        def succeed() -> int:
            nonlocal calls
            calls += 1
            return 7
        with mock.patch.object(time, "monotonic_ns", side_effect=RuntimeError("first diagnostic clock failed")):
            self.assertEqual(study.RootStudyCase._admission_stage(case, "delegate-observe", 1, 1.0, succeed), 7)
        self.assertEqual(calls, 1)
        error = ValueError("OriginalGuardianAlreadyReaped")
        setattr(error, "root_admission_stage", {"stage": "invented"})
        self.assertIsNone(study.admission_stage_details(error))

    def test_metadata_getter_and_second_clock_failure_keep_exact_primary(self) -> None:
        class FailingGuardian:
            @property
            def returncode(self) -> None:
                raise RuntimeError("diagnostic getter failed")
        for guardian, times in ((FailingGuardian(), [1]), (SimpleNamespace(returncode=None), [1, RuntimeError("diagnostic clock failed")]), (SimpleNamespace(returncode=None), [RuntimeError("first diagnostic clock failed")])):
            primary = ValueError("OriginalGuardianAlreadyReaped")
            case = cast(study.RootStudyCase, SimpleNamespace(reservation=SimpleNamespace(guardian=guardian)))
            count = 0
            def fail() -> None:
                nonlocal count
                count += 1
                raise primary
            with mock.patch.object(time, "monotonic_ns", side_effect=times):
                with self.assertRaises(ValueError) as caught:
                    study.RootStudyCase._admission_stage(case, "monitor-after-authorize", 12345, 1.0, fail)
            self.assertIs(caught.exception, primary)
            self.assertEqual(str(primary), "OriginalGuardianAlreadyReaped")
            self.assertEqual(count, 1)
            self.assertEqual(getattr(primary, "root_admission_diagnostic_secondary_class"), "RuntimeError")
            self.assertIsNone(study.admission_stage_details(primary))

    def test_real_reaped_original_child_command_failure_has_only_actual_scalars(self) -> None:
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", "pass"], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            stdout, stderr = child.communicate(timeout=5)
            self.assertEqual(child.returncode, 0)
            self.assertEqual((stdout, stderr), (b"", b""))
            if sys.platform == "linux":
                with self.assertRaises(FileNotFoundError) as missing:
                    process.command(child.pid)
                self.assertEqual(missing.exception.errno, errno.ENOENT)
                self.assertEqual(missing.exception.filename, f"/proc/{child.pid}/cmdline")
                self.assertIsNone(process.command_failure_details(missing.exception))
                return
            before = time.monotonic_ns()
            with self.assertRaisesRegex(ValueError, "^OriginalCommandObservationUnavailable$") as caught:
                process.command(child.pid)
            after = time.monotonic_ns()
            value = process.command_failure_details(caught.exception)
            assert value is not None
            self.assertEqual(value["pid"], child.pid)
            self.assertIn(value["returncode"], (-1, 0))
            self.assertTrue(value["returncode"] != 0 or not 4 < int(value["returned_bytes"]) <= 65536)
            self.assertLessEqual(before, int(value["started_ns"]))
            self.assertLessEqual(int(value["finished_ns"]), after)
            self.assertEqual(set(value), {"schema", "pid", "returncode", "errno", "returned_bytes", "capacity_bytes", "started_ns", "finished_ns"})
        finally:
            if child.returncode is None:
                child.kill()
                child.communicate(timeout=5)
