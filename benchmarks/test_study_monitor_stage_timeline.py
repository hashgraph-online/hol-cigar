"""Content-free optional admission chronology; no work/crypto authority."""
from types import SimpleNamespace
import time
import unittest
from unittest.mock import patch
from typing import Any
import provider_study_resource as study


class StudyMonitorStageTimelineTests(unittest.TestCase):
    def case(self) -> Any:
        return SimpleNamespace(reservation=None, admission_stages=[], admission_timeline_secondary=[])

    def test_returned_stage_keeps_exact_result_and_one_call(self) -> None:
        case = self.case()
        token = object()
        calls: list[int] = []
        def original() -> object:
            calls.append(1)
            return token
        with patch.object(time, "monotonic_ns", side_effect=[10, 20]):
            self.assertIs(study.RootStudyCase._admission_stage(case, "delegate-observe", 123, 1.0, original), token)
        self.assertEqual(calls, [1])
        self.assertEqual(case.admission_stages, [{"schema": "cigar.root-study-admission-timeline.v1", "stage": "delegate-observe", "requested_pid": 123, "started_ns": "10", "finished_ns": "20", "original_end_ns": "1000000000", "outcome": "returned", "error_class": None}])

    def test_raised_stage_keeps_exact_primary_and_one_call(self) -> None:
        case = self.case()
        primary = ValueError("OriginalCommandObservationUnavailable")
        calls: list[int] = []
        def original() -> None:
            calls.append(1)
            raise primary
        with patch.object(time, "monotonic_ns", side_effect=[10, 20, 30]):
            with self.assertRaises(ValueError) as captured:
                study.RootStudyCase._admission_stage(case, "monitor-after-authorize", 123, 1.0, original)
        self.assertIs(captured.exception, primary)
        self.assertEqual(calls, [1])
        self.assertEqual(case.admission_stages[0]["outcome"], "raised")
        self.assertEqual(case.admission_stages[0]["error_class"], "ValueError")
        self.assertEqual(set(case.admission_stages[0]), {"schema", "stage", "requested_pid", "started_ns", "finished_ns", "original_end_ns", "outcome", "error_class"})

    def test_clock_failure_does_not_prevent_original_return_or_raise(self) -> None:
        for fail in (False, True):
            case = self.case()
            primary = ValueError("original")
            calls: list[int] = []
            def original() -> int:
                calls.append(1)
                if fail:
                    raise primary
                return 7
            with patch.object(time, "monotonic_ns", side_effect=RuntimeError("clock")):
                if fail:
                    with self.assertRaises(ValueError) as captured:
                        study.RootStudyCase._admission_stage(case, "delegate-observe", 123, 1.0, original)
                    self.assertIs(captured.exception, primary)
                else:
                    self.assertEqual(study.RootStudyCase._admission_stage(case, "delegate-observe", 123, 1.0, original), 7)
            self.assertEqual(calls, [1])
            self.assertEqual(case.admission_stages, [])
            self.assertEqual(len(case.admission_timeline_secondary), 1)

    def test_full_timeline_is_bounded_and_diagnostic_only(self) -> None:
        case = self.case()
        case.admission_stages = [{} for _ in range(32)]
        with patch.object(time, "monotonic_ns", side_effect=[10, 20]):
            self.assertEqual(study.RootStudyCase._admission_stage(case, "delegate-observe", 123, 1.0, lambda: 7), 7)
        self.assertEqual(len(case.admission_stages), 32)
        self.assertEqual(case.admission_timeline_secondary, ["ValueError"])
