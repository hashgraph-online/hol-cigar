"""Actual delegate entry, controlled identity/exchange; no role authority."""
from __future__ import annotations

from contextlib import ExitStack
import io
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any
import time
import sys
import unittest
from unittest import mock

import provider_lineage as lineage
import provider_process as observer
import provider_signed_bridge as bridge
import provider_study_resource_client as client
import provider_study_resource_delegate as subject


class StudyMonitorJointDelegateTests(unittest.TestCase):
    def identity(self, pid: int, label: str) -> dict[str, Any]:
        return {"pid": pid, "birth": "a" * 64,
                "executable": {"path": "/synthetic/python", "bytes": 1, "sha256": "b" * 64},
                "argv": [label], "boot": "12345678-1234-1234-1234-123456789abc"}

    def run_entry(self, phase: str = "open", *, lineage_error: BaseException | None = None,
                  changed_parent: bool = False, foreign_parent: bool = False,
                  exchange_error: BaseException | None = None) -> tuple[dict[str, Any], Any, Any]:
        actor = self.identity(102, "actor")
        own = self.identity(101, "delegate")
        monitor = self.identity(103, "monitor")
        final_actor = self.identity(104, "changed") if changed_parent else actor
        observed = [{"child": own, "parent": actor}, {"child": monitor, "parent": final_actor}]
        original_end = time.monotonic() + 4
        python = {"path": "/synthetic/python", "bytes": 1, "sha256": "b" * 64}
        bootstrap = {"runtime": "node", "python": python,
                     "delegate_command": [python["path"], "-I", "-B", str(Path(subject.__file__).resolve())]}
        value = {"schema": "cigar.study-monitor-delegate-input.v1", "bootstrap": bootstrap,
                 "phase": phase, "child_pid": 103 if phase == "admit" else None,
                 "actor_pid": 102, "original_deadline_ns": str(int(original_end * 10**9))}
        stdout = io.BytesIO()
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(bridge.canonical(value)))))
            stack.enter_context(mock.patch.object(sys, "stdout", SimpleNamespace(buffer=stdout)))
            stack.enter_context(mock.patch.object(os, "getpid", return_value=101))
            stack.enter_context(mock.patch.object(os, "getppid", return_value=999 if foreign_parent else 102))
            paired = stack.enter_context(mock.patch.object(lineage, "observe_lineage", side_effect=lineage_error or observed))
            single = stack.enter_context(mock.patch.object(observer, "observe", return_value=own))
            exchanged = stack.enter_context(mock.patch.object(client, "exchange", return_value={"public": {"request": {"child": monitor}}}, side_effect=exchange_error))
            subject.main()
            self.assertEqual(single.call_count, 1)
            self.assertEqual(single.call_args.args, (101,))
            ends = [call.kwargs["original_deadline"] for call in paired.call_args_list]
            self.assertTrue(all(end == ends[0] and end <= original_end for end in ends))
            self.assertEqual(exchanged.call_args.kwargs["end"], ends[0])
            return bridge.decode(stdout.getvalue()), paired.call_args_list, exchanged.call_args

    def test_open_uses_joint_parent_and_only_final_self_observation(self) -> None:
        result, calls, _ = self.run_entry()
        self.assertEqual(result["actor"]["pid"], 102)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].args, (101, 102))

    def test_admit_reobserves_monitor_parent_under_same_original_end(self) -> None:
        result, calls, _ = self.run_entry("admit")
        self.assertEqual(result["actor"]["pid"], 102)
        self.assertEqual([call.args for call in calls], [(101, 102), (103, 102)])

    def test_joint_identity_refusal_preserves_original_exception(self) -> None:
        primary = ValueError("LineageIdentityDrift")
        with self.assertRaises(ValueError) as caught:
            self.run_entry(lineage_error=primary)
        self.assertIs(caught.exception, primary)

    def test_foreign_actual_parent_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "^StudyDelegateOriginalActorParent$"):
            self.run_entry(foreign_parent=True)

    def test_post_exchange_monitor_parent_drift_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "^StudyDelegateOriginalMonitorParent$"):
            self.run_entry("admit", changed_parent=True)

    def test_exchange_deadline_failure_is_preserved_without_second_phase(self) -> None:
        primary = TimeoutError("original window expired")
        with self.assertRaises(TimeoutError) as caught:
            self.run_entry("admit", exchange_error=primary)
        self.assertIs(caught.exception, primary)
