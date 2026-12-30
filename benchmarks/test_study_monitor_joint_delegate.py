"""Actual delegate entry, controlled identity/exchange; no role authority."""
from __future__ import annotations

from contextlib import ExitStack
import io
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
import time
import sys
import unittest
from unittest import mock

import provider_inventory as inventory
import provider_lineage as lineage
import provider_protocol_exchange as protocol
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


class StudyProtocolJointDelegateTests(StudyMonitorJointDelegateTests):
    """Protocol actual-main path with controlled transport; no authority issuance."""
    def protocol_entry(self, phase: str = "open", *, foreign_parent: bool = False,
                       changed_entry: bool = False, changed_final: bool = False,
                       entry_error: BaseException | None = None,
                       exchange_error: BaseException | None = None,
                       post_error: BaseException | None = None,
                       expired_after_exchange: bool = False) -> dict[str, Any]:
        import provider_study_protocol_delegate as delegate
        import provider_study_protocol_client as protocol_client
        actor, own, child = self.identity(102, "actor"), self.identity(101, "delegate"), self.identity(103, "child")
        original_end = time.monotonic() + 4
        observed = [{"child": own, "parent": self.identity(999, "foreign") if changed_entry else actor},
                    {"child": child, "parent": self.identity(104, "changed") if changed_final else actor}]
        python = {"path": "/synthetic/python", "bytes": 1, "sha256": "b" * 64}
        bootstrap = {"runtime": "node", "python": python,
                     "protocol_delegate_command": [python["path"], "-I", "-B", str(Path(delegate.__file__).resolve())]}
        value = {"schema": "cigar.study-protocol-delegate-input.v1", "bootstrap": bootstrap,
                 "phase": phase, "child_pid": 103, "actor_pid": 102,
                 "original_deadline_ns": str(int(original_end * 10**9)), "ordinal": 6,
                 "mode": "mutation", "window": None}
        output = io.BytesIO()
        def relationship(*args: Any, **kwargs: Any) -> dict[str, Any]:
            if entry_error is not None:
                raise entry_error
            if len(observed) == 1 and post_error is not None:
                raise post_error
            return observed.pop(0)
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(bridge.canonical(value)))))
            stack.enter_context(mock.patch.object(sys, "stdout", SimpleNamespace(buffer=output)))
            stack.enter_context(mock.patch.object(os, "getpid", return_value=101))
            stack.enter_context(mock.patch.object(os, "getppid", return_value=999 if foreign_parent else 102))
            stack.enter_context(mock.patch.object(protocol, "protocol_stderr"))
            paired = stack.enter_context(mock.patch.object(lineage, "observe_lineage", side_effect=relationship))
            single = stack.enter_context(mock.patch.object(observer, "observe", return_value=own))
            stack.enter_context(mock.patch.object(protocol_client, "selected_bootstrap", return_value=bootstrap))
            exchanged = stack.enter_context(mock.patch.object(protocol_client, "exchange", return_value={"public": {"request": {"child": child}}}, side_effect=exchange_error))
            expired = ValueError("OriginalObservationDeadline")
            if expired_after_exchange:
                stack.enter_context(mock.patch.object(inventory, "deadline", side_effect=expired))
            try:
                delegate.main()
            except BaseException:
                self.assertEqual(output.getvalue(), b"")
                if foreign_parent or entry_error is not None or changed_entry:
                    exchanged.assert_not_called()
                if exchange_error is not None or post_error is not None:
                    single.assert_not_called()
                raise
            self.assertEqual(single.call_count, 1)
            self.assertEqual(single.call_args.args, (101,))
            self.assertEqual([call.args for call in paired.call_args_list], [(101, 102)] + ([(103, 102)] if phase == "admit" else []))
            end = paired.call_args_list[0].kwargs["original_deadline"]
            self.assertLessEqual(end, original_end)
            self.assertEqual(exchanged.call_args.kwargs["end"], end)
            self.assertEqual(single.call_args.kwargs["original_deadline"], end)
            for call in paired.call_args_list:
                self.assertEqual(call.kwargs["original_deadline"], end)
            return cast(dict[str, Any], bridge.decode(output.getvalue()))

    def test_protocol_open_joint_parent_has_only_final_self_read(self) -> None:
        self.assertEqual(self.protocol_entry()["actor"]["pid"], 102)

    def test_protocol_admit_keeps_fresh_post_exchange_and_self(self) -> None:
        self.assertEqual(self.protocol_entry("admit")["actor"]["pid"], 102)

    def test_protocol_foreign_actual_parent_refused_before_exchange(self) -> None:
        with self.assertRaisesRegex(ValueError, "^StudyDelegateOriginalActorParent$"):
            self.protocol_entry(foreign_parent=True)

    def test_protocol_entry_parent_pid_drift_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "^StudyDelegateActorIdentityDrift$"):
            self.protocol_entry(changed_entry=True)

    def test_protocol_joint_body_drift_preserves_primary(self) -> None:
        primary = ValueError("ObservedExecutableReadDrift")
        with self.assertRaises(ValueError) as caught:
            self.protocol_entry(entry_error=primary)
        self.assertIs(caught.exception, primary)

    def test_protocol_post_exchange_parent_drift_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "^StudyDelegateOriginalProtocolParent$"):
            self.protocol_entry("admit", changed_final=True)

    def test_protocol_issuer_exchange_failure_preserves_primary(self) -> None:
        primary = PermissionError("original issuer refusal")
        with self.assertRaises(PermissionError) as caught:
            self.protocol_entry("admit", exchange_error=primary)
        self.assertIs(caught.exception, primary)

    def test_protocol_post_exchange_expiry_preserves_primary(self) -> None:
        primary = TimeoutError("original end")
        with self.assertRaises(TimeoutError) as caught:
            self.protocol_entry("admit", post_error=primary)
        self.assertIs(caught.exception, primary)

    def test_protocol_final_deadline_refuses_output_without_renewal(self) -> None:
        with self.assertRaisesRegex(ValueError, "^OriginalObservationDeadline$"):
            self.protocol_entry("admit", expired_after_exchange=True)
