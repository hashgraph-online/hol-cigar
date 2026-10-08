"""Explicit actual-worker diagnostic qualification; not ordinary CI or acceptance.

ROOT supplies CIGAR_NATIVE_INITIAL_WORKER_PIN, a canonical private descriptor file,
and CIGAR_PROVIDER_BRIDGE_RECORDS for retained real original-handle evidence.
"""
from __future__ import annotations

import os
from pathlib import Path
import signal
import time
from typing import Any, cast
import unittest
from unittest.mock import patch

import durable_acceptance as acceptance
import provider_actor_gate as gates
import provider_lineage as lineage
import provider_actor_replay as replay
import provider_issuer
import provider_native_initial_launcher as launcher
import provider_signed_bridge as bridge
import test_provider_signed_bridge as fixtures


class NativeInitialQualification(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = fixtures.SignedBridgeTests("test_actual_signed_positive_and_nonce_replay")
        self.fixture._testMethodName = self._testMethodName
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        fixture = self.fixture
        setting = os.environ.get("CIGAR_NATIVE_INITIAL_WORKER_PIN")
        bridge.require(type(setting) is str, "RootNativeWorkerPinSettingRequired")
        assert setting is not None
        descriptor = Path(setting)
        bridge.require(descriptor.is_absolute() and descriptor.resolve() == descriptor,
                       "RootNativeWorkerPinPathRequired")
        pin = replay.read(fixture.bind(descriptor), time.monotonic() + 5)
        bridge.descriptor(pin)
        self.assertEqual(fixture.bind(Path(pin["path"])), pin)
        self.worker = pin
        self.issuer = provider_issuer.OriginalIssuer(node=fixture.policy["node"],
            program=fixture.bind(Path(provider_issuer.__file__).resolve().with_name("provider_issuer.mjs")))
        self.addCleanup(self.issuer.dispose)
        self.registration_path = fixture.root / "native-registration.json"
        self.registration = {"schema": "cigar.native-initial-diagnostic-registration.v1", "case": "b" * 64,
            "worker": pin, "mode": "--graph", "inventories": [fixture.inventory_pin]}
        self.registration_pin = gates.publish(self.registration_path, self.registration)
        self.records = fixture.root / "native-original-records"

    def failed(self, callback: Any) -> tuple[BaseException, dict[str, Any]]:
        try:
            callback()
        except BaseException as error:
            receipt = getattr(error, "native_initial_diagnostic", None)
            self.assertIsInstance(receipt, dict)
            receipt = cast(dict[str, Any], receipt)
            self.assertFalse(receipt["acceptance_authenticated"])
            self.assertFalse(receipt["release_qualified"])
            self.assertIsNone(receipt["release_started_ns"])
            self.assertIsNone(receipt["work_started_ns"])
            self.assertEqual(receipt["input_frames"], [])
            self.assertTrue(receipt["cleanup_complete"])
            self.assertIsNotNone(receipt["returncode"])
            self.assertTrue(receipt["issuer_receipt"]["cleanup_complete"])
            self.assertTrue(receipt["streams"]["stdout"]["bytes"] > 0)
            return error, receipt
        self.fail("Actual native refusal was required")

    def test_actual_root_signed_native_graph_work(self) -> None:
        result = launcher.run(self.issuer, self.registration_pin, self.records)
        self.assertEqual(result["returncode"], 0)
        self.assertTrue(result["cleanup_complete"])
        self.assertEqual(len(result["observations"]), 2)
        self.assertEqual(result["observations"][0]["child"]["pid"], result["pid"])
        self.assertEqual(result["observations"][1]["child"]["pid"], result["pid"])
        self.assertLess(int(result["proof_verified_ns"]), int(result["release_started_ns"]))
        self.assertLess(int(result["release_started_ns"]), int(result["work_started_ns"]))
        self.assertEqual(len(result["input_frames"]), 2)
        self.assertTrue(result["work_reply"]["ok"])
        self.assertFalse(result["acceptance_authenticated"])
        self.assertFalse(result["release_qualified"])

    def test_actual_root_registration_drift_denies_before_input(self) -> None:
        observe = lineage.observe_lineage

        def changed(*args: Any, **kwargs: Any) -> dict[str, Any]:
            actual = observe(*args, **kwargs)
            with self.registration_path.open("ab") as stream:
                stream.write(b" ")
            return actual

        with patch.object(lineage, "observe_lineage", side_effect=changed):
            error, receipt = self.failed(lambda: launcher.run(self.issuer, self.registration_pin, self.records))
        self.assertIn("NativeRootRegistrationDrift", str(error))
        self.assertEqual(len(receipt["observations"]), 1)
        self.assertIsNotNone(receipt["returncode"])
        self.assertEqual(receipt["input_frames"], [])
        self.assertTrue(receipt["cleanup_complete"])

    def test_actual_expired_original_native_window_denies_input(self) -> None:
        issue = self.issuer.issue_native_initial

        def delayed(*args: Any, **kwargs: Any) -> dict[str, Any]:
            time.sleep(5.2)
            return issue(*args, **kwargs)

        with patch.object(self.issuer, "issue_native_initial", side_effect=delayed):
            error, receipt = self.failed(lambda: launcher.run(self.issuer, self.registration_pin, self.records))
        self.assertIsNotNone(error)
        self.assertGreaterEqual(time.monotonic_ns(), int(receipt["framework_deadline_ns"]))
        self.assertGreaterEqual(time.clock_gettime_ns(time.CLOCK_MONOTONIC), int(receipt["posix_deadline_ns"]))

    def test_actual_native_early_exit_retains_original_terminal(self) -> None:
        observe = lineage.observe_lineage

        def exited(child_pid: int, parent_pid: int, **kwargs: Any) -> dict[str, Any]:
            os.kill(child_pid, signal.SIGKILL)
            return observe(child_pid, parent_pid, **kwargs)

        with patch.object(lineage, "observe_lineage", side_effect=exited):
            _, receipt = self.failed(lambda: launcher.run(self.issuer, self.registration_pin, self.records))
        self.assertEqual(receipt["returncode"], -signal.SIGKILL)


    def test_actual_probe_refusal_still_reaps_original_native(self) -> None:
        observe = lineage.observe_lineage
        waitid = os.waitid
        state: dict[str, Any] = {"pid": None, "probe_failed": False, "target_waitid_calls": 0}

        def stopped_and_changed(*args: Any, **kwargs: Any) -> dict[str, Any]:
            actual = observe(*args, **kwargs)
            pid = actual["child"]["pid"]
            state["pid"] = pid
            with self.registration_path.open("ab") as stream:
                stream.write(b" ")
            return actual

        def unavailable_probe(idtype: int, pid: int, options: int) -> Any:
            if idtype == os.P_PID and pid == state["pid"]:
                state["target_waitid_calls"] += 1
                if state["target_waitid_calls"] == 1:
                    # Preserve the actual post-lineage live reservation sample.
                    # Stop only AFTER that real OS call, before drift is checked.
                    actual = waitid(idtype, pid, options)
                    self.assertIsNone(actual)
                    os.kill(pid, signal.SIGSTOP)
                    return actual
                self.assertEqual(state["target_waitid_calls"], 2)
                # Only cleanup probes this stopped original a second time.
                # Concurrent real SIGKILL exit still requires independent wait.
                state["probe_failed"] = True
                os.kill(pid, signal.SIGKILL)
                raise PermissionError(1, "SyntheticReservedProbeRefusal")
            return waitid(idtype, pid, options)

        primary: BaseException | None = None
        with patch.object(lineage, "observe_lineage", side_effect=stopped_and_changed), patch.object(
                os, "waitid", side_effect=unavailable_probe):
            try:
                launcher.run(self.issuer, self.registration_pin, self.records)
            except BaseException as error:
                primary = error
        self.assertIsNotNone(primary)
        assert primary is not None
        self.assertIn("NativeRootRegistrationDrift", str(primary))
        receipt = getattr(primary, "native_initial_diagnostic")
        self.assertTrue(state["probe_failed"])
        self.assertEqual(state["target_waitid_calls"], 2)
        self.assertEqual(receipt["pid"], state["pid"])
        self.assertEqual(receipt["returncode"], -signal.SIGKILL)
        self.assertFalse(receipt["cleanup_complete"])
        self.assertFalse(receipt.get("original_group_killed", False))
        self.assertIn("PermissionError", receipt["cleanup_errors"])
        self.assertIn({"stage": "reserved-probe-or-signal", "error_class": "PermissionError", "errno": 1},
                      receipt["cleanup_stages"])
        self.assertEqual(receipt["input_frames"], [])
        self.assertIsNone(receipt["release_started_ns"])
        self.assertIsNone(receipt["work_started_ns"])
        self.assertTrue(receipt["issuer_receipt"]["cleanup_complete"])
        self.assertTrue(receipt["streams"]["stdout"]["bytes"] > 0)
        terminal = replay.read(receipt["terminal_pin"], time.monotonic() + 5)
        self.assertEqual(terminal["returncode"], -signal.SIGKILL)
        self.assertEqual(terminal["primary_error_class"], type(primary).__name__)
        self.assertFalse(terminal["acceptance_authenticated"])
        self.assertFalse(terminal["release_qualified"])

    def test_actual_cleanup_only_failure_retains_failed_terminal(self) -> None:
        decode = acceptance.decode
        read = os.read
        state = {"worked": False, "injected": False}

        def observed_decode(*args: Any, **kwargs: Any) -> dict[str, Any]:
            actual = decode(*args, **kwargs)
            if actual.get("id") == 1 and actual.get("ok") is True:
                state["worked"] = True
            return actual

        def failed_drain(*args: Any, **kwargs: Any) -> bytes:
            if state["worked"] and not state["injected"]:
                state["injected"] = True
                raise OSError("SyntheticPostWorkDrainFailure")
            return read(*args, **kwargs)

        caught: list[BaseException] = []
        with (patch.object(acceptance, "decode", side_effect=observed_decode),
              patch.object(os, "read", side_effect=failed_drain)):
            try:
                launcher.run(self.issuer, self.registration_pin, self.records)
            except BaseException as error:
                caught.append(error)
        self.assertTrue(state["worked"])
        self.assertTrue(state["injected"])
        self.assertEqual(len(caught), 1)
        self.assertEqual(str(caught[0]), "NativeOriginalCleanupRequired")
        receipt = getattr(caught[0], "native_initial_diagnostic")
        self.assertEqual(receipt["returncode"], 0)
        self.assertFalse(receipt["cleanup_complete"])
        self.assertIn("OSError", receipt["cleanup_errors"])
        self.assertTrue(receipt["issuer_receipt"]["cleanup_complete"])
        self.assertEqual(len(receipt["input_frames"]), 2)
        self.assertTrue(receipt["work_reply"]["ok"])
        terminal = replay.read(receipt["terminal_pin"], time.monotonic() + 5)
        self.assertEqual(terminal["primary_error"], "NativeOriginalCleanupRequired")
        self.assertFalse(terminal["cleanup_complete"])
        self.assertFalse(terminal["acceptance_authenticated"])
        self.assertFalse(terminal["release_qualified"])

    def test_actual_primary_survives_terminal_publication_failure(self) -> None:
        observe = lineage.observe_lineage
        publish = gates.publish
        captured: list[BaseException] = []

        def changed(*args: Any, **kwargs: Any) -> dict[str, Any]:
            actual = observe(*args, **kwargs)
            with self.registration_path.open("ab") as stream:
                stream.write(b" ")
            return actual

        def refused(path: Path, *args: Any, **kwargs: Any) -> dict[str, Any]:
            if path.name == "terminal.json":
                raise OSError("SyntheticExclusiveTerminalPublicationFailure")
            return publish(path, *args, **kwargs)

        try:
            with (patch.object(lineage, "observe_lineage", side_effect=changed),
                  patch.object(gates, "publish", side_effect=refused)):
                launcher.run(self.issuer, self.registration_pin, self.records)
        except BaseException as error:
            captured.append(error)
        self.assertEqual(len(captured), 1)
        primary_error = captured[0]
        self.assertIn("NativeRootRegistrationDrift", str(primary_error))
        receipt = getattr(primary_error, "native_initial_diagnostic")
        self.assertEqual(receipt["publication_error_class"], "OSError")
        self.assertNotIn("terminal_pin", receipt)
        self.assertTrue(receipt["cleanup_complete"])
        self.assertTrue(receipt["issuer_receipt"]["cleanup_complete"])
        self.assertFalse((self.records / "terminal.json").exists())
        self.fixture.keep("publication-failed-original-terminal", {"receipt": receipt,
            "scope": "synthetic-diagnostic-only", "acceptance_enabled": False})


if __name__ == "__main__":
    unittest.main(verbosity=2)
