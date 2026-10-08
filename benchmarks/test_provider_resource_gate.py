"""Actual ROOT-signed monitor work gate; synthetic admissions grant no release authority."""
from __future__ import annotations

from pathlib import Path
import os
import subprocess
import time
from typing import Any, BinaryIO
import unittest
from unittest.mock import patch

import durable_acceptance_controller as controller
import durable_acceptance_reduce as reducer
import durable_acceptance_resources as resources
import provider_process
import provider_actor_gate
import provider_actor_replay
import provider_issuer
import provider_signed_bridge as bridge
import test_provider_actor_gate as fixtures


class ResourceGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = fixtures.ActorGateTests("test_actual_gated_work_and_independent_signature_replay")
        self.fixture._testMethodName = self._testMethodName
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.base = self.fixture.fixture
        registration = self.fixture.registration
        value = {"schema": "cigar.signed-resource-diagnostic.v1", "python": self.base.child["executable"],
            "case": self.fixture.case, "inventories": [self.base.inventory_pin],
            "monitor_specification": {"interval_ns": 10000000, "max_gap_ns": 5000000000,
                "max_records": 100000, "max_bytes": 32 * 1024 * 1024, "deadline_ns": 30000000000,
                "pressure": {"specification": {"timeout_ns": 5000000000}, "output": str(self.base.root / "unused-pressure")}}}
        registration.write_bytes(bridge.canonical(value))
        registration.chmod(0o600)
        self.pin = self.base.bind(registration)
        self.ledger = self.fixture.ledger
        self.ledger.registration = self.pin
        for category, pin in self.ledger.prerequisites.items():
            path = Path(pin["path"])
            body = bridge.decode(path.read_bytes())
            body["registration"] = self.pin
            path.write_bytes(bridge.canonical(body))
            path.chmod(0o600)
            self.ledger.prerequisites[category] = self.base.bind(path)
        self.output = self.base.root / "monitor-output"

    def execute(self, output: Path | None = None) -> dict[str, Any]:
        return controller.run_execution(self.fixture.registration, self.output if output is None else output,
                                        resource_gate=self.ledger)

    def test_actual_monitor_work_and_independent_recorded_signature(self) -> None:
        result = self.execute()
        self.assertTrue(result["completed"])
        owned = reducer.bound_record(result["ownership"], 4 * 1024 * 1024)
        self.assertEqual(owned["actor_returncode"], 0)
        self.assertTrue(owned["cleanup_complete"])
        self.assertIsNotNone(owned["work_released_ns"])
        snapshot = self.ledger.snapshot(self.base.root / "monitor-ledger.json")
        reduced = reducer.reduce_controller(self.pin, self.base.bind(self.output / "diagnostic-result.json"),
            actor_ledger_pin=snapshot, actor_node_pin=self.base.policy["node"],
            actor_replay_program=self.base.bind(Path(provider_actor_gate.__file__).resolve().with_name("provider_recorded_verify.mjs")))
        self.base.keep("independent-monitor-reduction", reduced)
        self.assertTrue(reduced["resource_signature_verified"])
        self.assertFalse(reduced["acceptance_authenticated"])

    def test_actual_bad_signature_never_releases_monitor_work(self) -> None:
        original = provider_issuer.OriginalIssuer.issue
        def corrupt(instance: provider_issuer.OriginalIssuer, *args: Any, **kwargs: Any) -> dict[str, Any]:
            envelope = original(instance, *args, **kwargs)
            envelope["signature"] = "A" * 86 + "=="
            return envelope
        failures: list[bridge.OwnedFailure] = []
        actual_capsule = bridge.run_capsule
        def capture(*args: Any, **kwargs: Any) -> tuple[bytes, dict[str, Any]]:
            try:
                return actual_capsule(*args, **kwargs)
            except bridge.OwnedFailure as error:
                failures.append(error)
                self.fixture.retain_failure("actual-monitor-crypto-failure", error)
                raise
        with patch.object(provider_issuer.OriginalIssuer, "issue", corrupt), patch.object(bridge, "run_capsule", capture):
            result = self.execute()
        self.assertEqual(len(failures), 1)
        self.assertIn(b"InvalidOriginalSignature", failures[0].stderr)
        self.assertTrue(failures[0].receipt["input_started"])
        self.assertTrue(failures[0].receipt["cleanup_complete"])
        self.assertFalse(result["completed"])
        owned = reducer.bound_record(result["ownership"], 4 * 1024 * 1024)
        witness = owned["startup_failure"]
        self.assertTrue(witness["work_blocked"])
        self.assertTrue(witness["cleanup_complete"])
        self.assertIsNone(witness["work_released_ns"])
        self.assertFalse((self.output / "resources/ready.json").exists())
        self.assertFalse((self.output / "resources/samples.jsonl").exists())
        summary = reducer.bound_record(owned["failed_window_diagnostic"], bridge.LIMIT)
        self.assertEqual(int(summary["elapsed_ns"]), int(summary["finished_ns"]) - int(summary["started_ns"]))
        self.assertGreaterEqual(int(summary["elapsed_ns"]), 0)
        self.assertEqual(summary["cause_class"], type(failures[0]).__name__)
        self.assertEqual(summary["cause"], str(failures[0])[:256])
        self.assertEqual(summary["attempted_roles"], [[self.fixture.case, "resource-monitor", 0]])
        self.assertEqual(summary["failed_window"]["primary"], self.ledger.records[-1]["primary"])
        self.assertFalse(summary["acceptance_enabled"])
        self.assertFalse(summary["work_admission_renewed"])
        self.assertEqual(summary["owned_failure"]["receipt"], failures[0].receipt)
        for name, body in (("stdout", failures[0].stdout), ("stderr", failures[0].stderr)):
            pin = summary["owned_failure"]["streams"][name]
            self.assertEqual(self.base.bind(Path(pin["path"])), pin)
            self.assertEqual(Path(pin["path"]).read_bytes(), body)
            self.assertEqual(Path(pin["path"]).stat().st_mode & 0o777, 0o600)

    def test_actual_cross_window_replay_retains_denied_original_terminal(self) -> None:
        self.assertTrue(self.execute()["completed"])
        denied = self.execute(self.base.root / "replayed-monitor")
        self.assertFalse(denied["completed"])
        owned = reducer.bound_record(denied["ownership"], 4 * 1024 * 1024)
        self.assertEqual(owned["primary_error"], "ValueError")
        self.assertTrue(owned["startup_failure"]["work_blocked"])
        self.assertTrue(owned["startup_failure"]["cleanup_complete"])
        self.assertFalse((self.base.root / "replayed-monitor/resources/ready.json").exists())
        self.assertEqual(len(self.ledger.attempted), 1)
        summary = reducer.bound_record(owned["failed_window_diagnostic"], bridge.LIMIT)
        self.assertIsNone(summary["failed_window"])
        self.assertEqual(summary["attempted_count"], 1)
        self.assertEqual(summary["cause"], "AuthoritativeCrossWindowRoleReplay")

    def test_actual_monitor_failure_after_admission_retains_exit(self) -> None:
        value = bridge.decode(self.fixture.registration.read_bytes())
        value["monitor_specification"]["max_records"] = 0
        self.fixture.registration.write_bytes(bridge.canonical(value))
        self.fixture.registration.chmod(0o600)
        self.pin = self.base.bind(self.fixture.registration)
        self.ledger.registration = self.pin
        for category, pin in self.ledger.prerequisites.items():
            path = Path(pin["path"])
            body = bridge.decode(path.read_bytes())
            body["registration"] = self.pin
            path.write_bytes(bridge.canonical(body))
            self.ledger.prerequisites[category] = self.base.bind(path)
        result = self.execute()
        self.assertFalse(result["completed"])
        owned = reducer.bound_record(result["ownership"], 4 * 1024 * 1024)
        witness = owned["startup_failure"]
        self.assertFalse(witness["work_blocked"])
        self.assertEqual(witness["returncode"], 1)
        self.assertTrue(witness["cleanup_complete"])
        self.assertFalse((self.output / "resources/ready.json").exists())

    def test_actual_delayed_admitted_monitor_input_is_withheld(self) -> None:
        actual = self.ledger.authorize_role
        authorized: list[dict[str, Any]] = []
        def delayed(*args: Any, **kwargs: Any) -> dict[str, Any]:
            proof = actual(*args, **kwargs)
            authorized.append(proof)
            time.sleep(5.1)
            return proof
        with patch.object(self.ledger, "authorize_role", delayed):
            result = self.execute()
        self.assertEqual(len(authorized), 1)
        self.assertFalse(result["completed"])
        owned = reducer.bound_record(result["ownership"], 4 * 1024 * 1024)
        witness = owned["startup_failure"]
        self.assertIsNone(witness["work_released_ns"])
        self.assertTrue(witness["work_blocked"])
        self.assertTrue(witness["cleanup_complete"])
        self.assertFalse((self.output / "resources/samples.jsonl").exists())
        self.assertFalse((self.output / "resources/ready.json").exists())

    def test_actual_malformed_original_release_exits_before_monitor_work(self) -> None:
        directory = self.base.root / "malformed-monitor"
        directory.mkdir(mode=0o700)
        paths = [directory / name for name in ("stdout", "stderr")]
        streams: list[BinaryIO] = []
        child: subprocess.Popen[bytes] | None = None
        observation: dict[str, Any] | None = None
        try:
            for path in paths:
                streams.append(os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"))
            source = resources.__file__
            if source is None:
                raise ValueError("ActualMonitorSourceUnavailable")
            child = subprocess.Popen([self.base.child["executable"]["path"], "-I", "-B",
                str(Path(source).resolve()), "--signed-monitor", str(directory)],
                stdin=subprocess.PIPE, stdout=streams[0], stderr=streams[1])
            observation = provider_process.observe(child.pid)
            child.communicate(input=b"RR", timeout=5)
            self.assertEqual(child.returncode, 1)
        finally:
            if child is not None:
                if child.returncode is None:
                    child.kill()
                child.wait(timeout=5)
            for stream in streams:
                stream.close()
            if child is not None:
                self.base.keep("malformed-release-original-terminal", {"pid": child.pid,
                    "returncode": child.returncode, "observation": observation,
                    "cleanup_complete": child.returncode is not None})
        self.assertIn(b"RootOriginalMonitorWorkReleaseRequired", paths[1].read_bytes())
        self.assertLessEqual(paths[1].stat().st_size, bridge.LIMIT)
        self.assertFalse((directory / "ready.json").exists())
        self.assertFalse((directory / "samples.jsonl").exists())

    def test_actual_unexpected_close_failure_reaps_original_and_stays_failed(self) -> None:
        observed: list[resources.ResourceClient] = []
        def fail_close(instance: resources.ResourceClient) -> dict[str, Any]:
            observed.append(instance)
            raise RuntimeError("SyntheticUnexpectedCloseFailure")
        with patch.object(resources.ResourceClient, "close", fail_close):
            result = self.execute()
        self.assertEqual(len(observed), 1)
        self.assertFalse(result["completed"])
        owned = reducer.bound_record(result["ownership"], 4 * 1024 * 1024)
        self.assertEqual(owned["primary_error"], "RuntimeError")
        self.assertTrue(owned["cleanup_complete"])
        self.assertEqual(owned["actor_pid"], observed[0].process.pid)
        self.assertEqual(owned["actor_returncode"], -9)
        self.assertEqual(owned["original_monitor_cleanup"]["returncode"], -9)
        self.assertTrue(observed[0].stdout.closed)
        self.assertTrue(observed[0].stderr.closed)
        self.assertIsNotNone(owned["work_released_ns"])
        self.base.keep("unexpected-close-original-terminal", owned)

    def test_resource_ordinary_record_reader_preserves_pin_and_signed_boundary(self) -> None:
        path = self.base.root / "ordinary-role-result.json"
        value = {"sampled_peak_rss_bytes": {"actor": 1, "resource-monitor": 2}}
        controller.write(path, value)
        path.chmod(0o600)
        pin = self.base.bind(path)
        self.assertEqual(provider_actor_replay.read_resource_record(pin, time.monotonic() + 5), value)
        with self.assertRaisesRegex(ValueError, "CanonicalKey"):
            provider_actor_replay.read(pin, time.monotonic() + 5)
        controller_bytes = path.read_bytes().replace(b'"resource-monitor":2', b'"resource-monitor":3')
        self.assertNotEqual(controller_bytes, path.read_bytes())
        path.write_bytes(controller_bytes)
        with self.assertRaisesRegex(ValueError, "RecordedProofPinDrift"):
            provider_actor_replay.read_resource_record(pin, time.monotonic() + 5)
