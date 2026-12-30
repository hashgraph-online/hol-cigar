"""Real gated actor execution and independent archived signature reduction."""
from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path
import threading
import time
from typing import Any
import unittest
from unittest.mock import patch

import durable_acceptance_controller as controller
import durable_acceptance_reduce as reducer
import provider_actor_gate
import provider_issuer
import provider_role_admission
import provider_signed_bridge as bridge
import test_provider_signed_bridge as fixtures


class ActorGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = fixtures.SignedBridgeTests("test_actual_signed_positive_and_nonce_replay")
        self.fixture._testMethodName = self._testMethodName
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        fixture = self.fixture
        self.marker = fixture.root / "actual-work-marker"
        program = 'import json,sys,pathlib; value=json.load(sys.stdin); pathlib.Path(value["marker"]).write_text("work"); print(json.dumps({"status":"ok"}),flush=True)'
        self.case = "e" * 64
        self.registration = fixture.registration
        self.registration.write_bytes(bridge.canonical({"schema": "cigar.signed-actor-diagnostic.v1",
            "command": [fixture.child["executable"]["path"], "-I", "-B", "-c", program],
            "payload": {"marker": str(self.marker)}, "case": self.case, "inventories": [fixture.inventory_pin]}))
        self.registration.chmod(0o600)
        self.registration_pin = fixture.bind(self.registration)
        prerequisites = {}
        for category in provider_role_admission.PREREQUISITES:
            path = fixture.root / (category + "-synthetic-authority.json")
            value = {"schema": "cigar.root-independent-admission.v1", "category": category,
                "registration": self.registration_pin, "boot": fixture.parent["boot"],
                "expiry_ns": str(fixture.expiry), "evidence": fixture.bind(fixture.extra),
                "authority_origin": "root-independently-admitted"}
            prerequisites[category] = provider_actor_gate.publish(path, value)
        root = fixture.root / "controller-ledger"
        root.mkdir(mode=0o700)
        self.ledger = provider_actor_gate.ActorGateLedger(registration=self.registration_pin,
            node=fixture.policy["node"], issuer_program=fixture.bind(Path(provider_issuer.__file__).resolve().with_name("provider_issuer.mjs")),
            prerequisites=prerequisites, root=root)
        self.output = fixture.root / "actor-output"

    def execute(self, output: Path | None = None) -> dict[str, Any]:
        return controller.run_execution(self.registration, self.output if output is None else output,
                                        actor_gate=self.ledger)

    def retain_failure(self, label: str, error: bridge.OwnedFailure) -> None:
        streams = {}
        for name, body in (("stdout", error.stdout), ("stderr", error.stderr)):
            self.assertLessEqual(len(body), bridge.LIMIT)
            path = self.fixture.root / f"{label}.{name}"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(body)
            streams[name] = {"path": str(path), "bytes": len(body),
                             "sha256": hashlib.sha256(body).hexdigest()}
        self.fixture.keep(label, {"receipt": error.receipt, "streams": streams,
                                  "acceptance_enabled": False})

    def reduce(self, result: dict[str, Any], *, snapshot_name: str = "ledger.json") -> dict[str, Any]:
        pin = self.ledger.snapshot(self.fixture.root / snapshot_name)
        result_path = self.output / "diagnostic-result.json"
        self.assertEqual(result, reducer.bound_record(self.fixture.bind(result_path), 4 * 1024 * 1024))
        return reducer.reduce_controller(self.registration_pin, self.fixture.bind(result_path),
            actor_ledger_pin=pin, actor_node_pin=self.fixture.policy["node"],
            actor_replay_program=self.fixture.bind(Path(provider_actor_gate.__file__).resolve().with_name("provider_recorded_verify.mjs")))

    def test_actual_gated_work_and_independent_signature_replay(self) -> None:
        result = self.execute()
        self.assertTrue(self.marker.exists())
        self.assertTrue(result["completed"])
        reduced = self.reduce(result)
        self.fixture.keep("independent-actor-reduction", reduced)
        self.assertTrue(reduced["actor_signature_verified"])
        self.assertFalse(reduced["acceptance_authenticated"])
        self.assertFalse(reduced["numeric_acceptance"])
        self.assertEqual(len(reduced["missing_roles"]), 7)

    def test_actual_invalid_signature_keeps_original_actor_blocked(self) -> None:
        original = provider_issuer.OriginalIssuer.issue
        original_capsule = bridge.run_capsule
        failures: list[bridge.OwnedFailure] = []
        def retain_crypto(*args: Any, **kwargs: Any) -> Any:
            try:
                return original_capsule(*args, **kwargs)
            except bridge.OwnedFailure as error:
                failures.append(error)
                raise
        def corrupt(issuer: provider_issuer.OriginalIssuer, request: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
            value = original(issuer, request, deadline=deadline)
            value["signature"] = "A" * 86 + "=="
            return value
        with patch.object(provider_issuer.OriginalIssuer, "issue", corrupt), patch.object(bridge, "run_capsule", retain_crypto):
            result = self.execute()
        self.assertFalse(result["completed"])
        self.assertEqual(len(failures), 1)
        failure = failures[0]
        self.assertIn(b"InvalidOriginalSignature", failure.stderr)
        self.assertTrue(failure.receipt["input_started"])
        self.assertTrue(failure.receipt["cleanup_complete"])
        self.assertEqual(failure.receipt["original_observation"]["pid"], failure.receipt["pid"])
        self.retain_failure("live-invalid-signature-original-verifier", failure)
        self.assertFalse(self.marker.exists())
        ownership = reducer.bound_record(self.fixture.bind(self.output / "actor-ownership.json"), 4 * 1024 * 1024)
        self.assertNotIn("work_released_ns", ownership)
        self.assertTrue(ownership["group_signal_sent"])
        self.assertTrue(self.ledger.records[-1]["final_issuer_receipt"]["cleanup_complete"])

    def test_actual_cross_window_role_replay_never_releases_second_actor(self) -> None:
        self.execute()
        self.marker.unlink()
        output = self.fixture.root / "second-actor-output"
        result = self.execute(output)
        self.assertFalse(result["completed"])
        ownership = reducer.bound_record(self.fixture.bind(output / "actor-ownership.json"), 4 * 1024 * 1024)
        self.assertIn("AuthoritativeCrossWindowRoleReplay", ownership["primary_error"])
        self.assertNotIn("work_released_ns", ownership)
        self.assertTrue(ownership["group_signal_sent"])
        self.fixture.keep("second-window-original-ownership", {
            name: ownership[name] for name in
            ("primary_error", "actor_pid", "supervisor_pid", "group_signal_sent", "supervisor_returncode")})
        self.assertFalse(self.marker.exists())
        self.assertEqual(len(self.ledger.records), 1)

    def test_actual_archived_signature_tamper_refused(self) -> None:
        result = self.execute()
        record = copy.deepcopy(self.ledger.records[0])
        record["envelope"]["signature"] = "A" * 86 + "=="
        record["role_proof"]["envelope"] = copy.deepcopy(record["envelope"])
        tampered = provider_actor_gate.publish(self.fixture.root / "tampered-role.json", record)
        self.ledger.record_pins[0] = tampered
        ownership = reducer.bound_record(self.fixture.bind(self.output / "actor-ownership.json"), 4 * 1024 * 1024)
        ownership["work_admission"] = tampered
        ownership_pin = controller.write(self.fixture.root / "tampered-ownership.json", ownership)
        changed_result = copy.deepcopy(result)
        changed_result["ownership"] = ownership_pin
        result_pin = provider_actor_gate.publish(self.fixture.root / "tampered-result.json", changed_result)
        ledger_pin = self.ledger.snapshot(self.fixture.root / "tampered-ledger.json")
        with self.assertRaises(bridge.OwnedFailure) as failure:
            reducer.reduce_controller(self.registration_pin, result_pin, actor_ledger_pin=ledger_pin,
                actor_node_pin=self.fixture.policy["node"], actor_replay_program=self.fixture.bind(
                    Path(provider_actor_gate.__file__).resolve().with_name("provider_recorded_verify.mjs")))
        self.assertIn(b"InvalidOriginalSignature", failure.exception.stderr)
        self.assertTrue(failure.exception.receipt["input_started"])
        self.assertTrue(failure.exception.receipt["cleanup_complete"])
        self.assertEqual(failure.exception.receipt["original_observation"]["pid"], failure.exception.receipt["pid"])
        self.retain_failure("recorded-invalid-signature-original-verifier", failure.exception)

    def test_missing_root_prerequisites_and_default_route_refuse(self) -> None:
        with self.assertRaisesRegex(ValueError, "IndependentHostVolumeIsolationArchiveAdmissionsRequired"):
            provider_actor_gate.ActorGateLedger(registration=self.registration_pin, node=self.fixture.policy["node"],
                issuer_program=self.ledger.program, prerequisites={}, root=self.ledger.root)
        with self.assertRaises(ValueError):
            controller.run_execution(self.registration, self.output)
        self.assertFalse(self.marker.exists())

    def test_expired_publication_deadline_refuses_before_file_creation(self) -> None:
        path = self.fixture.root / "expired-proof.json"
        with self.assertRaises(ValueError):
            provider_actor_gate.publish(path, {"schema": "fixture"}, original_deadline=time.monotonic() - 1)
        self.assertFalse(path.exists())

    def test_actual_delayed_writer_never_releases_expired_work(self) -> None:
        original = threading.Thread.start
        def delayed(worker: threading.Thread) -> None:
            if getattr(getattr(worker, "_target", None), "__name__", None) == "send":
                time.sleep(5.2)
            original(worker)
        with patch.object(threading.Thread, "start", delayed):
            result = self.execute()
        self.assertFalse(result["completed"])
        self.assertFalse(self.marker.exists())
        ownership = reducer.bound_record(self.fixture.bind(self.output / "actor-ownership.json"), 4 * 1024 * 1024)
        self.assertNotIn("work_released_ns", ownership)
        self.assertTrue(ownership["group_signal_sent"])


if __name__ == "__main__":
    unittest.main()
