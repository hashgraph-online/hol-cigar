"""Actual unchanged Node SDKs/workers with production spawn adapter; controlled monitor."""
from __future__ import annotations
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch
import durable_update_ownership as ownership
import provider_actor_gate as gates
import provider_actor_replay as replay
import provider_issuer
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge
import provider_study_first_init as first
from first_init_frame_qualification import FirstInitFrameQualification

class NodeFirstInitQualification(FirstInitFrameQualification):
    def actual_node(self, variant: str, mode: str = "positive") -> dict[str, Any]:
        setting = os.environ.get("CIGAR_NODE_FIRST_INIT_FIXTURE")
        bridge.require(type(setting) is str, "NodeFirstInitFixtureRequired")
        assert setting is not None
        config_pin = self.base.bind(Path(setting))
        config = replay.read(config_pin, bridge.caller_deadline(None))
        selected = config[variant]
        for pin in selected["sdk_files"]:
            self.assertEqual(self.base.bind(Path(pin["path"])), pin)
        ledger: gates.ActorGateLedger = self.fixture.ledger
        ledger.shared_cleanup_budget = True
        folder = Path(first.__file__).resolve().parent
        records = self.base.root / "node-native-records"
        records.mkdir(mode=0o700)
        result_path = records / "component-result.json"
        bootstrap_path = records / "bootstrap.json"
        command = [config["node"]["path"], str(folder / "node_first_init_component.mjs")]
        payload = {"config": config_pin, "variant": variant, "mode": mode, "records": str(records),
                   "result": str(result_path), "bootstrap_path": str(bootstrap_path)}
        registration = {"schema": "cigar.node-native-first-init-component.v1", "command": command,
                        "payload": payload, "case": self.fixture.case, "inventories": [self.base.inventory_pin]}
        self.fixture.registration.write_bytes(bridge.canonical(registration))
        self.fixture.registration.chmod(0o600)
        ledger.registration = self.base.bind(self.fixture.registration)
        for category, pin in list(ledger.prerequisites.items()):
            prerequisite = replay.read(pin, bridge.caller_deadline(None))
            prerequisite["registration"] = ledger.registration
            Path(pin["path"]).write_bytes(bridge.canonical(prerequisite))
            ledger.prerequisites[category] = self.base.bind(Path(pin["path"]))
        temporary = tempfile.TemporaryDirectory(prefix="cigar-node-first-init-", dir="/private/tmp" if sys.platform == "darwin" else "/tmp")
        self.addCleanup(temporary.cleanup)
        sockets = Path(temporary.name).resolve()
        sockets.chmod(0o700)
        owner = SimpleNamespace(session=SimpleNamespace(socket_directory=sockets, inventories=registration["inventories"], failed=False),
                                ledger=ledger, index=0, case_id=self.fixture.case, errors=[])
        sources = [self.base.bind(folder / name) for name in ("provider_study_first_init.py", "provider_recorded_verify.mjs", "provider_node_first_init.mjs", "provider_node_first_init_delegate.py", "provider_node_protocol_client.mjs", "durable_acceptance_actor.mjs")]
        routes: list[first.RootFirstInitFrame] = []
        checked: list[dict[str, Any]] = []
        original_issue = provider_issuer.OriginalIssuer.issue
        def issue(issuer: provider_issuer.OriginalIssuer, request: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
            if request["role"] in first.NATIVE_ROLES:
                role = request["role"]
                before = json.loads((records / (role + "-before.json")).read_bytes()) if (records / (role + "-before.json")).exists() else None
                database = records / "store" / "broker.sqlite3"
                if mode == "positive":
                    assert before is not None
                    self.assertEqual(database.exists(), before["database_exists"])
                    self.assertEqual(None if not database.exists() else self.base.bind(database)["sha256"], before["database_sha256"])
                checked.append({"role": role, "pid": request["child"]["pid"], "birth": request["child"]["birth"], "before": before, "observed_ns": str(time.monotonic_ns())})
            issued = original_issue(issuer, request, deadline=deadline)
            if mode == "bad-signature" and request["role"] == "native-initial":
                issued["signature"] = "A" * 86 + "=="
            return issued
        def admitted(birth: dict[str, Any], end: float) -> dict[str, Any]:
            return ledger.authorize_actor(birth, case=self.fixture.case, inventories=registration["inventories"], end=end)
        def reserved(guardian: Any, birth: dict[str, Any], proof: dict[str, Any], actor_end: float, workflow_end: float) -> None:
            row = next(row for row, pin in zip(ledger.records, ledger.record_pins) if pin == proof)
            reservation = protocol.RootGuardianReservation(guardian, birth, row["request"]["child"], proof, end=actor_end, workflow_deadline=workflow_end)
            for route in routes:
                route.reserve(reservation, workflow_end)
        try:
            for role in first.NATIVE_ROLES:
                routes.append(first.RootFirstInitFrame(owner, selected["worker"], sources, bridge.caller_deadline(None), role=role, node_python=self.base.child["executable"]))
            gates.publish(bootstrap_path, {"first_init": routes[0].bootstrap, "first_init_reopens": {"maintenance": routes[1].bootstrap, "final": routes[2].bootstrap}})
            output = self.base.root / "node-actor-owned"
            output.mkdir(mode=0o700)
            with patch.object(provider_issuer.OriginalIssuer, "issue", issue):
                owned = ownership.run_actor(command, bridge.canonical(payload), output, timeout=300,
                    stdout_limit=4*1024*1024, stderr_limit=1024*1024, before_work=admitted, on_reserved=reserved)
            raw: dict[str, Any] = json.loads(result_path.read_bytes())
            self.base.keep("node-first-init-component", {"raw": self.base.bind(result_path), "ownership": self.base.bind(output / "actor-ownership.json"), "checked": checked,
                           "ledger": ledger.snapshot(self.base.root / "node-role-ledger.json"), "full_workflow_qualified": False})
        finally:
            end = time.monotonic() + 5
            cleanup = []
            for route in routes:
                try:
                    route.finish(end)
                except BaseException as error:
                    cleanup.append(type(error).__name__)
            self.base.keep("node-first-init-route-cleanup", {"routes": [{"role": route.role, "exchanges": route.exchanges, "finish": getattr(route, "finish_receipt", None)} for route in routes], "errors": cleanup})
        self.assertTrue(owned["actor_terminal"]["actor_reaped"])
        self.assertEqual(owned["actor_returncode"], 0 if mode in {"positive", "default"} else 1)
        self.assertEqual(owned["actor_terminal"]["returncode"], owned["actor_returncode"])
        self.assertEqual(owned["complete"], mode in {"positive", "default"})
        self.assertTrue(owned["cleanup_complete"])
        self.assertTrue(raw["handles"])
        self.assertTrue(all(row["terminal"] is not None and row["cleanup_error_class"] is None for row in raw["handles"]))
        for handle in raw["handles"]:
            if handle["first_init"] is not None:
                self.assertTrue(handle["first_init"]["settlement_complete"])
                self.assertTrue(handle["settlement_witness"]["first_init_settlement_complete"])
                self.assertTrue(all(item["terminal"] is not None and item["cleanup_complete"] for item in handle["first_init"]["delegates"]))
                self.assertEqual(handle["settlement_witness"]["original_cleanup_end_ns"], handle["first_init"]["cleanup_deadline_ns"])
        if mode in {"positive", "default"}:
            self.assertIsNone(raw["primary"])
            self.assertEqual(raw["completed"], 3 if mode == "positive" else 1)
            if mode == "positive":
                self.assertEqual([row["role"] for row in checked], list(first.NATIVE_ROLES))
                self.assertEqual(len({route.bootstrap["nonce"] for route in routes}), 3)
                for row, route in zip(raw["handles"], routes):
                    attempt = row["first_init"]
                    self.assertEqual(len(route.exchanges), 2)
                    closing = row["close_witness"]
                    self.assertTrue(closing["cleanup_complete"])
                    self.assertTrue(closing["terminal_observation_complete"])
                    self.assertFalse(closing["sdk_close_late"])
                    self.assertFalse(closing["sdk_close_hard_preemptible"])
                    closing_calls = [item for item in raw["calls"] if item.get("role") == route.role and item["operation"] in {"closing", "terminal"}]
                    self.assertEqual([item["operation"] for item in closing_calls], ["closing", "terminal"])
                    self.assertTrue(all(item["original_cleanup_end_ns"] == closing["original_cleanup_end_ns"] for item in closing_calls))
                    self.assertTrue(attempt["attempted"])
                    self.assertTrue(attempt["write_callback_completed"])
                    self.assertGreater(attempt["accepted_bytes"], 0)
                    self.assertFalse(attempt["delivery_uncertain"])
                    self.assertLessEqual(int(attempt["local_verification"]["verified_ns"]), int(attempt["started_ns"]))
                    self.assertEqual(attempt["identity"]["pid"], row["pid"])
                    self.assertTrue(all(item["cleanup_complete"] and item["terminal"]["code"] == 0 for item in attempt["delegates"]))
            else:
                self.assertTrue(all(row["first_init"] is None for row in raw["handles"]))
        else:
            self.assertIsNotNone(raw["primary"])
            attempt = raw["handles"][0]["first_init"]
            if mode == "publication-collision":
                self.assertTrue(attempt["attempted"])
                self.assertGreater(attempt["accepted_bytes"], 0)
                self.assertTrue(attempt["write_callback_completed"])
                self.assertEqual(attempt["publication_error_class"], "Error")
                self.assertEqual(len(checked), 1)
            else:
                self.assertFalse(attempt["attempted"])
                self.assertIsNone(attempt["accepted_bytes"])
            if mode not in {"replay", "publication-collision"}:
                self.assertFalse((records / "store" / "broker.sqlite3").exists())
            if mode == "expired":
                self.assertEqual(attempt["primary_error"], "NodeFirstInitOriginalDeadline")
            if mode == "source-drift":
                self.assertEqual(attempt["primary_error"], "NodeFirstInitSourceDrift")
            if mode in {"source-drift", "expired"}:
                self.assertEqual(checked, [])
            if mode == "bad-signature":
                self.assertEqual(len(checked), 1)
                self.assertIsNone(attempt["local_verification"] if "local_verification" in attempt else None)
            if mode == "replay":
                self.assertEqual(len(checked), 1)
                self.assertEqual(len(routes[0].exchanges), 2)
                self.assertEqual(attempt["original_deadline_ns"], raw["first_success"]["original_deadline_ns"])
            if mode == "foreign":
                self.assertEqual(checked, [])
                self.assertTrue(routes[0].errors)
        return raw

    def test_actual_reference_three_native_init_grants(self) -> None:
        self.actual_node("reference")
    def test_actual_candidate_three_native_init_grants(self) -> None:
        self.actual_node("candidate")
    def test_actual_signature_refusal_withholds_init(self) -> None:
        self.actual_node("candidate", "bad-signature")
    def test_actual_foreign_executable_birth_refusal_withholds_init(self) -> None:
        self.actual_node("candidate", "foreign")
    def test_actual_expired_original_end_withholds_init(self) -> None:
        self.actual_node("candidate", "expired")
    def test_actual_source_drift_withholds_init(self) -> None:
        self.actual_node("candidate", "source-drift")
    def test_actual_completed_nonce_replay_times_out_under_original_end(self) -> None:
        self.actual_node("candidate", "replay")
    def test_actual_delivered_init_publication_collision_latches_failure(self) -> None:
        self.actual_node("candidate", "publication-collision")
    def test_actual_default_reference_sdk_remains_ungated(self) -> None:
        self.actual_node("reference", "default")
