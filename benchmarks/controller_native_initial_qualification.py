"""Actual controller-to-SDK native route checks; explicit pinned artifacts required."""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any
import unittest
from unittest.mock import patch

import durable_acceptance_controller as controller
import durable_update_ownership as ownership
import native_sdk_qualification as sdk_cases
import provider_signed_bridge as bridge
import provider_native_relay as relay


class ControllerNativeInitialQualification(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = sdk_cases.NativeSdkQualification("test_actual_python_sdk_broker_before_io")
        self.fixture._testMethodName = self._testMethodName
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

    def result(self) -> dict[str, Any]:
        value = self.fixture.controller_result
        self.assertEqual(value["schema"], "cigar.signed-native-controller-diagnostic-result.v1")
        self.assertFalse(value["acceptance_authenticated"])
        self.assertFalse(value["numeric_acceptance"])
        self.assertFalse(value["release_qualified"])
        self.assertTrue(value["ownership"])
        self.assertTrue(value["native_evidence"])
        return value

    def test_controller_python_native_broker_real_init(self) -> None:
        self.fixture.positive(node=False, broker=True, via_controller=True)
        self.assertTrue(self.result()["completed"])
        self.assertTrue(self.result()["native_role_released"])

    def test_controller_node_native_broker_real_init(self) -> None:
        self.fixture.positive(node=True, broker=True, via_controller=True)
        self.assertTrue(self.result()["completed"])
        self.assertTrue(self.result()["native_role_released"])

    def test_controller_python_native_signature_refused_no_init(self) -> None:
        self.fixture.denied(node=False, via_controller=True)
        self.assertFalse(self.result()["completed"])

    def test_controller_node_native_signature_refused_no_init(self) -> None:
        self.fixture.denied(node=True, via_controller=True)
        self.assertFalse(self.result()["completed"])

    def test_controller_node_cancel_preserves_no_init(self) -> None:
        owned, terminal = self.fixture.actual(node=True, cancel=True, via_controller=True)
        self.assertTrue(owned["complete"])
        self.assertFalse(terminal["handed_off"])
        self.assertEqual(terminal["writes"], [])
        self.assertTrue(terminal["cleanup_complete"])
        self.assertIsNotNone(terminal["signal"])
        self.assertIn(terminal["primary_error"], {"NativeAdmissionEarlyExit", "NativeAdmissionCancelled"})
        self.assertFalse(self.result()["completed"])
        self.assertIsNone(self.result()["native_first_init"])

    def test_controller_finish_fault_keeps_original_actor_primary(self) -> None:
        original_finish = relay.RootNativeRoute.finish

        def failed_finish(route: relay.RootNativeRoute) -> None:
            original_finish(route)
            raise ValueError("SyntheticNativeFinishFailure")

        with patch.object(relay.RootNativeRoute, "finish", failed_finish):
            self.fixture.denied(node=True, via_controller=True)
        result = self.result()
        self.assertFalse(result["completed"])
        self.assertEqual(result["native_finish_error"], "ValueError:SyntheticNativeFinishFailure")
        owned = json.loads(Path(result["ownership"]["path"]).read_bytes())
        self.assertIsNotNone(owned["primary_error"])
        self.assertNotIn("SyntheticNativeFinishFailure", owned["primary_error"])

    def test_controller_reservation_fault_retains_no_actor_input(self) -> None:
        original_reserve = relay.RootNativeRoute.reserve

        def failed_reserve(route: relay.RootNativeRoute, *args: Any, **kwargs: Any) -> None:
            original_reserve(route, *args, **kwargs)
            raise ValueError("SyntheticNativeReservationFailure")

        with patch.object(relay.RootNativeRoute, "reserve", failed_reserve):
            owned, terminal = self.fixture.actual(node=False, via_controller=True)
        result = self.result()
        self.assertFalse(result["completed"])
        self.assertFalse(result["native_role_released"])
        self.assertIsNone(result["native_first_init"])
        self.assertEqual(terminal, {})
        self.assertIn("SyntheticNativeReservationFailure", owned["primary_error"])
        self.assertFalse(owned["pre_work_disposal"]["input_delivered"])
        self.assertTrue(owned["pre_work_disposal"]["complete"])

    def test_controller_retain_collision_preserves_signature_failure(self) -> None:
        original_retain = relay.RootNativeRoute.retain
        collision = b"immutable native evidence collision\n"

        def collide(route: relay.RootNativeRoute, output: Path) -> dict[str, Any]:
            target = output / "root-native-evidence.json"
            with target.open("xb") as stream:
                stream.write(collision)
            target.chmod(0o600)
            return original_retain(route, output)

        with patch.object(relay.RootNativeRoute, "retain", collide):
            self.fixture.denied(node=True, via_controller=True)
        result = self.fixture.controller_result
        self.assertFalse(result["completed"])
        self.assertIn("FileExistsError", result["native_evidence_error"])
        self.assertFalse(result["release_qualified"])
        owned = json.loads(Path(result["ownership"]["path"]).read_bytes())
        self.assertIsNotNone(owned["primary_error"])
        self.assertNotIn("FileExistsError", owned["primary_error"])
        target = Path(result["ownership"]["path"]).parent / "root-native-evidence.json"
        self.assertEqual(target.read_bytes(), collision)
        self.fixture.base.keep("controller-retain-collision", {"collision": self.fixture.base.bind(target),
            "controller": self.fixture.base.bind(target.parent / "diagnostic-result.json")})

    def metadata_refusal(self, fault: str, code: str) -> None:
        original = controller.run_execution

        def refused(path: Path, output: Path, **kwargs: Any) -> dict[str, Any]:
            if fault == "mixed":
                kwargs["protocol_gate"] = object()
            elif fault == "ledger":
                kwargs["actor_gate"] = copy.copy(kwargs["actor_gate"])
            elif fault == "profile":
                value = json.loads(path.read_bytes())
                value["schema"] = "cigar.signed-actor-diagnostic.v1"
                alternative = path.with_name("non-native-registration.json")
                with alternative.open("xb") as stream:
                    stream.write(bridge.canonical(value))
                alternative.chmod(0o600)
                kwargs["actor_gate"].registration = self.fixture.base.bind(alternative)
                path = alternative
            else:
                raise AssertionError("UnknownFixtureFault")
            return original(path, output, **kwargs)

        with patch.object(controller, "run_execution", refused):
            with self.assertRaisesRegex(ValueError, "^" + code + "$"):
                self.fixture.actual(node=False, via_controller=True)
        output = self.fixture.base.root / "nested-native-ownership"
        self.assertFalse(output.exists())
        route = self.fixture.controller_route
        self.assertIsNone(route.relay.bootstrap)
        self.assertFalse(route.relay.claimed)
        self.assertTrue(route.relay.issuer.receipt["cleanup_complete"])
        self.fixture.base.keep("controller-metadata-refusal", {
            "code": code, "registration": route.relay.ledger.registration,
            "issuer": route.relay.issuer.receipt, "actor_spawned": False,
            "native_spawned": False, "release_qualified": False})

    def test_controller_mixed_route_refuses_before_actor_spawn(self) -> None:
        self.metadata_refusal("mixed", "OneDiagnosticRoleRouteRequired")

    def test_controller_foreign_ledger_refuses_before_actor_spawn(self) -> None:
        self.metadata_refusal("ledger", "RootNativeControllerLedgerMismatch")

    def test_controller_non_native_profile_refuses_before_actor_spawn(self) -> None:
        self.metadata_refusal("profile", "NativeOnlyDiagnosticProfileRequired")

    def test_controller_post_actor_exception_keeps_primary_and_postmortem(self) -> None:
        original_run = ownership.run_actor
        original_finish = relay.RootNativeRoute.finish
        primary = ValueError("SyntheticPostActorPrimary")

        def raised_after_original(*args: Any, **kwargs: Any) -> dict[str, Any]:
            original_run(*args, **kwargs)
            raise primary

        def failed_finish(route: relay.RootNativeRoute) -> None:
            original_finish(route)
            raise ValueError("SyntheticNativeFinishSecondary")

        with patch.object(controller, "run_actor", raised_after_original), patch.object(
                relay.RootNativeRoute, "finish", failed_finish):
            with self.assertRaises(ValueError) as caught:
                self.fixture.actual(node=False, broker=True, via_controller=True)
        self.assertIs(caught.exception, primary)
        result = self.result()
        self.assertFalse(result["completed"])
        self.assertEqual(result["controller_primary_error"], "ValueError:SyntheticPostActorPrimary")
        self.assertEqual(result["native_finish_error"], "ValueError:SyntheticNativeFinishSecondary")
        self.assertTrue(result["native_ledger"])
        self.assertTrue(result["native_first_init"])
        self.assertIs(getattr(primary, "native_controller_diagnostic"), result)
        self.fixture.base.keep("controller-primary-postmortem", {
            "controller": self.fixture.base.bind(Path(result["ownership"]["path"]).parent / "diagnostic-result.json"),
            "ownership": result["ownership"], "ledger": result["native_ledger"],
            "relay": result["native_evidence"], "original_primary_preserved": True})
