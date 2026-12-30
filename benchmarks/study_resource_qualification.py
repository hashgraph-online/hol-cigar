"""First-case ordinary 256-loop actor/monitor tests; real volume inputs required.

ROOT supplies prospectively prepared registrations on genuine separate devices.
The deliberately interrupted studies cannot qualify numerical or release gates.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import threading
import time
from typing import Any, cast
import unittest
from unittest.mock import patch

import durable_acceptance as acceptance
import durable_acceptance_controller as controller
import provider_actor_gate as gates
import provider_issuer as issuer
import provider_inventory as inventory
import provider_process as observer
import provider_launch_transport as transport
import provider_role_admission as roles
import provider_signed_bridge as bridge
import provider_study_resource as study
import test_provider_signed_bridge as fixtures


class OriginalStudyCancellation(BaseException):
    pass


def fixture_authority_duration(config: dict[str, Any]) -> int:
    """One inception-only synthetic fixture lease; never production authority."""
    if config.get("schema") == "cigar.study-resource-fixture-config.v1":
        inventory.closed(config, {"schema", "attempts"})
        return 120
    inventory.closed(config, {"schema", "attempts", "fixture_authority"})
    bridge.require(config["schema"] == "cigar.study-resource-fixture-config.v2",
                   "StudyFixtureAuthoritySchema")
    authority = config["fixture_authority"]
    inventory.closed(authority, {"schema", "duration_seconds", "diagnostic_only",
                                 "renewal_allowed"})
    bridge.require(authority["schema"] == "cigar.study-fixture-inception-authority.v1"
                   and authority["diagnostic_only"] is True
                   and authority["renewal_allowed"] is False,
                   "StudyFixtureInceptionAuthorityRequired")
    duration = authority["duration_seconds"]
    bridge.require(type(duration) is int and 0 < duration <= 660,
                   "StudyFixtureInceptionDurationBound")
    return cast(int, duration)


def publish_fixture_prerequisites(*, root: Path, registration: dict[str, Any],
                                  boot: str, evidence: dict[str, Any],
                                  inception_ns: int, duration_seconds: int
                                  ) -> dict[str, dict[str, Any]]:
    bridge.require(type(inception_ns) is int and inception_ns > 0
                   and type(duration_seconds) is int and 0 < duration_seconds <= 660,
                   "StudyFixtureInceptionDurationBound")
    expiry = inception_ns + duration_seconds * 1_000_000_000
    prerequisites: dict[str, dict[str, Any]] = {}
    for category in sorted(roles.PREREQUISITES):
        prerequisites[category] = gates.publish(root / (category + ".json"), {
            "schema": "cigar.root-independent-admission.v1", "category": category,
            "registration": registration, "boot": boot, "expiry_ns": str(expiry),
            "evidence": evidence, "authority_origin": "root-independently-admitted"})
    return prerequisites


class StudyResourceQualification(unittest.TestCase):
    def setUp(self) -> None:
        config_path = Path(os.environ["CIGAR_STUDY_RESOURCE_FIXTURE_CONFIG"])
        _, config = controller.native_ordinary_receipt(config_path, bridge.caller_deadline(None))
        duration_seconds = fixture_authority_duration(config)
        inception_ns = time.monotonic_ns()
        selected = config["attempts"][self._testMethodName]
        inventory.closed(selected, {"registration", "socket_directory", "first_runtime"})
        self.registration_pin = selected["registration"]
        self.registration = Path(self.registration_pin["path"])
        self.assertEqual(acceptance.binding(self.registration), self.registration_pin)
        self.manifest = controller.bound_json(self.registration_pin, 4 * 1024 * 1024)
        self.assertEqual(len(self.manifest["cases"]), 256)
        self.original_cases = copy.deepcopy(self.manifest["cases"])
        self.environment = self.manifest["environment"]
        first_config = controller.bound_json(self.original_cases[0]["prepared_config"], 16 * 1024)
        self.runtime = first_config["runtime"]
        self.assertEqual(self.runtime, selected["first_runtime"])
        self.fixture = fixtures.SignedBridgeTests("test_actual_signed_positive_and_nonce_replay")
        self.fixture._testMethodName = self._testMethodName
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        prerequisites = publish_fixture_prerequisites(root=self.fixture.root,
            registration=self.registration_pin, boot=self.fixture.parent["boot"],
            evidence=self.fixture.bind(self.fixture.extra), inception_ns=inception_ns,
            duration_seconds=duration_seconds)
        self.fixture.keep("study-fixture-inception-authority", {
            "config": acceptance.binding(config_path), "inception_ns": str(inception_ns),
            "expiry_ns": str(inception_ns + duration_seconds * 1_000_000_000),
            "duration_seconds": duration_seconds, "prerequisites": [
                {"category": category, "pin": prerequisites[category]}
                for category in sorted(prerequisites)],
            "synthetic_prerequisite_origins": True, "renewal_allowed": False,
            "acceptance_authenticated": False, "release_qualified": False})
        ledger_root = self.fixture.root / "study-ledger"
        ledger_root.mkdir(mode=0o700)
        self.ledger = gates.ActorGateLedger(registration=self.registration_pin,
            node=self.fixture.policy["node"],
            issuer_program=self.fixture.bind(Path(issuer.__file__).resolve().with_name("provider_issuer.mjs")),
            prerequisites=prerequisites, root=ledger_root, shared_cleanup_budget=True)
        self.session = study.RootStudySession(ledger=self.ledger,
            socket_directory=Path(selected["socket_directory"]), inventories=[self.fixture.inventory_pin])
        self.output = Path(self.manifest["artifact_volume"]["root"]) / "controller-receipts"
        self.watchers: list[threading.Thread] = []
        self.witnesses: list[dict[str, Any]] = []
        self.addCleanup(self.join_watchers)

    def join_watchers(self) -> None:
        for thread in self.watchers:
            thread.join(5)
            self.assertFalse(thread.is_alive(), "original watcher remains live")

    def execute(self) -> BaseException:
        primary: BaseException | None = None
        with patch.dict(os.environ, self.environment, clear=True):
            try:
                controller.run_execution(self.registration, self.output, study_session=self.session)
            except BaseException as error:
                primary = error
        self.assertIsNotNone(primary, "first-case interruption must not complete the study")
        assert primary is not None
        self.fixture.keep("study-original-disposition", {
            "registration": self.registration_pin, "result": self.fixture.bind(self.output / "result.json")
                if (self.output / "result.json").exists() else None,
            "primary_class": type(primary).__name__, "primary": str(primary)[:128],
            "synthetic_prerequisite_origins": True, "acceptance_authenticated": False,
            "numeric_acceptance": False, "release_qualified": False})
        self.assertEqual(self.manifest["cases"], self.original_cases)
        self.assertEqual(acceptance.binding(self.registration), self.registration_pin)
        for case in self.session.cases:
            self.assertIsNotNone(case.thread)
            assert case.thread is not None
            self.assertFalse(case.thread.is_alive())
        return primary

    def stop_after_ready(self, original: Any) -> Any:
        def reserve(case: study.RootStudyCase, *args: Any, **kwargs: Any) -> None:
            original(case, *args, **kwargs)
            def watch() -> None:
                ready_path = Path(case.case["output"]) / "resources" / "ready.json"
                deadline = case.reservation.workflow_deadline if case.reservation is not None else 0.0
                while (not ready_path.exists() and not case.cancelled.is_set()
                       and time.monotonic() < deadline):
                    time.sleep(0.005)
                witness: dict[str, Any] = {"ready_seen": ready_path.exists(),
                    "cancel_started_ns": str(time.monotonic_ns()), "request_sent": False,
                    "signal_owner": "original-root-main-thread"}
                try:
                    reservation = case.reservation
                    assert reservation is not None
                    reservation.validate(bridge.caller_deadline(None))
                    self.assertIsNone(reservation.guardian.returncode)
                    if not witness["ready_seen"]:
                        witness["cancel_reason"] = "case-finished-or-original-workflow-expired-before-ready"
                        return
                    case.actor_cancellation.set()
                    witness["guardian"] = reservation.guardian_identity
                    witness["actor"] = reservation.actor
                    witness["request_sent"] = True
                except BaseException as error:
                    witness["error_class"] = type(error).__name__
                finally:
                    witness["finished_ns"] = str(time.monotonic_ns())
                    self.witnesses.append(witness)
                    try:
                        gates.publish(self.fixture.root / "original-study-cancel.json", witness)
                    except BaseException as error:
                        witness["receipt_error_class"] = type(error).__name__
            thread = threading.Thread(target=watch, name="original-study-fixture-cancel")
            self.watchers.append(thread)
            thread.start()
        return reserve

    def positive(self, runtime: str) -> None:
        self.assertEqual(self.runtime, runtime)
        with patch.object(study.RootStudyCase, "reserve", self.stop_after_ready(study.RootStudyCase.reserve)):
            error = self.execute()
        self.join_watchers()
        self.assertEqual(str(error), "ActorOrCleanupFailure")
        self.assertTrue(self.witnesses[0]["ready_seen"])
        self.assertTrue(self.witnesses[0]["request_sent"])
        owned = json.loads((Path(self.session.cases[0].case["output"]) / "actor-ownership.json").read_bytes())
        self.assertEqual(owned["primary_error"], "OriginalActorCancellationRequested")
        self.assertTrue(owned["cleanup_complete"])
        self.assertFalse(owned["complete"])
        self.assertTrue(owned["group_signal_sent"])
        self.assertTrue(owned["reservation_checked_before_signal"])
        self.assertEqual(owned["group_witness"], "observed-private-group")
        self.assertEqual(owned["supervisor_returncode"], -signal.SIGKILL)
        self.assertEqual(owned["cleanup_errors"], [])
        self.assertEqual(owned["cancellation_signal_owner"], "original-root-main-thread")
        self.assertGreaterEqual(int(owned["cancellation_observed_ns"]), int(self.witnesses[0]["cancel_started_ns"]))
        self.assertNotIn("receipt_error_class", self.witnesses[0])
        self.assertTrue((self.fixture.root / "original-study-cancel.json").exists())
        self.assertEqual(len(self.session.cases), 1)
        case = self.session.cases[0]
        self.assertEqual([item["phase"] for item in case.exchanges], ["open", "admit"])
        if runtime == "node":
            self.assertEqual([len(item["delegate_observations"]) for item in case.exchanges], [4, 4])
        self.assertEqual([(row["role"], row["released"]) for row in self.ledger.records],
                         [("actor", True), ("resource-monitor", True)])
        result = json.loads((self.output / "result.json").read_bytes())
        self.assertFalse(result["study_roles"]["full_role_study_complete"])
        self.assertEqual(result["study_roles"]["attempted_cases"], 1)
        self.assertEqual(len(result["study_roles"]["missing_roles"]), 6)
        self.assertTrue(result["cases"][0]["ownership"])
        self.assertTrue(result["cases"][0]["study_role_evidence"])
        self.assertFalse(result["acceptance_eligible"])

    def bad_signature(self, runtime: str) -> None:
        self.assertEqual(self.runtime, runtime)
        original = issuer.OriginalIssuer.issue
        def wrong_signature(owner: issuer.OriginalIssuer, request: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            result = original(owner, request, **kwargs)
            if request["role"] == "resource-monitor":
                result = copy.deepcopy(result)
                raw = bytearray(base64.b64decode(result["signature"]))
                raw[0] ^= 1
                result["signature"] = base64.b64encode(raw).decode("ascii")
            return result
        with patch.object(issuer.OriginalIssuer, "issue", wrong_signature):
            self.execute()
        case = self.session.cases[0]
        failures = [error for error in case.errors if isinstance(error, bridge.OwnedFailure)]
        self.assertEqual(len(failures), 1)
        self.assertIn(b"InvalidOriginalSignature", failures[0].stderr)
        self.assertTrue(failures[0].receipt["cleanup_complete"])
        self.assertTrue(failures[0].receipt["input_started"])
        resources = Path(case.case["output"]) / "resources"
        self.assertFalse((resources / "ready.json").exists())
        self.assertFalse((resources / "study-monitor-input.json").exists())
        self.assertFalse(self.ledger.records[-1]["released"])
        self.assertTrue((Path(case.case["output"]) / "study-role-0-stderr.raw").exists())
        error = failures[0]
        packet = error.original_verifier_packet
        self.assertIsNotNone(packet)
        assert packet is not None
        public = bridge.decode(packet)
        self.assertEqual(public["request"]["role"], "resource-monitor")
        self.assertEqual(public["request"], self.ledger.records[-1]["enrollment"]["requests"][0])
        self.assertEqual(public["envelope"]["verdict"]["request"], public["request"])
        retained = Path(case.case["output"]) / "study-role-0-verifier-packet.raw"
        self.assertEqual(retained.read_bytes(), packet)
        self.assertEqual(retained.stat().st_mode & 0o777, 0o600)
        metadata = error.receipt["verifier_packet"]
        self.assertEqual(metadata["delivery"], "attempted")
        self.assertEqual(metadata["bytes"], len(packet))
        self.assertEqual(metadata["sha256"], hashlib.sha256(packet).hexdigest())
        failed_window = self.ledger.records[-1]["failed_verifier_packet"]
        self.assertEqual(failed_window["packet"], public)
        self.assertEqual(failed_window["original_receipt"], error.receipt)
        self.assertIs(failed_window["acceptance_enabled"], False)
        # One secondary postmortem attempt on a fresh private directory with a real collision.
        # The same original failed child is reused as evidence, never respawned/re-admitted.
        collision_root = self.fixture.root / "packet-retention-collision"
        collision_root.mkdir(mode=0o700)
        collision = collision_root / "study-role-0-verifier-packet.raw"
        collision.write_bytes(b"immutable diagnostic collision\n")
        collision.chmod(0o600)
        secondary_pin = case.retain(collision_root)
        secondary = bridge.decode(Path(secondary_pin["path"]).read_bytes())
        secondary_failure = secondary["failures"][0]
        self.assertEqual(secondary_failure["packet_retention_error_class"], "FileExistsError")
        self.assertNotIn("verifier_packet", secondary_failure)
        self.assertEqual(collision.read_bytes(), b"immutable diagnostic collision\n")
        self.assertEqual(secondary_failure["receipt"], error.receipt)
        self.assertIs(case.errors[0], error)

    def test_ordinary_python_monitor_admitted_then_original_cancel(self) -> None:
        self.positive("python")

    def test_ordinary_node_monitor_admitted_then_original_cancel(self) -> None:
        self.positive("node")

    def test_ordinary_python_monitor_actual_bad_signature_no_work(self) -> None:
        self.bad_signature("python")

    def test_ordinary_node_monitor_actual_bad_signature_no_work(self) -> None:
        self.bad_signature("node")

    def cancellation(self, collision: bool) -> None:
        original = study.RootStudyCase.reserve
        primary = OriginalStudyCancellation("original actor before open")
        collision_bytes = b"immutable result collision\n"
        def cancel(case: study.RootStudyCase, *args: Any, **kwargs: Any) -> None:
            original(case, *args, **kwargs)
            if collision:
                with (self.output / "result.json").open("xb") as stream:
                    stream.write(collision_bytes)
            raise primary
        started = time.monotonic()
        with patch.object(study.RootStudyCase, "reserve", cancel):
            actual = self.execute()
        self.assertIs(actual, primary)
        self.assertLess(time.monotonic() - started, 20)
        diagnostic = getattr(actual, "study_controller_diagnostic")
        self.assertTrue(diagnostic["cases"][0]["ownership"])
        owned_path = Path(diagnostic["cases"][0]["ownership"]["path"])
        owned = json.loads(owned_path.read_bytes())
        self.assertFalse(owned["complete"])
        self.assertFalse(owned["cleanup_complete"])
        self.assertIsNone(owned["actor_returncode"], "actor terminal is not fabricated")
        self.assertEqual(owned["supervisor_returncode"], -signal.SIGKILL)
        self.assertEqual(owned["started_threads"], 0)
        self.assertEqual(owned["primary_error"], "OriginalStudyCancellation:original actor before open")
        disposal = owned["pre_work_disposal"]
        self.assertTrue(disposal["complete"])
        self.assertFalse(disposal["input_delivered"])
        self.assertFalse(disposal["case_execution_complete"])
        self.assertFalse(disposal["unread_pipe_output_qualified"])
        self.assertEqual(disposal["started_threads"], 0)
        self.assertTrue(all(disposal["pipes_closed"].values()))
        self.assertTrue(all(disposal["output_files_closed"].values()))
        self.assertTrue(disposal["reservation_checked_before_signal"])
        self.assertTrue(disposal["group_signal_sent"])
        self.assertEqual(disposal["cleanup_errors"], [])
        self.assertEqual((owned_path.parent / "raw.json").stat().st_size, 0)
        self.assertEqual((owned_path.parent / "stderr.log").stat().st_size, 0)
        self.assertEqual(self.session.cases[0].exchanges, [])
        if collision:
            self.assertEqual((self.output / "result.json").read_bytes(), collision_bytes)
            self.assertEqual(diagnostic["result_publication_error_class"], "FileExistsError")

    def test_ordinary_actor_before_open_cancel_joins_server(self) -> None:
        self.cancellation(False)

    def test_ordinary_actor_cancel_result_collision_keeps_original_primary(self) -> None:
        self.cancellation(True)

    def test_ordinary_post_listener_failure_closes_original_socket(self) -> None:
        original = observer.observe
        sentinel = ValueError("SyntheticRootObservationAfterListener")
        def failed_observe(pid: int, **kwargs: Any) -> dict[str, Any]:
            if pid == os.getpid():
                raise sentinel
            return original(pid, **kwargs)
        with patch.object(observer, "observe", failed_observe):
            error = self.execute()
        self.assertIs(error, sentinel)
        self.assertEqual(self.session.cases, [])
        retained = getattr(error, "study_constructor_socket")
        self.assertIsNotNone(retained)
        assert retained is not None
        path = Path(retained["path"])
        self.assertEqual(list(transport.socket_path_pin(path)), retained["pin"])
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(0.2)
            with self.assertRaises(ConnectionRefusedError):
                connection.connect(str(path))
        self.fixture.keep("constructor-original-closed-listener", {"socket": retained,
            "cleanup_errors": getattr(error, "study_constructor_cleanup_errors"),
            "connection_refused": True, "acceptance_authenticated": False})
        self.assertEqual(getattr(error, "study_constructor_cleanup_errors"), [])

    def test_ordinary_monitor_command_substitution_refused_no_ready(self) -> None:
        original = study.RootStudyCase.reserve
        def substitute(case: study.RootStudyCase, *args: Any, **kwargs: Any) -> None:
            original(case, *args, **kwargs)
            case.monitor_command = [*case.monitor_command[:-1], str(self.fixture.root / "foreign-resources")]
        with patch.object(study.RootStudyCase, "reserve", substitute):
            self.execute()
        case = self.session.cases[0]
        self.assertTrue(any("RootStudyOriginalMonitorCommandOrParentRequired" in str(error) for error in case.errors))
        self.assertFalse((Path(case.case["output"]) / "resources" / "ready.json").exists())
        self.assertEqual(len(self.ledger.records), 1)
