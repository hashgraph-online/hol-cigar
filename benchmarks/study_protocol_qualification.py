"""Actual first protocol work in the unchanged registered ordinary 256-case loop."""
from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
import signal
import threading
import time
from typing import Any
import unittest
from unittest.mock import patch

import durable_acceptance_controller as controller
import provider_actor_gate as gates
import provider_issuer as issuer
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge
import provider_study_resource as study
import provider_actor_replay as archived_protocol
import provider_study_ledger as pages
import study_resource_qualification as monitor_fixture


class StudyProtocolQualification(unittest.TestCase):
    def setUp(self) -> None:
        self.base = monitor_fixture.StudyResourceQualification("test_ordinary_python_monitor_admitted_then_original_cancel")
        self.base._testMethodName = self._testMethodName
        self.addCleanup(self.base.doCleanups)
        self.base.setUp()
        original = self.base.session
        self.base.session = study.RootStudySession(ledger=self.base.ledger,
            socket_directory=original.socket_directory, inventories=original.inventories,
            protocol_admission=True)
        self.witnesses: list[dict[str, Any]] = []

    def terminal_records(self, case: study.RootStudyCase) -> list[tuple[Path, dict[str, Any]]]:
        output = Path(case.case["output"])
        paths = sorted(output.glob("protocol-*.study/terminal.json"))
        paths += sorted(output.glob("protocol-*.study/protocol-terminal.json"))
        result: list[tuple[Path, dict[str, Any]]] = []
        for path in paths:
            _, value = controller.native_ordinary_receipt(path, bridge.caller_deadline(None))
            if value.get("ordinal") == 0:
                result.append((path, value))
        return result

    def cancel_after_actual_protocol(self, original: Any, *, collision: bool = False) -> Any:
        def reserve(case: study.RootStudyCase, *args: Any, **kwargs: Any) -> None:
            original(case, *args, **kwargs)
            def watch() -> None:
                witness: dict[str, Any] = {"schema": "cigar.study-protocol-fixture-cancel.v1",
                    "request_sent": False, "protocol_terminal": None, "acceptance_authenticated": False}
                try:
                    assert case.reservation is not None
                    deadline = case.reservation.workflow_deadline
                    found: list[tuple[Path, dict[str, Any]]] = []
                    while not case.cancelled.is_set() and time.monotonic() < deadline:
                        found = self.terminal_records(case)
                        if found:
                            break
                        time.sleep(0.005)
                    self.assertEqual(len(found), 1, "actual first original protocol terminal required")
                    path, terminal = found[0]
                    self.assertTrue(terminal["cleanup_complete"])
                    self.assertIsNone(terminal["primary_error_class"] if "primary_error_class" in terminal else terminal["primary_error"])
                    if self.base.runtime == "python":
                        self.assertEqual(terminal["returncode"], 0)
                    else:
                        self.assertEqual(terminal["terminal"], {"code": 0, "signal": None})
                    self.assertGreater(terminal["input_attempt"]["completed_bytes"], 0)
                    case.reservation.validate(bridge.caller_deadline(None))
                    self.assertIsNone(case.reservation.guardian.returncode)
                    witness["protocol_terminal"] = self.base.fixture.bind(path)
                    witness["request_ns"] = str(time.monotonic_ns())
                    if collision:
                        with (self.base.output / "result.json").open("xb") as stream:
                            stream.write(b"immutable protocol result collision\n")
                    case.actor_cancellation.set()
                    witness["request_sent"] = True
                except BaseException as error:
                    witness["primary_error_class"] = type(error).__name__
                    witness["primary_error"] = str(error)[:128]
                finally:
                    witness["finished_ns"] = str(time.monotonic_ns())
                    self.witnesses.append(witness)
                    try:
                        gates.publish(self.base.fixture.root / "original-protocol-cancel.json", witness)
                    except BaseException as error:
                        witness["publication_error_class"] = type(error).__name__
            thread = threading.Thread(target=watch, name="original-protocol-fixture-cancel")
            self.base.watchers.append(thread)
            thread.start()
        return reserve

    def positive(self, runtime: str, *, collision: bool = False) -> None:
        self.assertEqual(self.base.runtime, runtime)
        with patch.object(study.RootStudyCase, "reserve", self.cancel_after_actual_protocol(study.RootStudyCase.reserve, collision=collision)):
            error = self.base.execute()
        self.base.join_watchers()
        self.assertEqual(str(error), "ActorOrCleanupFailure")
        self.assertEqual(len(self.witnesses), 1)
        self.assertTrue(self.witnesses[0]["request_sent"])
        self.assertNotIn("primary_error_class", self.witnesses[0])
        self.assertNotIn("publication_error_class", self.witnesses[0])
        self.assertEqual(len(self.base.session.cases), 1)
        case = self.base.session.cases[0]
        owner = json.loads((Path(case.case["output"]) / "actor-ownership.json").read_bytes())
        self.assertFalse(owner["complete"])
        self.assertTrue(owner["cleanup_complete"])
        self.assertEqual(owner["primary_error"], "OriginalActorCancellationRequested")
        self.assertEqual(owner["supervisor_returncode"], -signal.SIGKILL)
        assert case.reservation is not None
        rows = [row for row in self.base.ledger.records if row["role"] == "protocol"]
        self.assertGreaterEqual(len(rows), 1)
        self.assertTrue(rows[0]["released"])
        self.assertEqual(rows[0]["role_ordinal"], 0)
        self.assertEqual(rows[0]["request"]["child"]["argv"][1:4], ["-I", "-B", "-c"])
        self.assertEqual(rows[0]["request"]["parent"], case.reservation.actor)
        self.assertEqual([item["phase"] for item in case.protocol_exchanges[:2]], ["protocol-open", "protocol-admit"])
        if runtime == "node":
            self.assertEqual([len(item["delegate_observations"]) for item in case.protocol_exchanges[:2]], [4, 4])
            self.assertNotEqual(case.protocol_exchanges[0]["delegate_observations"][0]["child"]["pid"], case.reservation.actor["pid"])
        self.assertEqual(len(self.base.session.disposition()["missing_roles"]), 5)
        diagnostic = getattr(error, "study_controller_diagnostic")
        self.assertFalse(diagnostic["acceptance_eligible"])
        self.assertFalse(diagnostic["study_roles"]["full_role_study_complete"])
        if not collision:
            end = time.monotonic() + 300
            evidence = pages.read(diagnostic["cases"][0]["study_role_evidence"], end)
            program = self.base.fixture.bind(Path(bridge.__file__).resolve().with_name("provider_recorded_verify.mjs"))
            archive_pin = archived_protocol.replay_study_case_signatures(ledger_pin=diagnostic["role_ledger"],
                case_ledger_pin=evidence["case_ledger"], registration=self.base.registration_pin,
                node=self.base.fixture.policy["node"], program=program,
                archive=self.base.fixture.root / "independent-protocol-signatures")
            archived = pages.read(archive_pin, end)
            self.assertTrue(archived["signatures_independently_replayed"])
            self.assertFalse(archived["acceptance_authenticated"])
            self.assertFalse(archived["input_chronology_independently_reduced"])
            self.assertGreaterEqual(len(archived["completed"]), 3)
            self.base.fixture.keep("independent-protocol-signatures", {"completion": archive_pin})
        if collision:
            self.assertEqual((self.base.output / "result.json").read_bytes(), b"immutable protocol result collision\n")
            self.assertEqual(diagnostic["result_publication_error_class"], "FileExistsError")

    def bad_signature(self, runtime: str) -> None:
        self.assertEqual(self.base.runtime, runtime)
        original = issuer.OriginalIssuer.issue
        def changed(owner: issuer.OriginalIssuer, request: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            value = original(owner, request, **kwargs)
            if request["role"] == "protocol":
                value = copy.deepcopy(value)
                signature = bytearray(base64.b64decode(value["signature"], validate=True))
                signature[0] ^= 1
                value["signature"] = base64.b64encode(signature).decode("ascii")
            return value
        with patch.object(issuer.OriginalIssuer, "issue", changed):
            self.base.execute()
        case = self.base.session.cases[0]
        self.assertTrue((Path(case.case["output"]) / "resources/ready.json").exists())
        failed = [error for error in case.errors if isinstance(error, bridge.OwnedFailure)]
        self.assertEqual(len(failed), 1)
        self.assertIn(b"InvalidOriginalSignature", failed[0].stderr)
        self.assertTrue(failed[0].receipt["cleanup_complete"])
        self.assertTrue(failed[0].receipt["input_started"])
        originals = self.terminal_records(case)
        self.assertEqual(len(originals), 1)
        self.assertTrue(originals[0][1]["cleanup_complete"])
        self.assertIsNone(originals[0][1]["input_attempt"])
        self.assertFalse(self.base.ledger.records[-1]["released"])
        self.assertEqual(self.base.ledger.records[-1]["role"], "protocol")
        self.assertTrue((Path(case.case["output"]) / "study-role-0-stderr.raw").exists())

    def test_ordinary_python_protocol_original_work_then_cancel(self) -> None:
        self.positive("python")

    def test_ordinary_node_protocol_original_work_then_cancel(self) -> None:
        self.positive("node")

    def test_ordinary_python_protocol_actual_bad_signature_no_input(self) -> None:
        self.bad_signature("python")

    def test_ordinary_node_protocol_actual_bad_signature_no_input(self) -> None:
        self.bad_signature("node")

    def test_ordinary_protocol_cancel_result_collision_preserves_primary(self) -> None:
        self.positive("python", collision=True)

    def test_ordinary_protocol_actual_registered_argv_mismatch_no_input(self) -> None:
        original = protocol.RootProtocolHandler.__init__
        def substituted(owner: protocol.RootProtocolHandler, **kwargs: Any) -> None:
            original(owner, **kwargs)
            owner.command[-2] = "--state" if owner.command[-2] != "--state" else "--observe"
        with patch.object(protocol.RootProtocolHandler, "__init__", substituted):
            self.base.execute()
        case = self.base.session.cases[0]
        self.assertTrue(any(str(error) == "RootRegisteredOriginalProtocolRequired" for error in case.errors))
        terminals = self.terminal_records(case)
        self.assertEqual(len(terminals), 1)
        self.assertTrue(terminals[0][1]["cleanup_complete"])
        self.assertIsNone(terminals[0][1]["input_attempt"])
        self.assertEqual([row["role"] for row in self.base.ledger.records], ["actor", "resource-monitor"])


if __name__ == "__main__":
    unittest.main()
