"""Real archived crypto replay and independently pinned protocol receipt joins."""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path
from typing import Any
import unittest
from unittest.mock import patch

import durable_acceptance
import durable_acceptance_reduce as reducer
import provider_actor_gate as gates
import provider_actor_replay as archived
import provider_protocol_exchange as protocol
import provider_protocol_replay as replay
import provider_signed_bridge as bridge
import test_provider_protocol_exchange as fixtures


class ProtocolReplayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.live = fixtures.ProtocolExchangeTests("test_original_nested_protocol_signed_before_input")
        self.live._testMethodName = self._testMethodName
        self.addCleanup(self.live.doCleanups)
        self.live.setUp()
        self.base = self.live.base
        owned = self.live.run_original()
        self.assertTrue(owned["complete"], "OriginalLiveProtocolRequiredBeforeArchive")
        self.registration = self.live.fixture.ledger.registration
        self.result = self.base.bind(self.base.root / "nested-protocol-output/diagnostic-result.json")
        self.terminal = self.base.bind(self.base.root / "0.protocol-terminal.json")
        self.ledger = self.live.fixture.ledger.snapshot(self.base.root / "archived-ledger.json")
        self.archive = self.base.root / "owned-replay-archive"
        self.archive.mkdir(mode=0o700)
        self.node = self.base.policy["node"]
        self.program = self.base.bind(Path(gates.__file__).resolve().with_name("provider_recorded_verify.mjs"))

    def reduce(self) -> dict[str, Any]:
        return reducer.reduce_controller(self.registration, self.result,
            actor_ledger_pin=self.ledger, actor_node_pin=self.node, actor_replay_program=self.program,
            protocol_terminal_pin=self.terminal, protocol_terminal_origin=str(self.base.root / "0.protocol-terminal.json"),
            protocol_archive_directory=self.archive)

    def publish_ordinary(self, name: str, value: dict[str, Any]) -> dict[str, Any]:
        path = self.base.root / name
        pin = durable_acceptance.write(path, value, maximum=bridge.LIMIT)
        path.chmod(0o600)
        return pin

    def test_actual_python_first_actor_signature_failure_retains_no_protocol_verifier(self) -> None:
        end = bridge.caller_deadline(None)
        ledger = archived.read(self.ledger, end)
        self.assertEqual(len(ledger["windows"]), 2)
        actor = copy.deepcopy(archived.read(ledger["windows"][0], end))
        self.assertEqual(actor["role"], "actor")
        actor["envelope"]["signature"] = "A" * 86 + "=="
        actor["role_proof"]["envelope"] = actor["envelope"]
        actor_pin = gates.publish(self.base.root / "invalid-first-actor-proof.json", actor)
        protocol_role = copy.deepcopy(archived.read(ledger["windows"][1], end))
        protocol_role["previous_sha256"] = hashlib.sha256(bridge.canonical(actor)).hexdigest()
        protocol_pin = gates.publish(self.base.root / "rebound-protocol-proof.json", protocol_role)
        ledger["windows"] = [actor_pin, protocol_pin]
        self.ledger = gates.publish(self.base.root / "first-actor-fault-ledger.json", ledger)
        result = replay.ordinary(self.result, bridge.caller_deadline(None))
        owner = copy.deepcopy(replay.ordinary(result["ownership"], bridge.caller_deadline(None)))
        owner["work_admission"] = actor_pin
        result["ownership"] = self.publish_ordinary("rebound-first-actor-owner.json", owner)
        evidence = copy.deepcopy(archived.read_resource_record(result["protocol_evidence"], bridge.caller_deadline(None)))
        exchange = evidence["exchanges"][0]
        exchange["response"]["payload"] = protocol.canonical_text(protocol_pin)
        exchange["response_sha256"] = hashlib.sha256(bridge.canonical(exchange["response"])).hexdigest()
        ack = {"schema": "cigar.root-peer-ack.v1", "nonce": exchange["nonce"],
            "request_sha256": exchange["request_sha256"], "response_sha256": exchange["response_sha256"],
            "original_deadline_ns": exchange["original_deadline_ns"]}
        exchange["ack_sha256"] = hashlib.sha256(bridge.canonical(ack)).hexdigest()
        exchange["completion"] = dict(ack, schema="cigar.root-peer-complete.v1", ack_sha256=exchange["ack_sha256"])
        exchange["completion_sha256"] = hashlib.sha256(bridge.canonical(exchange["completion"])).hexdigest()
        terminal = copy.deepcopy(archived.read_resource_record(self.terminal, bridge.caller_deadline(None)))
        terminal["proof"].update(proof=protocol_pin, response_sha256=exchange["response_sha256"],
            ack_sha256=exchange["ack_sha256"], completion=exchange["completion"])
        self.terminal = self.publish_ordinary("rebound-first-actor-terminal.json", terminal)
        result["protocol_evidence"] = self.publish_ordinary("rebound-first-actor-evidence.json", evidence)
        self.result = self.publish_ordinary("rebound-first-actor-result.json", result)
        with self.assertRaises(bridge.OwnedFailure) as failed:
            self.reduce()
        self.live.fixture.retain_failure("actual-first-actor-archived-signature-failure", failed.exception)
        self.assertIn(b"InvalidOriginalSignature", failed.exception.stderr)
        self.assertTrue(failed.exception.receipt["input_started"])
        self.assertIs(type(failed.exception.receipt["pid"]), int)
        self.assertTrue(failed.exception.receipt["cleanup_complete"])
        archive = archived.read(getattr(failed.exception, "protocol_replay_archive"), bridge.caller_deadline(None))
        self.assertIsNone(archive["protocol_receipt"])
        retained_actor = archived.read(archive["actor_receipt"], bridge.caller_deadline(None))
        self.assertEqual(retained_actor["role"], "actor")
        self.assertEqual(retained_actor["receipt"], failed.exception.receipt)
        self.assertNotEqual(retained_actor["receipt"]["returncode"], 0)
        self.assertEqual(archived.read_bytes(retained_actor["streams"]["stdout"], bridge.caller_deadline(None)), failed.exception.stdout)
        self.assertEqual(archived.read_bytes(retained_actor["streams"]["stderr"], bridge.caller_deadline(None)), failed.exception.stderr)
        self.assertFalse((self.archive / "protocol-verifier.json").exists())
        self.assertFalse((self.archive / "completion.json").exists())
        self.assertFalse(archive["acceptance_authenticated"])

    def test_real_archived_actor_protocol_signatures_and_input_join(self) -> None:
        # The reducer receives only frozen file pins, never the ledger object.
        self.live.fixture.ledger.records.clear()
        self.live.fixture.ledger.record_pins.clear()
        result = self.reduce()
        self.base.keep("independent-protocol-reduction", result)
        self.assertTrue(result["actor_signature_verified"])
        self.assertTrue(result["protocol_signature_verified"])
        self.assertTrue(result["root_reply_and_original_input_joined"])
        self.assertFalse(result["acceptance_authenticated"])
        self.assertFalse(result["numeric_acceptance"])
        self.assertFalse(result["release_qualified"])

    def test_actual_archived_signature_tamper_reaches_crypto(self) -> None:
        end = bridge.caller_deadline(None)
        ledger = replay.archived.read(self.ledger, end)
        role = copy.deepcopy(replay.archived.read(ledger["windows"][-1], end))
        role["envelope"]["signature"] = "A" * 86 + "=="
        role["role_proof"]["envelope"] = role["envelope"]
        changed = gates.publish(self.base.root / "tampered-role-proof.json", role)
        ledger["windows"][-1] = changed
        self.ledger = gates.publish(self.base.root / "tampered-ledger.json", ledger)
        terminal = copy.deepcopy(replay.archived.read_resource_record(self.terminal, bridge.caller_deadline(None)))
        terminal["proof"]["proof"] = changed
        # Guarded repinning keeps all prior joins consistent; only real signature is invalid.
        self.terminal = self.publish_ordinary("0-tampered-terminal.json", terminal)
        result = replay.ordinary(self.result, bridge.caller_deadline(None))
        evidence = copy.deepcopy(replay.archived.read_resource_record(result["protocol_evidence"], bridge.caller_deadline(None)))
        response = evidence["exchanges"][0]["response"]
        response["payload"] = protocol.canonical_text(changed)
        evidence["exchanges"][0]["response_sha256"] = hashlib.sha256(bridge.canonical(response)).hexdigest()
        exchange = evidence["exchanges"][0]
        ack = {"schema": "cigar.root-peer-ack.v1", "nonce": exchange["nonce"],
               "request_sha256": exchange["request_sha256"], "response_sha256": exchange["response_sha256"],
               "original_deadline_ns": exchange["original_deadline_ns"]}
        exchange["ack_sha256"] = hashlib.sha256(bridge.canonical(ack)).hexdigest()
        exchange["completion"] = dict(ack, schema="cigar.root-peer-complete.v1", ack_sha256=exchange["ack_sha256"])
        exchange["completion_sha256"] = hashlib.sha256(bridge.canonical(exchange["completion"])).hexdigest()
        terminal["proof"].update(response_sha256=exchange["response_sha256"], ack_sha256=exchange["ack_sha256"],
                                 completion=exchange["completion"])
        self.terminal = self.publish_ordinary("consistent-tampered-terminal.json", terminal)
        result["protocol_evidence"] = self.publish_ordinary("tampered-root-evidence.json", evidence)
        self.result = self.publish_ordinary("tampered-result.json", result)
        with self.assertRaises(bridge.OwnedFailure) as observed:
            self.reduce()
        self.live.fixture.retain_failure("actual-archived-signature-failure", observed.exception)
        self.assertIn(b"InvalidOriginalSignature", observed.exception.stderr)
        self.assertTrue(observed.exception.receipt["input_started"])
        retained = replay.archived.read(getattr(observed.exception, "protocol_replay_archive"), bridge.caller_deadline(None))
        earlier = replay.archived.read(retained["actor_receipt"], bridge.caller_deadline(None))
        failed = replay.archived.read(retained["protocol_receipt"], bridge.caller_deadline(None))
        self.assertEqual(earlier["role"], "actor")
        self.assertEqual(earlier["receipt"]["returncode"], 0)
        self.assertTrue(earlier["receipt"]["cleanup_complete"])
        self.assertIs(type(earlier["receipt"]["pid"]), int)
        self.assertEqual(failed["receipt"], observed.exception.receipt)
        self.assertNotEqual(earlier["receipt"]["pid"], failed["receipt"]["pid"])
        self.assertEqual(replay.archived.read_bytes(failed["streams"]["stdout"], bridge.caller_deadline(None)), observed.exception.stdout)
        self.assertEqual(replay.archived.read_bytes(failed["streams"]["stderr"], bridge.caller_deadline(None)), observed.exception.stderr)
        self.assertFalse(retained["acceptance_authenticated"])
        self.archive = self.base.root / "failed-publication-archive"
        self.archive.mkdir(mode=0o700)
        original_publish = replay.retain_archive
        original_role = replay.archived.replay_role
        actual_failures: list[bridge.OwnedFailure] = []
        def fail_completion(directory: Path, name: str, value: dict[str, Any], *, original_deadline: float) -> dict[str, Any]:
            if name == "failure.json":
                raise OSError("SyntheticFailureArchivePublicationRefusal")
            return original_publish(directory, name, value, original_deadline=original_deadline)
        def retain_original_failure(**arguments: Any) -> dict[str, Any]:
            try:
                return original_role(**arguments)
            except bridge.OwnedFailure as original_failure:
                actual_failures.append(original_failure)
                raise
        with patch.object(replay, "retain_archive", fail_completion), patch.object(replay.archived, "replay_role", retain_original_failure):
            with self.assertRaises(bridge.OwnedFailure) as persistence:
                self.reduce()
        self.assertEqual(len(actual_failures), 1)
        self.assertIs(persistence.exception, actual_failures[0])
        self.live.fixture.retain_failure("crypto-failure-with-publication-refusal", persistence.exception)
        self.assertIn(b"InvalidOriginalSignature", persistence.exception.stderr)
        self.assertIn("SyntheticFailureArchivePublicationRefusal", getattr(persistence.exception, "protocol_replay_archive_error"))
        self.assertFalse((self.archive / "completion.json").exists())
        self.assertFalse((self.archive / "failure.json").exists())
        persisted_actor = replay.archived.read(self.base.bind(self.archive / "actor-verifier.json"), bridge.caller_deadline(None))
        persisted_protocol = replay.archived.read(self.base.bind(self.archive / "protocol-verifier.json"), bridge.caller_deadline(None))
        self.assertTrue(persisted_actor["receipt"]["cleanup_complete"])
        self.assertEqual(persisted_actor["receipt"]["returncode"], 0)
        self.assertEqual(persisted_protocol["receipt"], persistence.exception.receipt)



    def test_root_reply_hash_tamper_is_metadata_refusal(self) -> None:
        result = replay.ordinary(self.result, bridge.caller_deadline(None))
        evidence = copy.deepcopy(replay.archived.read_resource_record(result["protocol_evidence"], bridge.caller_deadline(None)))
        evidence["exchanges"][0]["response_sha256"] = "0" * 64
        result["protocol_evidence"] = self.publish_ordinary("wrong-reply-evidence.json", evidence)
        self.result = self.publish_ordinary("wrong-reply-result.json", result)
        with self.assertRaisesRegex(ValueError, "OriginalAuthenticatedRootReplyJoin"):
            self.reduce()

    def test_input_before_verified_proof_is_metadata_refusal(self) -> None:
        terminal = copy.deepcopy(replay.archived.read_resource_record(self.terminal, bridge.caller_deadline(None)))
        terminal["input_sent_ns"] = bridge.ns(terminal["proof"]["verified_ns"]) - 1
        self.terminal = self.publish_ordinary("early-input-terminal.json", terminal)
        with self.assertRaisesRegex(ValueError, "OriginalProtocolProofReplyBeforeInputRequired"):
            self.reduce()

    def test_completion_binding_tamper_is_metadata_refusal(self) -> None:
        result = replay.ordinary(self.result, bridge.caller_deadline(None))
        evidence = copy.deepcopy(replay.archived.read_resource_record(result["protocol_evidence"], bridge.caller_deadline(None)))
        evidence["exchanges"][0]["completion"]["ack_sha256"] = "0" * 64
        result["protocol_evidence"] = self.publish_ordinary("wrong-completion-evidence.json", evidence)
        self.result = self.publish_ordinary("wrong-completion-result.json", result)
        with self.assertRaisesRegex(ValueError, "OriginalRootAckCompletionJoin") as refused:
            self.reduce()
        archive = replay.archived.read(getattr(refused.exception, "protocol_replay_archive"), bridge.caller_deadline(None))
        self.assertIsNone(archive["actor_receipt"])
        self.assertIsNone(archive["protocol_receipt"])
        self.assertFalse((self.archive / "actor-verifier.json").exists())
        self.assertFalse((self.archive / "protocol-verifier.json").exists())
        self.assertFalse(archive["acceptance_authenticated"])


if __name__ == "__main__":
    unittest.main()
