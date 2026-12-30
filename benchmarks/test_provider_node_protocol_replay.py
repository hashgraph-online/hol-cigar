"""Actual Node archive replay and truthful failed-original retention."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any
import unittest

import durable_acceptance
import durable_acceptance_reduce as reducer
import provider_actor_gate as gates
import provider_actor_replay as archived
import provider_node_protocol_replay as replay
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge
import test_provider_node_protocol as fixtures


class NodeProtocolReplayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.live = fixtures.NodeProtocolTests("test_actual_node_delegate_and_protocol_before_input")
        self.live._testMethodName = self._testMethodName
        self.addCleanup(self.live.doCleanups)
        self.live.setUp()
        self.base = self.live.base
        result = self.live.run_original()
        self.assertTrue(result["complete"], "ActualNodeRoleRequiredBeforeArchive")
        self.registration = self.live.live.fixture.ledger.registration
        self.result = self.base.bind(self.base.root / "node-owned-output/diagnostic-result.json")
        self.terminal = self.base.bind(self.base.root / "node-protocol-terminal.json")
        self.ledger = self.live.live.fixture.ledger.snapshot(self.base.root / "independent-node-ledger.json")
        self.node = self.live.node
        self.program = self.base.bind(Path(gates.__file__).resolve().with_name("provider_recorded_verify.mjs"))
        self.archive = self.base.root / "independent-node-archive"
        self.archive.mkdir(mode=0o700)

    def reduce(self) -> dict[str, Any]:
        return reducer.reduce_controller(self.registration, self.result, actor_ledger_pin=self.ledger,
            actor_node_pin=self.node, actor_replay_program=self.program, protocol_terminal_pin=self.terminal,
            protocol_terminal_origin=str(self.base.root / "node-protocol-terminal.json"), protocol_archive_directory=self.archive)

    def ordinary(self, name: str, value: dict[str, Any]) -> dict[str, Any]:
        path = self.base.root / name
        pin = durable_acceptance.write(path, value, maximum=bridge.LIMIT)
        path.chmod(0o600)
        return pin

    def test_actual_node_first_actor_signature_failure_retains_no_protocol_verifier(self) -> None:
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
        result = replay.archive.ordinary(self.result, bridge.caller_deadline(None))
        owner = copy.deepcopy(replay.archive.ordinary(result["ownership"], bridge.caller_deadline(None)))
        owner["work_admission"] = actor_pin
        result["ownership"] = self.ordinary("rebound-first-actor-owner.json", owner)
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
        terminal = copy.deepcopy(archived.read(self.terminal, bridge.caller_deadline(None)))
        public = terminal["public_record"]
        public["admission"].update(proof=protocol_pin, response_sha256=exchange["response_sha256"],
            ack_sha256=exchange["ack_sha256"], completion=exchange["completion"])
        raw = bridge.canonical(public)
        path = self.base.root / "rebound-first-actor-delegate.stdout"
        path.write_bytes(raw)
        path.chmod(0o600)
        terminal["streams"]["delegate"]["stdout"] = self.base.bind(path)
        terminal["streams"]["delegate"]["stdout_observed_bytes"] = len(raw)
        self.terminal = self.ordinary("rebound-first-actor-node-terminal.json", terminal)
        result["protocol_evidence"] = self.ordinary("rebound-first-actor-node-evidence.json", evidence)
        self.result = self.ordinary("rebound-first-actor-node-result.json", result)
        with self.assertRaises(bridge.OwnedFailure) as failed:
            self.reduce()
        self.live.live.fixture.retain_failure("actual-first-actor-archived-signature-failure", failed.exception)
        self.assertIn(b"InvalidOriginalSignature", failed.exception.stderr)
        self.assertTrue(failed.exception.receipt["input_started"])
        self.assertIs(type(failed.exception.receipt["pid"]), int)
        self.assertTrue(failed.exception.receipt["cleanup_complete"])
        archive = archived.read(getattr(failed.exception, "node_protocol_replay_archive"), bridge.caller_deadline(None))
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

    def test_independent_node_actor_protocol_crypto_and_delegate_join(self) -> None:
        self.live.live.fixture.ledger.records.clear()
        self.live.live.fixture.ledger.record_pins.clear()
        result = self.reduce()
        self.base.keep("independent-node-reduction", result)
        self.assertTrue(result["actor_signature_verified"])
        self.assertTrue(result["protocol_signature_verified"])
        self.assertTrue(result["original_delegate_peer_joined"])
        self.assertTrue(result["local_verification_and_input_joined"])
        self.assertFalse(result["acceptance_authenticated"])
        self.assertFalse(result["release_qualified"])
        complete = archived.read(result["archive"], bridge.caller_deadline(None))
        actor = archived.read(complete["actor_receipt"], bridge.caller_deadline(None))
        child = archived.read(complete["protocol_receipt"], bridge.caller_deadline(None))
        self.assertNotEqual(actor["receipt"]["pid"], child["receipt"]["pid"])
        self.assertTrue(actor["receipt"]["cleanup_complete"])
        self.assertTrue(child["receipt"]["cleanup_complete"])

    def test_delegate_cannot_be_relabelled_as_actor_peer(self) -> None:
        result = replay.archive.ordinary(self.result, bridge.caller_deadline(None))
        evidence = copy.deepcopy(archived.read_resource_record(result["protocol_evidence"], bridge.caller_deadline(None)))
        terminal = archived.read(self.terminal, bridge.caller_deadline(None))
        evidence["exchanges"][0]["peer"] = terminal["public_record"]["request"]["parent"]
        result["protocol_evidence"] = self.ordinary("wrong-node-peer.json", evidence)
        self.result = self.ordinary("wrong-node-peer-result.json", result)
        with self.assertRaisesRegex(ValueError, "OriginalNodeDelegatePeerRequired") as refused:
            self.reduce()
        failed = archived.read(getattr(refused.exception, "node_protocol_replay_archive"), bridge.caller_deadline(None))
        self.assertIsNone(failed["actor_receipt"])
        self.assertIsNone(failed["protocol_receipt"])

    def test_truncated_actual_delegate_history_no_verifier(self) -> None:
        result = replay.archive.ordinary(self.result, bridge.caller_deadline(None))
        evidence = copy.deepcopy(archived.read_resource_record(result["protocol_evidence"], bridge.caller_deadline(None)))
        self.assertEqual(len(evidence["exchanges"][0]["delegate_observations"]), 4)
        evidence["exchanges"][0]["delegate_observations"] = evidence["exchanges"][0]["delegate_observations"][:1]
        result["protocol_evidence"] = self.ordinary("truncated-delegate-history.json", evidence)
        self.result = self.ordinary("truncated-delegate-result.json", result)
        with self.assertRaisesRegex(ValueError, "OriginalDelegateLineageHistoryRequired") as refused:
            self.reduce()
        failure = archived.read(getattr(refused.exception, "node_protocol_replay_archive"), bridge.caller_deadline(None))
        self.assertIsNone(failure["actor_receipt"])
        self.assertIsNone(failure["protocol_receipt"])
        self.assertFalse((self.archive / "actor-verifier.json").exists())
        self.assertFalse((self.archive / "protocol-verifier.json").exists())

    def test_input_before_local_crypto_completion_refused(self) -> None:
        terminal = copy.deepcopy(archived.read(self.terminal, bridge.caller_deadline(None)))
        terminal["input_sent_ns"] = str(bridge.ns(terminal["local_verification"]["finished_ns"]) - 1)
        self.terminal = self.ordinary("early-node-input.json", terminal)
        with self.assertRaisesRegex(ValueError, "OriginalNodeVerificationBeforeInputRequired"):
            self.reduce()

    def test_real_archived_node_signature_failure_retains_both_originals(self) -> None:
        end = bridge.caller_deadline(None)
        ledger = archived.read(self.ledger, end)
        role = copy.deepcopy(archived.read(ledger["windows"][-1], end))
        role["envelope"]["signature"] = "A" * 86 + "=="
        role["role_proof"]["envelope"] = role["envelope"]
        changed = gates.publish(self.base.root / "tampered-node-role.json", role)
        ledger["windows"][-1] = changed
        self.ledger = gates.publish(self.base.root / "tampered-node-ledger.json", ledger)
        terminal = copy.deepcopy(archived.read(self.terminal, bridge.caller_deadline(None)))
        public = terminal["public_record"]
        public["envelope"] = role["envelope"]
        public["admission"]["proof"] = changed
        terminal["local_verification"]["envelope_sha256"] = hashlib.sha256(bridge.canonical(public["envelope"])).hexdigest()
        result = replay.archive.ordinary(self.result, bridge.caller_deadline(None))
        evidence = copy.deepcopy(archived.read_resource_record(result["protocol_evidence"], bridge.caller_deadline(None)))
        exchange = evidence["exchanges"][0]
        exchange["response"]["payload"] = protocol.canonical_text(changed)
        exchange["response_sha256"] = hashlib.sha256(bridge.canonical(exchange["response"])).hexdigest()
        ack = {"schema": "cigar.root-peer-ack.v1", "nonce": exchange["nonce"],
            "request_sha256": exchange["request_sha256"], "response_sha256": exchange["response_sha256"],
            "original_deadline_ns": exchange["original_deadline_ns"]}
        exchange["ack_sha256"] = hashlib.sha256(bridge.canonical(ack)).hexdigest()
        exchange["completion"] = dict(ack, schema="cigar.root-peer-complete.v1", ack_sha256=exchange["ack_sha256"])
        exchange["completion_sha256"] = hashlib.sha256(bridge.canonical(exchange["completion"])).hexdigest()
        public["admission"].update(response_sha256=exchange["response_sha256"], ack_sha256=exchange["ack_sha256"],
                                   completion=exchange["completion"])
        raw = bridge.canonical(public)
        path = self.base.root / "tampered-node-delegate.stdout"
        path.write_bytes(raw)
        path.chmod(0o600)
        terminal["streams"]["delegate"]["stdout"] = self.base.bind(path)
        terminal["streams"]["delegate"]["stdout_observed_bytes"] = len(raw)
        self.terminal = self.ordinary("tampered-node-terminal.json", terminal)
        result["protocol_evidence"] = self.ordinary("tampered-node-root-evidence.json", evidence)
        self.result = self.ordinary("tampered-node-result.json", result)
        with self.assertRaises(bridge.OwnedFailure) as failed:
            self.reduce()
        self.live.live.fixture.retain_failure("actual-node-archived-crypto-failure", failed.exception)
        self.assertIn(b"InvalidOriginalSignature", failed.exception.stderr)
        self.assertTrue(failed.exception.receipt["input_started"])
        archive = archived.read(getattr(failed.exception, "node_protocol_replay_archive"), bridge.caller_deadline(None))
        actor = archived.read(archive["actor_receipt"], bridge.caller_deadline(None))
        child = archived.read(archive["protocol_receipt"], bridge.caller_deadline(None))
        self.assertEqual(actor["receipt"]["returncode"], 0)
        self.assertTrue(actor["receipt"]["cleanup_complete"])
        self.assertEqual(child["receipt"], failed.exception.receipt)
        self.assertEqual(archived.read_bytes(child["streams"]["stderr"], bridge.caller_deadline(None)), failed.exception.stderr)


class NodePublicationFailureTests(unittest.TestCase):
    def test_prior_primary_preserved_when_terminal_publication_collides(self) -> None:
        live = fixtures.NodeProtocolTests("test_inconsistent_registered_command_refuses_before_spawn")
        live._testMethodName = self._testMethodName
        self.addCleanup(live.doCleanups)
        live.setUp()
        original = b"immutable-original-collision\n"
        path = live.base.root / "node-protocol-terminal.json"
        path.write_bytes(original)
        path.chmod(0o600)
        # run_original's ordinary receipt reader would rightly reject this conflict;
        # retain the actual controller failure and inspect only original actor stderr.
        with self.assertRaises(ValueError):
            live.run_original(wrong_command=True)
        self.assertEqual(path.read_bytes(), original)
        owner = json.loads((live.base.root / "node-owned-output/actor-ownership.json").read_bytes())
        self.assertFalse(owner["complete"])
        stderr = (live.base.root / "node-owned-output/stderr.log").read_bytes()
        packet = bridge.decode(stderr)
        self.assertEqual(packet["primary_error"], "NodeRegisteredProtocolRequired")
        self.assertEqual(packet["publication_error_class"], "Error")
        self.assertFalse(packet["receipt"]["complete"])
        self.assertIsNone(packet["receipt"]["input_sent_ns"])
        self.assertIsNone(packet["receipt"]["delegate"])
        self.assertIsNone(packet["receipt"]["protocol"])


if __name__ == "__main__":
    unittest.main()
