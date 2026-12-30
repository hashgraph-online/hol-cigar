"""Actual Node-owned protocol/delegate diagnostics; no acceptance authority."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import selectors
import subprocess
import time
from typing import Any
import unittest
from unittest.mock import patch

import durable_acceptance_controller as controller
import provider_issuer
import provider_actor_replay as replay
import provider_node_protocol_route as route
import provider_process as observer
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge
import test_provider_protocol_exchange as fixtures


class NodeProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.live = fixtures.ProtocolExchangeTests("test_original_nested_protocol_signed_before_input")
        self.live._testMethodName = self._testMethodName
        self.addCleanup(self.live.doCleanups)
        self.live.setUp()
        self.base = self.live.base
        self.folder = Path(route.__file__).resolve().parent
        self.node = self.base.policy["node"]
        self.receipt: dict[str, Any] | None = None

    def run_original(self, *, wrong_command: bool = False, delayed: bool = False, foreign_peer: bool = False) -> dict[str, Any]:
        ledger = self.live.fixture.ledger
        command = self.live.command
        registered = list(command)
        if wrong_command:
            registered[-1] += "-wrong"
        actor = self.folder / "provider_node_protocol_actor.mjs"
        client = self.folder / "provider_node_protocol_client.mjs"
        delegate = self.folder / "provider_node_protocol_delegate.py"
        payload = {"schema": "cigar.node-owned-protocol-input.v1", "transport_profile": "node-owned-delegate.v1",
            "socket": str(self.live.server.path), "socket_pin": list(self.live.server.pin),
            "root_identity": bridge.identity_fields(observer.observe(os.getpid())),
            "commands": [command], "protocols": [{"ordinal": 0, "command": registered,
                "executable": self.base.child["executable"], "nonce": "c" * 64}],
            "delegate": {"command": [self.base.child["executable"]["path"], "-I", "-B", str(delegate)],
                "executable": self.base.child["executable"], "source": self.base.bind(delegate)},
            "actor_source": self.base.bind(actor), "client_source": self.base.bind(client),
            "verification_source": self.base.bind(self.folder / "provider_recorded_verify.mjs"),
            "case": self.live.fixture.case, "records": str(self.base.root)}
        registration = {"schema": "cigar.signed-protocol-diagnostic.v1", "command": [self.node["path"], str(actor)],
            "payload": payload, "case": self.live.fixture.case, "inventories": [self.base.inventory_pin]}
        self.live.fixture.registration.write_bytes(bridge.canonical(registration))
        self.live.fixture.registration.chmod(0o600)
        ledger.registration = self.base.bind(self.live.fixture.registration)
        for category, pin in list(ledger.prerequisites.items()):
            value = replay.read(pin, bridge.caller_deadline(None))
            value["registration"] = ledger.registration
            Path(pin["path"]).write_bytes(bridge.canonical(value))
            ledger.prerequisites[category] = self.base.bind(Path(pin["path"]))
        connection = route.RootNodeProtocolRoute(ledger, self.live.server)
        original_handler = protocol.RootProtocolHandler.__call__
        def delay(handler: protocol.RootProtocolHandler, frame: dict[str, Any], end: float) -> str:
            time.sleep(max(0, end - time.monotonic()) + 0.05)
            return original_handler(handler, frame, end)
        output = self.base.root / "node-owned-output"
        foreign = None
        foreign_identity = None
        if foreign_peer:
            program = "import socket,sys;s=socket.socket(socket.AF_UNIX);s.settimeout(20);s.connect(sys.argv[1]);print('connected',flush=True);s.recv(1)"
            foreign = subprocess.Popen([self.base.child["executable"]["path"], "-I", "-B", "-c", program,
                                        str(self.live.server.path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            foreign_identity = bridge.identity_fields(observer.observe(foreign.pid))
            if foreign.stdout is None:
                raise AssertionError("OriginalForeignPeerStdoutRequired")
            with selectors.DefaultSelector() as selected:
                selected.register(foreign.stdout, selectors.EVENT_READ)
                self.assertTrue(selected.select(5), "OriginalForeignPeerConnectDeadline")
                self.assertEqual(os.read(foreign.stdout.fileno(), 10), b"connected\n")
        try:
            if delayed:
                with patch.object(protocol.RootProtocolHandler, "__call__", delay):
                    controller.run_execution(self.live.fixture.registration, output, actor_gate=ledger, protocol_gate=connection)
            else:
                controller.run_execution(self.live.fixture.registration, output, actor_gate=ledger, protocol_gate=connection)
        finally:
            if foreign is not None:
                try:
                    stdout, stderr = foreign.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    foreign.kill()
                    stdout, stderr = foreign.communicate(timeout=5)
                for stream in (foreign.stdin, foreign.stdout, foreign.stderr):
                    if stream is not None:
                        stream.close()
                foreign_streams = {}
                for name, raw in (("stdout", b"connected\n" + stdout), ("stderr", stderr)):
                    self.assertLessEqual(len(raw), bridge.LIMIT)
                    path = self.base.root / ("foreign-peer." + name)
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(raw)
                    foreign_streams[name] = self.base.bind(path)
                self.base.keep("actual-foreign-peer-terminal", {"pid": foreign.pid, "original_identity": foreign_identity,
                    "returncode": foreign.returncode, "streams": foreign_streams})
        self.errors = connection.errors
        self.connection = connection
        result = json.loads((output / "actor-ownership.json").read_bytes())
        self.base.keep("node-ownership", {"ownership": self.base.bind(output / "actor-ownership.json")})
        self.base.keep("node-ledger", {"ledger": ledger.snapshot(self.base.root / "node-ledger.json")})
        receipt = self.base.root / "node-protocol-terminal.json"
        if receipt.exists():
            self.receipt = replay.read(self.base.bind(receipt), bridge.caller_deadline(None))
        for index, error in enumerate(self.errors):
            if isinstance(error, bridge.OwnedFailure):
                self.live.fixture.retain_failure(f"node-role-failure-{index}", error)
        return result

    def test_actual_node_delegate_and_protocol_before_input(self) -> None:
        result = self.run_original()
        self.assertTrue(result["complete"])
        self.assertEqual(self.live.marker.read_text(), "work")
        self.assertIsNotNone(self.receipt)
        receipt = self.receipt
        if receipt is None:
            raise AssertionError("ActualNodeOriginalReceiptRequired")
        public = receipt["public_record"]
        self.assertEqual(public["request"]["parent"]["pid"], result["actor_pid"])
        self.assertEqual(public["delegate"]["pid"], receipt["delegate"]["pid"])
        self.assertNotEqual(public["delegate"]["pid"], result["actor_pid"])
        self.assertEqual(public["request"]["child"]["pid"], receipt["protocol"]["pid"])
        self.assertEqual(receipt["delegate"]["terminal"], {"code": 0, "signal": None})
        self.assertEqual(receipt["protocol"]["terminal"], {"code": 0, "signal": None})
        self.assertTrue(receipt["delegate"]["cleanup_complete"])
        self.assertTrue(receipt["protocol"]["cleanup_complete"])
        self.assertLessEqual(bridge.ns(public["admission"]["verified_ns"]), bridge.ns(receipt["input_sent_ns"]))
        self.assertLessEqual(bridge.ns(receipt["input_sent_ns"]), bridge.ns(receipt["input_write_completed_ns"]))
        self.assertLess(bridge.ns(receipt["input_write_completed_ns"]), bridge.ns(public["admission"]["original_deadline_ns"]))
        for streams in receipt["streams"].values():
            replay.read_bytes(streams["stdout"], bridge.caller_deadline(None))
            replay.read_bytes(streams["stderr"], bridge.caller_deadline(None))
        self.assertFalse(receipt["acceptance_authenticated"])

    def test_inconsistent_registered_command_refuses_before_spawn(self) -> None:
        result = self.run_original(wrong_command=True)
        self.assertFalse(result["complete"])
        self.assertFalse(self.live.marker.exists())
        self.assertIsNotNone(self.receipt)
        if self.receipt is not None:
            self.assertEqual(self.receipt["primary_error"], "NodeRegisteredProtocolRequired")
            self.assertIsNone(self.receipt["input_sent_ns"])
            self.assertIsNone(self.receipt["protocol"])
            self.assertIsNone(self.receipt["delegate"])
        self.assertEqual([record["role"] for record in self.live.fixture.ledger.records], ["actor"])

    def test_original_role_deadline_no_input(self) -> None:
        result = self.run_original(delayed=True)
        self.assertFalse(result["complete"])
        self.assertFalse(self.live.marker.exists())
        self.assertIsNotNone(self.receipt)
        if self.receipt is not None:
            self.assertIsNone(self.receipt["input_sent_ns"])
            self.assertTrue(self.receipt["protocol"]["cleanup_complete"])

    def test_actual_role_invalid_signature_no_input(self) -> None:
        original_issue = provider_issuer.OriginalIssuer.issue
        def corrupt(issuer: Any, request: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
            envelope = original_issue(issuer, request, deadline=deadline)
            if request["role"] == "protocol":
                envelope["signature"] = "A" * 86 + "=="
            return envelope
        with patch.object(provider_issuer.OriginalIssuer, "issue", corrupt):
            result = self.run_original()
        self.assertFalse(result["complete"])
        self.assertFalse(self.live.marker.exists())
        failures = [error for error in self.errors if isinstance(error, bridge.OwnedFailure)]
        self.assertEqual(len(failures), 1)
        self.assertIn(b"InvalidOriginalSignature", failures[0].stderr)
        self.assertTrue(failures[0].receipt["input_started"])
        if self.receipt is not None:
            self.assertIsNone(self.receipt["input_sent_ns"])

    def test_actual_foreign_delegate_parent_no_input(self) -> None:
        result = self.run_original(foreign_peer=True)
        self.assertFalse(result["complete"])
        self.assertFalse(self.live.marker.exists())
        self.assertTrue(any("OriginalParentMismatch" in str(error) for error in self.errors))
        if self.receipt is not None:
            self.assertIsNone(self.receipt["input_sent_ns"])

    def crypto_component(self, record: dict[str, Any], marker: Path) -> bridge.OwnedFailure:
        program = "import {verifyRootBootstrap} from " + json.dumps((self.folder / "provider_node_protocol_client.mjs").as_uri()) + ";import fs from 'node:fs';let raw='';for await(const b of process.stdin){raw+=b;}verifyRootBootstrap(JSON.parse(raw),process.hrtime.bigint()+5000000000n);fs.writeFileSync(process.argv[1],'work');"
        try:
            bridge.run_owned([self.node["path"], "--input-type=module", "--eval", program, str(marker)],
                             bridge.canonical(record), timeout=5)
        except bridge.OwnedFailure as error:
            self.live.fixture.retain_failure("node-public-bootstrap-refusal", error)
            return error
        raise AssertionError("OriginalNodeBootstrapRefusalRequired")

    def test_missing_root_bootstrap_actual_node_crypto_refuses(self) -> None:
        self.assertTrue(self.run_original()["complete"])
        if self.receipt is None:
            raise AssertionError("ActualNodeOriginalReceiptRequired")
        record = copy.deepcopy(self.receipt["public_record"])
        record["bootstrap"] = {}
        marker = self.base.root / "missing-bootstrap-marker"
        error = self.crypto_component(record, marker)
        self.assertIn(b"ClosedNodeDelegateRecord", error.stderr)
        self.assertFalse(marker.exists())

    def test_substituted_root_key_metadata_refuses(self) -> None:
        self.assertTrue(self.run_original()["complete"])
        if self.receipt is None:
            raise AssertionError("ActualNodeOriginalReceiptRequired")
        record = copy.deepcopy(self.receipt["public_record"])
        record["bootstrap"]["public_spki"] = "A" * 60
        marker = self.base.root / "substituted-bootstrap-marker"
        error = self.crypto_component(record, marker)
        self.assertIn(b"PinnedPublicKeyRequired", error.stderr)
        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
