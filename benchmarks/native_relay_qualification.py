"""Explicit actual gated-worker nested diagnostics, never ordinary no-artifact CI.

ROOT supplies CIGAR_NATIVE_INITIAL_WORKER_PIN and retained fixture records.
No fixture prerequisite establishes publisher authenticity or physical isolation.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import time
from typing import Any
import unittest
from unittest.mock import patch

import durable_update_ownership as ownership
import provider_actor_gate as gates
import provider_actor_replay as replay
import provider_issuer
import provider_native_relay as relay_module
import provider_process as observer
import provider_signed_bridge as bridge
import test_provider_protocol_exchange as fixtures


PYTHON_ACTOR = '''import json,os,sys,time
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import provider_actor_gate as gates
import provider_actor_replay as replay
import provider_native_spawn as adapter
import provider_signed_bridge as bridge
value=json.loads(sys.stdin.buffer.read())
if value["bad_client_signature"]:
 original_capsule=bridge.run_capsule
 def bad_signature(node,program,capsule,body,**kwargs):
  packet=bridge.decode(body)
  packet["envelope"]["signature"]="A"*86+"=="
  return original_capsule(node,program,capsule,bridge.canonical(packet),**kwargs)
 bridge.run_capsule=bad_signature
if value["partial_write"]:
 original_capsule=bridge.run_capsule
 original_write=os.write
 state={"armed":False,"wrote":False}
 def arm_partial(*args,**kwargs):
  result=original_capsule(*args,**kwargs)
  state["armed"]=True
  return result
 def partial(fd,body):
  if state["armed"]:
   if state["wrote"]: raise OSError(5,"SyntheticNativePartialWrite")
   state["wrote"]=True
   return original_write(fd,body[:8])
  return original_write(fd,body)
 bridge.run_capsule=arm_partial
 os.write=partial
window=replay.read(bridge.binding(Path(value["window_path"]),time.monotonic()+5),time.monotonic()+5)
bridge.require(window["root_identity"]==value["root_identity"],"IndependentRootOriginRequired")
if value["wrong_argv"]: window["command"][3]="d"*64
adapter.run(window,b'{"command":{"domain":"native-relay","op":"init"},"id":1}\\n',Path(value["records"]),value["verification_source"])
'''

NODE_ACTOR = '''import fs from 'node:fs';
import {spawnAdmittedNative} from './provider_native_spawn.mjs';
const chunks=[];for await(const chunk of process.stdin)chunks.push(chunk);
const value=JSON.parse(Buffer.concat(chunks).toString('ascii'));
const window=JSON.parse(fs.readFileSync(value.window_path,'ascii'));
if(JSON.stringify(window.root_identity)!==JSON.stringify(value.root_identity))throw new Error('IndependentRootOriginRequired');
await spawnAdmittedNative({schema:'cigar.actor-owned-native-spawn.v1',window,
 delegate:value.native_delegate,sources:value.native_sources,records:value.records,
 init_frame:'{"command":{"domain":"native-relay","op":"init"},"id":1}\\n'});
'''


class NativeRelayQualification(unittest.TestCase):
    def setUp(self) -> None:
        self.live = fixtures.ProtocolExchangeTests("test_original_nested_protocol_signed_before_input")
        self.live._testMethodName = self._testMethodName
        self.addCleanup(self.live.doCleanups)
        self.live.setUp()
        self.base = self.live.base
        self.folder = Path(relay_module.__file__).resolve().parent
        setting = os.environ.get("CIGAR_NATIVE_INITIAL_WORKER_PIN")
        bridge.require(type(setting) is str, "RootGatedNativeWorkerPinRequired")
        assert setting is not None
        descriptor = Path(setting)
        self.worker = replay.read(self.base.bind(descriptor), bridge.caller_deadline(None))
        bridge.descriptor(self.worker)
        self.assertEqual(self.base.bind(Path(self.worker["path"])), self.worker)

    def actual(self, *, node: bool, wrong_argv: bool = False,
               bad_client_signature: bool = False, partial_write: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
        ledger: gates.ActorGateLedger = self.live.fixture.ledger
        actor = self.base.root / ("native-actor.mjs" if node else "native-actor.py")
        if node:
            # Relative imports are deliberately bound to the reviewed module.
            body = NODE_ACTOR.replace("'./provider_native_spawn.mjs'", repr((self.folder / "provider_native_spawn.mjs").as_uri()))
            command = [self.base.policy["node"]["path"], str(actor)]
        else:
            body = PYTHON_ACTOR
            command = [self.base.child["executable"]["path"], "-I", "-B", str(actor), str(self.folder)]
        with actor.open("x") as stream:
            stream.write(body)
        records = self.base.root / "nested-native-records"
        if node:
            records.mkdir(mode=0o700)
        sources = [self.base.bind(self.folder / name) for name in (
            "provider_native_relay.py", "provider_native_spawn.py", "provider_native_spawn.mjs",
            "provider_native_delegate.py", "provider_recorded_verify.mjs")]
        sources.append(self.base.bind(actor))
        delegate_path = self.folder / "provider_native_delegate.py"
        payload: dict[str, Any] = {"window_path": str(self.base.root / "root-native-window.json"),
            "root_identity": bridge.identity_fields(observer.observe(os.getpid())),
            "native": {"worker": self.worker, "mode": "--graph", "ordinal": 0},
            "native_sources": sources, "records": str(records), "wrong_argv": wrong_argv,
            "bad_client_signature": bad_client_signature,
            "partial_write": partial_write,
            "verification_source": self.base.bind(self.folder / "provider_recorded_verify.mjs")}
        if node:
            payload["native_delegate"] = {"command": [self.base.child["executable"]["path"], "-I", "-B", str(delegate_path)],
                "executable": self.base.child["executable"], "source": self.base.bind(delegate_path)}
        registration = {"schema": "cigar.signed-native-relay-diagnostic.v1", "command": command,
            "payload": payload, "case": self.live.fixture.case, "inventories": [self.base.inventory_pin]}
        self.live.fixture.registration.write_bytes(bridge.canonical(registration))
        self.live.fixture.registration.chmod(0o600)
        ledger.registration = self.base.bind(self.live.fixture.registration)
        for category, pin in list(ledger.prerequisites.items()):
            value = replay.read(pin, bridge.caller_deadline(None))
            value["registration"] = ledger.registration
            Path(pin["path"]).write_bytes(bridge.canonical(value))
            ledger.prerequisites[category] = self.base.bind(Path(pin["path"]))
        relay = relay_module.RootNativeRelay(ledger, self.live.server)
        route = relay_module.RootNativeRoute(relay, Path(payload["window_path"]))
        output = self.base.root / "nested-native-ownership"
        output.mkdir(mode=0o700)

        def before_work(birth: dict[str, Any], end: float) -> dict[str, Any]:
            return ledger.authorize_actor(birth, case=registration["case"], inventories=registration["inventories"], end=end)

        try:
            owned = ownership.run_actor(command, bridge.canonical(payload), output, timeout=300,
                stdout_limit=4 * 1024 * 1024, stderr_limit=1024 * 1024,
                before_work=before_work, on_reserved=route.reserve)
        finally:
            try:
                route.finish()
            finally:
                evidence_pin = route.retain(output)
                self.base.keep("actual-native-relay-ledger", {"ledger": ledger.snapshot(self.base.root / "native-ledger.json")})
        terminal = json.loads((records / "terminal.json").read_bytes())
        self.base.keep("actual-native-relay-result", {"ownership": self.base.bind(output / "actor-ownership.json"),
            "relay": evidence_pin, "native": self.base.bind(records / "terminal.json")})
        return owned, terminal

    def test_actual_python_nested_native_signed_before_init(self) -> None:
        owned, terminal = self.actual(node=False)
        self.assertTrue(owned["complete"])
        self.assertTrue(terminal["completed"])
        self.assertTrue(terminal["cleanup_complete"])
        self.assertEqual(terminal["ready"]["parent_pid"], owned["actor_pid"])
        self.assertLess(int(terminal["admission"]["verified_ns"]), int(terminal["first_write_ns"]))
        self.assertFalse(terminal["acceptance_authenticated"])

    def test_actual_node_nested_native_signed_before_init(self) -> None:
        owned, terminal = self.actual(node=True)
        self.assertTrue(owned["complete"])
        self.assertTrue(terminal["completed"])
        self.assertEqual(terminal["ready"]["parent_pid"], owned["actor_pid"])
        self.assertEqual(len(terminal["cleanup"]), 2)
        self.assertTrue(all(handle["cleanup_complete"] for handle in terminal["cleanup"]))
        self.assertFalse(terminal["release_qualified"])

    def test_actual_python_unregistered_native_argv_withholds_init(self) -> None:
        owned, terminal = self.actual(node=False, wrong_argv=True)
        self.assertFalse(owned["complete"])
        self.assertFalse(terminal["completed"])
        self.assertIsNone(terminal["first_write_ns"])
        self.assertEqual(terminal["input_frames"], [])
        self.assertTrue(terminal["cleanup_complete"])
        self.assertIsNotNone(terminal["returncode"])

    def test_actual_node_bad_native_signature_withholds_init(self) -> None:
        issue = provider_issuer.OriginalIssuer.issue_native_initial

        def changed(issuer: provider_issuer.OriginalIssuer, *args: Any, **kwargs: Any) -> dict[str, Any]:
            result = issue(issuer, *args, **kwargs)
            return {**result, "native_signature": "0" * 128}

        with patch.object(provider_issuer.OriginalIssuer, "issue_native_initial", changed):
            owned, terminal = self.actual(node=True)
        self.assertFalse(owned["complete"])
        self.assertEqual(terminal["primary_error"], "InvalidOriginalNativeSignature")
        self.assertIsNone(terminal["first_write_ns"])
        self.assertEqual(terminal["input_frames"], [])
        self.assertTrue(all(handle["cleanup_complete"] for handle in terminal["cleanup"]))

    def test_actual_python_client_crypto_failure_retains_original_streams(self) -> None:
        owned, terminal = self.actual(node=False, bad_client_signature=True)
        self.assertFalse(owned["complete"])
        self.assertEqual(terminal["primary_error"], "OwnedFailure")
        self.assertIsNone(terminal["first_write_ns"])
        self.assertEqual(terminal["input_attempts"], [])
        self.assertTrue(terminal["cleanup_complete"])
        failure = terminal["verifier_failure"]
        self.assertIsNotNone(failure["pid"])
        self.assertNotEqual(failure["returncode"], 0)
        self.assertTrue(failure["cleanup_complete"])
        for stream in terminal["verifier_failed_streams"].values():
            self.assertEqual(len(replay.read_bytes(stream, bridge.caller_deadline(None))), stream["bytes"])
        failed_stderr = replay.read_bytes(terminal["verifier_failed_streams"]["stderr"], bridge.caller_deadline(None))
        self.assertIn(b"InvalidOriginalSignature", failed_stderr)

    def test_actual_issuer_internal_failure_cleanup_budget_never_renews(self) -> None:
        ledger: gates.ActorGateLedger = self.live.fixture.ledger
        issuer = provider_issuer.OriginalIssuer(node=ledger.node, program=ledger.program, shared_cleanup_budget=True)
        self.addCleanup(issuer.dispose)
        observed: BaseException | None = None
        try:
            issuer.exchange(None, deadline=time.monotonic() - 0.01)
        except BaseException as error:
            observed = error
        finally:
            # Retain the original internal-cleanup result before assertions or
            # later explicit/addCleanup disposal can update the live receipt.
            self.base.keep("actual-native-issuer-first-cleanup", {"receipt": issuer.receipt,
                "error_class": type(observed).__name__ if observed is not None else None,
                "error": str(observed)[:128] if observed is not None else None})
        try:
            self.assertIsInstance(observed, ValueError)
            self.assertEqual(str(observed), "InventoryDeadline")
            self.assertEqual(issuer.receipt["primary"], "ValueError:InventoryDeadline")
            start = issuer.receipt["original_cleanup_started_ns"]
            end = issuer.receipt["original_cleanup_deadline_ns"]
            self.assertEqual(int(end) - int(start), 5_000_000_000)
            self.assertEqual(issuer.begin_cleanup(), issuer.begin_cleanup())
            issuer.dispose()
            issuer.dispose()
            self.assertEqual(issuer.receipt["original_cleanup_started_ns"], start)
            self.assertEqual(issuer.receipt["original_cleanup_deadline_ns"], end)
            self.assertEqual(issuer.receipt["primary"], "ValueError:InventoryDeadline")
            self.assertTrue(issuer.receipt["cleanup_complete"])
            self.assertIsNotNone(issuer.child.returncode)
            history = issuer.receipt["original_cleanup_attempts"]
            self.assertGreaterEqual(len(history), 3)
            self.assertLessEqual(len(history), 16)
            self.assertFalse(issuer.receipt.get("original_cleanup_attempts_truncated", False))
            self.assertTrue(all(attempt["returncode"] is not None for attempt in history))
        finally:
            self.base.keep("actual-native-issuer-sticky-cleanup", {"receipt": issuer.receipt})

    def test_actual_python_partial_native_write_retains_attempt(self) -> None:
        owned, terminal = self.actual(node=False, partial_write=True)
        self.assertFalse(owned["complete"])
        self.assertFalse(terminal["completed"])
        self.assertEqual(terminal["primary_error"], "OSError")
        self.assertEqual(terminal["input_frames"], [])
        self.assertEqual(len(terminal["input_attempts"]), 1)
        attempt = terminal["input_attempts"][0]
        self.assertEqual(attempt["completed_bytes"], 8)
        self.assertFalse(attempt["complete"])
        self.assertEqual(attempt["error_class"], "OSError")
        self.assertIsNotNone(terminal["first_write_ns"])
        self.assertTrue(terminal["cleanup_complete"])
        self.assertIsNotNone(terminal["returncode"])
        self.assertFalse(terminal["release_qualified"])

    def test_actual_node_capture_overflow_retains_bounded_prefix(self) -> None:
        # Actual nested synthetic subprocess bytes qualify only the capture
        # primitive; they carry no native role or acceptance authority.
        module = (self.folder / "provider_native_spawn.mjs").as_uri()
        program = f"import {{captureOriginal}} from {module!r};" + '''
const source="process.stdin.once('data',()=>process.stdout.write(Buffer.alloc(70000,120)))";
const owned=captureOriginal([process.execPath,'--eval',source]);
owned.child.stdin.end('go');
await owned.ended;
process.stdout.write(JSON.stringify({pid:owned.child.pid,terminal:owned.terminal,counts:owned.counts(),
 bytes:owned.stdout().length,prefix:owned.stdout().equals(Buffer.alloc(65536,120))})+'\\n');
'''
        node = self.base.policy["node"]
        command = [node["path"], "--input-type=module", "--eval", program.replace("\n", " ")]
        original_end = time.monotonic() + 5
        def observe_original(child: Any) -> dict[str, Any]:
            return observer.observe(child.pid, original_deadline=original_end)
        output, receipt = bridge.run_owned(command, b"go", timeout=original_end - time.monotonic(), observe_before_input=observe_original)
        result = json.loads(output)
        self.assertEqual(result["bytes"], 65536)
        self.assertTrue(result["prefix"])
        self.assertGreater(result["counts"]["stdout_observed_bytes"], 65536)
        self.assertTrue(result["counts"]["output_truncated"])
        self.assertIsNotNone(result["terminal"])
        self.assertTrue(receipt["cleanup_complete"])
        self.base.keep("actual-native-capture-overflow", {"result": result, "receipt": receipt})
