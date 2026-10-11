"""Explicit actual gated-worker nested diagnostics, never ordinary no-artifact CI.

ROOT supplies CIGAR_NATIVE_INITIAL_WORKER_PIN and retained fixture records.
No fixture prerequisite establishes publisher authenticity or physical isolation.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
import unittest
from unittest.mock import patch

import durable_acceptance_controller as controller
import durable_update_ownership as ownership
import provider_actor_gate as gates
import provider_actor_replay as replay
import provider_issuer
import provider_native_relay as relay_module
import provider_process as observer
import provider_signed_bridge as bridge
import test_provider_protocol_exchange as fixtures


PYTHON_ACTOR = """import hashlib,json,sys,time
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from cigar_sdk import LocalContextGraph,LocalContextBroker
body=sys.stdin.buffer.read(65537)
if len(body)>65536:raise ValueError("SdkActorInputBound")
value=json.loads(body)
p=Path(value['window_path']);b=p.read_bytes()
config={'schema':'cigar.sdk-root-native-admission.v1','window':{'path':str(p),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()},'root_identity':value['root_identity'],'delegate':value['native_delegate'],'sdk_source':value['sdk_source'],'observer_source':value['observer_source'],'records':value['records']}
try:
 graph=LocalContextBroker('sdk-native',worker_path=value['native']['worker']['path'],native_admission=config) if value['native']['mode']=='--broker' else LocalContextGraph.create_with_native_admission('sdk-native',worker_path=value['native']['worker']['path'],native_admission=config)
 try:
  if value['native']['mode']=='--graph':
   assert graph.upsert({'id':'a','source':'a','text':'SDK native real work'})
   assert graph.stats()['revision']==1
  if value['native']['mode']=='--broker':graph.close_gracefully(timeout_seconds=5)
 finally:graph.close()
 print(json.dumps({'schema':'cigar.sdk-native-fixture.v1','completed':True,'finished_ns':str(time.monotonic_ns())}))
except BaseException as e:
 print(json.dumps({'schema':'cigar.sdk-native-fixture.v1','completed':False,'error_class':type(e).__name__,'error':str(e)[:128],'finished_ns':str(time.monotonic_ns())}))
 raise
"""

NODE_ACTOR = """import fs from 'node:fs';import crypto from 'node:crypto';
import {LocalContextGraph} from 'SDK_CONTEXT';import {LocalContextBroker} from 'SDK_BROKER';
let size=0,parts=[];for await(const part of process.stdin){size+=part.length;if(size>65536)throw Error('InputBound');parts.push(part);}
const value=JSON.parse(Buffer.concat(parts).toString('ascii')),b=fs.readFileSync(value.window_path);
const config={schema:'cigar.sdk-root-native-admission.v1',window:{path:value.window_path,bytes:b.length,sha256:crypto.createHash('sha256').update(b).digest('hex')},root_identity:value.root_identity,delegate:value.native_delegate,sdk_source:value.sdk_source,parser_source:value.parser_source,records:value.records};
try {
 const graph=value.native.mode==='--broker'?await LocalContextBroker.create('sdk-native',{workerPath:value.native.worker.path,nativeAdmission:config}):await LocalContextGraph.create('sdk-native',{workerPath:value.native.worker.path,nativeAdmission:config});
 try {if(value.native.mode==='--graph'){if(!await graph.upsert({id:'a',source:'a',text:'SDK native real work'}))throw Error('Upsert');if((await graph.stats()).revision!==1)throw Error('Revision');}if(value.native.mode==='--broker')await graph.closeGracefully({timeoutMs:5000});}
 finally {await graph.close();}
 console.log(JSON.stringify({schema:'cigar.sdk-native-fixture.v1',completed:true,finished_ns:process.hrtime.bigint().toString()}));
} catch(e) {console.log(JSON.stringify({schema:'cigar.sdk-native-fixture.v1',completed:false,error_class:e.name,error:e.message.slice(0,128),finished_ns:process.hrtime.bigint().toString()}));throw e;}
"""

NODE_CANCEL_ACTOR = """import fs from 'node:fs';import crypto from 'node:crypto';import {WorkerChannel} from 'SDK_CHANNEL';
let size=0,parts=[];for await(const part of process.stdin){size+=part.length;if(size>65536)throw Error('InputBound');parts.push(part);}const value=JSON.parse(Buffer.concat(parts).toString('ascii')),b=fs.readFileSync(value.window_path);
const config={schema:'cigar.sdk-root-native-admission.v1',window:{path:value.window_path,bytes:b.length,sha256:crypto.createHash('sha256').update(b).digest('hex')},root_identity:value.root_identity,delegate:value.native_delegate,sdk_source:value.sdk_source,parser_source:value.parser_source,records:value.records};
const unhandled=[];process.on('unhandledRejection',e=>unhandled.push(e));
const channel=new WorkerChannel({workerPath:value.native.worker.path,nativeAdmission:config},[],()=>{throw Error('UnexpectedNormalReply');});
const request=channel.call({op:'init',domain:'sdk-native'}).then(()=>({ok:true}),e=>({ok:false,error:e.message}));
await channel.close();const result=await request;await new Promise(resolve=>setImmediate(resolve));
if(result.ok||unhandled.length)throw Error('QueuedInputOrUnhandledFailure');
console.log(JSON.stringify({schema:'cigar.sdk-native-cancel-fixture.v1',completed:true,queued_error:result.error,unhandled:unhandled.length}));
"""


class NativeSdkQualification(unittest.TestCase):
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

        fixture_setting = os.environ.get("CIGAR_NATIVE_SDK_FIXTURE_CONFIG")
        bridge.require(type(fixture_setting) is str, "RootSdkFixtureConfigRequired")
        assert fixture_setting is not None
        self.sdk = replay.read(self.base.bind(Path(fixture_setting)), bridge.caller_deadline(None))
        bridge.require(type(self.sdk) is dict and set(self.sdk) == {"python_sdk", "node_sdk"}, "ClosedRootSdkFixtureConfig")
        self.python_sdk = Path(self.sdk["python_sdk"]).resolve(strict=True)
        self.node_sdk = Path(self.sdk["node_sdk"]).resolve(strict=True)

    def actual(self, *, node: bool, broker: bool = False, cancel: bool = False, via_controller: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
        ledger: gates.ActorGateLedger = self.live.fixture.ledger
        actor = self.base.root / ("native-actor.mjs" if node else "native-actor.py")
        if node:
            # Relative imports are deliberately bound to the reviewed module.
            body = NODE_ACTOR.replace("SDK_CONTEXT", (self.node_sdk / "context.js").as_uri()).replace("SDK_BROKER", (self.node_sdk / "broker.js").as_uri())
            if cancel:
                body = NODE_CANCEL_ACTOR.replace("SDK_CHANNEL", (self.node_sdk / "local-worker.js").as_uri())
            command = [self.base.policy["node"]["path"], str(actor)]
        else:
            body = PYTHON_ACTOR
            command = [self.base.child["executable"]["path"], "-I", "-B", str(actor), str(self.python_sdk)]
        with actor.open("x") as stream:
            stream.write(body)
        records = self.base.root / "nested-native-records"
        records.mkdir(mode=0o700)
        helper = self.node_sdk / "native-admission.js" if node else self.python_sdk / "cigar_sdk" / "native_admission.py"
        dependent = self.node_sdk / "strict-json.js" if node else self.python_sdk / "cigar_sdk" / "native_process.py"
        sources = [self.base.bind(self.folder / name) for name in (
            "provider_native_relay.py", "provider_native_delegate.py", "provider_recorded_verify.mjs")]
        sources += [self.base.bind(actor), self.base.bind(helper), self.base.bind(dependent)]
        delegate_path = self.folder / "provider_native_delegate.py"
        payload: dict[str, Any] = {"window_path": str(self.base.root / "root-native-window.json"),
            "root_identity": bridge.identity_fields(observer.observe(os.getpid())),
            "native": {"worker": self.worker, "mode": "--broker" if broker else "--graph", "ordinal": 0},
            "native_sources": sources, "records": str(records), "sdk_source": self.base.bind(helper),
            "native_delegate": {"command": [self.base.child["executable"]["path"], "-I", "-B", str(delegate_path)],
                "executable": self.base.child["executable"], "source": self.base.bind(delegate_path)}}
        payload["parser_source" if node else "observer_source"] = self.base.bind(dependent)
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
        if not via_controller:
            output.mkdir(mode=0o700)

        def before_work(birth: dict[str, Any], end: float) -> dict[str, Any]:
            result = ledger.authorize_actor(birth, case=registration["case"], inventories=registration["inventories"], end=end)
            bridge.require(type(result) is dict, "OriginalActorAdmissionRecordRequired")
            return result

        self.controller_result: dict[str, Any] = {}
        self.controller_route = route
        actual_primary: BaseException | None = None
        try:
            if via_controller:
                self.controller_result = controller.run_execution(self.live.fixture.registration, output,
                    actor_gate=ledger, native_gate=route)
                owned = json.loads((output / "actor-ownership.json").read_bytes())
            else:
                owned = ownership.run_actor(command, bridge.canonical(payload), output, timeout=300,
                    stdout_limit=4 * 1024 * 1024, stderr_limit=1024 * 1024,
                    before_work=before_work, on_reserved=route.reserve)
        except BaseException as error:
            actual_primary = error
            if via_controller:
                retained = getattr(error, "native_controller_diagnostic", {})
                if type(retained) is dict:
                    self.controller_result = retained
            raise
        finally:
            try:
                if not via_controller or not self.controller_result:
                    route.finish()
            except BaseException as error:
                if via_controller and actual_primary is not None:
                    setattr(actual_primary, "native_fixture_finish_error", type(error).__name__)
                elif not cancel:
                    raise
                else:
                    self.base.keep("actual-sdk-cancel-root-failure", {"error_class": type(error).__name__, "error": str(error)[:128]})
            finally:
                evidence_pin = self.controller_result.get("native_evidence") if via_controller else route.retain(output)
                try:
                    self.base.keep("actual-native-relay-ledger", {"ledger": ledger.snapshot(self.base.root / "native-ledger.json")})
                except BaseException as error:
                    if not via_controller or actual_primary is None:
                        raise
                    setattr(actual_primary, "native_fixture_ledger_error", type(error).__name__)
        failure = records / ("admission-failure.json" if node else "admission.json")
        terminal_path = failure if failure.exists() else records / "admission.json"
        if via_controller and not terminal_path.exists():
            self.base.keep("actual-native-relay-no-sdk-start", {
                "ownership": self.base.bind(output / "actor-ownership.json"),
                "controller": self.base.bind(output / "diagnostic-result.json")})
            return owned, {}
        terminal = json.loads(terminal_path.read_bytes())
        self.base.keep("actual-native-relay-result", {"ownership": self.base.bind(output / "actor-ownership.json"),
            "relay": evidence_pin, "native": self.base.bind(terminal_path)})
        return owned, terminal

    def positive(self, *, node: bool, broker: bool, via_controller: bool = False) -> None:
        owned, terminal = self.actual(node=node, broker=broker, via_controller=via_controller)
        self.assertTrue(owned["complete"])
        self.assertTrue(terminal["handed_off"])
        self.assertFalse(terminal["release_qualified"])
        root = Path(terminal["streams"]["native_ready_ack"]["path"]).parent if not node else Path(terminal["ready_ack"]["path"]).parent
        initial = json.loads((root / "first-init-attempt.json").read_bytes())
        window = json.loads((self.base.root / "root-native-window.json").read_bytes())
        self.assertGreaterEqual(int(initial["started_ns"]), int(window["framework_started_ns"]))
        self.assertLess(int(initial["started_ns"]), int(window["framework_deadline_ns"]))
        self.assertEqual(initial["accepted_bytes"], initial["bytes"])
        final = json.loads((root / "native-terminal.json").read_bytes())
        self.assertTrue(final["cleanup_complete"])

    def test_actual_python_sdk_graph_before_io(self) -> None:
        self.positive(node=False, broker=False)

    def test_actual_node_sdk_graph_before_request_tail(self) -> None:
        self.positive(node=True, broker=False)

    def test_actual_python_sdk_broker_before_io(self) -> None:
        self.positive(node=False, broker=True)

    def test_actual_node_sdk_broker_before_request_tail(self) -> None:
        self.positive(node=True, broker=True)

    def denied(self, *, node: bool, via_controller: bool = False) -> None:
        original = provider_issuer.OriginalIssuer.issue_native_initial
        def changed(issuer: provider_issuer.OriginalIssuer, *args: Any, **kwargs: Any) -> dict[str, Any]:
            result = original(issuer, *args, **kwargs)
            return {**result, "native_signature": "0" * 128}
        with patch.object(provider_issuer.OriginalIssuer, "issue_native_initial", changed):
            owned, terminal = self.actual(node=node, via_controller=via_controller)
        self.assertFalse(owned["complete"])
        self.assertFalse(terminal["handed_off"])
        self.assertEqual(terminal["writes"], [])
        if node:
            self.assertTrue(terminal["code"] is not None or terminal["signal"] is not None)
            self.assertEqual(terminal["primary_error"], "InvalidOriginalNativeSignature")
            self.assertTrue(terminal["cleanup_complete"])
        else:
            self.assertIsNotNone(terminal["returncode"])
            self.assertEqual(len(terminal["helpers"]), 2)
            crypto = terminal["helpers"][-1]
            self.assertIsNotNone(crypto["original_observation"])
            self.assertTrue(crypto["cleanup_complete"])
            self.assertIn(b"InvalidOriginalNativeSignature", replay.read_bytes(crypto["stderr"], bridge.caller_deadline(None)))

    def test_actual_python_sdk_bad_native_signature_no_init(self) -> None:
        self.denied(node=False)

    def test_actual_node_sdk_bad_native_signature_no_init(self) -> None:
        self.denied(node=True)

    def test_actual_node_sdk_close_pending_no_queued_init(self) -> None:
        owned, terminal = self.actual(node=True, cancel=True)
        self.assertTrue(owned["complete"])
        self.assertFalse(terminal["handed_off"])
        self.assertEqual(terminal["writes"], [])
        self.assertTrue(terminal["cleanup_complete"])
        self.assertIsNotNone(terminal["signal"])
        self.assertIn(terminal["primary_error"], {"NativeAdmissionEarlyExit", "NativeAdmissionCancelled"})
