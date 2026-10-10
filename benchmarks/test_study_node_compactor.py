"""Real Node-owned compactor/delegate transport; synthetic role scope only."""
from __future__ import annotations

import json
import importlib
import os
from pathlib import Path
import tempfile
import time
import sys
import selectors
import subprocess
from types import SimpleNamespace
from typing import Any, cast
import unittest
from unittest.mock import patch

import provider_lineage as lineage
import provider_process as observer
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge
import provider_study_compactor as compactor
import provider_actor_gate as gates
import provider_native_crypto as native_crypto

fixtures = importlib.import_module("test_provider_actor_gate")

NODE = """import {invokeNativeCompactor} from SOURCE;
let raw='';for await(const part of process.stdin)raw+=part;const value=JSON.parse(raw);
const resources={studyBootstrap:{compactor_routes:{preflight:value.route,copy:value.route}},identities:new Map(),register(role,child,worker){const identity={pid:child.pid};this.identities.set(role,identity);return identity;},request(){return {synthetic:true};},beginTerminal(){},terminal(role){this.identities.delete(role);}};
const result=await invokeNativeCompactor(value.worker,value.flag,Buffer.alloc(0),value.output,resources,(await import('node:child_process')).spawn,15000,null);
console.log(JSON.stringify({result,remaining:resources.identities.size}));
"""


class OwnedReservation:
    """Component retains original direct Node handle; no guardian qualification."""
    def __init__(self, actor: Any, identity: dict[str, Any]) -> None:
        self.handle = actor
        self.actor = identity

    def validate(self, end: float) -> None:
        bridge.require(self.handle.poll() is None and bridge.identity_fields(observer.observe(
            self.handle.pid, original_deadline=end)) == self.actor, "TestOriginalNodeActorDrift")

    def observe_descendant(self, pid: int, end: float) -> dict[str, Any]:
        # This fresh lineage already reads the actor's full executable body.
        # Match production observe_chain's one actor observation per boundary;
        # retain handle liveness before and after, rather than adding a second
        # actor hash only in this component fixture.
        bridge.require(self.handle.poll() is None, "TestOriginalNodeActorTerminal")
        observed = lineage.observe_lineage(pid, self.handle.pid, original_deadline=end)
        bridge.require(bridge.identity_fields(observed["parent"]) == self.actor and self.handle.poll() is None,
                       "TestOriginalNodeParentDrift")
        return observed


class NodeCompactorTransportTests(unittest.TestCase):
    def crypto_backend(self) -> dict[str, Any] | None:
        return None

    def test_real_node_worker_request_waits_for_root_signature(self) -> None:
        self.owned_transport("compactor-preflight")

    def owned_transport(self, role: str) -> None:
        worker_path = os.environ.get("CIGAR_COMPACTOR_TEST_WORKER")
        if worker_path is None:
            self.skipTest("Explicit installed native worker required for transport component")
        assert worker_path is not None
        fixture = fixtures.ActorGateTests("test_actual_gated_work_and_independent_signature_replay")
        fixture._testMethodName = self._testMethodName
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        base = fixture.fixture
        backend = self.crypto_backend()
        if backend is not None:
            old = fixture.ledger
            fixture.ledger = gates.ActorGateLedger(registration=old.registration, node=old.node,
                issuer_program=old.program, prerequisites=old.prerequisites, root=old.root,
                shared_cleanup_budget=old.shared_cleanup_budget, crypto_backend=backend)
        end = time.monotonic() + 30
        worker = bridge.binding(Path(worker_path), end)
        source = Path(__file__).resolve().with_name("durable_acceptance_actor.mjs")
        program = "".join(line.strip() for line in NODE.replace("SOURCE", json.dumps(source.as_uri())).splitlines())
        actor = base.spawn([base.policy["node"]["path"], "--input-type=module", "--eval", program])
        original = bridge.identity_fields(observer.observe(actor.pid, original_deadline=time.monotonic() + 5))
        reservation = OwnedReservation(actor, original)
        sockets = tempfile.TemporaryDirectory(prefix="cigar-compactor-", dir="/private/tmp" if sys.platform == "darwin" else "/tmp")
        self.addCleanup(sockets.cleanup)
        socket_root = Path(sockets.name).resolve()
        socket_root.chmod(0o700)
        session = SimpleNamespace(socket_directory=socket_root, inventories=[base.inventory_pin], failed=False)
        owner = SimpleNamespace(session=session, index=0, runtime="node", python=base.child["executable"],
                                ledger=fixture.ledger, case_id=fixture.case, errors=[])
        sources = [bridge.binding(Path(compactor.__file__).resolve(), end),
                   bridge.binding(Path(compactor.__file__).resolve().with_name("provider_recorded_verify.mjs"), end)]
        route = compactor.RootCompactorAdmission(owner, worker, sources, time.monotonic() + 5, role=role)
        self.addCleanup(lambda: route.finish(time.monotonic() + 5))
        route.reserve(cast(protocol.RootGuardianReservation, reservation), end)
        payload = {"worker": worker, "flag": compactor.FLAGS[role],
                   "output": str(base.root / "native-preflight"), "route": route.bootstrap}
        assert actor.stdin is not None
        actor.stdin.write(json.dumps(payload).encode())
        actor.stdin.close()
        assert actor.stdout is not None and actor.stderr is not None
        with selectors.DefaultSelector() as selected:
            selected.register(actor.stdout, selectors.EVENT_READ)
            self.assertTrue(selected.select(max(0.001, end - time.monotonic())), "ComponentActorOriginalDeadline")
        raw = actor.stdout.readline(bridge.LIMIT + 1)
        actor.wait(timeout=max(0.001, end - time.monotonic()))
        base.keep("node-compactor-route-outcome", {"exchanges": route.exchanges,
            "errors": [{"class": type(error).__name__, "message": str(error)[:4096]} for error in route.errors],
            "actor_pid": actor.pid, "actor_returncode": actor.returncode,
            "ledger_records": fixture.ledger.records, "scope": "synthetic-owned-transport"})
        if not raw:
            self.fail("Owned Node actor failed: " + actor.stderr.read(bridge.LIMIT).decode("ascii", errors="replace"))
        reply = json.loads(raw)
        self.assertEqual(actor.returncode, 0)
        self.assertFalse(route.errors)
        self.assertEqual(len(route.exchanges), 2)
        self.assertTrue(reply["result"]["authenticated_before_request"])
        self.assertTrue(reply["result"]["cleanup_complete"])
        self.assertEqual(reply["remaining"], 0)
        self.assertLess(int(reply["result"]["admission"]["verified_ns"]),
                        int(reply["result"]["request_input_attempted_ns"]))
        record = fixture.ledger.records[-1]
        self.assertEqual(record["role"], role)
        self.assertEqual(record["request"]["parent"], original)
        self.assertTrue(record["released"])
        base.keep("node-compactor-transport", {"result": reply, "exchanges": route.exchanges,
            "record": record, "scope": "synthetic-transport-not-storage-or-guardian-qualification"})

    def test_forged_signature_prevents_owned_worker_input(self) -> None:
        """Actual crypto refusal at production verifier; no ROOT admission claim."""
        with tempfile.TemporaryDirectory(prefix="cigar-compactor-signature-") as directory:
            root = Path(directory).resolve()
            python = bridge.binding(Path(sys.executable).resolve(), time.monotonic() + 5)
            module = Path(__file__).resolve().with_name("provider_study_resource_client.mjs")
            program = """import {verifyStudyCompactorProof} from MODULE;
import {canonical,sha} from VERIFY;
import {generateKeyPairSync,sign} from 'node:crypto';import {spawn} from 'node:child_process';import {writeFileSync} from 'node:fs';
const python=PYTHON,root=ROOT,now=process.hrtime.bigint(),end=now+5000000000n;
const worker=spawn(python.path,['-c','import sys; print(len(sys.stdin.buffer.read()))'],{stdio:['pipe','pipe','pipe']});
let terminal=null,out='',err='';worker.stdout.on('data',x=>out+=x);worker.stderr.on('data',x=>err+=x);
const done=new Promise(resolve=>worker.once('close',(code,signal)=>{terminal={code,signal};resolve();}));
const timer=setTimeout(()=>{if(terminal===null)worker.kill('SIGKILL');},5000);
try{
const pair=generateKeyPairSync('ed25519'),spki=pair.publicKey.export({format:'der',type:'spki'}).toString('base64'),key=sha(Buffer.from(spki,'base64'));
const identity=pid=>({pid,birth:'b'.repeat(64),boot:'D30D0A5F-FDF8-4DFF-B1BC-10D7D21EF689',executable:python,argv:[python.path]});
const parent=identity(process.pid),child=identity(worker.pid),registration={path:root+'/registration.json',bytes:1,sha256:'a'.repeat(64)};
const request={schema:'cigar.child-authentication-request.v2',registration,case:'c'.repeat(64),role:'compactor-copy',ordinal:0,child,parent,nonce:'d'.repeat(64),started_ns:String(now),expiry_ns:String(end),inventories:[{...registration,profile:'cigar.provider-inventory-profile.v1'}]};
const policy={provider_identity:parent},bytes=canonical(policy),policyPin={path:root+'/policy.json',bytes:bytes.length,sha256:sha(bytes)};writeFileSync(policyPin.path,bytes,{mode:0o600,flag:'wx'});
const verdict={schema:'cigar.root-signed-observation-verdict.v1',scope:'signed-observation-only',acceptance_enabled:false,request,request_sha256:sha(canonical(request)),policy_sha256:policyPin.sha256,key_sha256:key,issued_ns:String(now),expiry_ns:String(end)};
const envelope={schema:'cigar.root-signed-observation-envelope.v1',public_spki:spki,signature:sign(null,canonical(verdict),pair.privateKey).toString('base64'),verdict};
const bootstrap={schema:'cigar.root-public-observation-bootstrap.v1',scope:'signed-observation-only',acceptance_enabled:false,policy_sha256:policyPin.sha256,key_sha256:key,public_spki:spki,provider_identity:parent};
const route={root_identity:parent,role:request.role,case:request.case,nonce:request.nonce,execution_registration:registration,worker_command:child.argv,sources:[]};
const result={actor:parent,reply:{schema:'synthetic-component',phase:'admit',window:{},public:{bootstrap,policy_pin:policyPin,policy,request,envelope,proof:{}},completion:{},root_identity:parent,original_deadline_ns:String(end),root_original_deadline_ns:String(end),verified_ns:String(now)}};
verifyStudyCompactorProof(route,worker,python,result,end);
envelope.signature=Buffer.alloc(64).toString('base64');let refusal=null;try{verifyStudyCompactorProof(route,worker,python,result,end);worker.stdin.write('FORBIDDEN');}catch(error){refusal=error.message;}
if(refusal!=='InvalidOriginalSignature')throw new Error('ExactSignatureRefusalRequired');worker.stdin.end();await done;
if(out.trim()!=='0'||err!==''||terminal.code!==0||terminal.signal!==null)throw new Error('OwnedNoInputTerminalRequired');
console.log(JSON.stringify({refusal,input_bytes:0,terminal,scope:'public-signature-component-no-root-admission'}));
}finally{clearTimeout(timer);if(terminal===null){worker.kill('SIGKILL');await done;}for(const stream of [worker.stdin,worker.stdout,worker.stderr])stream.destroy();}
"""
            program = program.replace("MODULE", json.dumps(module.as_uri())).replace(
                "VERIFY", json.dumps(module.with_name("provider_recorded_verify.mjs").as_uri())).replace(
                "PYTHON", json.dumps(python)).replace("ROOT", json.dumps(str(root)))
            program = "".join(line.strip() for line in program.splitlines())
            completed = subprocess.run(["/usr/local/bin/node", "--input-type=module", "--eval", program],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=False)
            self.assertEqual(completed.returncode, 0, completed.stderr.decode("ascii", errors="replace"))
            self.assertEqual(completed.stderr, b"")
            record = json.loads(completed.stdout)
            self.assertEqual(record["refusal"], "InvalidOriginalSignature")
            self.assertEqual(record["input_bytes"], 0)
            self.assertEqual(record["terminal"], {"code": 0, "signal": None})

    def test_legacy_cannot_disable_local_verifier(self) -> None:
        with self.assertRaisesRegex(ValueError, "CompactorAdmissionLocalVerifierRequired"):
            compactor.exchange({"schema": compactor.PROFILE}, phase="open", end=time.monotonic() + 5, verify=False)

    def test_node_role_and_plain_ordinal_are_closed(self) -> None:
        for role, ordinal in (("protocol", 0), ("compactor-copy", True), ("compactor-copy", 1)):
            with self.subTest(role=role, ordinal=ordinal), self.assertRaisesRegex(
                    ValueError, "CompactorAdmissionRegisteredRoleRequired"):
                compactor.selected_role({"schema": compactor.NODE_PROFILE, "role": role, "ordinal": ordinal})

    def test_node_bootstrap_rejects_unregistered_delegate_command(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cigar-compactor-pins-") as directory:
            worker_path = Path(directory).resolve() / "worker"
            worker_path.write_bytes(b"synthetic-no-execution")
            worker = bridge.binding(worker_path, time.monotonic() + 5)
            source = Path(compactor.__file__).resolve()
            sources = [bridge.binding(source, time.monotonic() + 5),
                bridge.binding(source.with_name("provider_recorded_verify.mjs"), time.monotonic() + 5)]
            python = bridge.binding(Path(sys.executable).resolve(), time.monotonic() + 5)
            value: dict[str, Any] = {"schema": compactor.NODE_PROFILE, "role": "compactor-copy", "ordinal": 0,
                "execution_registration": worker, "case": "a" * 64, "socket": str(worker_path),
                "socket_pin": [1] * 6, "root_identity": {"pid": 1, "birth": "b" * 64,
                    "boot": "D30D0A5F-FDF8-4DFF-B1BC-10D7D21EF689", "executable": python,
                    "argv": [python["path"]]}, "open_nonce": "c" * 64, "nonce": "d" * 64,
                "worker": worker, "worker_command": [worker["path"], compactor.FLAGS["compactor-copy"],
                    "owned-stdio-release-byte.v2"], "sources": sources,
                "node_delegate": {"python": python, "command": [python["path"], "-I", "-B",
                    str(source), "--node-delegate"]}}
            compactor.checked_bootstrap(value, time.monotonic() + 5)
            for command in ([python["path"], "-c", "pass"], [python["path"], "-I", "-B", str(source)]):
                with self.subTest(command=command), patch.object(subprocess, "Popen") as spawn:
                    value["node_delegate"]["command"] = command
                    with self.assertRaisesRegex(ValueError, "CompactorAdmissionDelegateCommand"):
                        compactor.checked_bootstrap(value, time.monotonic() + 5)
                    spawn.assert_not_called()


if __name__ == "__main__":
    unittest.main()


class NativeNodeCompactorTransportTests(NodeCompactorTransportTests):
    """Real current Node/worker, explicit native backend; no storage qualification."""
    def crypto_backend(self) -> dict[str, Any]:
        value = os.environ.get("CIGAR_NATIVE_CRYPTO_BACKEND")
        if value is None:
            raise ValueError("ExplicitNativeCryptoBackendRequired")
        path = Path(value)
        pin = bridge.binding(path, time.monotonic() + 5)
        backend = native_crypto.read_public_json(pin, time.monotonic() + 5)
        return native_crypto.checked_backend(backend, time.monotonic() + 5)

    def test_native_compactor_copy_request_has_signed_release(self) -> None:
        # Empty copy body intentionally returns a worker-level refusal after the
        # authenticated gate; this proves copy transport, not successful storage.
        self.owned_transport("compactor-copy")
