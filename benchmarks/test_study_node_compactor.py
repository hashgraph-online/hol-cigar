"""Real Node-owned compactor/delegate transport; synthetic role scope only."""
from __future__ import annotations

import json
import hashlib
import io
import importlib
import os
from pathlib import Path
import tempfile
import time
import sys
import subprocess
import traceback
from types import SimpleNamespace
from typing import Any, Callable, cast
import unittest
from unittest.mock import patch

import durable_update_ownership as ownership
import provider_lineage as lineage
import provider_process as observer
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge
import provider_study_compactor as compactor
import provider_actor_gate as gates
import provider_native_crypto as native_crypto
import provider_inventory as inventory
import provider_launch_transport as transport

fixtures = importlib.import_module("test_provider_actor_gate")

NODE = """import {invokeNativeCompactor} from SOURCE;
let raw='';for await(const part of process.stdin)raw+=part;const value=JSON.parse(raw);
const resources={studyBootstrap:{compactor_routes:{preflight:value.route,copy:value.route}},identities:new Map(),register(role,child,worker){const identity={pid:child.pid};this.identities.set(role,identity);return identity;},request(){return {synthetic:true};},beginTerminal(){},terminal(role){this.identities.delete(role);}};
const result=await invokeNativeCompactor(value.worker,value.flag,Buffer.alloc(0),value.output,resources,(await import('node:child_process')).spawn,15000,null);
console.log(JSON.stringify({result,remaining:resources.identities.size}));
"""


def keep_public_evidence(root: Path, label: str, value: Any) -> dict[str, Any]:
    """Retain large public diagnostics separately, without widening wire frames."""
    body = (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode()
    if len(body) > 8 * 1024 * 1024:
        raise ValueError("FixturePublicEvidenceBound")
    path = root / (label + ".json")
    with path.open("xb") as stream:
        stream.write(body)
    path.chmod(0o600)
    return {"path": str(path), "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


class FixtureRouteCleanup:
    """One original cleanup allowance, including a retained failure receipt."""
    def __init__(self, route: Any, root: Path) -> None:
        self.route, self.root = route, root
        self.receipt: dict[str, Any] | None = None
        self.error: BaseException | None = None

    def __call__(self) -> None:
        if self.receipt is not None:
            if self.error is not None:
                raise self.error
            return
        start = time.monotonic()
        end = start + 5
        try:
            self.route.finish(end)
        except BaseException as error:
            self.error = error
        self.receipt = {"original_start_ns": int(start * 10**9),
            "original_end_ns": int(end * 10**9), "finished_ns": time.monotonic_ns(),
            "primary_error_class": None if self.error is None else type(self.error).__name__,
            "route": self.route.finish_receipt}
        try:
            keep_public_evidence(self.root, "node-compactor-route-cleanup", self.receipt)
        except BaseException:
            if self.error is None:
                raise
        if self.error is not None:
            raise self.error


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
        old = fixture.ledger
        fixture.ledger = gates.ActorGateLedger(registration=old.registration, node=old.node,
            issuer_program=old.program, prerequisites=old.prerequisites, root=old.root,
            shared_cleanup_budget=True, crypto_backend=backend)
        end = time.monotonic() + 30
        worker = bridge.binding(Path(worker_path), end)
        source = Path(__file__).resolve().with_name("durable_acceptance_actor.mjs")
        program = "".join(line.strip() for line in NODE.replace("SOURCE", json.dumps(source.as_uri())).splitlines())
        command = [base.policy["node"]["path"], "--input-type=module", "--eval", program]
        sockets = tempfile.TemporaryDirectory(prefix="cigar-compactor-", dir="/private/tmp" if sys.platform == "darwin" else "/tmp")
        self.addCleanup(sockets.cleanup)
        socket_root = Path(sockets.name).resolve()
        socket_root.chmod(0o700)
        session = SimpleNamespace(socket_directory=socket_root, inventories=[base.inventory_pin], failed=False)
        owner = SimpleNamespace(session=session, index=0, runtime="node", python=base.child["executable"],
                                ledger=fixture.ledger, case_id=fixture.case, errors=[])
        sources = [bridge.binding(Path(compactor.__file__).resolve(), end),
                   bridge.binding(Path(compactor.__file__).resolve().with_name("provider_recorded_verify.mjs"), end)]
        # This component's registration records its real command and selected phase.
        fixture.registration.write_bytes(bridge.canonical({
            "schema": "cigar.signed-node-compactor-diagnostic.v2", "command": command,
            "case": fixture.case, "role": role, "worker": worker,
            "inventories": [base.inventory_pin]}))
        fixture.registration.chmod(0o600)
        registration = base.bind(fixture.registration)
        fixture.ledger.registration = registration
        for category, old_pin in list(fixture.ledger.prerequisites.items()):
            value = bridge.decode(Path(old_pin["path"]).read_bytes())
            value["registration"] = registration
            Path(old_pin["path"]).write_bytes(bridge.canonical(value))
            fixture.ledger.prerequisites[category] = base.bind(Path(old_pin["path"]))
        route = compactor.RootCompactorAdmission(owner, worker, sources, time.monotonic() + 5, role=role)
        finish_route = FixtureRouteCleanup(route, base.root)
        self.addCleanup(finish_route)
        payload = {"worker": worker, "flag": compactor.FLAGS[role],
                   "output": str(base.root / "native-preflight"), "route": route.bootstrap}
        original: dict[str, Any] | None = None
        def admitted(birth: dict[str, Any], gate_end: float) -> dict[str, Any]:
            nonlocal original
            original = bridge.identity_fields(observer.observe(birth["actor_pid"], original_deadline=gate_end))
            return cast(dict[str, Any], fixture.ledger.authorize_role(birth["actor_pid"], birth["supervisor_pid"],
                case=fixture.case, role="actor", ordinal=0, inventories=[base.inventory_pin], end=gate_end))
        reservations: list[protocol.RootGuardianReservation] = []
        def reserved(guardian: subprocess.Popen[bytes], birth: dict[str, Any], proof: dict[str, Any],
                     gate_end: float, workflow_end: float) -> None:
            assert original is not None
            reservation = protocol.RootGuardianReservation(guardian, birth, original, proof,
                end=gate_end, workflow_deadline=workflow_end)
            reservations.append(reservation)
            route.reserve(reservation, workflow_end)
        owned_directory = base.root / "node-compactor-owned-actor"
        owned_directory.mkdir(mode=0o700)
        phases: list[dict[str, Any]] = []
        def timed(label: str, action: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
            phases.append({"phase": label, "edge": "enter", "observed_ns": str(time.monotonic_ns())})
            error: BaseException | None = None
            try:
                return action(*args, **kwargs)
            except BaseException as caught:
                error = caught
                raise
            finally:
                # Diagnostic-only source locations, never exception payload values.
                try:
                    phases.append({"phase": label, "edge": "exit", "observed_ns": str(time.monotonic_ns()),
                        "error_class": None if error is None else type(error).__name__,
                        "locations": [] if error is None else [{"source": Path(row.filename).name,
                            "function": row.name, "line": row.lineno}
                            for row in traceback.extract_tb(error.__traceback__)[-8:]]})
                except BaseException:
                    if error is None:
                        raise
        original_descendant = protocol.RootGuardianReservation.observe_descendant
        original_exchange = transport.RootPeerTransport.exchange_delegate
        def observed(reservation: protocol.RootGuardianReservation, pid: int, until: float) -> dict[str, Any]:
            return cast(dict[str, Any], timed("fresh-descendant", original_descendant, reservation, pid, until))
        def exchanged(server: transport.RootPeerTransport, actor: dict[str, Any], nonce: str, *,
                      original_deadline: float, derive: Callable[[int, float], dict[str, Any]],
                      handler: Callable[[dict[str, Any], float], str]) -> dict[str, Any]:
            phase = "open" if nonce == route.bootstrap["open_nonce"] else "admit"
            def handled(frame: dict[str, Any], until: float) -> str:
                return cast(str, timed(phase + "-handler", handler, frame, until))
            return cast(dict[str, Any], timed(phase + "-exchange", original_exchange, server, actor, nonce,
                original_deadline=original_deadline, derive=derive, handler=handled))
        with patch.object(protocol.RootGuardianReservation, "observe_descendant", observed), patch.object(
                transport.RootPeerTransport, "exchange_delegate", exchanged):
            owned = ownership.run_actor(command, json.dumps(payload).encode(), owned_directory,
                timeout=30, stdout_limit=bridge.LIMIT, stderr_limit=bridge.LIMIT,
                before_work=admitted, on_reserved=reserved)
        finish_route()
        raw = (owned_directory / "raw.json").read_bytes()
        exchanges_pin = keep_public_evidence(base.root, "node-compactor-exchanges", route.exchanges)
        ledger_pin = keep_public_evidence(base.root, "node-compactor-ledger", fixture.ledger.records)
        phases_pin = keep_public_evidence(base.root, "node-compactor-phases", phases)
        base.keep("node-compactor-route-outcome", {"exchanges": exchanges_pin,
            "errors": [{"class": type(error).__name__, "message": str(error)[:4096]} for error in route.errors],
            "actor_pid": owned["actor_pid"], "actor_returncode": owned["actor_returncode"],
            "ledger_records": ledger_pin, "phases": phases_pin,
            "ownership": base.bind(owned_directory / "actor-ownership.json"),
            "scope": "synthetic-owned-guardian-actor-native-transport"})
        if not raw:
            self.fail("Owned Node actor failed: " + (owned_directory / "stderr.log").read_text(errors="replace"))
        reply = json.loads(raw)
        self.assertEqual(owned["actor_returncode"], 0)
        self.assertTrue(owned["cleanup_complete"])
        self.assertEqual(len(reservations), 1)
        self.assertFalse(route.errors)
        self.assertEqual(len(route.exchanges), 2)
        self.assertTrue(reply["result"]["authenticated_before_request"])
        self.assertTrue(reply["result"]["cleanup_complete"])
        self.assertEqual(reply["result"]["status"], "ok")
        self.assertEqual(reply["result"]["terminal"]["code"], 0)
        if role == "compactor-copy":
            # A terminal-zero transport can carry a native application refusal.
            native_reply = json.loads((Path(str(payload["output"])) / "stdout").read_text())
            self.assertFalse(native_reply["ok"])
            self.assertFalse(native_reply["source_modified"])
            self.assertEqual(native_reply["output_state"], "unverified_possible")
        self.assertEqual(reply["remaining"], 0)
        self.assertLess(int(reply["result"]["admission"]["verified_ns"]),
                        int(reply["result"]["request_input_attempted_ns"]))
        record = fixture.ledger.records[-1]
        self.assertEqual(record["role"], role)
        self.assertEqual(record["request"]["parent"], original)
        self.assertTrue(record["released"])
        proof = reply["result"]["admission"]["admission"]
        public = proof["public"]
        self.assertEqual(record["request"]["expiry_ns"], proof["root_original_deadline_ns"])
        self.assertEqual(record["request"]["expiry_ns"], public["request"]["expiry_ns"])
        self.assertEqual(proof["original_deadline_ns"], proof["root_original_deadline_ns"])
        assert finish_route.receipt is not None
        self.assertLessEqual(abs(finish_route.receipt["original_end_ns"] -
            finish_route.receipt["original_start_ns"] - 5_000_000_000), 256)
        self.assertLessEqual(finish_route.receipt["finished_ns"], finish_route.receipt["original_end_ns"])
        self.assertTrue(finish_route.receipt["route"]["cleanup_complete"])
        reply_pin = keep_public_evidence(base.root, "node-compactor-actor-reply", reply)
        base.keep("node-compactor-transport", {"result": reply_pin, "exchanges": exchanges_pin,
            "ledger": ledger_pin, "scope": "synthetic-guardian-transport-not-storage-qualification"})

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


class FixtureEvidenceTests(unittest.TestCase):
    def test_large_public_evidence_has_independent_pin_not_wire_frame(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            value = {"public": "x" * (64 * 1024 + 1)}
            pin = keep_public_evidence(root, "retained", value)
            body = Path(pin["path"]).read_bytes()
            self.assertGreater(len(body), bridge.LIMIT)
            self.assertEqual(json.loads(body), value)
            self.assertEqual(pin["sha256"], hashlib.sha256(body).hexdigest())
            self.assertEqual(pin["bytes"], len(body))
            with self.assertRaises(ValueError):
                bridge.canonical(value)

    def test_evidence_bound_and_existing_output_refuse_without_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            with self.assertRaisesRegex(ValueError, "FixturePublicEvidenceBound"):
                keep_public_evidence(root, "too-large", "x" * (8 * 1024 * 1024))
            self.assertFalse((root / "too-large.json").exists())
            pin = keep_public_evidence(root, "occupied", {"original": True})
            with self.assertRaises(FileExistsError):
                keep_public_evidence(root, "occupied", {"original": False})
            self.assertEqual(json.loads(Path(pin["path"]).read_bytes()), {"original": True})

    def test_cleanup_success_is_once_without_new_deadline(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            calls: list[float] = []
            route = SimpleNamespace(finish=lambda end: calls.append(end),
                                    finish_receipt={"cleanup_complete": True})
            close = FixtureRouteCleanup(route, Path(directory).resolve())
            close()
            first = close.receipt
            close()
            self.assertEqual(len(calls), 1)
            self.assertIs(close.receipt, first)
            assert first is not None
            self.assertEqual(first["route"], route.finish_receipt)
            self.assertLessEqual(first["finished_ns"], first["original_end_ns"])

    def test_cleanup_failure_retains_first_exception_and_no_second_close(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            primary = OSError("SyntheticOriginalRouteFailure")
            calls: list[float] = []
            def fail(end: float) -> None:
                calls.append(end)
                raise primary
            route = SimpleNamespace(finish=fail, finish_receipt={"cleanup_complete": False})
            root = Path(directory).resolve()
            close = FixtureRouteCleanup(route, root)
            for _ in range(2):
                with self.assertRaises(OSError) as raised:
                    close()
                self.assertIs(raised.exception, primary)
            self.assertEqual(len(calls), 1)
            record = json.loads((root / "node-compactor-route-cleanup.json").read_bytes())
            self.assertEqual(record["primary_error_class"], "OSError")
            self.assertFalse(record["route"]["cleanup_complete"])


class CompactorCallerDeadlineTests(unittest.TestCase):
    def bootstrap(self) -> dict[str, Any]:
        runtime = {"path": "/fixture/python", "bytes": 1, "sha256": "a" * 64}
        return {"schema": compactor.NODE_PROFILE, "case": "c" * 64,
            "open_nonce": "d" * 64, "nonce": "e" * 64,
            "root_identity": {"pid": 101, "birth": "b" * 64, "boot": "D30D0A5F-FDF8-4DFF-B1BC-10D7D21EF689",
                "executable": runtime, "argv": [runtime["path"]]},
            "socket": "/fixture/socket", "socket_pin": [1] * 6}

    def capture(self, phase: str, wire: Any, end: float) -> tuple[dict[str, Any], list[float]]:
        class Captured(Exception):
            pass
        original = bridge.canonical
        frames: list[dict[str, Any]] = []
        ends: list[float] = []
        def encoded(value: Any) -> bytes:
            if type(value) is dict and value.get("schema") == "cigar.root-peer-frame.v1":
                frames.append(json.loads(value["payload"]))
                raise Captured
            return original(value)
        def deadline(value: float) -> None:
            ends.append(value)
            if value <= time.monotonic():
                raise ValueError("InventoryDeadline")
        with patch.object(bridge, "canonical", side_effect=encoded), patch.object(
                inventory, "deadline", side_effect=deadline):
            with self.assertRaises(Captured):
                compactor.exchange(self.bootstrap(), phase=phase, end=end, child_pid=102,
                                   caller_end_ns=wire, verify=False)
        self.assertEqual(len(frames), 1)
        return frames[0], ends

    def test_exact_odd_nanoseconds_forward_in_both_original_phases(self) -> None:
        raw = time.monotonic_ns() + 4_000_000_000
        # Select an actual float-roundtrip mismatch, without shifting any live end.
        while int((raw / 10**9) * 10**9) == raw:
            raw += 1
        wire = str(raw)
        for phase in ("open", "admit"):
            with self.subTest(phase=phase):
                frame, _ = self.capture(phase, wire, raw / 10**9)
                self.assertEqual(frame["caller_original_deadline_ns"], wire)

    def test_shorter_wire_clamps_waits_without_rewriting_authentication_text(self) -> None:
        raw = time.monotonic_ns() + 1_000_000_000
        frame, ends = self.capture("open", str(raw), time.monotonic() + 4)
        self.assertEqual(frame["caller_original_deadline_ns"], str(raw))
        self.assertLessEqual(ends[-1], raw / 10**9)

    def test_expired_original_wire_refuses_before_transport(self) -> None:
        with patch.object(transport, "socket_path_pin") as socket_pin:
            with self.assertRaisesRegex(ValueError, "InventoryDeadline"):
                compactor.exchange(self.bootstrap(), phase="open", end=time.monotonic() + 4,
                    caller_end_ns=str(time.monotonic_ns() - 1_000_000), verify=False)
            socket_pin.assert_not_called()

    def test_open_forged_later_wire_refuses_but_admit_keeps_original_window(self) -> None:
        later = str(time.monotonic_ns() + 4_000_000_000)
        until = time.monotonic() + 1
        with patch.object(transport, "socket_path_pin") as socket_pin:
            with self.assertRaisesRegex(ValueError, "RootStudyOriginalCallerWindow"):
                compactor.exchange(self.bootstrap(), phase="open", end=until,
                    caller_end_ns=later, verify=False)
            socket_pin.assert_not_called()
        frame, ends = self.capture("admit", later, until)
        self.assertEqual(frame["caller_original_deadline_ns"], later)
        self.assertLessEqual(ends[-1], until)

    def test_invalid_wire_text_refuses_before_transport_in_each_phase(self) -> None:
        for phase in ("open", "admit"):
            for value in (True, 123, "0", "01", "-1", "9223372036854775808", "nan"):
                with self.subTest(phase=phase, value=value), patch.object(
                        transport, "socket_path_pin") as socket_pin:
                    with self.assertRaisesRegex(ValueError, "OriginalClockRequired"):
                        compactor.exchange(self.bootstrap(), phase=phase, child_pid=102,
                            end=time.monotonic() + 4, caller_end_ns=cast(Any, value), verify=False)
                    socket_pin.assert_not_called()

    def test_node_open_conflicting_caller_field_refuses_before_live_observation(self) -> None:
        original = str(time.monotonic_ns() + 4_000_000_000)
        value: dict[str, Any] = {"schema": "cigar.study-compactor-delegate-input.v1", "bootstrap": {},
            "phase": "open", "child_pid": None, "actor_pid": os.getppid(),
            "original_deadline_ns": original, "caller_original_deadline_ns": original}
        for child, caller in ((None, original), (123, None)):
            value.update(child_pid=child, caller_original_deadline_ns=caller)
            with self.subTest(child=child, caller=caller), patch.object(sys, "stdin",
                    SimpleNamespace(buffer=io.BytesIO(bridge.canonical(value)))), patch.object(
                    lineage, "observe_lineage") as observe:
                with self.assertRaisesRegex(ValueError, "CompactorDelegateOriginalOpenCaller"):
                    compactor.node_delegate_main()
                observe.assert_not_called()


if __name__ == "__main__":
    unittest.main()
