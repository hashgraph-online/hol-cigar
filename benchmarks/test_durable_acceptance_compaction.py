"""Synthetic source contracts; no native compactor or acceptance samples."""
from __future__ import annotations

from pathlib import Path
import hashlib
from types import SimpleNamespace
import os
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
from typing import Any

from durable_acceptance_compaction import retain_closed_file
from durable_acceptance_phases import STDIO_COMPACT_SCHEDULE as COMPACT_SCHEDULE, compact_copy_maintenance, sequence
from durable_acceptance_resources import ExecutableObserver, role_allowed
from durable_acceptance_controller import finish_protocol_gate, prepare_execution, python_maintenance, required_growth, verify_growth
from durable_acceptance_fixture import encoded, recipe
from durable_acceptance_reduce import compactor_command_join, compactor_sample_join, compaction_protocol_requests
from benchmark_test_executables import node_executable


class CompactionIntegrationTests(unittest.TestCase):
    def test_compactor_discovery_skips_large_snapshot_requests_before_decode(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            large = root / "snapshot-ack-14.request.json"
            large.write_bytes(encoded({"expected": {"text": "x" * 70000}}))
            self.assertGreater(large.stat().st_size, 65536)
            request = {"schema": "cigar.acceptance-compact-control.v1", "registered_case": "synthetic",
                "registered_case_binding": {}, "execution_registration": {}, "operation": "prepare"}
            path = root / "protocol-1-compact-prepare.request.json"
            path.write_bytes(encoded(request))
            actual_decode = __import__("durable_acceptance_reduce").decode
            with patch("durable_acceptance_reduce.decode", wraps=actual_decode) as observed:
                self.assertEqual(compaction_protocol_requests(root), [(path, request)])
                self.assertEqual(observed.call_count, 1)
                self.assertLess(len(observed.call_args.args[0]), 65536)
            path.write_bytes(encoded({**request, "operation": "finish"}))
            with self.assertRaisesRegex(ValueError, "OriginalCompactionProtocolPathOperationRequired"):
                compaction_protocol_requests(root)

    def test_new_profile_snapshot_is_private_before_identity_capture_both_codecs(self) -> None:
        from test_durable_update_snapshot import SnapshotTests
        from test_store_state_evidence import create
        from durable_update_snapshot import snapshot
        fixture = SnapshotTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        for codec in (1, 3):
            database = fixture.directory / f"private-{codec}.sqlite3"
            create(database, fixture.state, version=codec)
            configuration = fixture.config(f"private-{codec}")
            configuration.update(database=str(database), private_copy_profile=COMPACT_SCHEDULE)
            result = snapshot(configuration)
            self.assertEqual(result["status"], "verified-development-evidence", result)
            output = Path(configuration["output"])
            for name in ("broker.sqlite3", "expected.json", "result.json"):
                self.assertEqual((output / name).stat().st_mode & 0o777, 0o600)
            self.assertEqual(output.stat().st_mode & 0o777, 0o700)
            self.assertEqual(result["decoder"]["inputs"]["database"]["mode"] & 0o777, 0o600)

    def test_protocol_completion_acknowledgement_is_birth_bound_and_finite(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            gate = {"monitor_directory": str(root), "role": "protocol-0",
                "identity": {"birth_id": "1" * 64}, "completion_profile": COMPACT_SCHEDULE}
            expected = {"pid": os.getpid(), "role": "protocol-0", "birth_id": "1" * 64,
                "completion_profile": COMPACT_SCHEDULE, "closing_recorded": True}
            acknowledgement = root / "protocol-0.ending-observed.json"
            acknowledgement.write_bytes(encoded(expected))
            with patch("durable_acceptance_resources.publish") as published:
                finish_protocol_gate(gate)
                self.assertEqual(published.call_args.args[1]["birth_id"], "1" * 64)
            acknowledgement.write_bytes(encoded({**expected, "birth_id": "2" * 64}))
            with patch("durable_acceptance_resources.publish"), self.assertRaisesRegex(ValueError, "ProtocolClosingAcknowledgementIdentity"):
                finish_protocol_gate(gate)
            acknowledgement.unlink()
            with patch("durable_acceptance_resources.publish"), patch("durable_acceptance_controller.time.monotonic", side_effect=[0, 6]), self.assertRaisesRegex(ValueError, "ProtocolClosingAcknowledgementDeadline"):
                finish_protocol_gate(gate)

    def test_actual_python_compact_handoff_activates_only_after_closed_comparison(self) -> None:
        calls: list[str] = []
        class Refusal(Exception):
            def __init__(self, code: str, dispatched: bool) -> None:
                self.code, self.dispatched = code, dispatched
        class Client:
            def __init__(self, connection: object, **_options: object) -> None:
                self.connection = connection
            def compile(self, _request: object) -> dict[str, str]:
                if self.connection == "retired":
                    raise Refusal("Transport", False)
                return {"ticket": "private synthetic ticket"}
            def explain(self, _ticket: object) -> None:
                raise Refusal("AccessDenied", True)
        revision = {"version": "18", "epoch": "old"}
        def grant(_view: object, *, limits: object) -> SimpleNamespace:
            self.assertEqual(limits, {"max_proposal_documents": 8})
            return SimpleNamespace(export=lambda: {"port": 1})
        def conflict(*_args: object) -> None:
            raise Refusal("Conflict", True)
        old = SimpleNamespace(source_revision=lambda _source: revision, grant=grant, close=lambda: calls.append("close"))
        fresh = SimpleNamespace(source_revision=lambda _source: {**revision, "epoch": "new"}, grant=grant,
            capabilities=lambda: {"port": 2}, replace_source=conflict, close=lambda: calls.append("fresh-close"))
        options = {"storage": {"directory": "/synthetic/source", "create_directory": True}}
        def create(_domain: str, **actual: object) -> SimpleNamespace:
            calls.append("create")
            self.assertEqual(actual["storage"], {"directory": "/synthetic/compacted", "create_directory": False})
            return fresh
        sdk = SimpleNamespace(LocalContextClient=Client, LocalBrokerError=Refusal,
            LocalBrokerConnection=SimpleNamespace(from_config=lambda _value: "retired"),
            LocalContextBroker=create)
        class Capture:
            admitted = {"schedule_profile": COMPACT_SCHEDULE, "config": {"variant": "reference"},
                "execution": {"compacted_store_directory": "/synthetic/compacted"}}
            def __call__(inner, _owner: object, label: str, applied: int, _counter: object) -> dict[str, int]:
                calls.append(label)
                return {"sequence": sequence(applied, label, COMPACT_SCHEDULE)}
            def compact(inner, _options: object, _value: object, _domain: str) -> dict[str, object]:
                calls.append("compact")
                return {"status": "verified-closed-before-activation", "activated": False}
            def activation_check(inner) -> dict[str, bool]:
                calls.append("activation-check")
                return {"activated": False}
        witness: dict[str, object] = {}
        handoff = python_maintenance(old, sdk, "durable-acceptance-contract", options,
            recipe(100, "small-source"), Capture(), witness)
        self.assertIs(handoff.owner, fresh)
        self.assertFalse(hasattr(Client("retired"), "close"))
        self.assertNotIn("authority_cleanup_errors", witness)
        self.assertEqual(calls[:6], ["close", "source-closed", "compact", "compacted-closed", "activation-check", "create"])
        self.assertEqual(witness["after"], {"sequence": 21})
        self.assertTrue(witness["activated"])

    def test_completion_sample_requires_original_pid_birth_and_actual_positive_rss(self) -> None:
        role = "compactor-copy"
        start = {"pid": 123, "birth_id": "1" * 64}
        observed = {**start, "rss_bytes": 4096}
        sample = {"status": "ok", "observation": {role: observed}}
        self.assertEqual(compactor_sample_join(sample, role, start), sample["observation"])
        for forged in ({**observed, "pid": 124}, {**observed, "birth_id": "2" * 64},
                       {**observed, "rss_bytes": True}, {**observed, "rss_bytes": 0}):
            with self.assertRaisesRegex(ValueError, "LiveCompactorCompletionIdentityRequired"):
                compactor_sample_join({"status": "ok", "observation": {role: forged}}, role, start)
        with self.assertRaisesRegex(ValueError, "LiveCompactorCompletionIdentityRequired"):
            compactor_sample_join({"status": "ok", "observation": {}}, role, start)

    def test_reducer_original_command_worker_input_and_terminal_join(self) -> None:
        worker: dict[str, Any] = {"path": "/synthetic/worker", "bytes": 10, "sha256": "1" * 64}
        flag, body = "--broker-compact-copy-gated", b'{"synthetic":true}\n'
        argv = [worker["path"], flag, "pipe", "3"]
        command: dict[str, Any] = {"argv": argv, "worker": worker, "stdin_sha256": hashlib.sha256(body).hexdigest()}
        attempt = {"argv": argv}
        compactor_command_join(command, attempt, worker, flag, body)
        for changed in ({**command, "worker": {**worker, "sha256": "2" * 64}},
                        {**command, "stdin_sha256": "2" * 64}):
            with self.assertRaisesRegex(ValueError, "OriginalCompactorCommandReceiptJoin"):
                compactor_command_join(changed, attempt, worker, flag, body)
        with self.assertRaisesRegex(ValueError, "OriginalCompactorCommandReceiptJoin"):
            compactor_command_join(command, {"argv": [*argv[:3], "4"]}, worker, flag, body)
        with self.assertRaisesRegex(ValueError, "OriginalGatedCompactorCommandRequired"):
            compactor_command_join({**command, "argv": [*argv[:3], "03"]}, attempt, worker, flag, body)

    def test_registered_compact_growth_covers_database_and_auxiliary_roles(self) -> None:
        growth = required_growth(COMPACT_SCHEDULE, 4096)
        self.assertEqual(growth["database_copies_per_case"], 45)
        self.assertEqual(growth["live"], 256 * 5 * 4096)
        self.assertGreaterEqual(growth["auxiliary_bytes_per_case"], 43 * 4 * 4 * 1024**2)
        specification = {"store_max_database_bytes": 4096,
            "pressure": {"specification": {"remaining_growth_bytes": growth["live"]}},
            "artifact_volume": {"retained_growth_bytes": growth["artifacts"]}}
        verify_growth(specification, COMPACT_SCHEDULE)
        for role in ("live", "artifacts"):
            altered = {"store_max_database_bytes": 4096,
                "pressure": {"specification": {"remaining_growth_bytes": growth["live"] - (role == "live")}},
                "artifact_volume": {"retained_growth_bytes": growth["artifacts"] - (role == "artifacts")}}
            with self.assertRaisesRegex(ValueError, "RegisteredRetainedEvidenceGrowthRequired"):
                verify_growth(altered, COMPACT_SCHEDULE)

    def test_insufficient_compact_reserve_refuses_before_prepared_reads_or_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            specification: dict[str, Any] = {key: {} for key in ("prepared", "bindings", "host_evidence", "artifact_evidence", "observer", "environment")}
            specification.update(mode="development", schedule_profile=COMPACT_SCHEDULE, compactor={},
                store_max_database_bytes=4096, pressure={"specification": {"remaining_growth_bytes": 0}},
                artifact_volume={"retained_growth_bytes": 0})
            path, output = root / "specification.json", root / "new-registration"
            path.write_bytes(encoded(specification))
            with patch("durable_acceptance_compaction.admit_compactor", return_value={}), patch("durable_acceptance_controller.bound_json", side_effect=AssertionError("prepared inputs read before reserve admission")):
                with self.assertRaisesRegex(ValueError, "RegisteredRetainedEvidenceGrowthRequired"):
                    prepare_execution(path, output)
            self.assertFalse(output.exists())

    def test_actual_node_original_handle_gate_and_role_collision(self) -> None:
        script = r'''
import assert from "node:assert/strict";
import {EventEmitter} from "node:events";
import {PassThrough} from "node:stream";
import {mkdtempSync,writeFileSync,readFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {createHash} from "node:crypto";
const {invokeNativeCompactor,checkpointMaintenance}=await import(process.env.ACTOR_URL);
const root=mkdtempSync(join(tmpdir(),"cigar-synthetic-gate-")),path=join(root,"worker");
writeFileSync(path,"synthetic executable descriptor\n",{mode:0o600});
const worker={path,bytes:32,sha256:createHash("sha256").update(readFileSync(path)).digest("hex")};
worker.bytes=readFileSync(path).length;
for(const malformed of [false,true]){
 const calls=[],resources={identities:new Map(),register(role,child,executable){calls.push(["register",role,child.pid,executable.path]);const identity={pid:child.pid,birth_id:"1".repeat(64),executable};this.identities.set(role,identity);return identity;},request(value){calls.push([value.operation,value.role]);return {status:"ok",observation:{synthetic:true}};},beginTerminal(role,child){calls.push(["closing",role,child.pid]);},terminal(role,child,terminal){calls.push(["terminal",role,child.pid,terminal.code]);this.identities.delete(role);}};
 const original=(executable,args)=>{assert.equal(executable,worker.path);assert.deepEqual(args,["--broker-compact-copy-stdio-v2","owned-stdio-release-byte.v2"]);const child=new EventEmitter();child.pid=123;child.exitCode=null;child.signalCode=null;child.stdin=new PassThrough();child.stdout=new PassThrough();child.stderr=new PassThrough();child.stdio=[child.stdin,child.stdout,child.stderr];let chunks=[],initial=false;child.stdin.on("data",body=>{if(!initial){initial=true;assert.equal(body.toString(),"{}\n");queueMicrotask(()=>child.stdout.write(malformed?'{"ok":true}\nextra':'{"ok":true}\n'));}else chunks.push(body);});child.stdin.on("finish",()=>{assert.deepEqual(Buffer.concat(chunks),Buffer.from([1]));child.exitCode=0;child.emit("close",0,null);});child.kill=()=>{child.signalCode="SIGKILL";child.emit("close",null,"SIGKILL");return true;};return child;};
 const directory=join(root,malformed?"bad":"good");
 if(malformed){await assert.rejects(invokeNativeCompactor(worker,"--broker-compact-copy-stdio-v2",Buffer.from("{}\n"),directory,resources,original,1000));assert.equal(calls.some(row=>row[0]==="closing"),false);}
 else{const result=await invokeNativeCompactor(worker,"--broker-compact-copy-stdio-v2",Buffer.from("{}\n"),directory,resources,original,1000);assert.equal(result.status,"ok");assert.deepEqual(calls.map(row=>row[0]),["register","sample","closing","terminal"]);assert.equal(calls[0][1],"compactor-copy");assert.equal(result.cleanup_complete,true);}
}
const handoffCalls=[],revision={version:"18",epoch:"old"};
class Refusal extends Error{constructor(code,dispatched){super("synthetic");this.code=code;this.dispatched=dispatched;}}
const grant=async(_view,options)=>{assert.deepEqual(options,{limits:{max_proposal_documents:8}});return {export:()=>({port:1})};};
const old={sourceRevision:async()=>revision,grant,close:async()=>handoffCalls.push("close")};
const fresh={sourceRevision:async()=>({...revision,epoch:"new"}),grant,capabilities:async()=>({port:2}),replaceSource:async()=>{throw new Refusal("Conflict",true)},close:async()=>{}};
class Client{constructor(connection){this.connection=connection;}async compile(){if(this.connection==="retired")throw new Refusal("Transport",false);return {ticket:"private"};}async explain(){throw new Refusal("AccessDenied",true);}async close(){}}
const options={storage:{directory:"/synthetic/source",create_directory:true}},sdk={LocalContextClient:Client,LocalBrokerError:Refusal,LocalBrokerConnection:{fromConfig:()=>"retired"},LocalContextBroker:{create:async(_domain,actual)=>{handoffCalls.push("create");assert.deepEqual(actual.storage,{directory:"/synthetic/compacted",create_directory:false});return fresh;}}};
const backend={admitted:{schedule_profile:"compact-copy-maintenance-resume.v4",config:{variant:"reference"},execution:{compacted_store_directory:"/synthetic/compacted"}},capture:async(label)=>{handoffCalls.push(label);return {sequence:label==="maintenance-after"?21:20};},compact:async()=>{handoffCalls.push("compact");return {status:"verified-closed-before-activation",activated:false};},activationCheck:async()=>{handoffCalls.push("activation-check");return {activated:false};},mutation:async()=>({replacement:[],provenance:{}})};
const witness={compaction_performed:false},handoff=await checkpointMaintenance(old,sdk,"synthetic",options,{target_source:"small",documents:100},backend,witness);
assert.equal(handoff.owner,fresh);assert.deepEqual(handoffCalls,["close","source-closed","compact","compacted-closed","activation-check","create","maintenance-after"]);assert.equal(witness.after.sequence,21);assert.equal(witness.activated,true);assert.equal("compaction_performed"in witness,false);
console.log("synthetic original-handle/gate contracts passed; no native process");
'''
        actor = Path(__file__).with_name("durable_acceptance_actor.mjs").resolve()
        environment = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "ACTOR_URL": actor.as_uri(),
                       "TMPDIR": str(Path(tempfile.gettempdir()).resolve(strict=True))}
        result = subprocess.run([node_executable(), "--input-type=module", "-e", script], env=environment,
                                capture_output=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(b"no native process", result.stdout)

    def test_versioned_sequence_keeps_original_schedule_and_two_closed_bridges(self) -> None:
        self.assertEqual(sequence(14, "source-closed", COMPACT_SCHEDULE), 20)
        self.assertEqual(sequence(14, "compacted-closed", COMPACT_SCHEDULE), 20)
        self.assertEqual(sequence(14, "maintenance-after", COMPACT_SCHEDULE), 21)
        self.assertEqual(sequence(15, "ack-15", COMPACT_SCHEDULE), 22)
        self.assertEqual(sequence(38, "restored-closed", COMPACT_SCHEDULE), 46)
        self.assertEqual(sequence(14, "maintenance-before", "checkpoint-maintenance-resume.v2"), 20)
        with self.assertRaisesRegex(ValueError, "ActualCompactionScheduleRequired"):
            sequence(14, "compacted-closed", "checkpoint-maintenance-resume.v2")

    def test_compaction_handoff_orders_proof_capture_before_activation(self) -> None:
        calls: list[str] = []
        class Owner:
            def close(self) -> None:
                calls.append("close")
        old, fresh = Owner(), Owner()
        def action(name: str, result: dict[str, object]) -> dict[str, object]:
            calls.append(name)
            return result
        def reopen() -> Owner:
            calls.append("reopen")
            return fresh
        witness: dict[str, object] = {}
        handoff = compact_copy_maintenance(old, reopen,
            source_closed=lambda: action("source20", {}),
            compact=lambda: action("compact", {"status": "verified-closed-before-activation", "activated": False}),
            compacted_closed=lambda: action("output20", {}),
            authority=lambda original, current: action("authority", {}),
            after=lambda current: action("resume21", {}), witness=witness)
        self.assertIs(handoff.owner, fresh)
        self.assertEqual(calls, ["close", "source20", "compact", "output20", "reopen", "authority", "resume21"])
        self.assertTrue(witness["activated"])

    def test_failed_compaction_never_reopens_and_preserves_known_close(self) -> None:
        class Owner:
            def close(self) -> None:
                pass
        witness: dict[str, object] = {}
        reopened: list[bool] = []
        def compact() -> dict[str, object]:
            raise ValueError("SyntheticCompactorUncertain")
        with self.assertRaisesRegex(ValueError, "SyntheticCompactorUncertain"):
            compact_copy_maintenance(Owner(), lambda: reopened.append(True),
                source_closed=lambda: {}, compact=compact, compacted_closed=lambda: {},
                authority=lambda old, fresh: {}, after=lambda fresh: {}, witness=witness)
        self.assertEqual(reopened, [])
        self.assertEqual(witness["close_outcome"], "ok")
        self.assertFalse(witness["activated"])

    def test_retention_preserves_source_and_creates_private_distinct_inode(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source, output = root / "original.bin", root / "retained.bin"
            source.write_bytes(b"closed synthetic payload")
            source.chmod(0o600)
            result = retain_closed_file(source, output, 4096, time.monotonic() + 5)
            self.assertEqual(source.read_bytes(), output.read_bytes())
            self.assertNotEqual(result["original"]["identity"]["inode"], result["retained"]["identity"]["inode"])
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_retention_rejects_symlink_without_creating_target(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            original, alias, output = root / "original", root / "alias", root / "output"
            original.write_bytes(b"synthetic")
            original.chmod(0o600)
            alias.symlink_to(original)
            with self.assertRaises(Exception):
                retain_closed_file(alias, output, 4096, time.monotonic() + 5)
            self.assertFalse(output.exists())

    def test_observer_executable_role_accepts_wide_descriptor_before_os_probe(self) -> None:
        observer = object.__new__(ExecutableObserver)
        descriptor = {"path": "/synthetic/node", "bytes": 244989616, "sha256": "1" * 64}
        with patch("durable_acceptance_resources.integer", return_value=False):
            with self.assertRaisesRegex(ValueError, "OwnedSpawnPidRequired"):
                observer.identify(0, descriptor)
        with self.assertRaises(ValueError):
            observer.identify(0, {**descriptor, "bytes": True})
        self.assertTrue(role_allowed("compactor-preflight"))
        self.assertTrue(role_allowed("compactor-copy"))
        self.assertFalse(role_allowed("compactor-guess"))


if __name__ == "__main__":
    unittest.main()
