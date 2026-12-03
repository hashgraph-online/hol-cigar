"""Focused real actor-call contracts; no installed SDK or native worker launch."""
from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import durable_acceptance_actor as actor
import durable_acceptance as registration
import durable_acceptance_fixture as fixture
import durable_acceptance_protocol as protocol
import durable_logical_write_evidence as ledger
import test_durable_logical_write_evidence as copied_fixtures
import test_store_state_evidence as closed_fixture
from benchmark_test_executables import node_executable


class Failure(Exception):
    def __init__(self, code, dispatched):
        self.code = code
        self.dispatched = dispatched
        super().__init__("private synthetic detail must never be exported")


class Owner:
    def __init__(self):
        self.versions = {"small": 0, "corpus": 0}
        self.calls = []
        self.fail_after_ack = False
        self.failure = None

    def source_revision(self, source):
        if self.fail_after_ack and self.calls:
            raise Failure("Transport", None)
        return {"epoch": "a" * 64, "version": str(self.versions[source])}

    def replace_source(self, source, revision, documents, provenance):
        self.calls.append(("replace", source, revision, documents, provenance))
        if self.failure:
            raise self.failure
        self.versions[source] += 1
        return None

    def patch_source(self, source, revision, upserts, removals, provenance):
        self.calls.append(("patch", source, revision, upserts, removals, provenance))
        if self.failure:
            raise self.failure
        self.versions[source] += 1
        return None

    def set_edge(self, node, target, kind, enabled, expected):
        self.calls.append(("edge", node, target, kind, enabled, expected))
        for source in expected:
            self.versions[source] += 1


def context(document):
    ordered = {key: document[key] for key in ("id", "source", "text", "start_line")}
    digest = hashlib.sha256(b"cigar.document.v1\0" + json.dumps(ordered, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    citation = {"node_id": document["id"], "source": document["source"], "start_line": document["start_line"], "end_line": document["start_line"] + len(document["text"].splitlines()) - 1, "document_digest": digest}
    return {"ticket": "synthetic-private-ticket", "context": {"snapshot": {"blocks": [{"text": document["text"], "citations": [citation]}]}}}


class AcceptanceActorTests(unittest.TestCase):
    def setUp(self):
        self.value = fixture.recipe(100, "small-source")
        self.domain = "durable-acceptance-contract"
        self.planned = protocol.mutation(self.value, self.domain, 0)

    def node(self, body):
        entry = Path(__file__).with_name("durable_acceptance_actor.mjs").resolve().as_uri()
        result = subprocess.run([node_executable(), "--input-type=module", "-e", f'import * as actor from {json.dumps(entry)};\n' + body], input=b"", capture_output=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return json.loads(result.stdout)

    def test_python_seed_actual_edge_and_revision_calls(self):
        owner = Owner()
        actor.seed(owner, self.value, self.domain)
        self.assertEqual(owner.versions, {"small": 4, "corpus": 2})
        self.assertEqual([len(call[3]) for call in owner.calls[:2]], [20, 80])
        self.assertEqual([call[3] for call in owner.calls[2:]], ["requires", "supports", "contradicts"])
        self.assertEqual(set(owner.calls[-1][-1]), {"small", "corpus"})

    def test_python_matched_replacement_and_delta_calls(self):
        for variant, operation in (("reference", "replace"), ("candidate", "patch")):
            with self.subTest(variant=variant):
                owner, raw = Owner(), {"updates": []}
                owner.versions = {"small": 4, "corpus": 2}
                result = actor.mutate(owner, variant, self.planned, raw)
                self.assertEqual(owner.calls[0][0], operation)
                self.assertEqual(len(owner.calls[0][3]), 20 if variant == "reference" else 1)
                self.assertEqual(result["outcome"], "ok")
                self.assertFalse(result["accounting_eligible"])
                self.assertEqual(result["revision"]["version"], "5")

    def test_python_ack_survives_post_revision_failure(self):
        owner, raw = Owner(), {"updates": []}
        owner.versions = {"small": 4, "corpus": 2}
        owner.fail_after_ack = True
        with self.assertRaises(Failure):
            actor.mutate(owner, "candidate", self.planned, raw)
        self.assertEqual(raw["updates"][0]["outcome"], "ok")
        self.assertIsNotNone(raw["updates"][0]["finished_ns"])
        self.assertFalse(raw["updates"][0]["accounting_eligible"])
        self.assertEqual(len(owner.calls), 1)

    def test_python_known_unknown_and_pretransfer_refusals(self):
        for code, dispatched, outcome in (("Conflict", True, "error"), ("Transport", None, "unknown"), ("Transport", False, "error"), ("Transport", True, "unknown")):
            with self.subTest(code=code, dispatched=dispatched):
                owner, raw = Owner(), {"updates": []}
                owner.versions = {"small": 4, "corpus": 2}
                owner.failure = Failure(code, dispatched)
                with self.assertRaises(Failure):
                    actor.mutate(owner, "candidate", self.planned, raw)
                self.assertIs(raw["updates"][0]["dispatched"], dispatched)
                self.assertEqual(raw["updates"][0]["outcome"], outcome)
                self.assertNotIn("private synthetic", json.dumps(raw))
                self.assertEqual(len(owner.calls), 1)

    def test_python_citation_plain_line_integer_admission(self):
        document = fixture.corpus(self.value)[19]
        real = context(document)
        self.assertEqual(protocol.compact_context(real, [document])["blocks"][0]["node_id"], document["id"])
        for field in ("start_line", "end_line"):
            forged = context(document)
            forged["context"]["snapshot"]["blocks"][0]["citations"][0][field] = True
            with self.assertRaisesRegex(ValueError, "PlainCitationLineIntegersRequired"):
                protocol.compact_context(forged, [document])

    def test_python_context_failure_preserves_primary_over_ticket_cleanup(self):
        document = fixture.corpus(self.value)[19]
        class Client:
            def compile(self, request):
                result = context(document)
                result["context"]["snapshot"]["blocks"][0]["text"] = "forged"
                return result
            def forget_ticket(self, ticket):
                raise Failure("Transport", None)
        with self.assertRaisesRegex(ValueError, "RestrictedContextBytes"):
            actor.read(Client(), document)

    def test_missing_hooks_refuses_before_sdk_create(self):
        class SDK:
            LocalContextBroker = unittest.mock.Mock(side_effect=AssertionError("SDK side effect"))
        with self.assertRaisesRegex(ValueError, "FunctionalAcceptanceHooksRequired"):
            actor.run_case({}, SDK, lambda *args: {}, {})
        SDK.LocalContextBroker.assert_not_called()

    def test_python_reopen_uses_public_sdk_constructor_before_effects(self):
        sdk_root = Path(__file__).resolve().parents[1] / "sdk/python/src"
        self.enterContext(patch.dict(sys.modules))
        with patch.object(sys, "path", [str(sdk_root), *sys.path]):
            sdk = importlib.import_module("cigar_sdk")
            broker_module = importlib.import_module("cigar_sdk.broker")
        self.assertEqual(Path(broker_module.__file__).resolve(), sdk_root / "cigar_sdk/broker.py")
        self.assertFalse(hasattr(sdk.LocalContextBroker, "create"))
        raw = {}
        with patch("subprocess.Popen", side_effect=AssertionError("No native launch permitted")) as spawn:
            with self.assertRaises(sdk.LocalBrokerError) as refusal:
                actor.reopen(sdk, "synthetic", {"storage_mode": "invalid"}, raw)
            spawn.assert_not_called()
        self.assertEqual(refusal.exception.code, "InvalidInput")
        self.assertFalse(refusal.exception.dispatched)
        self.assertEqual(raw, {})

    def test_compact_ten_thousand_recipe_and_mutation(self):
        value = fixture.recipe(10000, "one-percent")
        admitted = {"schema": "cigar.acceptance-actor-envelope.v1", "registered_case": "/private/case.json", "registered_case_binding": {"path": "/private/case.json", "bytes": 2160, "sha256": "a" * 64}, "output": "/private/new-output", "snapshot_python": "/private/python", "protocol_sha256": "b" * 64}
        self.assertLess(len(fixture.encoded(admitted)), 16 * 1024)
        planned = protocol.mutation(value, self.domain, 37)
        self.assertEqual(len(planned["upserts"]), 100)
        self.assertEqual(len(planned["replacement"]), 9980)
        self.assertEqual(planned["intent"]["after"], 40)
        self.assertEqual(len(fixture.expected_state(value, self.domain, 38)["state"]["documents"]), 10000)

    def test_observation_failure_is_terminal_without_subprocess_retry(self):
        capture = actor.Capture({})
        with self.assertRaisesRegex(ValueError, "ObservationCaseContinuity"):
            capture(None, "ack-02", 2, None)
        with patch.object(actor.subprocess, "run") as launch:
            with self.assertRaisesRegex(ValueError, "ObservationCaseTerminal"):
                capture(None, "seeded", 0, None)
            launch.assert_not_called()

    def test_unresolved_observation_refuses_before_registered_input_access(self):
        request = {"registered_case": "/missing", "registered_case_binding": {}, "output": "/missing", "database": "/missing", "label": "ack-01", "applied": 1, "outcome": "unknown", "reads_drained": True, "native_application_bytes": None}
        with patch.object(protocol, "registered_case") as admitted:
            with self.assertRaisesRegex(ValueError, "UnresolvedActorWork"):
                protocol.observe(request)
            admitted.assert_not_called()

    def test_node_actual_seed_and_nested_grant_options(self):
        state = fixture.expected_state(self.value, self.domain, 0)["state"]
        result = self.node('''const state=''' + json.dumps(state) + ''';
const versions={small:0,corpus:0},calls=[];
const owner={async sourceRevision(source){return {epoch:"epoch",version:String(versions[source])}},async replaceSource(source,rev,docs,prov){calls.push(["replace",source,docs.length]);versions[source]++},async setEdge(from,to,kind,on,revisions){calls.push(["edge",kind,Object.keys(revisions)]);for(const source of Object.keys(revisions))versions[source]++},async grant(view,options){if(Object.keys(options).join()!=="limits"||options.limits.max_proposal_documents!==8)throw Error("StrictGrantOptions");calls.push(["grant",view,options]);return "connection"}};
await actor.seed(owner,state,{small:4,corpus:2});await actor.grant(owner,"reader",["small"]);console.log(JSON.stringify({versions,calls}));''')
        self.assertEqual(result["versions"], {"small": 4, "corpus": 2})
        self.assertEqual(result["calls"][0], ["replace", "small", 20])
        self.assertEqual(result["calls"][-1][2], {"limits": {"max_proposal_documents": 8}})

    def test_python_compile_and_restore_timings_exclude_observer_cleanup(self):
        document = fixture.corpus(self.value)[19]
        ticks = iter((10, 20, 90))
        class Client:
            def compile(self, request):
                return context(document)
            def forget_ticket(self, ticket):
                return None
        observed = actor.read(Client(), document, lambda: next(ticks))
        self.assertEqual((observed["started_ns"], observed["finished_ns"], observed["cleanup_finished_ns"]), ("10", "20", "90"))
        class SDK:
            class LocalContextBroker:
                def __new__(cls, domain, **options):
                    return "owned"
        raw, ticks = {}, iter((100, 200))
        self.assertEqual(actor.reopen(SDK, self.domain, {}, raw, lambda: next(ticks)), "owned")
        self.assertEqual(raw["restore"], {"outcome": "ok", "started_ns": "100", "finished_ns": "200"})

    def test_python_fullcase_drains_started_readers_after_ack_observer_failure(self):
        docs = {doc["id"]: doc for doc in fixture.corpus(self.value)}
        class LiveOwner(Owner):
            def __init__(self):
                super().__init__()
                self.patches = 0
                self.closed = False
            def patch_source(self, *args):
                result = super().patch_source(*args)
                self.patches += 1
                return result
            def source_revision(self, source):
                if self.patches == 3:
                    raise Failure("Transport", None)
                return super().source_revision(source)
            def grant(self, view, *, limits):
                if limits != {"max_proposal_documents": 8}:
                    raise AssertionError("StrictGrantOptions")
                return view
            def storage_diagnostics(self):
                return {"last_commit": {"application_bytes": 1}}
            def close(self):
                self.closed = True
        owner, completions = LiveOwner(), []
        class Client:
            def __init__(self, connection, timeout):
                self.connection = connection
            def compile(self, request):
                completions.append(self.connection["id"])
                return context(docs[request["required"][0]])
            def forget_ticket(self, ticket):
                return None
        class SDK:
            LocalContextClient = Client
            class LocalContextBroker:
                def __new__(cls, domain, **options):
                    return owner
        admitted = {"config": {"domain": self.domain, "worker": {"path": "/private/worker"}, "documents": 100, "variant": "candidate"}, "recipe": self.value, "output": "/private/synthetic-case"}
        raw = actor.run_case(admitted, SDK, lambda *args: {}, {"phase": lambda phase, owner: {"status": "verified", "phase": phase}, "process_observation": lambda owner: {"status": "unqualified-test-double"}})
        self.assertEqual(raw["failed_stage"], "mutation-2")
        self.assertEqual([item["outcome"] for item in raw["updates"]], ["ok"] * 3)
        self.assertFalse(raw["updates"][-1]["accounting_eligible"])
        self.assertEqual(len(raw["reads"]), 4)
        self.assertEqual(len(completions), 4)
        self.assertEqual(len(raw["snapshots"]), 3)
        self.assertTrue(owner.closed)

    def test_actual_file_bound_ten_thousand_admission_and_typed_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            bindings = {"python": str(root / "python"), "node": str(root / "node"), "variants": {}}
            for name in ("python", "node"):
                (root / name).write_bytes(name.encode())
            for variant in ("reference", "candidate"):
                sdk = root / variant
                sdk.mkdir()
                (sdk / "module").write_bytes(variant.encode())
                worker = sdk / "worker"
                worker.write_bytes((variant + "-worker").encode())
                bindings["variants"][variant] = {"worker": str(worker), "python_sdk": str(sdk), "node_sdk": str(sdk)}
            path = root / "bindings.json"
            path.write_bytes(fixture.encoded(bindings))
            output = root / "registration"
            registration.prepare(path, output)
            manifest = registration.verify_registration(output)
            selected = next(item["config"] for item in manifest["cases"] if json.loads(Path(item["config"]["path"]).read_bytes())["documents"] == 10000)
            envelope = {"schema": "cigar.acceptance-actor-envelope.v1", "registered_case": selected["path"], "registered_case_binding": selected, "output": str(root / "actor-output"), "snapshot_python": bindings["python"], "protocol_sha256": registration.binding(Path(protocol.__file__).resolve())["sha256"]}
            admitted = protocol.admit(envelope)
            self.assertEqual(admitted["config"]["documents"], 10000)
            self.assertLess(len(fixture.encoded(admitted)), 16 * 1024)
            self.assertFalse((root / "actor-output").exists())
            for forged_size in (float(selected["bytes"]), True):
                forged = {**envelope, "registered_case_binding": {**selected, "bytes": forged_size}}
                with self.assertRaisesRegex(ValueError, "StrictFileBindingRequired"):
                    protocol.admit(forged)
            self.assertFalse((root / "actor-output").exists())

    def test_saved_copy_identity_and_expectation_binding_revalidated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            originals = root / "originals"
            originals.mkdir()
            for schema in (1, 3):
                before, after = copied_fixtures.copied_pair(originals, schema)
                ordered = ledger.Ledger()
                ordered.append(before, after, outcome="ok")
                self.assertGreater(ordered.records[0]["application_blob_bytes"], 0)
                expected = closed_fixture.expectation()
                target = root / ("captured-" + str(schema))
                record = protocol.snapshot({"database": before.path, "output": str(target), "label": "closed-fixture", "expected": expected, "quiescence": {"primary_status": "ok", "reads_drained": True, "proofs_drained": True, "next_mutation_blocked": True}})
                protocol.validate_saved_capture(record, target, expected, 1, 1)
                for key in ("status", "expected_state_matches", "input_stable"):
                    forged = json.loads(json.dumps(record))
                    if key == "status":
                        forged["status"] = "error"
                    else:
                        forged["decoder"][key] = False
                    with self.assertRaisesRegex(ValueError, "VerifiedSnapshotBaselineRequired"):
                        protocol.validate_saved_capture(forged, target, expected, 1, 1)
                copied = target / "broker.sqlite3"
                replacement = target / "replacement.sqlite3"
                replacement.write_bytes(copied.read_bytes())
                replacement.replace(copied)
                with self.assertRaisesRegex(ValueError, "SnapshotCopyIdentityMismatch"):
                    protocol.validate_saved_capture(record, target, expected, 1, 1)

    def test_node_actual_mutation_ack_boundary_and_refusals(self):
        result = self.node('const planned=' + json.dumps(self.planned) + ''';
const output=[];for(const variant of ["reference","candidate"]){let version=4,attempts=0;const raw={updates:[]};const owner={async sourceRevision(){if(attempts)throw Error("ObserverFailure");return {epoch:"epoch",version:String(version)}},async replaceSource(){attempts++;version++},async patchSource(){attempts++;version++}};try{await actor.mutate(owner,variant,planned,raw)}catch{}output.push({raw,attempts});}
for(const [code,dispatched] of [["Conflict",true],["Transport",null],["Transport",false],["Transport",true]]){const raw={updates:[]};const owner={async sourceRevision(){return {epoch:"epoch",version:"4"}},async patchSource(){const error=Error("private secret");error.code=code;error.dispatched=dispatched;throw error}};try{await actor.mutate(owner,"candidate",planned,raw)}catch{}output.push({raw});}console.log(JSON.stringify(output));''')
        for record in result[:2]:
            self.assertEqual(record["attempts"], 1)
            self.assertEqual(record["raw"]["updates"][0]["outcome"], "ok")
            self.assertFalse(record["raw"]["updates"][0]["accounting_eligible"])
        self.assertEqual([record["raw"]["updates"][0]["dispatched"] for record in result[2:]], [True, None, False, True])
        self.assertEqual([record["raw"]["updates"][0]["outcome"] for record in result[2:]], ["error", "unknown", "error", "unknown"])
        self.assertNotIn("private secret", json.dumps(result))

    def test_node_actual_citation_forgery_and_cleanup_primary(self):
        document = fixture.corpus(self.value)[19]
        result = self.node('const doc=' + json.dumps(document) + ';const original=' + json.dumps(context(document)) + ''';
const positive=actor.compactContext(original,[doc]),failures=[];
for(const field of ["start_line","end_line"]){const forged=structuredClone(original);forged.context.snapshot.blocks[0].citations[0][field]=true;try{actor.compactContext(forged,[doc]);throw Error("ForgeryAccepted")}catch(error){failures.push(error.message)}}
const client={async compile(){const forged=structuredClone(original);forged.context.snapshot.blocks[0].text="forged";return forged},async forgetTicket(){throw Error("CleanupFailure")}};try{await actor.read(client,doc)}catch(error){failures.push(error.message)}console.log(JSON.stringify({positive,failures}));''')
        self.assertEqual(result["positive"]["blocks"][0]["node_id"], document["id"])
        self.assertEqual(result["failures"], ["RestrictedCitationEvidence", "RestrictedCitationEvidence", "RestrictedContextBytes"])

    def test_node_missing_hooks_before_create_and_backend_terminal(self):
        result = self.node('''let creates=0;try{await actor.runCase({}, {LocalContextBroker:{async create(){creates++}}},{},{})}catch(error){if(error.message!=="FunctionalAcceptanceHooksRequired")throw error}
const backend=new actor.FileBackend({},"missing");let first,second;try{backend.capture("ack-02",2,null)}catch(error){first=error.message}try{backend.capture("seeded",0,null)}catch(error){second=error.message}console.log(JSON.stringify({creates,first,second}));''')
        self.assertEqual(result, {"creates": 0, "first": "ObservationCaseContinuity", "second": "ObservationCaseTerminal"})

    def test_node_compile_and_restore_primary_timings(self):
        document = fixture.corpus(self.value)[19]
        result = self.node('const doc=' + json.dumps(document) + ';const original=' + json.dumps(context(document)) + ''';
const ticks=[10,20,90];const client={async compile(){return original},async forgetTicket(){}};
const read=await actor.read(client,doc,()=>ticks.shift());const raw={},restored=[100,200];
await actor.reopen({LocalContextBroker:{async create(){return "owned"}}},"domain",{},raw,()=>restored.shift());
console.log(JSON.stringify({read,restore:raw.restore}));''')
        self.assertEqual((result["read"]["started_ns"], result["read"]["finished_ns"], result["read"]["cleanup_finished_ns"]), ("10", "20", "90"))
        self.assertEqual(result["restore"], {"outcome": "ok", "started_ns": "100", "finished_ns": "200"})

    def test_node_fullcase_drains_started_readers_after_ack_observer_failure(self):
        state = fixture.expected_state(self.value, self.domain, 0)
        planned = [protocol.mutation(self.value, self.domain, index) for index in range(3)]
        contexts = {doc["id"]: context(doc) for doc in fixture.corpus(self.value)}
        result = self.node('const state=' + json.dumps(state) + ';const planned=' + json.dumps(planned) + ';const contexts=' + json.dumps(contexts) + ''';
let patches=0,closed=false,reads=0;const versions={small:0,corpus:0};
const owner={async sourceRevision(source){if(patches===3){const e=Error("private");e.code="Transport";e.dispatched=null;throw e;}return {epoch:"epoch",version:String(versions[source])}},async replaceSource(source){versions[source]++},async patchSource(source){versions[source]++;patches++},async setEdge(from,to,kind,on,revisions){for(const source of Object.keys(revisions))versions[source]++},async grant(view,options){if(options.limits.max_proposal_documents!==8)throw Error("GrantOptions");return view},async storageDiagnostics(){return {last_commit:{application_bytes:1}}},async close(){closed=true}};
class Client{async compile(request){reads++;return contexts[request.required[0]]}async forgetTicket(){}}
const sdk={LocalContextBroker:{async create(){return owner}},LocalContextClient:Client};
const admitted={config:{domain:"durable-acceptance-contract",worker:{path:"/private/worker"},documents:100,variant:"candidate"},recipe:{target_source:"small",seed_versions:{small:4,corpus:2}},output:"/private/synthetic-case"};
const raw=await actor.runCase(admitted,sdk,{async state(){return state},async mutation(index){return planned[index]},async capture(){return {}}},{async phase(phase){return {status:"verified",phase}},async process_observation(){return {status:"unqualified-test-double"}}});console.log(JSON.stringify({raw,reads,closed}));''')
        self.assertEqual(result["raw"]["failed_stage"], "mutation-2")
        self.assertEqual([item["outcome"] for item in result["raw"]["updates"]], ["ok"] * 3)
        self.assertEqual(len(result["raw"]["reads"]), 4)
        self.assertEqual(result["reads"], 4)
        self.assertTrue(result["closed"])

    def test_node_saved_record_failure_latches_before_second_subprocess(self):
        for invalid_body in (None, b"not JSON"):
            with self.subTest(invalid_body=invalid_body), tempfile.TemporaryDirectory() as directory:
                output = Path(directory).resolve()
                if invalid_body is not None:
                    snapshot = output / "snapshot-seeded"
                    snapshot.mkdir()
                    (snapshot / "result.json").write_bytes(invalid_body)
                result = self.node('const output=' + json.dumps(str(output)) + ''';
const backend=new actor.FileBackend({output},"missing");let calls=0;
backend.call=()=>{calls++;return {value:{snapshot:{},label:"seeded"},elapsed:"1"}};
let first,second;try{backend.capture("seeded",0,null)}catch(error){first=error.constructor.name}try{backend.capture("seeded",0,null)}catch(error){second=error.message}console.log(JSON.stringify({calls,first,second,failure:backend.failure}));''')
                self.assertEqual(result["calls"], 1)
                self.assertEqual(result["first"], "Error" if invalid_body is None else "SyntaxError")
                self.assertEqual(result["second"], "ObservationCaseTerminal")
                self.assertIsNotNone(result["failure"])


if __name__ == "__main__":
    unittest.main()
