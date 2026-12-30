"""Synthetic public-call/label-blind contracts; never native evaluation evidence."""
from __future__ import annotations

import copy
import hashlib
import json
import unittest
import os
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch
from typing import Any

from retrieval_actor import compile_cell, ingest_task
from retrieval_observation_evidence import verify_result
from retrieval_producer_protocol import BASELINE_METHODS, METHODS, hard_closure, lexical_rank, validate_workload
from retrieval_producer import binding, export, freeze, read_registration, run
from retrieval_producer_protocol import encoded, decode


def workload() -> dict[str, Any]:
    return {"schema": "cigar.retrieval-workload.v1", "documents": [
        {"id": "alpha", "source": "one", "text": "alpha\r\nβ\n", "start_line": 3},
        {"id": "alias", "source": "two", "text": "alpha\r\nβ\n", "start_line": 3},
        {"id": "beta", "source": "one", "text": "beta", "start_line": 1},
        {"id": "hidden", "source": "secret", "text": "DENIED ORIGINAL", "start_line": 1}],
        "edges": [], "tasks": [{"id": "question", "domain": "scientific", "query": "alpha",
                                  "authorized_ids": ["alpha", "alias", "beta"], "required_ids": []}]}


class SyntheticError(Exception):
    def __init__(self, code: str):
        self.code = code


def result(documents: list[dict[str, Any]], budget: int = 512) -> dict[str, Any]:
    blocks = []
    for text in sorted({document["text"] for document in documents}):
        citations = []
        for document in sorted(documents, key=lambda row: row["id"]):
            if document["text"] != text:
                continue
            wire = {key: document[key] for key in ("id", "source", "text", "start_line")}
            digest = hashlib.sha256(b"cigar.document.v1\0" + json.dumps(
                wire, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
            citations.append({"node_id": document["id"], "source": document["source"], "document_digest": digest,
                              "start_line": document["start_line"],
                              "end_line": document["start_line"] + len(text.splitlines()) - 1})
        blocks.append({"text": text, "citations": citations})
    rendered = "\n".join(json.dumps({"sources": [[c["node_id"], c["source"], c["start_line"], c["end_line"]]
                                               for c in block["citations"]], "text": block["text"]},
                                  ensure_ascii=False, separators=(",", ":")) for block in blocks)
    stats = dict(zip(("documents", "lexical_matches", "candidates", "selected_blocks", "selected_sources",
                      "query_terms", "covered_terms", "rendered_tokens", "available_tokens", "unavailable_roots",
                      "limit_rejected_roots", "budget_rejected_roots"),
                     (len(documents), 0, len(documents), len(blocks), len(documents),
                      0, 0, len(rendered), budget, 0, 0, 0), strict=True))
    payload = ["retrieval-study", "retrieval-study-v1", "synthetic-character-counter", 1, blocks, stats]
    identity = hashlib.sha256(b"cigar.context-snapshot.v1\0" + json.dumps(
        payload, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    return {"snapshot": {"id": identity, "domain": payload[0], "policy_revision": payload[1],
                         "tokenizer": payload[2], "graph_revision": 1, "blocks": blocks, "stats": stats},
            "rendered": rendered}


class FakeGraph:
    """Closed call spy, with independently implemented synthetic hard closure."""
    def __init__(self, overflow: set[str] | None = None):
        self.documents: dict[str, Any] = {}
        self.edges: list[tuple[str, str, str]] = []
        self.calls: list[Any] = []
        self.overflow = overflow or set()

    def replace_source(self, source: str, documents: list[dict[str, Any]]) -> dict[str, Any]:
        self.calls.append(("replace", source, copy.deepcopy(documents)))
        self.documents.update({d["id"]: d for d in documents})
        return {"synthetic": True}

    def upsert(self, document: dict[str, Any]) -> bool:
        self.calls.append(("upsert", copy.deepcopy(document)))
        self.documents[document["id"]] = document
        return True

    def link(self, source: str, target: str, kind: str) -> bool:
        self.calls.append(("link", source, target, kind))
        self.edges.append((source, target, kind))
        return True

    def remove(self, node_id: str) -> bool:
        self.calls.append(("remove", node_id))
        del self.documents[node_id]
        return True

    def compile(self, request: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(("compile", copy.deepcopy(request)))
        roots = set(request["required"])
        if roots & self.overflow:
            raise SyntheticError("BudgetUnsatisfiable")
        todo = list(roots)
        while todo:
            root = todo.pop()
            for source, target, kind in self.edges:
                successors = [target] if kind == "requires" and source == root else (
                    [target if source == root else source] if kind == "contradicts" and root in (source, target) else [])
                for successor in successors:
                    if successor not in self.documents or successor not in request["allowed"]:
                        raise SyntheticError("RequiredUnavailable")
                    if successor not in roots:
                        roots.add(successor)
                        todo.append(successor)
        return result([self.documents[root] for root in sorted(roots)], request["max_tokens"])


class RetrievalProducerTests(unittest.TestCase):
    def test_finite_source_controller_freeze_run_export_mocked_sdk_counter(self):
        """72 synthetic cells, no SDK/native/OS invocation or BPE claim.

        The original guardian seam is mocked deliberately. Actual controller,
        actor public-call helpers and independent rendering replay are exercised.
        """
        self.controller_roundtrip(baseline_only=False)

    def test_baseline_only_roundtrip_never_admits_candidate_sdk_or_scores(self):
        """54 synthetic cells and exact baseline exports, with no native claims."""
        self.controller_roundtrip(baseline_only=True)

    def controller_roundtrip(self, *, baseline_only: bool):
        methods = BASELINE_METHODS if baseline_only else METHODS
        cell_count = len(methods) * 18
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            inputs = base / "inputs"
            inputs.mkdir()
            value = workload()
            value["tasks"] = [{**value["tasks"][0], "id": f"question-{domain}", "domain": domain}
                              for domain in ("scientific", "code", "business")]
            corpus = inputs / "workload.json"
            corpus.write_bytes(encoded(value))
            sdk = base / "synthetic-sdk"
            sdk.mkdir()
            entry = sdk / "synthetic-entry.py"
            entry.write_text("# Synthetic SDK descriptor only; never imported.\n")
            worker = base / "synthetic-worker"
            worker.write_text("SYNTHETIC NOT EXECUTED\n")
            vocabulary = base / "synthetic-vocabulary"
            vocabulary.write_text("SYNTHETIC NO BPE PARITY\n")
            interpreter = base / "synthetic-python"
            node = base / "synthetic-node"
            interpreter.write_text("SYNTHETIC RUNTIME NEVER EXECUTED\n")
            node.write_text("SYNTHETIC RUNTIME NEVER EXECUTED\n")
            treatments = {method: {runtime: {"sdk_module": binding(entry), "sdk_root": str(sdk),
                                              "sdk_files": [binding(entry)], "worker": binding(worker),
                                              "runtime": binding(tool)}
                                    for runtime, tool in (("python", interpreter), ("node", node))}
                          for method in methods}
            tokenizer = "o200k_base.tiktoken-rs-0.12.0.ordinary"
            counter = {"schema": "cigar.retrieval-external-counter.v1", "command": [str(interpreter)],
                       "implementation": [binding(interpreter)], "vocabulary": binding(vocabulary),
                       "tokenizer": tokenizer, "mode": "ordinary"}
            study = base / "study"
            if baseline_only:
                forbidden = {**treatments, "candidate-015-ranked": {"never": "read this descriptor"}}
                with self.assertRaisesRegex(ValueError, "BaselineTreatmentsRequired"):
                    freeze(corpus, forbidden, base / "forbidden", 71, counter, baseline_only=True)
                self.assertFalse((base / "forbidden").exists())
            registration = freeze(corpus, treatments, study, 71, counter, baseline_only=baseline_only)
            self.assertEqual(len(registration["cells"]), cell_count)
            self.assertEqual(registration["schema"], "cigar.retrieval-registration.v2" if baseline_only
                             else "cigar.retrieval-registration.v1")
            if baseline_only:
                pristine = encoded(registration)
                mutations = (
                    ("candidate-phase", lambda row: row.update(phase="candidate"), "BaselinePhaseRequired"),
                    ("candidate-method", lambda row: row.update(methods=list(METHODS)), "BaselinePhaseRequired"),
                    ("candidate-cell", lambda row: row["cells"][0].update(method="candidate-015-ranked"),
                     "CompleteUniqueMatrixRequired"),
                    ("candidate-sdk", lambda row: row["treatments"].update(
                        {"candidate-015-ranked": {"never": "import"}}), "BaselineTreatmentsRequired"),
                )
                for _, change, error in mutations:
                    modified = decode(pristine)
                    change(modified)
                    (study / "registration.json").write_bytes(encoded(modified))
                    with self.assertRaisesRegex(ValueError, error):
                        read_registration(binding(study / "registration.json"))
                (study / "registration.json").write_bytes(pristine)
            calls = []

            def guardian(command, payload, directory, **options):
                from durable_update_ownership import control_encoded
                calls.append((command, options))
                envelope = decode(payload)
                if envelope["schema"] == "cigar.retrieval-token-request.v1":
                    raw = {"schema": "cigar.retrieval-token-response.v1", "tokens": len(envelope["text"]),
                           "tokenizer": tokenizer}
                else:
                    cell = registration["cells"][envelope["cell"]]
                    task = next(task for task in value["tasks"] if task["id"] == cell["task"])
                    graph = FakeGraph()
                    events = []
                    ingest_task(graph, value, task, events.append)
                    observation = compile_cell(graph, value, task, cell["method"], cell["budget"], events.append)
                    if baseline_only:
                        self.assertNotEqual(cell["method"], "candidate-015-ranked")
                        self.assertTrue(all("selection_policy" not in event.get("request", {}) for event in events))
                    snapshot = observation["result"]["snapshot"]
                    snapshot["tokenizer"] = tokenizer
                    commitment = [snapshot[key] for key in ("domain", "policy_revision", "tokenizer", "graph_revision",
                                                            "blocks", "stats")]
                    snapshot["id"] = hashlib.sha256(b"cigar.context-snapshot.v1\0" + json.dumps(
                        commitment, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
                    # Last retained fake SDK reply carries exactly the same snapshot.
                    for event in reversed(events):
                        if event.get("status") == "ok" and "result" in event and "snapshot" in event["result"]:
                            event["result"] = observation["result"]
                            break
                    (Path(envelope["output"]) / "events.jsonl").write_bytes(b"".join(encoded(event) for event in events))
                    raw = {"schema": "cigar.retrieval-cell.v1", "observation": observation,
                           "primary_error": None, "cleanup_error": None, "release_qualified": False}
                (directory / "raw.json").write_bytes(encoded(raw))
                (directory / "stderr.log").write_bytes(b"")
                digest = hashlib.sha256(control_encoded({"command": command})).hexdigest()
                birth = {"schema": "cigar.durable-guardian-birth.v1", "supervisor_pid": 111,
                         "actor_pid": 222, "launch_group": 111, "command_sha256": digest,
                         "actor_private_session": False}
                terminal = {"schema": "cigar.durable-guardian-terminal.v1", "supervisor_pid": 111,
                            "actor_pid": 222, "returncode": 0,
                            "birth_sha256": hashlib.sha256(control_encoded(birth)).hexdigest(), "actor_reaped": True}
                (directory / "guardian-birth.json").write_bytes(control_encoded(birth))
                (directory / "guardian-terminal.json").write_bytes(control_encoded(terminal))
                return {"supervisor_pid": 111, "actor_pid": 222, "actor_returncode": 0,
                        "cleanup_complete": True, "synthetic": True}

            with patch("durable_update_ownership.run_actor", guardian):
                recorded = run(study / "registration.json", base / "run")
                report = export(study / "registration.json", base / "run", base / "export")
            self.assertEqual(len(recorded["attempts"]), cell_count)
            self.assertEqual(len(calls), cell_count * 2)
            self.assertEqual(len(report["proofs"]), cell_count)
            self.assertFalse(report["release_qualified"])
            if baseline_only:
                self.assertEqual(recorded["schema"], "cigar.retrieval-run.v2")
                self.assertEqual(report["schema"], "cigar.retrieval-export.v2")
                self.assertEqual(report["phase"], "baseline-only")
                self.assertFalse(report["candidate_comparison"])
                self.assertEqual(report["coverage_review"], "pending")
                self.assertEqual(report["power_review"], "pending")
            for runtime in ("python", "node"):
                rows = [decode(line) for line in (base / "export" / f"observations-{runtime}.jsonl").read_bytes().splitlines()]
                self.assertEqual(len(rows), cell_count // 2)
                self.assertEqual({row["method"] for row in rows}, set(methods))
                self.assertEqual({row["budget"] for row in rows}, {512, 2048, 4096})
                self.assertTrue(all(row["status"] == "ok" for row in rows))
            pristine = (study / "registration.json").read_bytes()
            for name, change, error in (
                ("empty-source", lambda row: row.update(sources=[]), "ExactProducerSourceClosure"),
                ("origin-drift", lambda row: row["origin_sources"][0].update(sha256="0"*64),
                 "OriginalRetainedSourceCorrespondence"),
            ):
                modified = decode(pristine)
                change(modified)
                (study / "registration.json").write_bytes(encoded(modified))
                destination = base / name
                with self.assertRaisesRegex(ValueError, error):
                    run(study / "registration.json", destination)
                self.assertFalse(destination.exists())
            (study / "registration.json").write_bytes(pristine)
            retained_source = study / "producer" / "retrieval_actor.py"
            retained_source.write_bytes(retained_source.read_bytes() + b"\n# synthetic drift\n")
            with self.assertRaisesRegex(ValueError, "BoundInputChanged"):
                run(study / "registration.json", base / "retained-source-drift")
            self.assertFalse((base / "retained-source-drift").exists())

    def test_paired_node_public_calls_denied_edges_and_skip_policy(self):
        runtime = Path(os.environ["CIGAR_RETRIEVAL_TEST_NODE"])
        module = Path(__file__).with_name("retrieval_actor.mjs").resolve().as_uri()
        script = '''
import assert from 'node:assert/strict';
const actor = await import(MODULE);
const value = WORKLOAD;
class Graph {
 constructor() { this.docs = new Map(); this.edges=[]; this.calls=[]; }
 async replaceSource(source,docs) { this.calls.push(['replace',source,docs]); for(const d of docs)this.docs.set(d.id,d); return {synthetic:true}; }
 async upsert(d) { this.calls.push(['upsert',d]); this.docs.set(d.id,d); return true; }
 async link(from,to,kind) { this.edges.push({from,to,kind}); return true; }
 async remove(id) { this.docs.delete(id); return true; }
 async compile(request) {
  this.calls.push(['compile',request]);
  if(request.required.includes('alias')) throw Object.assign(new Error(),{code:'BudgetUnsatisfiable'});
  if(request.required.includes('alpha') && this.edges.length) throw Object.assign(new Error(),{code:'RequiredUnavailable'});
  return {snapshot:{blocks:request.required.map(id=>({text:this.docs.get(id).text,citations:[{node_id:id}]}))},rendered:''};
 }
}
assert.deepEqual(actor.lexicalRank(value.documents.slice(0,3),'no-match'),[]);
assert.deepEqual(actor.lexicalRank(value.documents.slice(0,3),'alpha'),['alias','alpha']);
for(const method of actor.METHODS) {
 const graph=new Graph(),events=[];
 await actor.ingestTask(graph,value,value.tasks[0],row=>events.push(row));
 await actor.compileCell(graph,value,value.tasks[0],method,512,[],row=>events.push(row));
 const request=graph.calls.find(row=>row[0]==='compile')[1];
 assert.equal(request.selection_policy,method==='candidate-015-ranked'?'ranked':undefined);
 assert.equal('semantic_candidates' in request,['released-014-hook','candidate-015-ranked'].includes(method));
}
value.edges=[{from:'alpha',to:'hidden',kind:'requires'}];
const graph=new Graph(),events=[];
await actor.ingestTask(graph,value,value.tasks[0],row=>events.push(row));
assert.equal(graph.docs.has('hidden'),false);
assert.equal(JSON.stringify(graph.calls).includes('DENIED ORIGINAL'),false);
const output=await actor.compileCell(graph,value,value.tasks[0],'flat-lexical',512,['alias','alpha'],row=>events.push(row));
assert.deepEqual(output.selected_ids,[]);
assert.deepEqual(output.trials.map(row=>row.error_code),[null,'BudgetUnsatisfiable','RequiredUnavailable']);
value.tasks[0].required_ids=['alpha'];
await assert.rejects(actor.compileCell(graph,value,value.tasks[0],'flat-lexical',512,[],row=>events.push(row)),
 error=>error.code==='RequiredUnavailable');
console.log(JSON.stringify({synthetic:true,methods:4,denied_placeholder_removed:true,optional_trials:3}));
'''.replace("MODULE", json.dumps(module)).replace("WORKLOAD", json.dumps(workload(), ensure_ascii=False))
        child = subprocess.Popen([str(runtime), "--input-type=module", "-e", script],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
        try:
            stdout, stderr = child.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            child.kill()
            stdout, stderr = child.communicate(timeout=5)
            self.fail(f"SyntheticNodeContractTimeout terminal={child.returncode}")
        self.assertLess(len(stdout) + len(stderr), 65536)
        self.assertEqual(child.returncode, 0, stderr.decode())
        self.assertEqual(json.loads(stdout)["methods"], 4)

    def test_label_fields_never_enter_workload(self):
        for field in ("support_ids", "contradiction_ids", "expectation", "cluster"):
            value = workload()
            value["tasks"][0][field] = []
            with self.assertRaisesRegex(ValueError, "ClosedLabelBlindRecordRequired"):
                validate_workload(value)

    def test_plain_document_lines_and_scopes(self):
        value = workload()
        value["documents"][0]["start_line"] = True
        with self.assertRaisesRegex(ValueError, "OriginalDocumentRequired"):
            validate_workload(value)

    def test_authorized_rank_positive_only_and_alias_ties(self):
        value = workload()
        self.assertEqual(lexical_rank(value["documents"][:3], "no-match"), [])
        self.assertEqual(lexical_rank(value["documents"][:3], "alpha"), ["alias", "alpha"])

    def test_directional_and_symmetric_reference_closure(self):
        value = workload()
        value["edges"] = [{"from": "alpha", "to": "beta", "kind": "requires"},
                          {"from": "beta", "to": "alias", "kind": "contradicts"}]
        task = value["tasks"][0]
        self.assertEqual(hard_closure(value, task, ["alpha"]), ["alias", "alpha", "beta"])
        self.assertEqual(hard_closure(value, task, ["alias"]), ["alias", "beta"])

    def test_denied_placeholder_removed_before_real_compile(self):
        value = workload()
        value["edges"] = [{"from": "alpha", "to": "hidden", "kind": "requires"}]
        task = value["tasks"][0]
        task["required_ids"] = ["alpha"]
        graph = FakeGraph()
        events = []
        ingest_task(graph, value, task, events.append)
        self.assertNotIn("hidden", graph.documents)
        self.assertNotIn("DENIED ORIGINAL", json.dumps(graph.calls))
        with self.assertRaisesRegex(SyntheticError, "RequiredUnavailable"):
            compile_cell(graph, value, task, "flat-lexical", 512, events.append)
        self.assertEqual(events[-1]["error_code"], "RequiredUnavailable")

    def test_optional_denied_and_overflow_skips_preserve_all_trials(self):
        value = workload()
        value["edges"] = [{"from": "alpha", "to": "hidden", "kind": "requires"}]
        graph = FakeGraph(overflow={"alias"})
        events = []
        ingest_task(graph, value, value["tasks"][0], events.append)
        observation = compile_cell(graph, value, value["tasks"][0], "flat-lexical", 512, events.append)
        self.assertEqual(observation["selected_ids"], [])
        self.assertEqual([row["error_code"] for row in observation["trials"]],
                         [None, "BudgetUnsatisfiable", "RequiredUnavailable"])
        self.assertTrue(all("result" not in row and "request" not in row for row in observation["trials"]))

    def test_all_methods_use_distinct_actual_public_request(self):
        value = workload()
        for method in METHODS:
            graph = FakeGraph()
            events = []
            ingest_task(graph, value, value["tasks"][0], events.append)
            compile_cell(graph, value, value["tasks"][0], method, 512, events.append)
            request = next(row[1] for row in graph.calls if row[0] == "compile")
            self.assertEqual(request.get("selection_policy"), "ranked" if method == METHODS[2] else None)
            self.assertEqual("semantic_candidates" in request, method in METHODS[1:3])

    def test_independent_full_render_unicode_crlf_alias_witness(self):
        value = workload()
        raw = result(value["documents"][:2])
        proof = verify_result(value, value["tasks"][0], raw, 512, len)
        self.assertEqual(proof["selected_ids"], ["alias", "alpha"])
        self.assertFalse(proof["token_counter_qualified"])

    def test_observation_plain_counts_and_exact_text_refuse(self):
        value = workload()
        raw = result(value["documents"][:2])
        raw["snapshot"]["stats"]["rendered_tokens"] = True
        with self.assertRaisesRegex(ValueError, "PlainSelectionCounts"):
            verify_result(value, value["tasks"][0], raw, 512, lambda _: 1)
        raw = result(value["documents"][:2])
        raw["snapshot"]["blocks"][0]["text"] = "changed"
        with self.assertRaisesRegex(ValueError, "OriginalFullCitationRequired"):
            verify_result(value, value["tasks"][0], raw, 512, len)

    def test_native_commitment_is_not_a_reported_boolean(self):
        value = workload()
        raw = result(value["documents"][:2])
        raw["snapshot"]["id"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "SnapshotCommitmentMismatch"):
            verify_result(value, value["tasks"][0], raw, 512, len)


if __name__ == "__main__":
    unittest.main(verbosity=2)
