"""Synthetic histories only: no SDK, worker, counter, model, or effect process."""
from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import structured_task_producer as bridge
import retrieval_producer as retrieval
from durable_update_ownership import control_encoded
from retrieval_actor import compile_cell, ingest_task
from retrieval_producer_protocol import METHODS, encoded, decode
from test_retrieval_producer import FakeGraph


class SyntheticHistory:
    """Complete original-shaped records; fake process identities are not OS proof."""

    def __init__(self, root: Path, text: str = '{"value":7,"a/b":{"~key":[true]}}',
                 failure_code: str | None = None, cleanup_failure: bool = False):
        self.root = root
        self.failure_code = failure_code
        self.cleanup_failure = cleanup_failure
        self.corpus = {"schema": "cigar.retrieval-workload.v1", "documents": [
            {"id": "record", "source": "public", "text": text, "start_line": 1}], "edges": [],
            "tasks": [{"id": "task-" + domain, "domain": domain, "query": "value",
                       "authorized_ids": ["record"], "required_ids": ["record"]}
                      for domain in ("scientific", "code", "business")]}
        inputs = root / "inputs"
        inputs.mkdir()
        corpus = inputs / "corpus.json"
        corpus.write_bytes(encoded(self.corpus))
        sdk = root / "synthetic-sdk"
        sdk.mkdir()
        entry = sdk / "entry.py"
        entry.write_text("# Never imported synthetic package.\n")
        tools = {}
        for name in ("python", "node", "worker", "vocabulary"):
            path = root / ("synthetic-" + name)
            path.write_text("Synthetic bytes, never executed.\n")
            tools[name] = path
        treatments = {method: {runtime: {"sdk_module": retrieval.binding(entry), "sdk_root": str(sdk),
            "sdk_files": [retrieval.binding(entry)], "worker": retrieval.binding(tools["worker"]),
            "runtime": retrieval.binding(tools[runtime])} for runtime in ("python", "node")} for method in METHODS}
        self.tokenizer = "o200k_base.tiktoken-rs-0.12.0.ordinary"
        counter = {"schema": "cigar.retrieval-external-counter.v1", "command": [str(tools["python"])],
                   "implementation": [retrieval.binding(tools["python"])],
                   "vocabulary": retrieval.binding(tools["vocabulary"]), "tokenizer": self.tokenizer, "mode": "ordinary"}
        self.registration = retrieval.freeze(corpus, treatments, root / "registration", 17, counter)
        recipes = {"schema": "cigar.structured-task-recipes.v1", "tasks": [
            {"id": task["id"], "fields": [{"name": "answer", "document_id": "record", "pointer": "/value"}]}
            for task in self.corpus["tasks"]]}
        recipe = root / "recipes.json"
        recipe.write_bytes(encoded(recipes))
        tool = root / "tool-access.json"
        tool.write_bytes(encoded({"synthetic": True, "effects": []}))
        context = root / "authorized-context.json"
        context.write_bytes(encoded({"synthetic": True, "documents": ["record"]}))
        self.plan = bridge.freeze(root / "registration/registration.json", recipe, tool, context, root,
                                  root / "plan", root / "run", root / "export", root / "assembly")
        # The prospective plan exists before any original-shaped retrieval history.
        assert not (root / "run").exists() and not (root / "export").exists()
        with patch("durable_update_ownership.run_actor", self.guardian):
            retrieval.run(root / "registration/registration.json", root / "run")
            retrieval.export(root / "registration/registration.json", root / "run", root / "export")

    def guardian(self, command, body, directory, **options):
        request = decode(body)
        if request["schema"] == "cigar.retrieval-token-request.v1":
            raw = {"schema": "cigar.retrieval-token-response.v1", "tokens": len(request["text"]),
                   "tokenizer": self.tokenizer}
        else:
            cell = self.registration["cells"][request["cell"]]
            task = next(task for task in self.corpus["tasks"] if task["id"] == cell["task"])
            graph = FakeGraph()
            events = []
            ingest_task(graph, self.corpus, task, events.append)
            observation = compile_cell(graph, self.corpus, task, cell["method"], cell["budget"], events.append)
            for event in events:
                if event.get("status") == "ok" and "result" in event:
                    snapshot = event["result"]["snapshot"]
                    snapshot["tokenizer"] = self.tokenizer
                    commitment = [snapshot[key] for key in ("domain", "policy_revision", "tokenizer",
                                                            "graph_revision", "blocks", "stats")]
                    snapshot["id"] = hashlib.sha256(b"cigar.context-snapshot.v1\0" +
                                                     encoded(commitment).rstrip(b"\n")).hexdigest()
            # Snapshot struct commitment uses field order, not canonical sorted object keys.
            import json
            snapshot = observation["result"]["snapshot"]
            commitment = [snapshot[key] for key in ("domain", "policy_revision", "tokenizer",
                                                    "graph_revision", "blocks", "stats")]
            snapshot["id"] = hashlib.sha256(b"cigar.context-snapshot.v1\0" + json.dumps(
                commitment, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
            (directory / "artifacts/events.jsonl").write_bytes(b"".join(encoded(event) for event in events))
            raw = {"schema": "cigar.retrieval-cell.v1", "observation": observation, "primary_error": None,
                   "cleanup_error": None, "release_qualified": False}
            if self.failure_code is not None:
                # Explicit synthetic original nonzero SDK-return history; no dispatch assertion.
                raw["observation"] = None
                raw["primary_error"] = {"class": "LocalContextError", "code": self.failure_code}
                raw["cleanup_error"] = {"class": "SyntheticCleanupError", "code": None} if self.cleanup_failure else None
                (directory / "artifacts/events.jsonl").write_bytes(b"")
        (directory / "raw.json").write_bytes(encoded(raw))
        (directory / "stderr.log").write_bytes(b"")
        digest = hashlib.sha256(control_encoded({"command": command})).hexdigest()
        config = {"schema": "cigar.durable-guardian-command.v1", "command": command,
                  "command_sha256": digest, "timeout_seconds": options["timeout"]}
        birth = {"schema": "cigar.durable-guardian-birth.v1", "supervisor_pid": 111,
                 "actor_pid": 222, "launch_group": 111, "command_sha256": digest, "actor_private_session": False}
        returncode = 1 if self.failure_code is not None else 0
        terminal = {"schema": "cigar.durable-guardian-terminal.v1", "supervisor_pid": 111,
                    "actor_pid": 222, "returncode": returncode, "birth_sha256": hashlib.sha256(control_encoded(birth)).hexdigest(),
                    "actor_reaped": True}
        for name, value in (("guardian-command.json", config), ("guardian-birth.json", birth),
                            ("guardian-terminal.json", terminal)):
            (directory / name).write_bytes(control_encoded(value))
        ownership = {"schema": "cigar.durable-actor-ownership.v1", "command": command,
                     "timeout_seconds": options["timeout"], "stdout_limit": options["stdout_limit"],
                     "stderr_limit": options["stderr_limit"], "supervisor_pid": 111, "actor_pid": 222,
                     "actor_returncode": returncode, "supervisor_returncode": -9, "returncode": returncode,
                     "complete": returncode == 0, "cleanup_complete": not self.cleanup_failure,
                     "reader_complete": True, "writer_complete": True,
                     "mutation_retry": False, "mutation_outcome_inferred": False,
                     "cleanup_errors": ["SyntheticCleanupError"] if self.cleanup_failure else [],
                     "primary_error": "ActorExitNonzero" if returncode else None, "io_errors": [], "output_overflow": False,
                     "outputs_stable_at_finalize": True, "release_qualified": False,
                     "outputs": {name: {"bytes": (directory / filename).stat().st_size,
                                        "sha256": hashlib.sha256((directory / filename).read_bytes()).hexdigest()}
                                 for name, filename in (("stdout", "raw.json"), ("stderr", "stderr.log"))}}
        (directory / "actor-ownership.json").write_bytes(encoded(ownership))
        return ownership


class StructuredTaskProducerTests(unittest.TestCase):
    def test_prospective_full_matrix_original_histories_to_compatible_outputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = SyntheticHistory(Path(temporary).resolve())
            result = bridge.run(fixture.root / "plan/plan.json")
            self.assertEqual(len(result["attempts"]), 72)
            self.assertEqual({row["cell"]["runtime"] for row in result["attempts"]}, {"python", "node"})
            for row in result["attempts"]:
                attempt = decode(Path(row["attempt"]["path"]).read_bytes())
                output = decode(Path(row["output"]["path"]).read_bytes())
                self.assertEqual(output["state"], {"answer": 7})
                self.assertEqual(output["status"], "completed")
                self.assertEqual(attempt["output_sha256"], row["output"]["sha256"])
                self.assertEqual(attempt["cell"], row["cell"])
                self.assertEqual(output["claim_ids"], [])
                self.assertEqual(output["effect_ids"], [])
            self.assertTrue(result["input_ledger"])
            admitted = {record["binding"]["path"] for record in result["input_ledger"]}
            self.assertIn(str(fixture.root / "export/counter-000000/stderr.log"), admitted)
            self.assertFalse(result["release_qualified"])

    def test_json_pointer_rfc_escapes_arrays_and_missing_no_guessing(self):
        value = {"a/b": {"~key": [True]}, "": 3}
        self.assertEqual(bridge.resolve(value, bridge.pointer("/a~1b/~0key/0")), (True, True))
        self.assertEqual(bridge.resolve(value, bridge.pointer("/")), (True, 3))
        for pointer in ("/a~1b/~0key/01", "/a~1b/~0key/-", "/absent"):
            self.assertEqual(bridge.resolve(value, bridge.pointer(pointer)), (False, None))
        for pointer in ("#/a", "a", "/bad~2", "/bad~"):
            with self.assertRaisesRegex(ValueError, "JsonPointerSyntax"):
                bridge.pointer(pointer)

    def test_selected_missing_value_abstains_and_malformed_json_retains_links(self):
        for text, expected in (("{}", "abstained"), ('{"value":1,"value":2}', "error"),
                               ('{"value":NaN}', "error")):
            with self.subTest(text=text), tempfile.TemporaryDirectory() as temporary:
                fixture = SyntheticHistory(Path(temporary).resolve(), text)
                report = bridge.run(fixture.root / "plan/plan.json")
                first = report["attempts"][0]
                self.assertEqual(decode(Path(first["output"]["path"]).read_bytes())["status"], expected)
                receipt = decode(Path(first["receipt"]["path"]).read_bytes())
                self.assertIn("independent_replay", receipt["original_links"])
                self.assertIn("counter", receipt["original_links"])

    def test_label_fields_and_denied_recipe_ids_refused(self):
        workload = {"tasks": [{"id": "task", "authorized_ids": ["record"]}]}
        value = {"schema": "cigar.structured-task-recipes.v1", "tasks": [
            {"id": "task", "fields": [{"name": "answer", "document_id": "record", "pointer": ""}]}]}
        for mutation in (lambda x: x["tasks"][0].update(expected=7),
                         lambda x: x["tasks"][0]["fields"][0].update(document_id="denied"),
                         lambda x: x["tasks"][0]["fields"][0].update(expected_value=7)):
            changed = copy.deepcopy(value)
            mutation(changed)
            with self.assertRaises(ValueError):
                bridge.recipes(changed, workload)

    def test_original_opened_descriptor_swap_refused_before_read(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            original = root / "original.json"
            other = root / "other.json"
            original.write_bytes(b"original")
            other.write_bytes(b"other")
            real_open = os.open
            with patch.object(bridge.os, "open", side_effect=lambda *a, **k: real_open(other, os.O_RDONLY)), \
                    patch.object(bridge.os, "fdopen", side_effect=AssertionError("must not read")):
                with self.assertRaisesRegex(ValueError, "BridgeOpenedFileChanged"):
                    bridge.binding(original)

    def test_state_repetition_bound_before_partial_success(self):
        raw = {"snapshot": {"blocks": [{"text": '{"value":"' + "x" * 900000 + '"}',
                                        "citations": [{"node_id": "record"}]}]}}
        recipe = {"fields": [{"name": "field" + str(i), "document_id": "record", "pointer": "/value"}
                              for i in range(64)]}
        with self.assertRaisesRegex(bridge.AssemblyError, "BridgeStateBound"):
            bridge.assemble(recipe, raw)

    def test_compile_policy_drift_and_counter_tampering_stop_publication(self):
        for kind in ("policy", "counter"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                fixture = SyntheticHistory(Path(temporary).resolve())
                if kind == "policy":
                    directory = fixture.root / "run/cell-000000"
                    journal = directory / "artifacts/events.jsonl"
                    events = [decode(line) for line in journal.read_bytes().splitlines()]
                    next(event for event in events if event.get("stage") == "compile-return")["request"]["graph_depth"] = 8
                    journal.write_bytes(b"".join(encoded(event) for event in events))
                    attempt_path = directory / "attempt.json"
                    attempt = decode(attempt_path.read_bytes())
                    attempt["artifacts"] = bridge.original_artifacts(directory)
                    attempt_path.write_bytes(encoded(attempt))
                    result_path = fixture.root / "run/result.json"
                    result = decode(result_path.read_bytes())
                    result["attempts"][0]["attempt"] = bridge.binding(attempt_path)
                    result_path.write_bytes(encoded(result))
                else:
                    path = fixture.root / "export/counter-000000/raw.json"
                    response = decode(path.read_bytes())
                    response["tokens"] += 1
                    path.write_bytes(encoded(response))
                with self.assertRaises(ValueError):
                    bridge.run(fixture.root / "plan/plan.json")
                self.assertFalse((fixture.root / "assembly/result.json").exists())

    def test_original_ownership_output_substitution_is_integrity_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = SyntheticHistory(Path(temporary).resolve())
            directory = fixture.root / "export/counter-000000"
            raw = directory / "raw.json"
            response = decode(raw.read_bytes())
            response["tokens"] = 0
            raw.write_bytes(encoded(response))
            with self.assertRaisesRegex(ValueError, "BridgeOriginalStreamJoin"):
                bridge.run(fixture.root / "plan/plan.json")
            self.assertTrue((fixture.root / "assembly/integrity-failure.json").exists())
            self.assertFalse((fixture.root / "assembly/result.json").exists())

    def test_source_membership_drift_refused_before_output_creation(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = SyntheticHistory(Path(temporary).resolve())
            path = fixture.root / "plan/plan.json"
            plan = decode(path.read_bytes())
            plan["sources"] = []
            path.write_bytes(encoded(plan))
            with self.assertRaisesRegex(ValueError, "ExactBridgeSources"):
                bridge.run(path)
            self.assertFalse((fixture.root / "assembly").exists())

    def test_original_nonzero_refusal_transport_and_cleanup_dispositions(self):
        for code, cleanup, expected in (("RequiredUnavailable", False, "refused"),
                                        ("BudgetUnsatisfiable", False, "refused"),
                                        ("Transport", False, "unknown"),
                                        ("RequiredUnavailable", True, "error")):
            with self.subTest(code=code, cleanup=cleanup), tempfile.TemporaryDirectory() as temporary:
                fixture = SyntheticHistory(Path(temporary).resolve(), failure_code=code, cleanup_failure=cleanup)
                report = bridge.run(fixture.root / "plan/plan.json")
                for row in report["attempts"]:
                    output = decode(Path(row["output"]["path"]).read_bytes())
                    self.assertEqual(output["status"], expected)
                    self.assertIsNone(output["state"])
                self.assertFalse(report["release_qualified"])


if __name__ == "__main__":
    unittest.main()
