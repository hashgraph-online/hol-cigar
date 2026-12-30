"""Synthetic source-contract fixtures, never held-out tasks or achieved benefit."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import task_outcome_evidence

from task_outcome_evidence import BUDGETS, DOMAINS, METHODS, RUNTIMES, Inputs, canonical, decode, evaluate, main


def write(path, value):
    body = canonical(value) + b"\n"
    path.write_bytes(body)
    return {"path": str(path), "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


class Fixture:
    """Private closed JSON fixtures with dummy artifact bytes; no SDK imports."""
    def __init__(self, root, clusters_per_domain=1, extra_related_task=False):
        self.root = root
        self.tasks = []
        for index in range(len(DOMAINS) * clusters_per_domain):
            domain = DOMAINS[index % len(DOMAINS)]
            task_id = "task-" + domain + ("" if clusters_per_domain == 1 else f"-{index}")
            target = write(root / f"target-{index}.json",
                           {"schema": "cigar.task-target-state.v1", "task": task_id, "state": {"items": [1]}})
            self.tasks.append({"id": task_id, "domain": domain, "cluster": "cluster-" + task_id,
                               "related_keys": ["resource-" + task_id], "expected_status": "completed",
                               "target": target, "claims": {"supported_ids": ["known"], "unsupported_ids": ["wrong"]}})
        if extra_related_task:
            extra = copy.deepcopy(self.tasks[0])
            extra["id"] = "task-extra"
            extra["target"] = write(root / "target-extra.json",
                                    {"schema": "cigar.task-target-state.v1", "task": extra["id"], "state": {"items": [1]}})
            self.tasks.append(extra)
        self.artifacts = []
        for runtime in RUNTIMES:
            baseline = write(root / f"{runtime}-released-artifact.json", {"synthetic": runtime + "-released"})
            candidate = write(root / f"{runtime}-candidate-artifact.json", {"synthetic": runtime + "-candidate"})
            executable = write(root / f"{runtime}-runtime.json", {"synthetic": "never executed " + runtime})
            producer = write(root / f"{runtime}-producer.json", {"synthetic": "not authentic installed producer"})
            for method in METHODS:
                package = candidate if method == METHODS[2] else baseline
                self.artifacts.append({"runtime": runtime, "method": method, "package": package,
                                       "worker": package, "runtime_executable": executable,
                                       "producer_sources": [producer]})
        self.plan = {"schema": "cigar.task-outcome-plan.v1", "purpose": "development", "seed": 7,
                     "bootstrap_samples": 64, "minimum_clusters": None, "useful_effect": None,
                     "domains": list(DOMAINS), "budgets": list(BUDGETS), "methods": list(METHODS),
                     "runtimes": list(RUNTIMES), "targets_sha256": "", "tool_access_sha256": "a" * 64,
                     "authorized_context_sha256": "b" * 64, "baseline_feasibility": None,
                     "power": None, "split_protocol": None, "artifacts": self.artifacts, "cells": []}
        for name in ("tool_access", "authorized_context"):
            self.plan[name] = write(root / (name + ".json"), {"synthetic": name, "external_effects": "forbidden"})
            self.plan[name + "_sha256"] = self.plan[name]["sha256"]
        source = Path(task_outcome_evidence.__file__).resolve().read_bytes()
        evaluator = root / "retained-evaluator.py"
        evaluator.write_bytes(source)
        self.plan["evaluator"] = {"path": str(evaluator), "bytes": len(source),
                                  "sha256": hashlib.sha256(source).hexdigest()}
        self.attempts = []
        for task in self.tasks:
            for runtime in RUNTIMES:
                for method in METHODS:
                    for budget in BUDGETS:
                        cell = {"task": task["id"], "runtime": runtime, "method": method, "budget": budget}
                        index = len(self.attempts)
                        output = {"schema": "cigar.structured-task-output.v1", "cell": cell, "status": "completed",
                                  "state": {"items": [1]}, "claim_ids": ["known"], "effect_ids": []}
                        bound = write(root / f"output-{index}.json", output)
                        attempt = {"schema": "cigar.task-attempt.v1", "cell": cell, "attempt_number": 0,
                                   "status": "completed", "output_sha256": bound["sha256"], "started_ns": "1",
                                   "finished_ns": "2", "tool_access_sha256": self.plan["tool_access_sha256"],
                                   "authorized_context_sha256": self.plan["authorized_context_sha256"]}
                        self.attempts.append({"cell": cell, "attempt": write(root / f"attempt-{index}.json", attempt),
                                              "output": bound})
                        self.plan["cells"].append({**cell, "attempt_path": f"attempt-{index}.json",
                                                   "output_path": f"output-{index}.json"})
        self.manifest = {"schema": "cigar.task-outcome-manifest.v1", "plan": None, "targets": None,
                         "artifacts": self.artifacts, "attempts": self.attempts}

    def seal(self):
        self.manifest["targets"] = write(self.root / "targets.json",
                                         {"schema": "cigar.task-outcome-targets.v1", "purpose": self.plan["purpose"],
                                          "tasks": self.tasks})
        self.plan["targets_sha256"] = self.manifest["targets"]["sha256"]
        self.manifest["plan"] = write(self.root / "plan.json", self.plan)
        return {"schema": "cigar.task-outcome-request.v1", "evidence_root": str(self.root),
                "manifest": write(self.root / "manifest.json", self.manifest)}

    def output(self, index, **changes):
        row = self.attempts[index]
        path = Path(row["output"]["path"])
        value = json.loads(path.read_bytes())
        value.update(changes)
        row["output"] = write(path, value)
        attempt_path = Path(row["attempt"]["path"])
        attempt = json.loads(attempt_path.read_bytes())
        attempt.update(status=value["status"], output_sha256=row["output"]["sha256"])
        row["attempt"] = write(attempt_path, attempt)


class TaskOutcomeTests(unittest.TestCase):
    def test_full_matrix_derives_correspondence_and_runtime_separate_comparisons(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Fixture(Path(temporary).resolve())
            index = next(i for i, row in enumerate(fixture.attempts) if row["cell"] ==
                         {"task": "task-scientific", "runtime": "python", "method": METHODS[2], "budget": 2048})
            fixture.output(index, state={"items": [False]})
            result = evaluate(fixture.seal())
            self.assertEqual(len(result["observations"]), 72)
            self.assertEqual(len(result["comparisons"]), 18)
            python = next(x for x in result["comparisons"] if x["runtime"] == "python" and x["budget"] == 2048
                          and x["control"] == METHODS[0])
            node = next(x for x in result["comparisons"] if x["runtime"] == "node" and x["budget"] == 2048
                        and x["control"] == METHODS[0])
            self.assertAlmostEqual(python["candidate_minus_control"], -1 / 3)
            self.assertEqual(node["candidate_minus_control"], 0)
            self.assertEqual(python["comparison_role"], "primary")
            self.assertEqual(node["comparison_role"], "primary")
            self.assertEqual(sum(x["comparison_role"] == "primary" for x in result["comparisons"]), 2)
            self.assertIsNone(python["task_success_gate_pass"])
            self.assertIsNone(python["descriptive_cluster_interval"])
            self.assertFalse(result["release_qualified"])
            self.assertIsNone(result["authenticated_external_effect_success"])

    def test_bool_integer_and_producer_success_do_not_replace_target(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Fixture(Path(temporary).resolve())
            fixture.output(0, state={"items": [True]})
            fixture.output(1, state={"success": True, "score": 1})
            result = evaluate(fixture.seal())
            self.assertFalse(result["observations"][0]["structured_task_correspondence"])
            self.assertFalse(result["observations"][1]["structured_task_correspondence"])

    def test_refusal_abstention_errors_unknown_and_effect_reports_retained(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Fixture(Path(temporary).resolve())
            fixture.tasks[0].update(expected_status="refused", target=None)
            fixture.output(0, status="refused", state=None, claim_ids=[])
            fixture.output(1, status="error", state=None, claim_ids=[])
            fixture.output(2, status="unknown", state=None, claim_ids=[])
            fixture.tasks[1].update(expected_status="abstained", target=None)
            fixture.output(24, status="abstained", state=None, claim_ids=[])
            fixture.output(48, effect_ids=["unexpected-write"])
            result = evaluate(fixture.seal())
            self.assertTrue(result["observations"][0]["structured_task_correspondence"])
            self.assertTrue(result["observations"][24]["structured_task_correspondence"])
            for index in (1, 2, 48):
                self.assertFalse(result["observations"][index]["structured_task_correspondence"])
            self.assertTrue(result["observations"][48]["unexpected_effect_report"])
            fixture.output(0, claim_ids=["known"])
            with self.assertRaisesRegex(ValueError, "EmptyRefusalAbstentionRequired"):
                evaluate(fixture.seal())

    def test_annotations_unknown_claims_separate_from_task_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Fixture(Path(temporary).resolve())
            fixture.output(0, claim_ids=["wrong", "unannotated"])
            result = evaluate(fixture.seal())
            row = result["observations"][0]
            self.assertTrue(row["structured_task_correspondence"])
            self.assertEqual(row["annotated_unsupported_ids"], ["wrong"])
            self.assertEqual(row["unannotated_claim_ids"], ["unannotated"])

    def test_duplicate_missing_runtime_relabel_and_retry_refused(self):
        for mutation in ("duplicate", "missing", "relabel", "retry"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                fixture = Fixture(Path(temporary).resolve())
                if mutation == "duplicate":
                    fixture.attempts[1] = copy.deepcopy(fixture.attempts[0])
                elif mutation == "missing":
                    fixture.attempts.pop()
                else:
                    path = Path(fixture.attempts[0]["attempt"]["path"])
                    attempt = json.loads(path.read_bytes())
                    if mutation == "relabel":
                        attempt["cell"]["runtime"] = "node"
                    else:
                        attempt["attempt_number"] = 1
                    fixture.attempts[0]["attempt"] = write(path, attempt)
                with self.assertRaises(ValueError):
                    evaluate(fixture.seal())

    def test_raw_body_drift_and_registered_path_substitution_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Fixture(Path(temporary).resolve())
            request = fixture.seal()
            Path(fixture.attempts[0]["output"]["path"]).write_bytes(b"{}")
            with self.assertRaises(ValueError):
                evaluate(request)
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Fixture(Path(temporary).resolve())
            fixture.attempts[0]["output"] = fixture.attempts[1]["output"]
            with self.assertRaisesRegex(ValueError, "RegisteredTaskArtifactPath"):
                evaluate(fixture.seal())

    def test_related_clusters_and_prospective_artifact_swap_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Fixture(Path(temporary).resolve())
            fixture.tasks[1]["related_keys"] = fixture.tasks[0]["related_keys"]
            with self.assertRaisesRegex(ValueError, "RelatedTasksCrossClusters"):
                evaluate(fixture.seal())
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Fixture(Path(temporary).resolve())
            request = fixture.seal()
            manifest = json.loads(Path(request["manifest"]["path"]).read_bytes())
            manifest["artifacts"][0]["worker"] = manifest["artifacts"][2]["worker"]
            request["manifest"] = write(Path(request["manifest"]["path"]), manifest)
            with self.assertRaisesRegex(ValueError, "ProspectiveTaskArtifactsRequired"):
                evaluate(request)

    def test_heldout_configuration_cannot_be_invented_from_development_fixture(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Fixture(Path(temporary).resolve())
            fixture.plan["purpose"] = "held-out"
            with self.assertRaisesRegex(ValueError, "HeldOutProtocolRequired"):
                evaluate(fixture.seal())

    def test_substituted_registered_evaluator_bytes_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Fixture(Path(temporary).resolve())
            path = Path(fixture.plan["evaluator"]["path"])
            body = b"# Synthetic substituted evaluator; never executed.\n"
            path.write_bytes(body)
            fixture.plan["evaluator"].update(bytes=len(body), sha256=hashlib.sha256(body).hexdigest())
            with self.assertRaisesRegex(ValueError, "ExecutingTaskEvaluatorMismatch"):
                evaluate(fixture.seal())

    def test_closed_json_depth_duplicate_nonfinite_surrogate_and_plain_bounds(self):
        for body in (b'{"x":1,"x":2}', b'{"x":NaN}', b'"\\ud800"', b"[" * 33 + b"0" + b"]" * 33):
            with self.subTest(body=body[:20]), self.assertRaises((ValueError, UnicodeError)):
                decode(body)
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Fixture(Path(temporary).resolve())
            fixture.plan["seed"] = True
            with self.assertRaisesRegex(ValueError, "TaskInferenceConfiguration"):
                evaluate(fixture.seal())

    def test_configured_cluster_bootstrap_task_weighting_and_conditional_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Fixture(Path(temporary).resolve(), 8, extra_related_task=True)
            fixture.plan.update(minimum_clusters=8, useful_effect=0.01)
            related = {fixture.tasks[0]["id"], "task-extra"}
            for index, row in enumerate(fixture.attempts):
                if row["cell"]["task"] in related and row["cell"]["method"] == METHODS[0]:
                    fixture.output(index, status="error", state=None, claim_ids=[])
            result = evaluate(fixture.seal())
            comparison = result["comparisons"][0]
            self.assertAlmostEqual(comparison["candidate_minus_control"], 2 / 27)
            self.assertNotAlmostEqual(comparison["candidate_minus_control"], 1 / 24)
            self.assertEqual(comparison["clusters_by_domain"], dict.fromkeys(DOMAINS, 8))
            self.assertIsNotNone(comparison["descriptive_cluster_interval"])
            self.assertFalse(comparison["conditional_numerical_effect_check"])
            self.assertIsNone(comparison["task_success_gate_pass"])
            rate = next(x for x in result["absolute_rates"] if x["runtime"] == "python" and x["budget"] == 512
                        and x["method"] == METHODS[0] and x["domain"] == "scientific")
            self.assertEqual(rate["attempt_count"], 9)
            self.assertEqual(rate["status_counts"]["error"], 2)
            self.assertAlmostEqual(rate["correspondence_rate"], 7 / 9)
            for index, row in enumerate(fixture.attempts):
                if row["cell"]["method"] == METHODS[0]:
                    fixture.output(index, status="error", state=None, claim_ids=[])
            result = evaluate(fixture.seal())
            self.assertTrue(result["comparisons"][0]["conditional_numerical_effect_check"])
            self.assertFalse(result["release_qualified"])

    def test_empty_error_unknown_frames_keep_denominators(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Fixture(Path(temporary).resolve())
            for index, status in [(0, "error"), (1, "unknown")]:
                fixture.output(index, status=status, state=None, claim_ids=[])
                row = fixture.attempts[index]
                path = Path(row["output"]["path"])
                path.write_bytes(b"")
                row["output"].update(bytes=0, sha256=hashlib.sha256(b"").hexdigest())
                attempt_path = Path(row["attempt"]["path"])
                attempt = json.loads(attempt_path.read_bytes())
                attempt["output_sha256"] = row["output"]["sha256"]
                row["attempt"] = write(attempt_path, attempt)
            result = evaluate(fixture.seal())
            self.assertFalse(result["observations"][0]["structured_task_correspondence"])
            self.assertFalse(result["observations"][1]["structured_task_correspondence"])
            self.assertEqual(sum(x["attempt_count"] for x in result["absolute_rates"]), 72)

    def test_cli_exclusive_publication_and_input_tree_refusal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            evidence = root / "inputs"
            evidence.mkdir()
            fixture = Fixture(evidence)
            request = root / "request.json"
            write(request, fixture.seal())
            output = root / "result.json"
            with patch("sys.argv", ["task-outcome", "--request", str(request), "--output", str(output)]):
                main()
            before = output.read_bytes()
            self.assertFalse(json.loads(before)["release_qualified"])
            with patch("sys.argv", ["task-outcome", "--request", str(request), "--output", str(output)]), \
                    self.assertRaisesRegex(ValueError, "FreshTaskResultRequired"):
                main()
            self.assertEqual(output.read_bytes(), before)
            with patch("sys.argv", ["task-outcome", "--request", str(request), "--output", str(evidence / "result.json")]), \
                    self.assertRaisesRegex(ValueError, "TaskResultInsideImmutableInputs"):
                main()
            self.assertFalse((evidence / "result.json").exists())

    def test_nonregular_symlink_and_protected_input_refusal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            inputs = Inputs(root)
            directory = root / "directory"
            directory.mkdir()
            record = {"path": str(directory), "bytes": directory.stat().st_size, "sha256": "a" * 64}
            with self.assertRaisesRegex(ValueError, "TaskRegularFileRequired"):
                inputs.read(record)
            regular = root / "regular.json"
            bound = write(regular, {})
            link = root / "alias.json"
            link.symlink_to(regular)
            with self.assertRaisesRegex(ValueError, "CanonicalTaskPath"):
                inputs.read({**bound, "path": str(link)})
            protected = root / ".env-task"
            protected.write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "ProtectedTaskPath"):
                inputs.read({**bound, "path": str(protected), "bytes": 2})

    def test_growing_input_reads_only_declared_length_plus_one(self):
        import os
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            path = root / "growing.json"
            path.write_bytes(b"{}")
            record = {"path": str(path), "bytes": 2, "sha256": hashlib.sha256(b"{}").hexdigest()}
            original = os.fdopen
            requests = []

            class Growing:
                def __init__(self, fd):
                    self.stream = original(fd, "rb", closefd=False)

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    self.stream.close()

                def read(self, size):
                    requests.append(size)
                    with path.open("ab") as writer:
                        writer.write(b"x" * 10000)
                    return self.stream.read(size)

            with patch("task_outcome_evidence.os.fdopen", side_effect=lambda fd, *a, **k: Growing(fd)), \
                    self.assertRaisesRegex(ValueError, "TaskInputChanged"):
                Inputs(root).read(record)
            self.assertEqual(requests, [3])


if __name__ == "__main__":
    unittest.main()
