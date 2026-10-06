"""The retrieval comparison must retain failures and prevent statistical pooling."""

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import retrieval_evidence as evidence


def plan():
    return {
        "schema": "cigar.retrieval-plan.v1", "id": "unit-test-only", "purpose": "development",
        "seed": 150015, "domains": list(evidence.DOMAINS), "budgets": list(evidence.BUDGETS),
        "methods": list(evidence.METHODS), "bootstrap_samples": evidence.BOOTSTRAP_SAMPLES,
        "minimum_clusters": evidence.MIN_CLUSTERS, "split_protocol_sha256": "a" * 64,
    }


def inventory(clusters=1):
    tasks = []
    for domain in evidence.DOMAINS:
        for index in range(clusters):
            prefix = f"{domain}-{index}"
            tasks.append({"id": prefix, "domain": domain, "cluster": prefix,
                          "expectation": "answerable", "authorized_ids": [prefix + "-a", prefix + "-b"],
                          "support_ids": [prefix + "-a"], "contradiction_ids": [prefix + "-b"],
                          "mandatory_ids": []})
    return {"schema": "cigar.retrieval-tasks.v1", "tuning_document_ids": [], "tasks": tasks}


def predictions(tasks):
    for task in tasks.values():
        for budget in evidence.BUDGETS:
            for method in evidence.METHODS:
                yield {"task": task["id"], "budget": budget, "method": method, "status": "ok",
                       "selected_ids": [task["id"] + "-a"] if method == evidence.BASELINE
                           else [task["id"] + "-a", task["id"] + "-b"],
                       "rendered_tokens": 100, "error_code": None}


def rows(tasks):
    return {(row["task"], row["budget"], row["method"]):
            {**row, "selected": set(row["selected_ids"])} for row in predictions(tasks)}


def bundle(root):
    """Synthetic bytes exercise the artifact verifier, never installed releases."""
    tasks = evidence.validate_tasks(inventory(clusters=8))
    protocol = b"synthetic verifier fixture; independence not established\n"
    registration = plan()
    registration["split_protocol_sha256"] = hashlib.sha256(protocol).hexdigest()
    files = {
        "plan": ("plan", json.dumps(registration).encode()),
        "tasks": ("tasks", json.dumps(inventory(clusters=8)).encode()),
        "observations": ("observations", b"".join((json.dumps(row) + "\n").encode() for row in predictions(tasks))),
        "evaluator": ("evaluator", Path(evidence.__file__).read_bytes()),
        "evaluator_base": ("evaluator", (evidence.BASE / "evaluation.py").read_bytes()),
        "split_protocol": ("oracle", protocol),
        "baseline_package": ("package", b"baseline synthetic archive placeholder"),
        "candidate_package": ("package", b"candidate synthetic archive placeholder"),
        "baseline_worker": ("worker", b"baseline synthetic worker placeholder"),
        "candidate_worker": ("worker", b"candidate synthetic worker placeholder"),
    }
    artifacts, bindings = [], {}
    for name, (role, payload) in files.items():
        path = name.replace("_", "-") + ".fixture"
        (root / path).write_bytes(payload)
        binding = name.replace("_", "-")
        artifacts.append({"id": binding, "role": role, "path": path,
                          "sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)})
        bindings[name] = binding
    manifest = {"schema": "cigar.retrieval-manifest.v1", **bindings, "artifacts": artifacts}
    (root / "manifest.json").write_text(json.dumps(manifest))
    return manifest


class RetrievalEvidenceTests(unittest.TestCase):
    def test_complete_numerical_fixture_never_proves_release_qualification(self):
        tasks = evidence.validate_tasks(inventory(clusters=8))
        result = evidence.summarize(evidence.validate_plan(plan()), tasks, rows(tasks))
        self.assertTrue(result["numerical_gates_passed"])
        self.assertAlmostEqual(result["recall_benefit_2048"]["difference"], 0.5)
        self.assertEqual(result["recall_benefit_2048"]["interval"], [0.5, 0.5])
        self.assertFalse(result["release_qualified"])
        self.assertTrue(result["independent_input_runtime_and_power_review_required"])
        self.assertEqual(result["metrics"]["2048"][evidence.CANDIDATE]["macro_recall"], 1)

    def test_many_calls_cannot_replace_independent_clusters(self):
        tasks = evidence.validate_tasks(inventory())
        result = evidence.summarize(plan(), tasks, rows(tasks))
        self.assertFalse(result["numerical_gates_passed"])
        self.assertIsNone(result["recall_benefit_2048"]["interval"])
        self.assertTrue(all(v["inconclusive"] for v in result["noninferiority_2048"].values()))

    def test_noninferiority_requires_the_bound_not_a_favorable_point_estimate(self):
        self.assertEqual(evidence.noninferiority_status(None), "insufficient-clusters")
        self.assertEqual(evidence.noninferiority_status([-0.05, 0.05]), "inconclusive")
        self.assertEqual(evidence.noninferiority_status([-0.10, -0.05]), "inferior")
        self.assertEqual(evidence.noninferiority_status([-0.02, 0.05]), "passed")

    def test_task_weighted_cluster_bootstrap_and_domain_macro_average(self):
        # Ten tasks in one cluster versus one in another remain 11 tasks, not
        # two equally weighted cluster averages. Pairing is preserved.
        interval = evidence.paired_interval([[(10, 10)] * 7 + [(0, 1)]], 42, samples=100)
        self.assertGreater(interval[0], 0.8)
        value = inventory()
        value["tasks"][0]["support_ids"] = [f"large-{i}" for i in range(100)]
        value["tasks"][0]["authorized_ids"] += value["tasks"][0]["support_ids"]
        tasks = evidence.validate_tasks(value)
        observations = rows(tasks)
        observations[("scientific-0", 2048, evidence.CANDIDATE)]["selected"] = set()
        result = evidence.summarize(plan(), tasks, observations)
        self.assertAlmostEqual(result["metrics"]["2048"][evidence.CANDIDATE]["macro_recall"], 2 / 3)
        scientific = result["metrics"]["2048"][evidence.CANDIDATE]["domains"]["scientific"]
        self.assertEqual(scientific["task_mean_recall"], 0)

    def test_unanswerable_refusal_and_empty_selection_definitions(self):
        task = evidence.validate_tasks(inventory())["scientific-0"]
        row = rows({task["id"]: task})[(task["id"], 2048, evidence.CANDIDATE)]
        row["selected"] = set()
        score = evidence.score_task(task, row)
        self.assertEqual(score["recall"], 0)
        self.assertEqual(score["annotation_precision"], 0)
        task = {**task, "expectation": "unanswerable", "gold": set(), "contradiction": set()}
        score = evidence.score_task(task, row)
        self.assertIsNone(score["recall"])
        self.assertIsNone(score["annotation_precision"])
        self.assertTrue(score["abstained"])
        task["expectation"] = "refuse"
        self.assertIn("missing-required-refusal", evidence.score_task(task, row)["violations"])
        row["status"] = "refused"
        self.assertFalse(evidence.score_task(task, row)["violations"])

    def test_domain_without_gold_has_undefined_metrics_and_retains_abstention(self):
        value = inventory()
        task = value["tasks"][0]
        task.update(expectation="unanswerable", support_ids=[], contradiction_ids=[])
        tasks = evidence.validate_tasks(value)
        observations = rows(tasks)
        for budget in evidence.BUDGETS:
            for method in evidence.METHODS:
                observations[(task["id"], budget, method)]["selected"] = set()
        result = evidence.summarize(plan(), tasks, observations)
        self.assertFalse(result["numerical_gates_passed"])
        scientific = result["metrics"]["2048"][evidence.CANDIDATE]["domains"]["scientific"]
        self.assertIsNone(scientific["task_mean_recall"])
        self.assertIsNone(scientific["pooled_annotation_precision"])
        self.assertIsNone(scientific["evidence_hit_rate"])
        self.assertEqual(scientific["unanswerable_task_count"], 1)
        self.assertEqual(scientific["unanswerable_selection_abstentions"], 1)

    def test_tuning_overlap_or_cross_cluster_documents_rejected(self):
        value = inventory()
        value["tuning_document_ids"] = ["scientific-0-a"]
        with self.assertRaisesRegex(ValueError, "overlap"):
            evidence.validate_tasks(value)
        value = inventory(clusters=2)
        value["tasks"][1]["support_ids"].append("scientific-0-a")
        value["tasks"][1]["authorized_ids"].append("scientific-0-a")
        with self.assertRaisesRegex(ValueError, "independent clusters"):
            evidence.validate_tasks(value)

    def test_budget_denial_counterevidence_and_errors_remain_failures(self):
        task = evidence.validate_tasks(inventory())["scientific-0"]
        row = rows({task["id"]: task})[(task["id"], 2048, evidence.CANDIDATE)]
        task["mandatory"] = {"scientific-0-b"}
        row["selected"] = {"private-doc"}
        row["rendered_tokens"] = 2049
        score = evidence.score_task(task, row)
        self.assertEqual(set(score["violations"]),
                         {"unauthorized-selection", "budget-overrun", "missing-mandatory-evidence"})
        self.assertEqual(score["unannotated_selected"], 1)
        row["status"] = "error"
        self.assertIn("unexpected-error", evidence.score_task(task, row)["violations"])

    def test_prediction_cells_and_original_attempts_must_be_complete(self):
        tasks = evidence.validate_tasks(inventory())
        original = list(predictions(tasks))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "predictions.jsonl"
            for values, error in ((original[:-1], "missing comparison"),
                                  (original + [original[0]], "duplicate prediction")):
                path.write_text("".join(json.dumps(row) + "\n" for row in values))
                with self.assertRaisesRegex(ValueError, error):
                    evidence.read_observations(path, tasks)
            path.write_text("".join(json.dumps(row) + "\n" for row in original))
            loaded, digest = evidence.read_observations(path, tasks)
            self.assertEqual(len(loaded), len(original))
            self.assertEqual(digest, hashlib.sha256(path.read_bytes()).hexdigest())
            path.write_bytes(b'{"status":"ok"}')
            with self.assertRaisesRegex(ValueError, "truncated prediction"):
                evidence.read_observations(path, tasks)

    def test_changed_analysis_or_missing_domains_rejected(self):
        value = plan()
        value["bootstrap_samples"] = 10
        with self.assertRaisesRegex(ValueError, "inference protocol"):
            evidence.validate_plan(value)
        value = inventory()
        value["tasks"] = value["tasks"][:1]
        with self.assertRaisesRegex(ValueError, "required domain"):
            evidence.validate_tasks(value)

    def test_external_metric_claim_cannot_bypass_raw_selected_ids(self):
        tasks = evidence.validate_tasks(inventory())
        original = list(predictions(tasks))
        original[0]["recall"] = 1
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "predictions.jsonl"
            path.write_text("".join(json.dumps(row) + "\n" for row in original))
            with self.assertRaisesRegex(ValueError, "prediction fields"):
                evidence.read_observations(path, tasks)

    def test_task_counts_change_no_cluster_oracle_identity(self):
        value = inventory()
        duplicate = copy.deepcopy(value["tasks"][0])
        duplicate["id"] = "scientific-related-task"
        value["tasks"].append(duplicate)
        tasks = evidence.validate_tasks(value)
        self.assertEqual(len(tasks), 4)
        self.assertEqual(len({task["cluster"] for task in tasks.values()}), 3)

    def test_contained_artifact_bundle_and_changed_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle(root)
            result = evidence.evaluate(root)
            self.assertTrue(result["numerical_gates_passed"])
            self.assertFalse(result["release_qualified"])
            self.assertEqual(result["evaluator_sha256"], evidence.file_digest(Path(evidence.__file__)))
            package = root / "candidate-package.fixture"
            package.write_bytes(b"tampered bytes")
            with self.assertRaisesRegex(ValueError, "size mismatch|digest mismatch"):
                evidence.evaluate(root)

    def test_artifact_path_escape_changed_evaluator_and_ambiguous_bindings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = bundle(root)
            for mutate, error in ((lambda m: m["artifacts"][0].update(path="../plan.fixture"), "inside evidence directory"),
                                   (lambda m: m.update(candidate_worker=m["baseline_worker"]), "ambiguous release bindings")):
                manifest = copy.deepcopy(original)
                mutate(manifest)
                (root / "manifest.json").write_text(json.dumps(manifest))
                with self.assertRaisesRegex(ValueError, error):
                    evidence.evaluate(root)
            manifest = copy.deepcopy(original)
            path = root / "evaluator.fixture"
            path.write_bytes(b"unregistered evaluator")
            item = next(a for a in manifest["artifacts"] if a["id"] == "evaluator")
            item.update(bytes=path.stat().st_size, sha256=evidence.file_digest(path))
            (root / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "registered evaluator"):
                evidence.evaluate(root)


if __name__ == "__main__":
    unittest.main()
