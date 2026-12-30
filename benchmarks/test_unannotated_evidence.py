"""Versioned annotation uncertainty retains cells and safety checks."""
import copy
from pathlib import Path
import tempfile
import unittest

import retrieval_evidence as evidence


def inventory():
    return {"schema": "cigar.retrieval-tasks.v2", "tuning_document_ids": [], "tasks": [
        {"id": domain, "domain": domain, "cluster": domain, "expectation": "unannotated",
         "authorized_ids": [domain + "-doc"], "support_ids": [], "contradiction_ids": [], "mandatory_ids": []}
        for domain in evidence.DOMAINS]}


class UnannotatedEvidenceTests(unittest.TestCase):
    def test_v1_does_not_accept_new_uncertainty_state(self):
        value = inventory()
        value["schema"] = "cigar.retrieval-tasks.v1"
        with self.assertRaisesRegex(ValueError, "invalid expectation"):
            evidence.validate_tasks(value)

    def test_unknown_annotation_cannot_carry_invented_gold(self):
        value = inventory()
        value["tasks"][0]["support_ids"] = ["scientific-doc"]
        with self.assertRaisesRegex(ValueError, "do not match expectation"):
            evidence.validate_tasks(value)

    def test_unknown_relevance_is_undefined_and_safety_remains_checked(self):
        task = evidence.validate_tasks(inventory())["scientific"]
        row = {"selected": {"denied-doc"}, "status": "ok", "budget": 512, "rendered_tokens": 513}
        score = evidence.score_task(task, row)
        self.assertIsNone(score["recall"])
        self.assertIsNone(score["annotation_precision"])
        self.assertEqual(set(score["violations"]), {"unauthorized-selection", "budget-overrun"})
        self.assertEqual(score["expectation"], "unannotated")

    def test_unknown_tasks_still_require_every_original_comparison_cell(self):
        import json
        tasks = evidence.validate_tasks(inventory())
        rows = [{"task": task, "budget": budget, "method": method, "status": "ok", "selected_ids": [],
                 "rendered_tokens": 0, "error_code": None}
                for task in tasks for budget in evidence.BUDGETS for method in evidence.METHODS]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "predictions.jsonl"
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            self.assertEqual(len(evidence.read_observations(path, tasks)[0]), 36)
            path.write_text("".join(json.dumps(row) + "\n" for row in rows[:-1]))
            with self.assertRaisesRegex(ValueError, "missing comparison"):
                evidence.read_observations(path, tasks)

    def test_unknown_or_missing_gold_cannot_establish_retrieval_benefit(self):
        tasks = evidence.validate_tasks(inventory())
        rows = {(key, budget, method): {"selected": set(), "status": "ok", "budget": budget, "rendered_tokens": 0}
                for key in tasks for budget in evidence.BUDGETS for method in evidence.METHODS}
        plan = {"id": "synthetic-unknown", "purpose": "development", "seed": 1504}
        result = evidence.summarize(plan, tasks, rows)
        self.assertFalse(result["numerical_gates_passed"])
        self.assertIsNone(result["recall_benefit_2048"]["difference"])
        self.assertIsNone(result["recall_benefit_2048"]["interval"])
        self.assertEqual(result["annotation_coverage"]["scientific"]["unannotated_tasks"], 1)
        domain = result["metrics"]["2048"][evidence.CANDIDATE]["domains"]["scientific"]
        self.assertEqual(domain["unanswerable_task_count"], 0)
        self.assertEqual(domain["unannotated_task_count"], 1)

    def test_previous_closed_v1_answerability_rules_remain(self):
        value = inventory()
        value["schema"] = "cigar.retrieval-tasks.v1"
        for task in value["tasks"]:
            task["expectation"] = "unanswerable"
        self.assertEqual({task["expectation"] for task in evidence.validate_tasks(value).values()}, {"unanswerable"})
        bad = copy.deepcopy(value)
        bad["tasks"][0]["unexpected"] = True
        with self.assertRaisesRegex(ValueError, "invalid task fields"):
            evidence.validate_tasks(bad)
