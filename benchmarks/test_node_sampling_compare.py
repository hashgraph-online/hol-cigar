"""Decision criteria refuse unmatched exposure and retain null outcomes."""

import copy
import unittest
from node_sampling_compare import decision, execution_identity


def pair():
    return [
        {
            "name": name,
            "completed": True,
            "slots": [0, 1, 2],
            "missed": 0,
            "hot_heap_bytes": 32 * 2**20,
            "hot_nursery_bytes": 16 * 2**20,
            "late_rss_bytes": 80 * 2**20,
        }
        for name in ("dense", "sparse")
    ]


class SamplingDecisionTests(unittest.TestCase):
    def test_execution_identity_compares_bytes_without_path_aliases(self):
        plan = {
            "worker": {"path": "one", "sha256": "w"},
            "node": {"path": "one", "sha256": "n"},
            "host_sdk": {"directory": "one", "files": {"a": "a"}},
            "node_sdks": {"candidate": {"directory": "one", "files": {"b": "b"}}},
            "harness": {"h": "h"},
        }
        other = copy.deepcopy(plan)
        other["host_sdk"]["directory"] = "two"
        self.assertEqual(execution_identity(plan), execution_identity(other))
        for key in ("worker", "node"):
            changed = copy.deepcopy(plan)
            changed[key]["sha256"] = "changed"
            self.assertNotEqual(execution_identity(plan), execution_identity(changed))
        other["node_sdks"]["candidate"]["files"]["b"] = "changed"
        self.assertNotEqual(execution_identity(plan), execution_identity(other))

    def test_threshold_boundary_and_null_result(self):
        conditions = pair()
        self.assertEqual(decision(conditions, 3)["status"], "not_observed_at_threshold")
        conditions[1]["late_rss_bytes"] -= 16 * 2**20 - 1
        self.assertEqual(decision(conditions, 3)["status"], "not_observed_at_threshold")
        conditions[1]["late_rss_bytes"] -= 1
        result = decision(conditions, 3)
        self.assertEqual(result["status"], "sampler_effect_at_threshold")
        self.assertFalse(result["root_cause_confirmed"])
        self.assertFalse(result["release_qualified"])

    def test_missing_or_unmatched_slots_not_inferred_from_call_totals(self):
        for defect in ("missing", "slots", "missed"):
            conditions = pair()
            if defect == "missing":
                conditions[1]["completed"] = False
            if defect == "slots":
                conditions[1]["slots"] = [0, 2, 3]
            if defect == "missed":
                conditions[1]["missed"] = 1
            self.assertEqual(decision(conditions, 3)["status"], "uninterpretable")

    def test_invalid_metric_and_wrong_matrix_refused(self):
        for value in (-1, float("nan"), float("inf"), True):
            conditions = pair()
            conditions[1]["late_rss_bytes"] = value
            with self.assertRaises(ValueError):
                decision(conditions, 3)
        for conditions in ([], pair()[:1], [copy.deepcopy(pair()[0])] * 2):
            with self.assertRaises(ValueError):
                decision(conditions, 3)


if __name__ == "__main__":
    unittest.main()
