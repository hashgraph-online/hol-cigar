"""Real Node entry-point admission with synthetic SDK calls, no native evidence."""
from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path
import random
import tempfile
import unittest
from typing import Any, Callable, cast

from benchmark_test_executables import canonical_executable, node_executable
import provider_signed_bridge as bridge
from retrieval_producer import binding, freeze, read_registration
from retrieval_producer_protocol import BASELINE_METHODS, METHODS, encoded


class NodeRegistrationAdmissionTests(unittest.TestCase):
    node: Path
    node_pin: dict[str, Any]
    python_pin: dict[str, Any]
    @classmethod
    def setUpClass(cls) -> None:
        configured = os.environ.get("CIGAR_TEST_NODE_RUNTIME")
        cls.node = Path(node_executable() if configured is None else canonical_executable(configured))
        cls.node_pin = binding(cls.node)
        cls.python_pin = binding(Path(sys.executable).resolve(strict=True))

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        inputs = self.root / "inputs"
        inputs.mkdir(mode=0o700)
        self.workload_path = inputs / "workload.json"
        workload = {"schema": "cigar.retrieval-workload.v1", "documents": [
            {"id": "alpha", "source": "original", "text": "alpha", "start_line": 1}],
            "edges": [], "tasks": [{"id": domain, "domain": domain, "query": "alpha",
                                        "authorized_ids": ["alpha"], "required_ids": []}
                                       for domain in ("scientific", "code", "business")]}
        self.workload_path.write_bytes(encoded(workload))
        worker = inputs / "unused-synthetic-worker"
        worker.write_bytes(b"never executed")
        treatments: dict[str, Any] = {}
        for runtime in ("python", "node"):
            sdk = inputs / runtime
            sdk.mkdir(mode=0o700)
            entry = sdk / ("__init__.py" if runtime == "python" else "index.mjs")
            if runtime == "python":
                entry.write_text("# Synthetic format-only SDK; never imported.\n")
            else:
                entry.write_text("export const LocalContextGraph={create:async()=>({"
                    "channel:{child:{pid:process.pid}},replaceSource:async()=>({synthetic:true}),"
                    "compile:async()=>({snapshot:{blocks:[]}}),close:async()=>{}})};\n")
            record = {"sdk_module": binding(entry), "sdk_root": str(sdk), "sdk_files": [binding(entry)],
                      "worker": binding(worker), "runtime": self.python_pin if runtime == "python" else self.node_pin}
            for method in METHODS:
                treatments.setdefault(method, {})[runtime] = copy.deepcopy(record)
        self.treatments = treatments
        self.number = 0

    def registration(self, baseline: bool) -> tuple[Path, dict[str, Any]]:
        self.number += 1
        output = self.root / f"registration-{self.number}"
        methods = BASELINE_METHODS if baseline else METHODS
        registration = freeze(self.workload_path, {key: copy.deepcopy(self.treatments[key]) for key in methods},
                              output, 1729, baseline_only=baseline)
        return output, registration

    def launch(self, baseline: bool, mutate: Callable[[dict[str, Any]], None] | None = None) -> tuple[bytes, dict[str, Any]]:
        output, registration = self.registration(baseline)
        if mutate is not None:
            mutate(registration)
            (output / "registration.json").write_bytes(encoded(registration))
        cell = next(index for index, row in enumerate(registration["cells"])
                    if row["runtime"] == "node" and row["method"] == METHODS[0])
        artifacts = self.root / f"artifacts-{self.number}"
        artifacts.mkdir(mode=0o700)
        envelope = {"schema": "cigar.retrieval-cell-envelope.v1",
                    "registration": binding(output / "registration.json"), "cell": cell,
                    "output": str(artifacts)}
        return cast(tuple[bytes, dict[str, Any]], bridge.run_owned(
            [str(self.node), str(output / "producer/retrieval_actor.mjs")],
            encoded(envelope), timeout=5, maximum=65536))

    def refusal(self, baseline: bool, mutate: Callable[[dict[str, Any]], None], code: str) -> None:
        with self.assertRaises(bridge.OwnedFailure) as raised:
            self.launch(baseline, mutate)
        self.assertIn(code.encode(), raised.exception.stderr)
        self.assertNotIn(b'"stage":"created"', raised.exception.stdout)
        self.assertTrue(raised.exception.receipt["cleanup_complete"])

    def test_real_node_main_accepts_original_v1_complete_matrix(self) -> None:
        body, owned = self.launch(False)
        self.assertIsNone(json.loads(body)["primary_error"])
        self.assertEqual(owned["returncode"], 0)
        self.assertTrue(owned["cleanup_complete"])
        self.assertEqual(len((self.root / "registration-1/registration.json").read_bytes()) > 0, True)
        read_registration(binding(self.root / "registration-1/registration.json"))

    def test_real_node_main_accepts_v2_baseline_only_complete_matrix(self) -> None:
        body, owned = self.launch(True)
        self.assertEqual(json.loads(body)["observation"]["method"], METHODS[0])
        self.assertEqual(owned["returncode"], 0)
        self.assertTrue(owned["cleanup_complete"])
        read_registration(binding(self.root / "registration-1/registration.json"))

    def test_v2_candidate_treatment_and_method_refused(self) -> None:
        self.refusal(True, lambda row: row["treatments"].update({METHODS[2]: self.treatments[METHODS[2]]}),
                     "ClosedLabelBlindRecordRequired")
        self.refusal(True, lambda row: row["methods"].append(METHODS[2]), "BaselinePhaseRequired")

    def test_v2_candidate_cell_refused(self) -> None:
        self.refusal(True, lambda row: row["cells"][0].update(method=METHODS[2]), "RegisteredMatrixCell")

    def test_wrong_phase_and_unknown_schema_refused(self) -> None:
        self.refusal(True, lambda row: row.update(phase="candidate"), "BaselinePhaseRequired")
        self.refusal(False, lambda row: row.update(schema="cigar.retrieval-registration.v3"), "BaselinePhaseRequired")

    def test_extra_fields_and_v1_baseline_annotations_refused(self) -> None:
        self.refusal(True, lambda row: row.update(labels={}), "ClosedLabelBlindRecordRequired")
        self.refusal(False, lambda row: row.update(phase="baseline-only", methods=list(BASELINE_METHODS)),
                     "ClosedLabelBlindRecordRequired")

    def test_missing_treatment_runtime_and_renderer_drift_refused(self) -> None:
        self.refusal(True, lambda row: row["treatments"].pop("flat-lexical"), "ClosedLabelBlindRecordRequired")
        self.refusal(True, lambda row: row["treatments"][METHODS[0]].pop("python"), "ClosedLabelBlindRecordRequired")
        self.refusal(True, lambda row: row["treatments"]["flat-lexical"]["node"].update(sdk_root="/different"),
                     "SameReleasedRendererRequired")

    def test_incomplete_duplicate_and_order_changed_matrices_refused(self) -> None:
        self.refusal(True, lambda row: row["cells"].pop(), "CompleteMatrixRequired")
        self.refusal(True, lambda row: row["cells"].__setitem__(0, copy.deepcopy(row["cells"][1])), "UniqueMatrixCell")
        self.refusal(True, lambda row: row["cells"].reverse(), "OriginalMatrixOrderRequired")

    def test_plain_order_seed_and_existing_bounds_refused(self) -> None:
        self.refusal(True, lambda row: row["eligibility"].update(order_seed=True), "OrderSeed")
        self.refusal(True, lambda row: row["bounds"].update(cell_timeout_seconds=301), "RegisteredProfileRequired")

    def test_actual_node_order_matches_python_seeds_and_both_profiles(self) -> None:
        actor = Path(__file__).with_name("retrieval_actor.mjs").resolve()
        script = ("import {originalCellOrder} from " + json.dumps(actor.as_uri()) + ";"
                  "let b='';for await(const c of process.stdin)b+=c;"
                  "const p=JSON.parse(b);process.stdout.write(JSON.stringify(originalCellOrder(p.tasks,p.methods,p.seed)));" )
        tasks = [{"id": f"task-{index}"} for index in range(555)]
        for methods, seed in ((METHODS, 0), (BASELINE_METHODS, 1), (BASELINE_METHODS, 2**32 - 1)):
            expected = [{"task": task["id"], "method": method, "budget": budget, "runtime": runtime}
                        for task in tasks for method in methods for budget in (512, 2048, 4096)
                        for runtime in ("python", "node")]
            random.Random(seed).shuffle(expected)
            body, receipt = bridge.run_owned([str(self.node), "--input-type=module", "-e", script],
                encoded({"tasks": tasks, "methods": methods, "seed": seed}), timeout=5, maximum=2 * 1024 * 1024)
            self.assertEqual(json.loads(body), expected)
            self.assertTrue(receipt["cleanup_complete"])


if __name__ == "__main__":
    unittest.main()
