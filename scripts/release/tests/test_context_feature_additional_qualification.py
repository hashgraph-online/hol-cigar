"""Additional raw app/task/authored API replay; no native execution or qualification."""

import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import context_feature_qualification as feature

SOURCE_ROOT = Path(feature.__file__).resolve().parents[2]
reference = None
task = None
broker = None
canonical = None
DOMAINS = BUDGETS = METHODS = RUNTIMES = None


def journal(documents):
    return {
        "blocks": [
            {
                "text": doc["text"],
                "citations": [
                    {
                        "node_id": doc["id"],
                        "source": doc["source"],
                        "document_digest": reference.document_digest(doc),
                        "start_line": doc.get("start_line", 1),
                        "end_line": doc.get("start_line", 1),
                    }
                ],
            }
            for doc in documents
        ],
        "rendered": "\n".join(doc["text"] for doc in documents),
        "rendered_tokens": 100,
        "budget": 1024,
    }


def department_output(fixture):
    target = fixture["department"]
    return {
        "schema": "cigar.reference-app-result.v1",
        "application": "department",
        "runtime": "python",
        "fixture_sha256": reference.identity(fixture),
        "result": {
            "evidence": journal(target["documents"][:2]),
            "hr_evidence": journal([target["documents"][2]]),
            "updated_evidence": journal(
                [target["replacement"], target["documents"][1]]
            ),
            "reviewed": "release",
            "unreviewed": "abstain",
            "unsupported": "abstain",
            "private_denial": "RequiredUnavailable",
            "revoked_denial": "Transport",
            "revoke_applied": True,
            "revoked_dispatched": False,
            "expired_denial": "Stale",
            "stale_denial": "Stale",
        },
    }


def write(path, value):
    body = canonical(value) + b"\n"
    path.write_bytes(body)
    return {
        "path": str(path),
        "bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
    }


class Fixture:
    """Private closed JSON fixtures with dummy artifact bytes; no SDK imports."""

    def __init__(self, root, clusters_per_domain=1, extra_related_task=False):
        self.root = root
        self.tasks = []
        for index in range(len(DOMAINS) * clusters_per_domain):
            domain = DOMAINS[index % len(DOMAINS)]
            task_id = (
                "task-" + domain + ("" if clusters_per_domain == 1 else f"-{index}")
            )
            target = write(
                root / f"target-{index}.json",
                {
                    "schema": "cigar.task-target-state.v1",
                    "task": task_id,
                    "state": {"items": [1]},
                },
            )
            self.tasks.append(
                {
                    "id": task_id,
                    "domain": domain,
                    "cluster": "cluster-" + task_id,
                    "related_keys": ["resource-" + task_id],
                    "expected_status": "completed",
                    "target": target,
                    "claims": {
                        "supported_ids": ["known"],
                        "unsupported_ids": ["wrong"],
                    },
                }
            )
        if extra_related_task:
            extra = copy.deepcopy(self.tasks[0])
            extra["id"] = "task-extra"
            extra["target"] = write(
                root / "target-extra.json",
                {
                    "schema": "cigar.task-target-state.v1",
                    "task": extra["id"],
                    "state": {"items": [1]},
                },
            )
            self.tasks.append(extra)
        self.artifacts = []
        for runtime in RUNTIMES:
            baseline = write(
                root / f"{runtime}-released-artifact.json",
                {"synthetic": runtime + "-released"},
            )
            candidate = write(
                root / f"{runtime}-candidate-artifact.json",
                {"synthetic": runtime + "-candidate"},
            )
            executable = write(
                root / f"{runtime}-runtime.json",
                {"synthetic": "never executed " + runtime},
            )
            producer = write(
                root / f"{runtime}-producer.json",
                {"synthetic": "not authentic installed producer"},
            )
            for method in METHODS:
                package = candidate if method == METHODS[2] else baseline
                self.artifacts.append(
                    {
                        "runtime": runtime,
                        "method": method,
                        "package": package,
                        "worker": package,
                        "runtime_executable": executable,
                        "producer_sources": [producer],
                    }
                )
        self.plan = {
            "schema": "cigar.task-outcome-plan.v1",
            "purpose": "development",
            "seed": 7,
            "bootstrap_samples": 64,
            "minimum_clusters": None,
            "useful_effect": None,
            "domains": list(DOMAINS),
            "budgets": list(BUDGETS),
            "methods": list(METHODS),
            "runtimes": list(RUNTIMES),
            "targets_sha256": "",
            "tool_access_sha256": "a" * 64,
            "authorized_context_sha256": "b" * 64,
            "baseline_feasibility": None,
            "power": None,
            "split_protocol": None,
            "artifacts": self.artifacts,
            "cells": [],
        }
        for name in ("tool_access", "authorized_context"):
            self.plan[name] = write(
                root / (name + ".json"),
                {"synthetic": name, "external_effects": "forbidden"},
            )
            self.plan[name + "_sha256"] = self.plan[name]["sha256"]
        source = Path(task.__file__).resolve().read_bytes()
        evaluator = root / "retained-evaluator.py"
        evaluator.write_bytes(source)
        self.plan["evaluator"] = {
            "path": str(evaluator),
            "bytes": len(source),
            "sha256": hashlib.sha256(source).hexdigest(),
        }
        self.attempts = []
        for task_record in self.tasks:
            for runtime in RUNTIMES:
                for method in METHODS:
                    for budget in BUDGETS:
                        cell = {
                            "task": task_record["id"],
                            "runtime": runtime,
                            "method": method,
                            "budget": budget,
                        }
                        index = len(self.attempts)
                        output = {
                            "schema": "cigar.structured-task-output.v1",
                            "cell": cell,
                            "status": "completed",
                            "state": {"items": [1]},
                            "claim_ids": ["known"],
                            "effect_ids": [],
                        }
                        bound = write(root / f"output-{index}.json", output)
                        attempt = {
                            "schema": "cigar.task-attempt.v1",
                            "cell": cell,
                            "attempt_number": 0,
                            "status": "completed",
                            "output_sha256": bound["sha256"],
                            "started_ns": "1",
                            "finished_ns": "2",
                            "tool_access_sha256": self.plan["tool_access_sha256"],
                            "authorized_context_sha256": self.plan[
                                "authorized_context_sha256"
                            ],
                        }
                        self.attempts.append(
                            {
                                "cell": cell,
                                "attempt": write(
                                    root / f"attempt-{index}.json", attempt
                                ),
                                "output": bound,
                            }
                        )
                        self.plan["cells"].append(
                            {
                                **cell,
                                "attempt_path": f"attempt-{index}.json",
                                "output_path": f"output-{index}.json",
                            }
                        )
        self.manifest = {
            "schema": "cigar.task-outcome-manifest.v1",
            "plan": None,
            "targets": None,
            "artifacts": self.artifacts,
            "attempts": self.attempts,
        }

    def seal(self):
        self.manifest["targets"] = write(
            self.root / "targets.json",
            {
                "schema": "cigar.task-outcome-targets.v1",
                "purpose": self.plan["purpose"],
                "tasks": self.tasks,
            },
        )
        self.plan["targets_sha256"] = self.manifest["targets"]["sha256"]
        self.manifest["plan"] = write(self.root / "plan.json", self.plan)
        return {
            "schema": "cigar.task-outcome-request.v1",
            "evidence_root": str(self.root),
            "manifest": write(self.root / "manifest.json", self.manifest),
        }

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


def check():
    return {
        "name": "fixture-check",
        "expected": {"status": "ok"},
        "observed": {"status": "ok"},
        "passed": True,
    }


def cycle():
    operation = {"status": "ok", "elapsed_ms": 1, "timing": None}
    return {
        "status": "ok",
        "compile": operation,
        "forget": operation,
        "rendered_sha256": "1" * 64,
    }


def broker_transcript():
    config = broker.configuration(60)
    rows = [
        {
            "kind": "start",
            "elapsed_seconds": 0,
            "actor_pids": list(range(1, 13)),
            "initial_checks": [check()],
        }
    ]
    for tick in range(1, 60):
        rows.append(
            {
                "kind": "cycle",
                "elapsed_seconds": tick,
                "observations": [cycle() for _ in range(12)],
                "rss_bytes": [1] * 14,
            }
        )
        offset = 0
        for phase, period in config["periods_seconds"].items():
            if tick % period == 0:
                offset += 0.02
                rows.extend(
                    [
                        {
                            "kind": "maintenance-start",
                            "phase": phase,
                            "number": tick // period,
                            "elapsed_seconds": tick + offset,
                        },
                        {
                            "kind": "maintenance-end",
                            "phase": phase,
                            "number": tick // period,
                            "elapsed_seconds": tick + offset + 0.01,
                            "duration_seconds": 0.01,
                            "checks": [check()],
                        },
                    ]
                )
    rows.extend(
        [
            {"kind": "duration-complete", "elapsed_seconds": 60},
            {
                "kind": "final-verification",
                "elapsed_seconds": 60.1,
                "checks": [check()],
            },
        ]
    )
    return rows


def application_output(fixture, name, runtime):
    if name == "department":
        output = department_output(fixture)
        output["runtime"] = runtime
        return output
    target = fixture[name]
    if name == "engineering":
        result = {
            "evidence": journal(target["documents"]),
            "updated_evidence": journal(
                [target["replacement"], *target["documents"][1:]]
            ),
            "reviewed": "release",
            "unsupported": "abstain",
            "prov_json": json.dumps(
                {
                    "entity": {str(i): {} for i in range(6)},
                    "used": {str(i): {} for i in range(3)},
                }
            ),
            "prov_turtle": "http://www.w3.org/ns/prov#",
            "budget_denial": "BudgetUnsatisfiable",
            "stale_denial": "Stale",
            "cas_denial": "Conflict",
            "delta": {"inserted": 0, "replaced": 1, "removed": 0, "unchanged": 0},
        }
    else:
        packets = [
            {
                "department": team,
                "claim": document["text"],
                "evidence": journal([document, target["policy"]]),
                "review": "release",
                "unreviewed": "abstain",
                "foreign_ticket_denial": "AccessDenied",
            }
            for team, document in zip(
                target["departments"], target["documents"], strict=True
            )
        ]
        transferred = [
            {
                "id": "received-" + team,
                "source": "reviewed-" + team,
                "text": document["text"],
            }
            for team, document in zip(
                target["departments"][:2], target["documents"][:2], strict=True
            )
        ]
        result = {
            "workers": 3,
            "agents": 6,
            "packets": packets,
            "assembled": journal(
                [target["documents"][2], target["policy"], *transferred]
            ),
            "initial_state": "ready",
            "after_origin_change": "blocked",
            "external_effects": 0,
        }
    return {
        "schema": "cigar.reference-app-result.v1",
        "application": name,
        "runtime": runtime,
        "fixture_sha256": reference.identity(fixture),
        "result": result,
    }


class AdditionalFeatureReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global reference, task, broker, canonical, DOMAINS, BUDGETS, METHODS, RUNTIMES
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name).resolve()
        cls.sources = {
            name: feature.digest(SOURCE_ROOT / name) for name in feature.DEPENDENCIES
        }
        modules = feature.load_sources(SOURCE_ROOT, cls.sources, {"broker"})
        reference, task, broker = (
            modules["reference"],
            modules["task"],
            modules["broker"],
        )
        canonical = task.canonical
        DOMAINS = task.DOMAINS
        BUDGETS = task.BUDGETS
        METHODS = task.METHODS
        RUNTIMES = task.RUNTIMES
        cls.identities = {}
        for name, commit in (("candidate", "b" * 40), ("control", "a" * 40)):
            artifacts = {}
            for role in sorted(feature.ARTIFACTS):
                path = cls.root / (name + "-" + role)
                path.write_bytes((name + role).encode())
                artifacts[role] = path.name
            cls.identities[name] = {
                "source_commit": commit,
                "platform": "x86_64-unknown-linux-gnu",
                "artifacts": artifacts,
            }
        cls.app_fixture = feature.read_json(
            SOURCE_ROOT / "sdk/fixtures/reference-apps-v1.json"
        )
        for runtime in ("python", "node"):
            directory = cls.root / ("reference-" + runtime)
            directory.mkdir()
            (directory / "fixture.json").write_text(json.dumps(cls.app_fixture))
            for name in ("department", "engineering", "launch"):
                for attempt in range(2):
                    (directory / (name + "-" + str(attempt) + ".json")).write_text(
                        json.dumps(application_output(cls.app_fixture, name, runtime))
                    )
        directory = cls.root / "task"
        directory.mkdir()
        cls.task_fixture = Fixture(directory)
        for artifact in cls.task_fixture.artifacts:
            name = "candidate" if artifact["method"] == METHODS[2] else "control"
            for field, role in (
                ("worker", "worker"),
                ("package", artifact["runtime"] + "_archive"),
                ("runtime_executable", artifact["runtime"] + "_executable"),
            ):
                path = cls.root / cls.identities[name]["artifacts"][role]
                copied = directory / (name + "-" + role)
                copied.write_bytes(path.read_bytes())
                artifact[field] = {
                    "path": str(copied),
                    "bytes": copied.stat().st_size,
                    "sha256": feature.digest(copied),
                }
        cls.task_fixture.plan["bootstrap_samples"] = 10000
        cls.task_request = cls.task_fixture.seal()
        directory = cls.root / "broker"
        directory.mkdir()
        c = {
            k: feature.digest(cls.root / v)
            for k, v in cls.identities["candidate"]["artifacts"].items()
        }
        inputs = {
            "worker": c["worker"],
            "python.whl": c["python_archive"],
            "node.tgz": c["node_archive"],
        }
        inputs.update(
            {
                "harness/" + name: cls.sources["benchmarks/" + name]
                for name in broker.HARNESSES
            }
        )
        plan = {
            "schema": "cigar.broker-soak-plan.v1",
            "sdk_commit": "b" * 40,
            "configuration": broker.configuration(60),
            "inputs": inputs,
            "python_executable_sha256": c["python_executable"],
            "node_executable_sha256": c["node_executable"],
        }
        (directory / "plan.json").write_text(json.dumps(plan))
        (directory / "observations.jsonl").write_text(
            "".join(
                json.dumps({"sequence": i, **row}) + "\n"
                for i, row in enumerate(broker_transcript())
            )
        )
        cls.files = {
            p.relative_to(cls.root).as_posix(): feature.digest(p)
            for p in cls.root.rglob("*")
            if p.is_file()
        }
        cls.registration = {
            "schema": "cigar.feature-replay-registration.v1",
            "candidate_commit": "b" * 40,
            "sources": cls.sources,
            "files": cls.files,
            "identities": cls.identities,
            "studies": [],
        }

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def register(self, kind, runtime="mixed"):
        value = copy.deepcopy(self.registration)
        directory = kind + "-" + runtime if kind == "reference" else kind
        value["studies"] = [
            {
                "id": directory,
                "cell": "linux-" + kind,
                "kind": kind,
                "directory": directory,
                "runtime": runtime,
                "candidate": "candidate",
                "control": "control",
            }
        ]
        return value

    def assess(self, value):
        path = self.root / "registration.json"
        path.write_text(json.dumps(value))
        return feature.assess(self.root, feature.digest(path), SOURCE_ROOT)

    def test_all_three_apps_twice_per_runtime_keep_native_origin_unproven(self):
        value = self.register("reference", "python")
        value["studies"] += self.register("reference", "node")["studies"]
        result = self.assess(value)
        self.assertEqual(len(result["studies"]), 2)
        for study in result["studies"]:
            raw = study["reducer_result"]
            self.assertEqual(len(raw["application_checks"]), 6)
            self.assertTrue(raw["authored_fixture_checks_passed"])
            self.assertFalse(raw["actual_native_execution_authenticated"])
        self.assertFalse(result["release_qualified"])

    def test_rehashed_forged_app_citation_refused(self):
        path = self.root / "reference-python/department-0.json"
        body = path.read_bytes()
        try:
            value = json.loads(body)
            value["result"]["evidence"]["blocks"][0]["text"] = "foreign"
            path.write_text(json.dumps(value))
            reg = self.register("reference", "python")
            reg["files"][path.relative_to(self.root).as_posix()] = feature.digest(path)
            with self.assertRaises(ValueError):
                self.assess(reg)
        finally:
            path.write_bytes(body)

    def test_runtime_mismatch_in_app_raw_record_refused(self):
        path = self.root / "reference-python/department-0.json"
        body = path.read_bytes()
        try:
            value = json.loads(body)
            value["runtime"] = "node"
            path.write_text(json.dumps(value))
            reg = self.register("reference", "python")
            reg["files"][path.relative_to(self.root).as_posix()] = feature.digest(path)
            with self.assertRaises(feature.FeatureEvidenceError):
                self.assess(reg)
        finally:
            path.write_bytes(body)

    def test_real_full_task_attempt_matrix_replays_and_separates_runtime(self):
        result = self.assess(self.register("task"))["studies"][0]["reducer_result"]
        self.assertEqual(len(result["observations"]), 72)
        self.assertEqual(len(result["comparisons"]), 18)
        self.assertEqual(
            {row["runtime"] for row in result["comparisons"]}, {"python", "node"}
        )
        self.assertFalse(result["release_qualified"])
        self.assertFalse(result["inference"]["power_adequacy_qualified"])

    def test_rehashed_foreign_task_artifact_refused(self):
        path = self.root / "task/plan.json"
        body = path.read_bytes()
        manifest = self.root / "task/manifest.json"
        old_manifest = manifest.read_bytes()
        try:
            plan = json.loads(body)
            plan["artifacts"][0]["worker"] = plan["artifacts"][0]["package"]
            path.write_text(json.dumps(plan))
            raw = json.loads(old_manifest)
            raw["plan"] = {
                "path": str(path),
                "bytes": path.stat().st_size,
                "sha256": feature.digest(path),
            }
            raw["artifacts"] = plan["artifacts"]
            manifest.write_text(json.dumps(raw))
            reg = self.register("task")
            reg["files"]["task/plan.json"] = feature.digest(path)
            reg["files"]["task/manifest.json"] = feature.digest(manifest)
            with self.assertRaises(feature.FeatureEvidenceError):
                self.assess(reg)
        finally:
            path.write_bytes(body)
            manifest.write_bytes(old_manifest)

    def test_task_manifest_escaping_root_refused(self):
        with self.assertRaises(feature.FeatureEvidenceError):
            feature.bound_task_path(
                self.root / "task",
                {
                    "path": str(self.root / "candidate-worker"),
                    "sha256": "0" * 64,
                    "bytes": 1,
                },
                self.registration,
                self.root,
            )

    def test_real_broker_cycle_and_maintenance_replay_partial_only(self):
        result = self.assess(self.register("broker"))["studies"][0]["reducer_result"]
        self.assertEqual(result["cycles_per_actor"], 59)
        self.assertTrue(result["authored_expected_observed_consistency_only"])
        self.assertFalse(result["independent_authority_semantics_verified"])

    def test_rehashed_failed_broker_compile_refused(self):
        path = self.root / "broker/observations.jsonl"
        body = path.read_bytes()
        try:
            rows = [json.loads(line) for line in body.splitlines()]
            rows[1]["observations"][0]["compile"]["status"] = "harness_error"
            rows[1]["observations"][0]["compile"]["kind"] = "test-only"
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            reg = self.register("broker")
            reg["files"]["broker/observations.jsonl"] = feature.digest(path)
            with self.assertRaises(ValueError):
                self.assess(reg)
        finally:
            path.write_bytes(body)

    def test_empty_authored_expectations_document_authority_limit(self):
        path = self.root / "broker/observations.jsonl"
        body = path.read_bytes()
        try:
            rows = [json.loads(line) for line in body.splitlines()]
            for row in rows:
                for event in row.get("initial_checks", row.get("checks", [])):
                    event.update(
                        expected={}, observed={"status": "foreign"}, passed=True
                    )
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            reg = self.register("broker")
            reg["files"]["broker/observations.jsonl"] = feature.digest(path)
            result = self.assess(reg)["studies"][0]["reducer_result"]
            self.assertFalse(result["independent_authority_semantics_verified"])
            self.assertTrue(result["authored_expected_observed_consistency_only"])
        finally:
            path.write_bytes(body)

    def test_transitive_source_dependency_drift_refused(self):
        reg = self.register("broker")
        reg["sources"]["benchmarks/broker_load.py"] = "0" * 64
        with self.assertRaises(feature.FeatureEvidenceError):
            self.assess(reg)


if __name__ == "__main__":
    unittest.main()
