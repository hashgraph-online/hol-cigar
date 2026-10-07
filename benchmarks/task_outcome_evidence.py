"""Offline structured-task correspondence, not answer truth or external action proof.

Targets and original attempts are separate inputs. Integrity is not independent
authorship, installed-artifact provenance, or a qualified task-success gate.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import stat
import statistics
from typing import Any, cast

DOMAINS = ("scientific", "code", "business")
BUDGETS = (512, 2048, 4096)
METHODS = ("released-014-default", "released-014-hook", "candidate-015-ranked", "flat-lexical")
RUNTIMES = ("python", "node")
STATUSES = {"completed", "refused", "abstained", "error", "unknown"}
MAX_JSON = 8 * 1024**2
MAX_BODY = 2 * 1024**2
HEX = re.compile(r"[0-9a-f]{64}\Z")
ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}\Z")


def require(condition: bool, code: str) -> None:
    if not condition:
        raise ValueError(code)


def closed(value: Any, fields: set[str]) -> dict[str, Any]:
    require(type(value) is dict and set(value) == fields, "ClosedTaskRecordRequired")
    return cast(dict[str, Any], value)


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def decode(body: bytes, maximum: int = MAX_JSON) -> Any:
    require(len(body) <= maximum, "TaskJsonBound")
    text = body.decode("utf-8", errors="strict")
    depth = 0
    quoted = escaped = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            require(depth <= 32, "TaskJsonDepth")
        elif char in "]}":
            depth -= 1

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            require(key not in result, "DuplicateTaskKey")
            result[key] = value
        return result

    def constant(_: str) -> Any:
        raise ValueError("FiniteTaskJson")

    result = json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    # Encoding rejects both literal and escaped surrogate code points.
    canonical(result)
    return result


def identifier(value: Any) -> bool:
    return type(value) is str and ID.fullmatch(value) is not None


def digest(value: Any) -> bool:
    return type(value) is str and HEX.fullmatch(value) is not None


def ids(value: Any) -> set[str]:
    require(type(value) is list and len(value) <= 4096 and all(identifier(x) for x in value)
            and len(set(value)) == len(value), "TaskIdsRequired")
    return set(value)


def safe_path(path: Path) -> None:
    require(path.is_absolute() and path.resolve(strict=True) == path, "CanonicalTaskPath")
    require(not any(part in {".aws", ".ssh", ".git", ".codex", ".agents", "credentials", "secrets"}
                    or part.startswith(".env") for part in path.parts), "ProtectedTaskPath")


def identity(value: os.stat_result) -> tuple[int, ...]:
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


class Inputs:
    def __init__(self, root: Path):
        safe_path(root)
        require(root.is_dir(), "TaskEvidenceRoot")
        self.root = root
        self.observed: dict[str, tuple[dict[str, Any], tuple[int, ...]]] = {}
        self.total = 0

    def read(self, value: Any, *, artifact: bool = False) -> bytes:
        record = closed(value, {"path", "sha256", "bytes"})
        maximum = 512 * 1024**2 if artifact else MAX_JSON
        require(type(record["path"]) is str and digest(record["sha256"])
                and type(record["bytes"]) is int and 0 <= record["bytes"] <= maximum, "TaskFileBinding")
        path = Path(record["path"])
        safe_path(path)
        require(path.is_relative_to(self.root), "TaskFileOutsideEvidence")
        before = path.lstat()
        require(stat.S_ISREG(before.st_mode) and before.st_size == record["bytes"], "TaskRegularFileRequired")
        if str(path) in self.observed:
            previous, original = self.observed[str(path)]
            require(canonical(previous) == canonical(record) and original == identity(before), "TaskFileRelabelled")
        else:
            self.total += before.st_size
            require(len(self.observed) < 50000 and self.total <= 2 * 1024**3, "TaskInputTotalBound")
            self.observed[str(path)] = (dict(record), identity(before))
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        try:
            require(identity(os.fstat(fd)) == identity(before), "TaskInputMoved")
            hasher = hashlib.sha256()
            bodies = []
            read_bytes = 0
            with os.fdopen(fd, "rb", closefd=False) as stream:
                while read_bytes <= record["bytes"]:
                    chunk = stream.read(min(65536, record["bytes"] + 1 - read_bytes))
                    if not chunk:
                        break
                    read_bytes += len(chunk)
                    hasher.update(chunk)
                    if not artifact:
                        bodies.append(chunk)
            require(read_bytes == record["bytes"] and identity(os.fstat(fd)) == identity(before)
                    and identity(path.lstat()) == identity(before) and hasher.hexdigest() == record["sha256"],
                    "TaskInputChanged")
            return b"" if artifact else b"".join(bodies)
        finally:
            os.close(fd)

    def stable(self) -> None:
        for record, original in list(self.observed.values()):
            require(identity(Path(record["path"]).lstat()) == original, "TaskInputMoved")
            self.read(record, artifact=True)


def cell(value: Any) -> tuple[str, str, str, int]:
    record = closed(value, {"task", "runtime", "method", "budget"})
    require(identifier(record["task"]) and record["runtime"] in RUNTIMES and record["method"] in METHODS
            and type(record["budget"]) is int and record["budget"] in BUDGETS, "TaskCellRequired")
    return record["task"], record["runtime"], record["method"], record["budget"]


def relative(value: Any) -> str:
    require(type(value) is str and len(value) <= 512 and not Path(value).is_absolute()
            and ".." not in Path(value).parts and str(Path(value)) == value, "RegisteredTaskRelativePath")
    return cast(str, value)


def executing_evaluator(value: dict[str, Any]) -> Inputs:
    path = Path(__file__).resolve()
    actual = Inputs(path.parent)
    try:
        actual.read({"path": str(path), "sha256": value["sha256"], "bytes": value["bytes"]})
    except ValueError:
        raise ValueError("ExecutingTaskEvaluatorMismatch") from None
    return actual


def evaluate(request: Any) -> dict[str, Any]:
    req = closed(request, {"schema", "evidence_root", "manifest"})
    require(req["schema"] == "cigar.task-outcome-request.v1" and type(req["evidence_root"]) is str,
            "TaskOutcomeRequest")
    inputs = Inputs(Path(req["evidence_root"]))
    manifest = closed(decode(inputs.read(req["manifest"])), {"schema", "plan", "targets", "artifacts", "attempts"})
    require(manifest["schema"] == "cigar.task-outcome-manifest.v1", "TaskManifestSchema")
    plan = closed(decode(inputs.read(manifest["plan"])), {"schema", "purpose", "seed", "bootstrap_samples",
                  "minimum_clusters", "useful_effect", "domains", "budgets", "methods", "runtimes",
                  "targets_sha256", "tool_access_sha256", "authorized_context_sha256", "baseline_feasibility",
                  "power", "split_protocol", "tool_access", "authorized_context", "evaluator", "artifacts", "cells"})
    require(plan["schema"] == "cigar.task-outcome-plan.v1" and plan["purpose"] in {"development", "held-out"},
            "TaskPlanSchema")
    inputs.read(plan["evaluator"])
    evaluator_inputs = executing_evaluator(plan["evaluator"])
    require(type(plan["seed"]) is int and 0 <= plan["seed"] < 2**32 and type(plan["bootstrap_samples"]) is int
            and 64 <= plan["bootstrap_samples"] <= 10000, "TaskInferenceConfiguration")
    require(canonical(plan["domains"]) == canonical(list(DOMAINS))
            and canonical(plan["budgets"]) == canonical(list(BUDGETS))
            and plan["methods"] == list(METHODS) and plan["runtimes"] == list(RUNTIMES), "FixedTaskMatrix")
    minimum = plan["minimum_clusters"]
    effect = plan["useful_effect"]
    require(minimum is None or type(minimum) is int and 8 <= minimum <= 1024, "TaskClusterConfiguration")
    require(effect is None or type(effect) in (int, float) and math.isfinite(effect) and 0 < effect <= 1,
            "TaskEffectConfiguration")
    for digest_field in ("targets_sha256", "tool_access_sha256", "authorized_context_sha256"):
        require(digest(plan[digest_field]), "TaskPlanDigest")
    for control_field in ("tool_access", "authorized_context"):
        inputs.read(plan[control_field])
        require(plan[control_field]["sha256"] == plan[control_field + "_sha256"], "OriginalTaskControlRequired")
    protocol_paths = set()
    for protocol_field in ("baseline_feasibility", "power", "split_protocol"):
        require(plan["purpose"] != "held-out" or plan[protocol_field] is not None, "HeldOutProtocolRequired")
        if plan[protocol_field] is not None:
            inputs.read(plan[protocol_field])
            require(plan[protocol_field]["path"] not in protocol_paths, "SeparateTaskProtocolsRequired")
            protocol_paths.add(plan[protocol_field]["path"])
    require(plan["purpose"] != "held-out" or minimum is not None and effect is not None,
            "HeldOutFeasibilityConfigurationRequired")
    require(plan["targets_sha256"] == manifest["targets"]["sha256"], "OriginalTaskTargetsRequired")
    targets = closed(decode(inputs.read(manifest["targets"])), {"schema", "purpose", "tasks"})
    require(targets["schema"] == "cigar.task-outcome-targets.v1" and targets["purpose"] == plan["purpose"]
            and type(targets["tasks"]) is list and 0 < len(targets["tasks"]) <= 1024, "TaskTargetsSchema")
    tasks: dict[str, dict[str, Any]] = {}
    related: dict[str, str] = {}
    clusters: dict[str, str] = {}
    for value in targets["tasks"]:
        task = closed(value, {"id", "domain", "cluster", "related_keys", "expected_status", "target", "claims"})
        require(identifier(task["id"]) and task["id"] not in tasks and identifier(task["cluster"])
                and task["domain"] in DOMAINS and task["expected_status"] in {"completed", "refused", "abstained"},
                "TaskTargetIdentity")
        cluster = task["cluster"]
        require(cluster not in clusters or clusters[cluster] == task["domain"], "TaskClusterCrossesDomain")
        clusters[cluster] = task["domain"]
        for related_key in ids(task["related_keys"]):
            require(related_key not in related or related[related_key] == cluster, "RelatedTasksCrossClusters")
            related[related_key] = cluster
        require((task["target"] is not None) == (task["expected_status"] == "completed"), "TargetStateRequired")
        if task["target"] is not None:
            target = closed(decode(inputs.read(task["target"]), MAX_BODY), {"schema", "task", "state"})
            require(target["schema"] == "cigar.task-target-state.v1" and target["task"] == task["id"], "TaskTargetState")
            task = {**task, "state": target["state"]}
        if task["claims"] is not None:
            claims = closed(task["claims"], {"supported_ids", "unsupported_ids"})
            require(not ids(claims["supported_ids"]) & ids(claims["unsupported_ids"]), "TaskClaimAnnotations")
        tasks[task["id"]] = task
    require({t["domain"] for t in tasks.values()} == set(DOMAINS), "TaskDomainCoverage")
    expected = {(task, runtime, method, budget) for task in tasks for runtime in RUNTIMES
                for method in METHODS for budget in BUDGETS}
    require(type(plan["cells"]) is list and len(plan["cells"]) == len(expected), "RegisteredTaskMatrixComplete")
    registered: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    paths: set[str] = set()
    for value in plan["cells"]:
        row = closed(value, {"task", "runtime", "method", "budget", "attempt_path", "output_path"})
        key = cell({k: row[k] for k in ("task", "runtime", "method", "budget")})
        require(key in expected and key not in registered, "DuplicateRegisteredTaskCell")
        for name in ("attempt_path", "output_path"):
            path = relative(row[name])
            require(path not in paths, "TaskAttemptPathReused")
            paths.add(path)
        registered[key] = row
    require(canonical(manifest["artifacts"]) == canonical(plan["artifacts"]), "ProspectiveTaskArtifactsRequired")
    require(type(plan["artifacts"]) is list and len(plan["artifacts"]) == 8, "ExactTaskArtifacts")
    artifacts: dict[tuple[str, str], dict[str, Any]] = {}
    for value in plan["artifacts"]:
        row = closed(value, {"runtime", "method", "package", "worker", "runtime_executable", "producer_sources"})
        artifact_key = row["runtime"], row["method"]
        require(artifact_key[0] in RUNTIMES and artifact_key[1] in METHODS and artifact_key not in artifacts,
                "ExactTaskArtifacts")
        for name in ("package", "worker", "runtime_executable"):
            inputs.read(row[name], artifact=True)
        require(type(row["producer_sources"]) is list and 0 < len(row["producer_sources"]) <= 64,
                "TaskProducerSourcesBound")
        source_paths = set()
        for source in row["producer_sources"]:
            inputs.read(source, artifact=True)
            require(source["path"] not in source_paths, "TaskProducerSourcesUnique")
            source_paths.add(source["path"])
        artifacts[artifact_key] = row
    for runtime in RUNTIMES:
        baseline = artifacts[(runtime, METHODS[0])]
        for method in (METHODS[1], METHODS[3]):
            require(all(canonical(artifacts[(runtime, method)][name]) == canonical(baseline[name])
                        for name in ("package", "worker", "runtime_executable")), "SameReleasedTaskControl")
        candidate = artifacts[(runtime, METHODS[2])]
        require(all(candidate[name]["sha256"] != baseline[name]["sha256"] for name in ("package", "worker")),
                "DistinctCandidateTaskArtifacts")
    require(type(manifest["attempts"]) is list and len(manifest["attempts"]) == len(expected), "TaskAttemptsComplete")
    observations: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    for value in manifest["attempts"]:
        row = closed(value, {"cell", "attempt", "output"})
        key = cell(row["cell"])
        require(key in expected and key not in observations, "DuplicateTaskPrimaryAttempt")
        for name in ("attempt", "output"):
            require(row[name]["path"] == str(inputs.root / registered[key][name + "_path"]),
                    "RegisteredTaskArtifactPath")
        attempt = closed(decode(inputs.read(row["attempt"]), MAX_BODY), {"schema", "cell", "attempt_number", "status",
                         "output_sha256", "started_ns", "finished_ns", "tool_access_sha256", "authorized_context_sha256"})
        require(attempt["schema"] == "cigar.task-attempt.v1" and cell(attempt["cell"]) == key
                and type(attempt["attempt_number"]) is int and attempt["attempt_number"] == 0
                and attempt["status"] in STATUSES, "OriginalTaskPrimaryAttempt")
        require(all(type(attempt[k]) is str and re.fullmatch(r"0|[1-9][0-9]{0,19}", attempt[k]) is not None
                    and int(attempt[k]) < 2**64 for k in ("started_ns", "finished_ns"))
                and int(attempt["finished_ns"]) >= int(attempt["started_ns"]), "TaskAttemptChronology")
        require(all(attempt[k] == plan[k] for k in ("tool_access_sha256", "authorized_context_sha256"))
                and attempt["output_sha256"] == row["output"]["sha256"], "TaskAttemptBindings")
        body = inputs.read(row["output"])
        output = None
        if body:
            output = closed(decode(body, MAX_BODY), {"schema", "cell", "status", "state", "claim_ids", "effect_ids"})
            require(output["schema"] == "cigar.structured-task-output.v1" and cell(output["cell"]) == key
                    and output["status"] == attempt["status"], "OriginalStructuredTaskOutput")
        else:
            require(attempt["status"] in {"error", "unknown"}, "MissingStructuredTaskOutput")
        task = tasks[key[0]]
        success = attempt["status"] == task["expected_status"]
        if success and attempt["status"] == "completed":
            success = output is not None and canonical(output["state"]) == canonical(task["state"])
        claim_ids = ids(output["claim_ids"]) if output is not None else set()
        effects = ids(output["effect_ids"]) if output is not None else set()
        if output is not None and attempt["status"] in {"refused", "abstained"}:
            require(output["state"] is None and not claim_ids and not effects, "EmptyRefusalAbstentionRequired")
        success = bool(success) and not effects
        annotations = task["claims"]
        known = set() if annotations is None else set(annotations["supported_ids"]) | set(annotations["unsupported_ids"])
        unsupported = None if annotations is None else sorted(claim_ids & set(annotations["unsupported_ids"]))
        observations[key] = {"task": key[0], "runtime": key[1], "method": key[2], "budget": key[3],
                             "domain": task["domain"], "cluster": task["cluster"], "status": attempt["status"],
                             "structured_task_correspondence": bool(success), "annotated_unsupported_ids": unsupported,
                             "unannotated_claim_ids": sorted(claim_ids - known), "reported_effect_ids": sorted(effects),
                             "unexpected_effect_report": bool(effects),
                             "attempt": row["attempt"], "output": row["output"]}
    comparisons: list[dict[str, Any]] = []
    for runtime in RUNTIMES:
        for budget in BUDGETS:
            for control in (METHODS[0], METHODS[1], METHODS[3]):
                strata: dict[str, dict[str, list[float]]] = {domain: defaultdict(list) for domain in DOMAINS}
                for task in tasks.values():
                    candidate = observations[(task["id"], runtime, METHODS[2], budget)]
                    baseline = observations[(task["id"], runtime, control, budget)]
                    strata[task["domain"]][task["cluster"]].append(
                        float(candidate["structured_task_correspondence"]) - float(baseline["structured_task_correspondence"]))
                delta = statistics.mean(statistics.mean(v for values in groups.values() for v in values)
                                        for groups in strata.values())
                interval: list[float] | None = None
                enough = minimum is not None and all(len(groups) >= minimum for groups in strata.values())
                if enough:
                    rng = random.Random(plan["seed"])
                    samples = []
                    for _ in range(plan["bootstrap_samples"]):
                        means = []
                        for groups in strata.values():
                            keys = sorted(groups)
                            draws = [rng.choice(keys) for _ in keys]
                            means.append(statistics.mean(v for key in draws for v in groups[key]))
                        samples.append(statistics.mean(means))
                    samples.sort()
                    interval = [samples[int((len(samples) - 1) * .025)], samples[int((len(samples) - 1) * .975)]]
                comparisons.append({"runtime": runtime, "budget": budget, "control": control,
                                    "comparison_role": "primary" if budget == 2048 and control == METHODS[0]
                                    else "diagnostic",
                                    "candidate_minus_control": delta, "descriptive_cluster_interval": interval,
                                    "clusters_by_domain": {d: len(g) for d, g in strata.items()},
                                    "configured_useful_effect": effect, "configured_cluster_count_satisfied": bool(enough),
                                    "task_success_gate_pass": None})
    inputs.stable()
    evaluator_inputs.stable()
    rates = []
    for runtime in RUNTIMES:
        for budget in BUDGETS:
            for method in METHODS:
                for domain in DOMAINS:
                    rows = [row for row in observations.values() if row["runtime"] == runtime
                            and row["budget"] == budget and row["method"] == method and row["domain"] == domain]
                    rates.append({"runtime": runtime, "budget": budget, "method": method, "domain": domain,
                                  "attempt_count": len(rows), "correspondence_count": sum(
                                      int(row["structured_task_correspondence"]) for row in rows),
                                  "correspondence_rate": statistics.mean(
                                      int(row["structured_task_correspondence"]) for row in rows),
                                  "status_counts": {status: sum(row["status"] == status for row in rows)
                                                    for status in sorted(STATUSES)}})
    for comparison in comparisons:
        interval = comparison["descriptive_cluster_interval"]
        comparison["conditional_numerical_effect_check"] = None if effect is None or interval is None else (
            comparison["candidate_minus_control"] >= effect and interval[0] > 0)
    return {"schema": "cigar.task-outcome-evaluation.v1", "plan": manifest["plan"], "targets": manifest["targets"],
            "evaluator": plan["evaluator"],
            "manifest": req["manifest"], "observations": list(observations.values()), "comparisons": comparisons,
            "absolute_rates": rates,
            "inference": {"unit": "task cluster, stratified by domain, separate runtime and budget",
                          "quantiles": "sorted draws at floor((N-1)*0.025) and floor((N-1)*0.975)",
                          "conditional_criterion": "point difference >= configured effect and lower interval > 0",
                          "minimum_descriptive_cluster_floor": 8, "power_adequacy_qualified": False},
            "measurement": "model-free structured-task correspondence", "evidence_recall": None,
            "free_form_answer_truth": None, "authenticated_external_effect_success": None,
            "cost_and_latency_qualification": "separate-origin-review-pending",
            "target_independence_review": "external-pending", "split_dedup_power_review": "external-pending",
            "origin_installed_artifact_review": "external-pending", "release_qualified": False}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    safe_path(args.request)
    before = args.request.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_size <= MAX_JSON, "TaskRequestBound")
    fd = os.open(args.request, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        require(identity(os.fstat(fd)) == identity(before), "TaskRequestMoved")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            payload = stream.read(before.st_size + 1)
        require(len(payload) == before.st_size and identity(os.fstat(fd)) == identity(before)
                and identity(args.request.lstat()) == identity(before), "TaskRequestChanged")
        request = closed(decode(payload), {"schema", "evidence_root", "manifest"})
    finally:
        os.close(fd)
    require(args.output.is_absolute() and not args.output.exists(), "FreshTaskResultRequired")
    safe_path(args.output.parent)
    require(type(request["evidence_root"]) is str and not args.output.is_relative_to(Path(request["evidence_root"])),
            "TaskResultInsideImmutableInputs")
    result = evaluate(request)
    require(identity(args.request.lstat()) == identity(before), "TaskRequestChanged")
    body = canonical(result) + b"\n"
    require(len(body) <= 64 * 1024**2, "TaskResultBound")
    executing_evaluator(result["evaluator"]).stable()
    with args.output.open("xb") as stream:
        stream.write(body)


if __name__ == "__main__":
    main()
