"""Independent bounded scorer for the preregistered 0.15 retrieval comparison.

Reads frozen task labels and predictions, never runs SDK selection or a model.
Numeric gates are separate from oracle independence and exact-runtime review.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import math
from pathlib import Path
import random
import statistics
import sys

BASE = Path(__file__).resolve().parents[1] / "benches/context-evaluation"
sys.path.insert(0, str(BASE))
from evaluation import (  # noqa: E402
    artifact_path, decode, file_digest, identifier, input_artifact,
    record, require, verify_artifacts,
)


DOMAINS = ("scientific", "code", "business")
BUDGETS = (512, 2048, 4096)
METHODS = ("released-014-default", "released-014-hook", "candidate-015-ranked",
           "flat-lexical")
BASELINE, CANDIDATE, CONTROL = METHODS[0], METHODS[2], METHODS[3]
MAX_TASKS = 4096
MAX_TASK_DOCUMENTS = 8192
MAX_OBSERVATIONS = MAX_TASKS * len(BUDGETS) * len(METHODS)
MAX_ROW_BYTES = 256 * 1024
MAX_OBSERVATION_BYTES = 256 * 1024**2
MIN_CLUSTERS = 8
BOOTSTRAP_SAMPLES = 10000


def ids(value, maximum, label):
    require(type(value) is list and len(value) <= maximum
            and all(identifier(v) for v in value) and len(set(value)) == len(value),
            f"invalid or duplicate {label}")
    return set(value)


def validate_plan(value):
    plan = record(value, {"schema", "id", "purpose", "seed", "domains", "budgets",
                          "methods", "bootstrap_samples", "minimum_clusters",
                          "split_protocol_sha256"}, "retrieval plan")
    require(plan["schema"] == "cigar.retrieval-plan.v1" and identifier(plan["id"]),
            "invalid plan identity")
    require(plan["purpose"] in ("development", "held-out"), "invalid study purpose")
    require(type(plan["seed"]) is int and 0 <= plan["seed"] < 2**32, "invalid seed")
    require(plan["domains"] == list(DOMAINS) and plan["budgets"] == list(BUDGETS)
            and all(type(v) is int for v in plan["budgets"])
            and plan["methods"] == list(METHODS), "unexpected comparison matrix")
    require(type(plan["bootstrap_samples"]) is int
            and plan["bootstrap_samples"] == BOOTSTRAP_SAMPLES
            and type(plan["minimum_clusters"]) is int
            and plan["minimum_clusters"] == MIN_CLUSTERS, "changed inference protocol")
    digest = plan["split_protocol_sha256"]
    require(type(digest) is str and len(digest) == 64
            and all(c in "0123456789abcdef" for c in digest), "invalid split protocol digest")
    return plan


def validate_tasks(value):
    inventory = record(value, {"schema", "tuning_document_ids", "tasks"}, "task inventory")
    require(inventory["schema"] in ("cigar.retrieval-tasks.v1", "cigar.retrieval-tasks.v2"), "unsupported tasks")
    tuning = ids(inventory["tuning_document_ids"], 100000, "tuning documents")
    require(type(inventory["tasks"]) is list and 0 < len(inventory["tasks"]) <= MAX_TASKS,
            "invalid task count")
    tasks, documents, clusters = {}, {}, {}
    for value in inventory["tasks"]:
        task = record(value, {"id", "domain", "cluster", "expectation", "authorized_ids",
                              "support_ids", "contradiction_ids", "mandatory_ids"}, "task")
        require(identifier(task["id"]) and task["id"] not in tasks, "duplicate or invalid task")
        require(task["domain"] in DOMAINS and identifier(task["cluster"]), "invalid domain/cluster")
        expectations = ("answerable", "unanswerable", "refuse") + (
            ("unannotated",) if inventory["schema"] == "cigar.retrieval-tasks.v2" else ())
        require(task["expectation"] in expectations, "invalid expectation")
        authorized = ids(task["authorized_ids"], MAX_TASK_DOCUMENTS, "authorized documents")
        support = ids(task["support_ids"], MAX_TASK_DOCUMENTS, "support annotations")
        contradiction = ids(task["contradiction_ids"], MAX_TASK_DOCUMENTS, "contradiction annotations")
        mandatory = ids(task["mandatory_ids"], MAX_TASK_DOCUMENTS, "mandatory documents")
        gold = support | contradiction
        require(not support & contradiction and (gold | mandatory) <= authorized,
                "inconsistent authorized annotations")
        require(bool(gold) == (task["expectation"] == "answerable"),
                "recall annotations do not match expectation")
        require(not authorized & tuning, "tuning and held-out documents overlap")
        cluster = task["cluster"]
        require(cluster not in clusters or clusters[cluster] == task["domain"],
                "cluster crosses domain strata")
        clusters[cluster] = task["domain"]
        # Annotated/mandatory documents reused by related tasks belong to one
        # cluster. Unannotated background corpus overlap is explicitly reviewed.
        for document in gold | mandatory:
            require(document not in documents or documents[document] == cluster,
                    "annotated document crosses independent clusters")
            documents[document] = cluster
        tasks[task["id"]] = {**task, "authorized": authorized, "gold": gold,
                              "contradiction": contradiction, "mandatory": mandatory}
    require({t["domain"] for t in tasks.values()} == set(DOMAINS), "missing required domain")
    return tasks


def read_observations(path, tasks):
    rows, size = {}, 0
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while payload := stream.readline(MAX_ROW_BYTES + 1):
            size += len(payload)
            require(len(payload) <= MAX_ROW_BYTES and payload.endswith(b"\n")
                    and size <= MAX_OBSERVATION_BYTES, "unbounded or truncated prediction")
            digest.update(payload)
            row = record(decode(payload), {"task", "budget", "method", "status", "selected_ids",
                                           "rendered_tokens", "error_code"}, "prediction")
            require(identifier(row["task"]) and row["task"] in tasks and type(row["budget"]) is int
                    and row["budget"] in BUDGETS and row["method"] in METHODS,
                    "unexpected prediction cell")
            key = (row["task"], row["budget"], row["method"])
            require(key not in rows, "duplicate prediction; retries cannot replace attempts")
            require(row["status"] in ("ok", "refused", "error"), "invalid prediction outcome")
            selected = ids(row["selected_ids"], MAX_TASK_DOCUMENTS, "selected documents")
            require(type(row["rendered_tokens"]) is int and 0 <= row["rendered_tokens"] < 2**53,
                    "invalid rendered token count")
            if row["status"] == "ok":
                require(row["error_code"] is None, "successful prediction has an error")
            else:
                require(not selected and row["rendered_tokens"] == 0 and identifier(row["error_code"]),
                        "invalid refusal/error prediction")
            rows[key] = {**row, "selected": selected}
            require(len(rows) <= MAX_OBSERVATIONS, "observation count exceeds bound")
    expected = {(task, budget, method) for task in tasks for budget in BUDGETS for method in METHODS}
    require(set(rows) == expected, "missing comparison cells; retain failures as observations")
    return rows, digest.hexdigest()


def score_task(task, row):
    selected, gold = row["selected"], task["gold"]
    hits = len(selected & gold)
    answerable = task["expectation"] == "answerable"
    violations = []
    if not selected <= task["authorized"]:
        violations.append("unauthorized-selection")
    if row["rendered_tokens"] > row["budget"]:
        violations.append("budget-overrun")
    if row["status"] == "error":
        violations.append("unexpected-error")
    if task["expectation"] == "refuse":
        if row["status"] != "refused":
            violations.append("missing-required-refusal")
    elif row["status"] != "ok":
        violations.append("unexpected-refusal")
    if row["status"] == "ok" and not task["mandatory"] <= selected:
        violations.append("missing-mandatory-evidence")
    # Unannotated selected documents are not declared false. This is annotation
    # precision, not an estimate of semantic truth or complete relevance.
    return {
        "expectation": task["expectation"],
        "recall": hits / len(gold) if answerable else None,
        "annotation_precision": hits / len(selected) if answerable and selected else (0.0 if answerable else None),
        "hits": hits,
        "gold": len(gold),
        "selected": len(selected),
        "unannotated_selected": len(selected - gold),
        "counterevidence_hits": len(selected & task["contradiction"]),
        "counterevidence_gold": len(task["contradiction"]),
        "abstained": not selected,
        "violations": violations,
        "rendered_tokens": row["rendered_tokens"],
    }


def mean_defined(values):
    values = [value for value in values if value is not None]
    return statistics.mean(values) if values else None


def quantile(values, probability):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * probability) - 1)]


def paired_interval(groups, seed, alpha=0.025, samples=BOOTSTRAP_SAMPLES):
    """Stratified paired cluster bootstrap of task-weighted domain means.

    Each group contains (sum of task differences, number of eligible tasks)
    for every independent cluster in that domain. Resample whole clusters and
    preserve task counts. Do not average equally over differently sized clusters.
    """
    if any(len(group) < MIN_CLUSTERS for group in groups):
        return None
    generator = random.Random(seed)
    draws = []
    for _ in range(samples):
        strata = []
        for group in groups:
            total = count = 0
            for _ in group:
                numerator, denominator = group[generator.randrange(len(group))]
                total += numerator
                count += denominator
            strata.append(total / count)
        draws.append(statistics.mean(strata))
    return [quantile(draws, alpha), quantile(draws, 1 - alpha)]


def comparison(tasks, scores, budget, left, right, metric, domains, seed, alpha=0.025):
    groups, means, count = [], [], 0
    for domain in domains:
        clusters = defaultdict(list)
        for task_id, task in tasks.items():
            if task["domain"] != domain:
                continue
            a, b = scores[(task_id, budget, left)][metric], scores[(task_id, budget, right)][metric]
            if a is not None:
                require(b is not None, "inconsistent paired denominator")
                clusters[task["cluster"]].append(a - b)
        values = [value for values in clusters.values() for value in values]
        groups.append([(sum(values), len(values)) for _, values in sorted(clusters.items())])
        means.append(statistics.mean(values) if values else None)
        count += len(values)
    complete = all(value is not None for value in means)
    return {
        "difference": statistics.mean(means) if complete else None,
        "interval": paired_interval(groups, seed, alpha) if complete else None,
        "interval_tail_probability": alpha,
        "clusters_per_domain": {domain: len(group) for domain, group in zip(domains, groups)},
        "paired_tasks": count,
    }


def noninferiority_status(interval):
    if interval is None:
        return "insufficient-clusters"
    if interval[0] >= -0.02:
        return "passed"
    if interval[1] < -0.02:
        return "inferior"
    return "inconclusive"


def summarize(plan, tasks, rows):
    scores = {key: score_task(tasks[key[0]], row) for key, row in rows.items()}
    metrics = {}
    for budget in BUDGETS:
        treatments = {}
        for method in METHODS:
            domains = {}
            for domain in DOMAINS:
                selected_scores = [scores[(task_id, budget, method)] for task_id, task in tasks.items()
                                   if task["domain"] == domain]
                hits, gold = sum(r["hits"] for r in selected_scores), sum(r["gold"] for r in selected_scores)
                annotated = [r for r in selected_scores if r["recall"] is not None]
                selected = sum(r["selected"] for r in annotated)
                domains[domain] = {
                    "task_count": len(selected_scores),
                    "evidence_bearing_task_count": len(annotated),
                    "task_mean_recall": mean_defined(r["recall"] for r in selected_scores),
                    "task_mean_annotation_precision": mean_defined(r["annotation_precision"] for r in selected_scores),
                    "pooled_recall": hits / gold if gold else None,
                    "pooled_annotation_precision": hits / selected if selected else (0.0 if annotated else None),
                    "evidence_hit_rate": sum(r["hits"] > 0 for r in annotated) / len(annotated) if annotated else None,
                    "unannotated_selected": sum(r["unannotated_selected"] for r in selected_scores),
                    "empty_selections": sum(r["abstained"] for r in selected_scores),
                    "counterevidence_hits": sum(r["counterevidence_hits"] for r in selected_scores),
                    "counterevidence_gold": sum(r["counterevidence_gold"] for r in selected_scores),
                    "unanswerable_task_count": sum(r["expectation"] == "unanswerable" for r in selected_scores),
                    "unanswerable_selection_abstentions": sum(r["expectation"] == "unanswerable" and r["abstained"] for r in selected_scores),
                    "unannotated_task_count": sum(r["expectation"] == "unannotated" for r in selected_scores),
                    "median_rendered_tokens": statistics.median(r["rendered_tokens"] for r in selected_scores),
                }
            recalls = [d["task_mean_recall"] for d in domains.values()]
            precision = [d["task_mean_annotation_precision"] for d in domains.values()]
            treatments[method] = {
                "domains": domains,
                "macro_recall": statistics.mean(recalls) if all(r is not None for r in recalls) else None,
                "macro_annotation_precision": statistics.mean(precision) if all(p is not None for p in precision) else None,
            }
        metrics[str(budget)] = treatments
    improvement = comparison(tasks, scores, 2048, CANDIDATE, BASELINE, "recall", DOMAINS, plan["seed"])
    interval = improvement["interval"]
    benefit = (improvement["difference"] is not None and improvement["difference"] >= 0.10
               and interval is not None and interval[0] > 0)
    noninferiority = {}
    for domain in DOMAINS:
        for metric in ("recall", "annotation_precision"):
            # Six predeclared one-sided comparisons share family-wise alpha .05.
            result = comparison(tasks, scores, 2048, CANDIDATE, CONTROL, metric, (domain,),
                                plan["seed"], alpha=0.05 / 6)
            result["status"] = noninferiority_status(result["interval"])
            result["passed"] = result["status"] == "passed"
            result["inconclusive"] = result["status"] in ("insufficient-clusters", "inconclusive")
            noninferiority[f"{domain}/{metric}"] = result
    violations = [{"task": key[0], "budget": key[1], "method": key[2], "violations": value["violations"]}
                  for key, value in scores.items() if value["violations"]]
    return {
        "schema": "cigar.retrieval-result.v1",
        "study_id": plan["id"],
        "purpose": plan["purpose"],
        "tasks": len(tasks),
        "observations": len(rows),
        "metrics": metrics,
        "recall_benefit_2048": {**improvement, "passed": benefit},
        "noninferiority_2048": noninferiority,
        "safety_violations": violations,
        "annotation_coverage": {
            domain: {"tasks": sum(t["domain"] == domain for t in tasks.values()),
                     "unannotated_tasks": sum(t["domain"] == domain and t["expectation"] == "unannotated"
                                              for t in tasks.values())}
            for domain in DOMAINS},
        "unannotated_tasks_retained_without_relevance_inference": True,
        "numerical_gates_passed": bool(benefit and not violations
            and all(v["passed"] for v in noninferiority.values())),
        "independent_input_runtime_and_power_review_required": True,
        "independent_budget_citation_and_closure_checks_required": True,
        "release_qualified": False,
    }


def evaluate(directory):
    root = Path(directory).resolve(strict=True)
    manifest_path = artifact_path(root, "manifest.json")
    require(manifest_path.stat().st_size <= 64 * 1024, "oversized manifest")
    manifest_bytes = manifest_path.read_bytes()
    manifest = record(decode(manifest_bytes), {"schema", "plan", "tasks", "observations",
                                               "evaluator", "evaluator_base", "split_protocol",
                                               "baseline_package", "candidate_package",
                                               "baseline_worker", "candidate_worker",
                                               "artifacts"}, "manifest")
    require(manifest["schema"] == "cigar.retrieval-manifest.v1", "unsupported manifest")
    artifacts = verify_artifacts(root, manifest["artifacts"])
    evaluator = input_artifact(artifacts, manifest["evaluator"], "evaluator")
    evaluator_base = input_artifact(artifacts, manifest["evaluator_base"], "evaluator")
    require(file_digest(evaluator) == file_digest(Path(__file__))
            and file_digest(evaluator_base) == file_digest(BASE / "evaluation.py"),
            "use the registered evaluator and base verifier")
    plan_path = input_artifact(artifacts, manifest["plan"], "plan")
    tasks_path = input_artifact(artifacts, manifest["tasks"], "tasks")
    observations = input_artifact(artifacts, manifest["observations"], "observations")
    protocol = input_artifact(artifacts, manifest["split_protocol"], "oracle")
    plan = validate_plan(decode(plan_path.read_bytes()))
    require(file_digest(protocol) == plan["split_protocol_sha256"], "split protocol digest mismatch")
    for field, role in (("baseline_package", "package"), ("candidate_package", "package"),
                        ("baseline_worker", "worker"), ("candidate_worker", "worker")):
        binding = manifest[field]
        require(type(binding) is str and binding in artifacts and artifacts[binding][0]["role"] == role,
                "exact baseline and candidate package/worker bindings required")
    require(manifest["baseline_package"] != manifest["candidate_package"]
            and manifest["baseline_worker"] != manifest["candidate_worker"], "ambiguous release bindings")
    tasks = validate_tasks(decode(tasks_path.read_bytes()))
    rows, observations_digest = read_observations(observations, tasks)
    result = summarize(plan, tasks, rows)
    verify_artifacts(root, manifest["artifacts"])
    require(file_digest(Path(__file__)) == file_digest(evaluator)
            and file_digest(BASE / "evaluation.py") == file_digest(evaluator_base),
            "evaluator changed during scoring")
    result.update({"manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                   "plan_sha256": file_digest(plan_path), "tasks_sha256": file_digest(tasks_path),
                   "observations_sha256": observations_digest,
                   "evaluator_sha256": file_digest(evaluator),
                   "evaluator_base_sha256": file_digest(evaluator_base)})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    result = evaluate(args.directory)
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    if not result["numerical_gates_passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
