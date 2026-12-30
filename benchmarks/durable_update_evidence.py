"""Reduce preregistered matched durable-update cohorts without running an SDK.

Numeric comparisons are conditional on submitted observations. Artifact/source,
instrumentation, host isolation and independent evidence verification remain
separate requirements; this reducer never grants release qualification.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import re
import statistics
from pathlib import Path
from typing import Any, cast

COUNTS = (100, 1000, 5000, 10000)
RUNTIMES = ("python", "node")
WORKLOADS = ("small-source", "one-percent")
VARIANTS = ("reference", "candidate")
PHASES = ("steady", "maintenance", "pressure")
# Both bound native implementations configure EXTRA (3), not FULL (2),
# and verify fullfsync=1. Declared labels still require independent runtime/OS
# review; this SDK-free reducer cannot authenticate a live owner's PRAGMAs.
DURABILITY = {"journal_mode": "delete", "synchronous": "extra", "fullfsync": "on", "locking_mode": "exclusive", "filesystem": "local"}
BOOTSTRAPS = 10000
MAX_ROWS = 2048
MAX_LINE = 1024 * 1024
MAX_BYTES = 256 * 1024 * 1024
MAX_SAFE = 2**53 - 1


def require(value: bool, message: str) -> None:
    if not value:
        raise ValueError(message)


def closed(value: Any, keys: set[str], label: str) -> dict[str, Any]:
    require(type(value) is dict and set(value) == keys, "invalid closed " + label)
    return cast(dict[str, Any], value)


def digest(value: Any) -> bool:
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def integer(value: Any, minimum: int = 0, maximum: int = MAX_SAFE) -> bool:
    return type(value) is int and minimum <= value <= maximum


def finite(value: Any, positive: bool = False) -> bool:
    return (
        type(value) in (int, float)
        and 0 <= value <= 86_400_000
        and math.isfinite(value)
        and (value >= 0.000001 if positive else value >= 0)
    )


def decode(payload: bytes) -> Any:
    require(len(payload) <= MAX_LINE, "oversized JSON")

    def pairs(values: list[tuple[str, Any]]) -> dict[str, Any]:
        result = {}
        for key, value in values:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def constant(value: str) -> Any:
        raise ValueError("non-finite JSON constant " + value)

    return json.loads(payload.decode("utf8"), object_pairs_hook=pairs, parse_constant=constant)


def validate_plan(value: Any) -> dict[str, Any]:
    plan = closed(
        value,
        {
            "schema",
            "id",
            "purpose",
            "seed",
            "cohorts",
            "document_counts",
            "runtimes",
            "workloads",
            "updates_per_phase",
            "warmup_updates",
            "min_reads_per_phase",
            "variants",
            "fixtures",
            "durability",
            "environment_sha256",
        },
        "durable plan",
    )
    require(
        plan["schema"] == "cigar.durable-update-plan.v1"
        and type(plan["id"]) is str
        and re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", plan["id"]) is not None,
        "invalid plan identity",
    )
    require(plan["purpose"] in ("development", "acceptance"), "invalid study purpose")
    require(integer(plan["seed"], 0, 2**32 - 1) and integer(plan["cohorts"], 1, 32), "invalid cohort/seed")
    require(
        type(plan["document_counts"]) is list
        and 1 <= len(plan["document_counts"]) <= 4
        and all(integer(v, 1, 10000) for v in plan["document_counts"])
        and len(set(plan["document_counts"])) == len(plan["document_counts"]),
        "invalid document counts",
    )
    require(
        plan["runtimes"] == list(RUNTIMES) and plan["workloads"] == list(WORKLOADS), "changed paired workload matrix"
    )
    require(
        integer(plan["updates_per_phase"], 12, 256)
        and plan["warmup_updates"] == 2
        and type(plan["warmup_updates"]) is int
        and integer(plan["min_reads_per_phase"], 32, 1024),
        "invalid sampling protocol",
    )
    require(
        plan["durability"] == DURABILITY and digest(plan["environment_sha256"]),
        "unmatched durability/environment binding",
    )
    if plan["purpose"] == "acceptance":
        require(plan["cohorts"] >= 8 and plan["document_counts"] == list(COUNTS), "incomplete acceptance matrix")
    variants = closed(plan["variants"], set(VARIANTS), "variant inventory")
    for name in VARIANTS:
        artifact = closed(variants[name], {"worker_sha256", "sdk_sha256", "store_mode"}, "variant")
        require(digest(artifact["worker_sha256"]), "invalid worker identity")
        sdk = closed(artifact["sdk_sha256"], set(RUNTIMES), "SDK identities")
        require(all(digest(v) for v in sdk.values()), "invalid SDK identity")
        require(
            artifact["store_mode"] == ("sqlite-checkpoint.v1" if name == "reference" else "sqlite-rows.v1"),
            "unexpected storage mode",
        )
    require(
        variants["reference"]["worker_sha256"] != variants["candidate"]["worker_sha256"], "identical worker artifacts"
    )
    fixtures = closed(plan["fixtures"], {str(n) for n in plan["document_counts"]}, "fixture bindings")
    require(all(digest(v) for v in fixtures.values()), "invalid corpus fixture identity")
    return plan


def schedule(plan: dict[str, Any]) -> list[tuple[int, str, str, int]]:
    """One seeded order before execution, not a sort inferred from successful rows."""
    cells = [
        (count, runtime, workload, cohort)
        for count in plan["document_counts"]
        for runtime in RUNTIMES
        for workload in WORKLOADS
        for cohort in range(plan["cohorts"])
    ]
    random.Random(plan["seed"]).shuffle(cells)
    return cells


def first_variant(plan: dict[str, Any], cell: tuple[int, str, str, int]) -> str:
    position = schedule(plan).index(cell)
    # Seeded starting treatment and balanced alternation within the randomized cell order.
    return VARIANTS[(position + plan["seed"] % 2) % 2]


def validate_row(value: Any, plan: dict[str, Any]) -> dict[str, Any]:
    row = closed(
        value,
        {
            "schema",
            "documents",
            "runtime",
            "workload",
            "cohort",
            "variant",
            "launch_ordinal",
            "process_identity",
            "worker_sha256",
            "sdk_sha256",
            "store_mode",
            "durability",
            "fixture_sha256",
            "environment_sha256",
            "status",
            "error_code",
            "updates",
            "reads",
            "restore",
            "peak_rss_bytes",
            "proof_sha256",
        },
        "durable cohort",
    )
    require(
        row["schema"] == "cigar.durable-update-cohort.v1"
        and type(row["documents"]) is int
        and row["documents"] in plan["document_counts"]
        and row["runtime"] in RUNTIMES
        and row["workload"] in WORKLOADS
        and integer(row["cohort"], 0, plan["cohorts"] - 1)
        and row["variant"] in VARIANTS,
        "unexpected comparison cell",
    )
    artifact = plan["variants"][row["variant"]]
    require(
        row["worker_sha256"] == artifact["worker_sha256"]
        and row["sdk_sha256"] == artifact["sdk_sha256"][row["runtime"]]
        and row["store_mode"] == artifact["store_mode"]
        and row["durability"] == plan["durability"]
        and row["environment_sha256"] == plan["environment_sha256"]
        and row["fixture_sha256"] == plan["fixtures"][str(row["documents"])],
        "changed artifact/fixture/durability",
    )
    cell = (row["documents"], row["runtime"], row["workload"], row["cohort"])
    ordinal = 0 if row["variant"] == first_variant(plan, cell) else 1
    require(integer(row["launch_ordinal"], 0, 1) and row["launch_ordinal"] == ordinal, "unregistered treatment order")
    identity = row["process_identity"]
    require(
        type(identity) is str and re.fullmatch(r"[a-zA-Z0-9._:-]{1,256}", identity) is not None,
        "invalid OS process-birth identity",
    )
    require(
        row["status"] in ("ok", "error", "unknown")
        and (
            row["error_code"] is None
            if row["status"] == "ok"
            else type(row["error_code"]) is str
            and re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", row["error_code"]) is not None
        ),
        "invalid cohort outcome",
    )
    require(row["proof_sha256"] is None or digest(row["proof_sha256"]), "invalid raw proof binding")
    require(row["peak_rss_bytes"] is None or integer(row["peak_rss_bytes"], 1), "invalid process RSS")
    require(
        type(row["updates"]) is list and len(row["updates"]) <= 2 + 3 * plan["updates_per_phase"],
        "unbounded update journal",
    )
    require(type(row["reads"]) is list and len(row["reads"]) <= 3 * 4096, "unbounded read journal")
    for index, update in enumerate(row["updates"]):
        closed(
            update,
            {
                "index",
                "phase",
                "intent_sha256",
                "status",
                "ack_ms",
                "started_ns",
                "finished_ns",
                "application_bytes",
                "physical_write_bytes",
                "logical_byte_method",
                "evidence_sha256",
                "phase_us",
            },
            "update",
        )
        phase = "warmup" if index < 2 else PHASES[(index - 2) // plan["updates_per_phase"]]
        require(
            type(update["index"]) is int
            and update["index"] == index
            and update["phase"] == phase
            and digest(update["intent_sha256"]),
            "changed update schedule",
        )
        require(update["status"] in ("ok", "error", "unknown"), "invalid durable acknowledgement")
        require(update["ack_ms"] is None or finite(update["ack_ms"], positive=True), "invalid acknowledgement duration")
        require(
            integer(update["started_ns"])
            and integer(update["finished_ns"])
            and update["finished_ns"] > update["started_ns"],
            "invalid monotonic update interval",
        )
        if update["ack_ms"] is not None:
            require(
                math.isclose(
                    update["ack_ms"],
                    (update["finished_ns"] - update["started_ns"]) / 1_000_000,
                    rel_tol=1e-6,
                    abs_tol=1e-6,
                ),
                "acknowledgement timing contradicts monotonic interval",
            )
        if index:
            require(
                update["started_ns"] >= row["updates"][index - 1]["finished_ns"], "overlapping host mutation schedule"
            )
        for key in ("application_bytes", "physical_write_bytes"):
            require(update[key] is None or integer(update[key]), "invalid write bytes")
        require(
            update["logical_byte_method"] in ("native-logical", "independent-logical-trace", "unavailable"),
            "unsupported logical byte method",
        )
        require(
            (update["application_bytes"] is None) == (update["logical_byte_method"] == "unavailable"),
            "logical byte method mismatch",
        )
        require(update["evidence_sha256"] is None or digest(update["evidence_sha256"]), "invalid evidence identity")
        times = closed(
            update["phase_us"],
            {"mutation_and_index", "encode_and_hash", "sqlite_statements", "durable_commit", "unattributed"},
            "native timings",
        )
        require(all(v is None or integer(v) for v in times.values()), "invalid native timing")
    for read in row["reads"]:
        closed(read, {"phase", "status", "duration_ms", "started_ns", "finished_ns"}, "read")
        require(
            read["phase"] in PHASES
            and read["status"] in ("ok", "error", "unknown")
            and (read["duration_ms"] is None or finite(read["duration_ms"], positive=True)),
            "invalid concurrent read",
        )
        require(
            integer(read["started_ns"]) and integer(read["finished_ns"]) and read["finished_ns"] > read["started_ns"],
            "invalid monotonic read interval",
        )
        if read["duration_ms"] is not None:
            require(
                math.isclose(
                    read["duration_ms"],
                    (read["finished_ns"] - read["started_ns"]) / 1_000_000,
                    rel_tol=1e-6,
                    abs_tol=1e-6,
                ),
                "read timing contradicts monotonic interval",
            )
    restore = row["restore"]
    if restore is not None:
        closed(
            restore,
            {"status", "duration_ms", "evidence_sha256", "fresh_authority", "old_grant_refused", "old_ticket_refused"},
            "restore",
        )
        require(
            restore["status"] in ("ok", "error", "unknown")
            and (restore["duration_ms"] is None or finite(restore["duration_ms"], positive=True))
            and (restore["evidence_sha256"] is None or digest(restore["evidence_sha256"])),
            "invalid restore observation",
        )
        require(
            all(type(restore[k]) is bool for k in ("fresh_authority", "old_grant_refused", "old_ticket_refused")),
            "invalid recovered authority witnesses",
        )
    return row


def read_rows(path: Path, plan: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
    rows = []
    total = 0
    fingerprint = hashlib.sha256()
    identities = set()
    keys = set()
    with path.open("rb") as handle:
        while line := handle.readline(MAX_LINE + 1):
            total += len(line)
            require(
                len(line) <= MAX_LINE and line.endswith(b"\n") and total <= MAX_BYTES,
                "oversized or truncated cohort journal",
            )
            fingerprint.update(line)
            row = validate_row(decode(line), plan)
            key = (row["documents"], row["runtime"], row["workload"], row["cohort"], row["variant"])
            require(key not in keys, "duplicate cohort; a retry must not replace the primary attempt")
            require(row["process_identity"] not in identities, "process identity reused across cohorts")
            keys.add(key)
            identities.add(row["process_identity"])
            rows.append(row)
            require(len(rows) <= MAX_ROWS, "too many cohorts")
    return rows, fingerprint.hexdigest()


def quantile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = math.floor(position)
    return ordered[lower] + (ordered[math.ceil(position)] - ordered[lower]) * (position - lower)


def ratio_summary(pairs: list[tuple[float, float]], seed: int) -> dict[str, Any]:
    """Whole process pairs are the resampling unit, never individual calls."""
    ratios = [candidate / reference for reference, candidate in pairs]
    observed = statistics.median(ratios)
    interval = None
    if len(pairs) >= 8:
        generator = random.Random(seed)
        draws = sorted(
            statistics.median(ratios[generator.randrange(len(ratios))] for _ in ratios) for _ in range(BOOTSTRAPS)
        )
        interval = [quantile(draws, 0.025), quantile(draws, 0.975)]
    return {
        "cohorts": len(pairs),
        "reference_median": statistics.median(a for a, _ in pairs),
        "candidate_median": statistics.median(b for _, b in pairs),
        "median_paired_ratio": observed,
        "ratio_of_medians": statistics.median(b for _, b in pairs) / statistics.median(a for a, _ in pairs),
        "ratio_ci95": interval,
    }


def observations(row: dict[str, Any], plan: dict[str, Any]) -> tuple[dict[str, float] | None, list[str]]:
    reasons = []
    if row["status"] != "ok":
        reasons.append("cohort-" + row["status"])
    expected = 2 + 3 * plan["updates_per_phase"]
    if len(row["updates"]) != expected:
        reasons.append("missing-update-observations")
    measured = row["updates"][2:]
    if any(u["status"] != "ok" or u["ack_ms"] is None or u["evidence_sha256"] is None for u in row["updates"]):
        reasons.append("failed-or-uncertain-update")
    if any(u["application_bytes"] is None or u["application_bytes"] <= 0 for u in measured):
        reasons.append("logical-write-measurement-unavailable")
    if any(r["status"] != "ok" or r["duration_ms"] is None for r in row["reads"]):
        reasons.append("failed-or-uncertain-read")
    for phase in PHASES:
        if sum(r["phase"] == phase for r in row["reads"]) < plan["min_reads_per_phase"]:
            reasons.append("insufficient-" + phase + "-reads")
        if any(
            not any(
                u["phase"] == phase and r["started_ns"] < u["finished_ns"] and r["finished_ns"] > u["started_ns"]
                for u in measured
            )
            for r in row["reads"]
            if r["phase"] == phase
        ):
            reasons.append("reads-did-not-overlap-" + phase + "-writes")
    restore = row["restore"]
    if (
        restore is None
        or restore["status"] != "ok"
        or restore["duration_ms"] is None
        or not restore["evidence_sha256"]
        or not all(restore[k] for k in ("fresh_authority", "old_grant_refused", "old_ticket_refused"))
    ):
        reasons.append("unverified-restore-or-recovered-authority")
    elif row["updates"] and restore["evidence_sha256"] != row["updates"][-1]["evidence_sha256"]:
        reasons.append("restore-evidence-mismatch")
    if row["peak_rss_bytes"] is None or row["proof_sha256"] is None:
        reasons.append("missing-memory-or-raw-proof")
    if reasons:
        return None, reasons
    values = {
        "ack_median_ms": statistics.median(u["ack_ms"] for u in measured),
        "application_bytes_median": statistics.median(u["application_bytes"] for u in measured),
        "application_bytes_per_update": statistics.mean(u["application_bytes"] for u in measured),
        "restore_ms": restore["duration_ms"],
        "peak_rss_bytes": row["peak_rss_bytes"],
    }
    for phase in PHASES:
        updates = [u for u in measured if u["phase"] == phase]
        values[phase + "_ack_median_ms"] = statistics.median(u["ack_ms"] for u in updates)
        values[phase + "_read_p99_ms"] = quantile([r["duration_ms"] for r in row["reads"] if r["phase"] == phase], 0.99)
    return values, []


def within_bounds(metric: dict[str, Any], maximum: float) -> bool:
    return bool(metric["median_paired_ratio"] <= maximum and metric["ratio_of_medians"] <= maximum)


def evaluate(plan: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any]:
    plan = validate_plan(plan)
    keys = set()
    births = set()
    order = {cell: position for position, cell in enumerate(schedule(plan))}
    last_position = -1
    for row in rows:
        validate_row(row, plan)
        key = (row["documents"], row["runtime"], row["workload"], row["cohort"], row["variant"])
        require(key not in keys and row["process_identity"] not in births, "duplicate cohort/process identity")
        position = 2 * order[key[:4]] + row["launch_ordinal"]
        require(position > last_position, "journal contradicts preregistered execution order")
        last_position = position
        keys.add(key)
        births.add(row["process_identity"])
    cells: dict[str, Any] = {}
    for count in plan["document_counts"]:
        for runtime in RUNTIMES:
            for workload in WORKLOADS:
                selected = [
                    r for r in rows if (r["documents"], r["runtime"], r["workload"]) == (count, runtime, workload)
                ]
                indexed = {(r["cohort"], r["variant"]): r for r in selected}
                expected = {(n, v) for n in range(plan["cohorts"]) for v in VARIANTS}
                reasons: list[dict[str, Any]] = []
                if set(indexed) != expected:
                    reasons.append({"reason": "missing-primary-cohorts", "cells": sorted(expected - set(indexed))})
                measured: dict[tuple[int, str], dict[str, float]] = {}
                for pair_key, row in indexed.items():
                    value, failures = observations(row, plan)
                    if value is not None:
                        measured[pair_key] = value
                    if failures:
                        reasons.append({"cohort": pair_key[0], "variant": pair_key[1], "reasons": failures})
                if not reasons:
                    for cohort in range(plan["cohorts"]):
                        left, right = (indexed[cohort, variant] for variant in VARIANTS)
                        if any(
                            a["intent_sha256"] != b["intent_sha256"] or a["evidence_sha256"] != b["evidence_sha256"]
                            for a, b in zip(left["updates"], right["updates"], strict=True)
                        ):
                            reasons.append({"cohort": cohort, "reason": "intent-or-canonical-evidence-mismatch"})
                label = f"{count}/{runtime}/{workload}"
                if reasons:
                    cells[label] = {
                        "status": "incomplete",
                        "reasons": reasons,
                        "metrics": None,
                        "numeric_gates_passed": False,
                    }
                    continue
                names = measured[0, "reference"]
                assert names is not None
                metrics = {
                    name: ratio_summary(
                        [
                            (measured[n, "reference"][name], measured[n, "candidate"][name])
                            for n in range(plan["cohorts"])
                        ],
                        plan["seed"],
                    )
                    for name in names
                }

                # Report each phase separately and use actual workload bytes, so a
                # periodic large write cannot disappear behind a median byte count.
                benefit = (
                    workload != "small-source"
                    or count not in (5000, 10000)
                    or (
                        all(within_bounds(metrics[name], 0.5) for name in ("ack_median_ms", "steady_ack_median_ms"))
                        and within_bounds(metrics["application_bytes_per_update"], 0.2)
                    )
                )
                tails = all(within_bounds(metrics[p + "_read_p99_ms"], 1.2) for p in PHASES)
                recovery = within_bounds(metrics["restore_ms"], 1.2)
                cells[label] = {
                    "status": "complete",
                    "metrics": metrics,
                    "numeric_gates_passed": benefit and tails and recovery,
                    "write_benefit_passed": benefit,
                    "read_tails_passed": tails,
                    "restore_time_passed": recovery,
                    "physical_write_claim": False,
                }
    complete = all(cell["status"] == "complete" for cell in cells.values())
    return {
        "schema": "cigar.durable-update-evaluation.v1",
        "purpose": plan["purpose"],
        "cells": cells,
        "primary_matrix_complete": complete,
        "numeric_gates_passed": plan["purpose"] == "acceptance"
        and complete
        and all(cell["numeric_gates_passed"] for cell in cells.values()),
        "release_qualified": False,
        "inference": (
            "seeded 10000-draw whole-paired-process median-ratio bootstrap; "
            "intervals descriptive, not gate substitutions"
        ),
        "independent_trace_verification": False,
        "artifact_build_verification": False,
        "environment_verification": False,
        "physical_write_metrics": (
            "retain per-update nullable physical bytes; no estimate from logical bytes or database file size"
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--observations", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result: dict[str, Any] = {
        "schema": "cigar.durable-update-evaluation.v1",
        "numeric_gates_passed": False,
        "release_qualified": False,
        "input_validation_failed": True,
    }

    def file_hash(path: Path, maximum: int) -> str:
        require(path.is_file() and path.stat().st_size <= maximum, "unbounded evidence input")
        fingerprint = hashlib.sha256()
        total = 0
        with path.open("rb") as handle:
            while block := handle.read(1024 * 1024):
                total += len(block)
                require(total <= maximum, "evidence input grew beyond bound")
                fingerprint.update(block)
        return fingerprint.hexdigest()

    try:
        plan_hash = file_hash(args.plan, MAX_LINE)
        observation_hash = file_hash(args.observations, MAX_BYTES)
        plan_payload = args.plan.read_bytes()
        require(hashlib.sha256(plan_payload).hexdigest() == plan_hash, "plan changed during reduction")
        plan = validate_plan(decode(plan_payload))
        rows, row_digest = read_rows(args.observations, plan)
        require(row_digest == observation_hash, "observations changed during reduction")
        result = evaluate(plan, rows)
        result["plan_sha256"] = plan_hash
        result["observations_sha256"] = row_digest
        result["input_validation_failed"] = False
        result["inputs_stable"] = (
            file_hash(args.plan, MAX_LINE) == plan_hash and file_hash(args.observations, MAX_BYTES) == row_digest
        )
        result["numeric_gates_passed"] = result["numeric_gates_passed"] and result["inputs_stable"]
    except (ValueError, OSError, UnicodeError, OverflowError, RecursionError) as error:
        result["numeric_gates_passed"] = False
        result["error"] = {"type": type(error).__name__, "message": str(error)}
    with args.output.open("x", encoding="utf8") as handle:
        json.dump(result, handle, sort_keys=True, indent=2, allow_nan=False)
        handle.write("\n")
    raise SystemExit(0 if result["numeric_gates_passed"] else 1)


if __name__ == "__main__":
    main()
