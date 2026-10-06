"""Two-condition sampler-cadence diagnostic, not SDK or release qualification."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import sys
from typing import Any

from node_memory_compare import HARNESSES, digest, write


def execution_identity(plan: dict[str, Any]) -> dict[str, Any]:
    return {
        "worker": plan["worker"]["sha256"],
        "node": plan["node"]["sha256"],
        "host_sdk": plan["host_sdk"]["files"],
        "node_sdk": plan["node_sdks"]["candidate"]["files"],
        "harness": plan["harness"],
    }


def decision(conditions: list[dict[str, Any]], expected_slots: int) -> dict[str, Any]:
    if len(conditions) != 2 or {c.get("name") for c in conditions} != {
        "dense",
        "sparse",
    }:
        raise ValueError("exact registered condition pair required")
    by_name = {c["name"]: c for c in conditions}
    interpretable = all(
        c.get("completed") is True
        and c.get("slots") == list(range(expected_slots))
        and c.get("missed") == 0
        for c in conditions
    )
    if not interpretable:
        return {
            "status": "uninterpretable",
            "reason": "missing condition or unmatched admission slots",
            "root_cause_confirmed": False,
            "release_qualified": False,
        }
    deltas = {}
    for key in ("hot_heap_bytes", "hot_nursery_bytes", "late_rss_bytes"):
        values = [by_name[name][key] for name in ("dense", "sparse")]
        if any(
            type(v) not in (int, float) or not math.isfinite(v) or v < 0 for v in values
        ):
            raise ValueError("invalid measured endpoint")
        deltas[key] = values[0] - values[1]
    return {
        "status": "sampler_effect_at_threshold"
        if max(deltas.values()) >= 16 * 2**20
        else "not_observed_at_threshold",
        "dense_minus_sparse_bytes": deltas,
        "threshold_bytes": 16 * 2**20,
        "root_cause_confirmed": False,
        "release_qualified": False,
        "single_pair_not_statistical_evidence": True,
    }


def project(study: Path, name: str, active: float, duration: float) -> dict[str, Any]:
    result = json.loads((study / "result.json").read_text())
    observation = result["observations"][0]
    if not result["inputs_stable"] or observation["status"] != "ok":
        return {"name": name, "completed": False}
    path = study / "0-candidate-cycle/observations.jsonl"
    if path.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("bounded raw journal required")
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    hot = next(row for row in rows if row["phase"] == "cooldown")
    if not active <= hot["elapsed_seconds"] <= active + 1.5:
        return {"name": name, "completed": False}
    last = rows[-1]["rpc_schedule"]
    slots = []
    for index, row in enumerate(rows):
        if index and row["completed_cycles"] > rows[index - 1]["completed_cycles"]:
            slots.append(row["rpc_schedule"]["last_slot"])
    late = [
        row["resources"]["memory_bytes"]["rss"]
        for row in rows
        if row["elapsed_seconds"] >= duration * 0.75
    ]
    return {
        "name": name,
        "completed": True,
        "slots": slots,
        "missed": last["missed"],
        "samples": len(rows),
        "cycles": last["admitted"],
        "hot_elapsed_seconds": hot["elapsed_seconds"],
        "hot_heap_bytes": hot["resources"]["memory_bytes"]["heapTotal"],
        "hot_nursery_bytes": next(
            s["size_bytes"]
            for s in hot["resources"]["natural_gc"]["spaces"]
            if s["name"] == "new_space"
        ),
        "late_rss_bytes": statistics.median(late),
        "journal_sha256": digest(path),
    }


def run(args: argparse.Namespace) -> None:
    if (
        args.output.exists()
        or not 5 <= args.duration <= 600
        or not 1 <= args.active_seconds < args.duration
    ):
        raise ValueError("new bounded registered study required")
    if not args.active_seconds.is_integer():
        raise ValueError("integer one-second admission-slot window required")
    args.output.mkdir(parents=True)
    harness = args.output / "harness"
    harness.mkdir()
    for name in (*HARNESSES, "node_sampling_compare.py"):
        shutil.copy2(Path(__file__).with_name(name), harness / name)
    order = [("dense", 0.025), ("sparse", 1.0)]
    random.Random(args.seed).shuffle(order)
    plan = {
        "schema": "cigar.node-sampling-comparison.v1",
        "purpose": "development",
        "seed": args.seed,
        "duration_seconds": args.duration,
        "active_seconds": args.active_seconds,
        "rpc_period_seconds": 1.0,
        "order": order,
        "criterion": "same complete admission slots; dense-minus-sparse >=16MiB at matched hot heap/nursery or late wall-quarter RSS",
        "failure_rule": "unmatched or incomplete condition is uninterpretable; no retries",
        "harness": {
            name: digest(harness / name)
            for name in (*HARNESSES, "node_sampling_compare.py")
        },
        "worker_sha256": digest(args.worker),
        "node_sha256": digest(args.node),
        "release_qualified": False,
        "root_cause_confirmed": False,
    }
    write(args.output / "plan.json", plan)
    conditions = []
    identities = []
    for ordinal, (name, interval) in enumerate(order):
        study = args.output / name
        command = [sys.executable, str(harness / "node_memory_compare.py")]
        for option in (
            "node",
            "worker",
            "python_sdk",
            "reference_sdk",
            "candidate_sdk",
        ):
            command.extend(
                ["--" + option.replace("_", "-"), str(getattr(args, option))]
            )
        command.extend(
            [
                "--output",
                str(study),
                "--duration",
                str(args.duration),
                "--active-seconds",
                str(args.active_seconds),
                "--interval",
                str(interval),
                "--rpc-interval",
                "1",
                "--variants",
                "candidate",
                "--modes",
                "cycle",
                "--natural-gc",
                "--seed",
                str(args.seed),
            ]
        )
        with (
            (args.output / f"{name}-stdout.log").open("xb") as stdout,
            (args.output / f"{name}-stderr.log").open("xb") as stderr,
        ):
            try:
                exit_code = subprocess.run(
                    command, stdout=stdout, stderr=stderr, timeout=args.duration + 180
                ).returncode
            except subprocess.TimeoutExpired:
                exit_code = None
        condition = {"name": name, "completed": False}
        if exit_code == 0:
            try:
                condition = project(study, name, args.active_seconds, args.duration)
                identities.append(
                    execution_identity(json.loads((study / "plan.json").read_text()))
                )
            except (ValueError, KeyError, StopIteration, OSError) as error:
                condition["completed"] = False
                condition["projection_error_kind"] = type(error).__name__
        condition["command"] = command
        condition["exit_code"] = exit_code
        conditions.append(condition)
        print(f"finished {name}: {condition['completed']}", flush=True)
        if exit_code is None:
            conditions.extend(
                {
                    "name": future_name,
                    "completed": False,
                    "not_started_after_unknown": True,
                }
                for future_name, _ in order[ordinal + 1 :]
            )
            break
    stable = all(
        digest(harness / name) == value for name, value in plan["harness"].items()
    )
    same_execution = len(identities) == 2 and identities[0] == identities[1]
    write(
        args.output / "result.json",
        {
            "conditions": conditions,
            "harness_stable": stable,
            "execution_closures_equal": same_execution,
            "decision": decision(conditions, int(args.active_seconds))
            if stable and same_execution
            else {
                "status": "uninterpretable",
                "reason": "changed or incomplete execution closure",
            },
            "release_qualified": False,
            "root_cause_confirmed": False,
        },
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in (
        "node",
        "worker",
        "python-sdk",
        "reference-sdk",
        "candidate-sdk",
        "output",
    ):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--duration", type=float, default=300)
    parser.add_argument("--active-seconds", type=float, default=120)
    parser.add_argument("--seed", type=int, default=1504)
    run(parser.parse_args())
