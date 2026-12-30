"""Frozen paired Node retention diagnostics; never endurance qualification."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import random
import shutil
import subprocess
import sys
from typing import Any

MODES = ("idle", "cycle", "reconnect", "transport")
DEFAULT_MODES = ("idle", "cycle", "reconnect")
HARNESSES = (
    "node_memory_compare.py",
    "node_memory.py",
    "node_schedule.py",
    "node_vm_summary.py",
    "node_resources.mjs",
    "node_gc_resources.mjs",
    "broker_load_actor.mjs",
    "broker_load.py",
    "broker_storage.py",
    "shared_views.py",
    "broker_load.v1.json",
)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def source_closure(directory: Path) -> dict[str, Any]:
    files = {
        str(path.relative_to(directory)): digest(path)
        for path in sorted(directory.rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
    }
    if not files or len(files) > 10000:
        raise ValueError("bounded selected SDK closure required")
    return {
        "directory": str(directory),
        "files": files,
        "sha256": hashlib.sha256(
            json.dumps(files, sort_keys=True).encode()
        ).hexdigest(),
    }


def write(path: Path, value: Any) -> None:
    with path.open("x", encoding="utf8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def summarize(
    path: Path,
    mode: str,
    active_seconds: float | None = None,
    rpc_interval: float | None = None,
) -> dict[str, Any]:
    """Descriptive windows and natural extrema; samples are not independent units."""
    if path.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("bounded diagnostic observations required")
    samples = []
    for line in path.read_text().splitlines():
        row = json.loads(line)
        if row.get("status") != "ok" or type(row.get("resources")) is not dict:
            raise ValueError("failed resource observation")
        samples.append(
            {
                "elapsed_seconds": row["elapsed_seconds"],
                **{
                    key: row[key]
                    for key in (
                        "phase",
                        "completed_cycles",
                        "last_cycle",
                        "transport_control",
                        "rpc_schedule",
                    )
                    if key in row
                },
                **row["resources"],
            }
        )
    if len(samples) < 4 or any(
        sample.get("schema") != "cigar.node-resources.v1" for sample in samples
    ):
        raise ValueError("missing bounded resource observations")
    pids = {sample["pid"] for sample in samples}
    if len(pids) != 1:
        raise ValueError("process replacement or retained harness evidence")
    for sample in samples:
        expected = {"tickets": 0, "contexts": 0, "rendered_bytes": 0}
        if mode == "transport":
            control = sample.get("transport_control")
            if (
                type(control) is not dict
                or set(control) != {"prepared", "released", "rendered_bytes"}
                or control["prepared"] is not True
                or type(control["released"]) is not bool
                or type(control["rendered_bytes"]) is not int
                or not 0 < control["rendered_bytes"] <= 1024 * 1024
                or control["released"] != (sample.get("phase") == "cooldown")
            ):
                raise ValueError("unproved transport control lifecycle")
            if not control["released"]:
                expected = {
                    "tickets": 1,
                    "contexts": 1,
                    "rendered_bytes": control["rendered_bytes"],
                }
            if (
                control["rendered_bytes"]
                != samples[0]["transport_control"]["rendered_bytes"]
            ):
                raise ValueError("transport control payload identity changed")
        if sample["harness"] != expected:
            raise ValueError("process replacement or retained harness evidence")
    if mode == "transport" and (
        samples[0].get("phase") != "active" or samples[-1].get("phase") != "cooldown"
    ):
        raise ValueError("transport control lacks admission or release observations")
    elapsed = [sample["elapsed_seconds"] for sample in samples]
    if any(b <= a for a, b in zip(elapsed, elapsed[1:])):
        raise ValueError("nonmonotonic observations")
    gc = [sample.get("natural_gc") for sample in samples]
    if any(value is not None for value in gc):
        if any(type(value) is not dict for value in gc):
            raise ValueError("partial natural GC observation")
        gc_values = [value for value in gc if isinstance(value, dict)]
        for value in gc_values:
            if value["schema"] != "cigar.node-natural-gc.v1" or value["forced"] != 0:
                raise ValueError("forced or unsupported GC observation")
            if value["observer_closed"] or value["oversized_batches"] != 0:
                raise ValueError("GC observer pressure or closure")
        if any(b["entries"] < a["entries"] for a, b in zip(gc_values, gc_values[1:])):
            raise ValueError("GC counter regression")
    phases: dict[str, list[dict[str, Any]]] = {}
    if any("completed_cycles" in sample for sample in samples):
        for index, sample in enumerate(samples):
            if not all(
                key in sample for key in ("completed_cycles", "phase", "last_cycle")
            ):
                raise ValueError("partial traffic boundary observations")
            count = sample["completed_cycles"]
            phase = sample["phase"]
            if (
                type(count) is not int
                or not 0 <= count <= 2**53 - 1
                or phase not in ("active", "cooldown", "idle")
            ):
                raise ValueError("invalid traffic observations")
            if mode == "idle" and (count != 0 or phase != "idle"):
                raise ValueError("idle traffic detected")
            last = sample["last_cycle"]
            schedule = sample.get("rpc_schedule")
            if schedule is not None or rpc_interval is not None:
                if (
                    mode != "cycle"
                    or active_seconds is None
                    or rpc_interval is None
                    or type(schedule) is not dict
                    or set(schedule)
                    != {"period_seconds", "last_slot", "admitted", "missed"}
                    or schedule["period_seconds"] != rpc_interval
                    or any(
                        type(schedule[k]) is not int
                        for k in ("last_slot", "admitted", "missed")
                    )
                    or schedule["admitted"] != count
                    or schedule["missed"] < 0
                    or schedule["last_slot"] < -1
                    or schedule["admitted"] + schedule["missed"]
                    != schedule["last_slot"] + 1
                ):
                    raise ValueError("unproved registered RPC slot accounting")
                if last is not None and schedule["last_slot"] != math.floor(
                    last["started_seconds"] / rpc_interval
                ):
                    raise ValueError(
                        "admission time disagrees with registered RPC slot"
                    )
            if count == 0:
                if last is not None:
                    raise ValueError("cycle timing without completed cycle")
            elif (
                type(last) is not dict
                or set(last) != {"started_seconds", "completed_seconds"}
                or not 0
                <= last["started_seconds"]
                <= last["completed_seconds"]
                <= sample["elapsed_seconds"]
            ):
                raise ValueError("invalid completed cycle interval")
            if active_seconds is not None and mode != "idle":
                if phase != (
                    "active"
                    if sample["elapsed_seconds"] < active_seconds
                    else "cooldown"
                ):
                    raise ValueError("phase disagrees with registered boundary")
                if last is not None and last["started_seconds"] >= active_seconds:
                    raise ValueError("cycle dispatched after registered boundary")
            if index:
                previous = samples[index - 1]
                if not 0 <= count - previous["completed_cycles"] <= 1:
                    raise ValueError("cycle counter regression or jump")
                if previous["phase"] == "cooldown" and (
                    phase != "cooldown" or count != previous["completed_cycles"]
                ):
                    raise ValueError("new cycle after cooldown")
            phases.setdefault(phase, []).append(sample)
    quarter = max(1, len(samples) // 4)
    import statistics

    metrics = {}
    for key in ("rss", "heapUsed", "heapTotal", "external", "arrayBuffers"):
        values = [sample["memory_bytes"][key] for sample in samples]
        metrics[key] = {
            "initial_bytes": values[0],
            "final_bytes": values[-1],
            "min_bytes": min(values),
            "max_bytes": max(values),
            "early_quarter_median_bytes": statistics.median(values[:quarter]),
            "late_quarter_median_bytes": statistics.median(values[-quarter:]),
        }
    return {
        "samples": len(samples),
        "elapsed_seconds": elapsed[-1],
        "pid": next(iter(pids)),
        "successful_cycles": samples[-1].get(
            "completed_cycles", 0 if mode == "idle" else len(samples) - 1
        ),
        "metrics": metrics,
        "phases": {
            name: {
                "samples": len(rows),
                "first_elapsed_seconds": rows[0]["elapsed_seconds"],
                "last_elapsed_seconds": rows[-1]["elapsed_seconds"],
                "first_cycles": rows[0]["completed_cycles"],
                "last_cycles": rows[-1]["completed_cycles"],
                "final_memory_bytes": rows[-1]["memory_bytes"],
                "final_natural_gc": rows[-1].get("natural_gc"),
            }
            for name, rows in phases.items()
        },
        "resource_names": sorted(
            {name for sample in samples for name in sample["active_resources"]}
        ),
        "resource_maxima": {
            name: max(sample["active_resources"].get(name, 0) for sample in samples)
            for name in sorted(
                {name for sample in samples for name in sample["active_resources"]}
            )
        },
        "natural_heap_decreases": sum(
            b["memory_bytes"]["heapUsed"] < a["memory_bytes"]["heapUsed"]
            for a, b in zip(samples, samples[1:])
        ),
        "natural_gc_final": samples[-1].get("natural_gc"),
        "independent_samples": False,
        "root_cause_confirmed": False,
        "release_qualified": False,
    }


def run(args: argparse.Namespace) -> None:
    if (
        not 5 <= args.duration <= 1800
        or not 0.01 <= args.interval <= 1
        or not 0 <= args.seed <= 2**32 - 1
    ):
        raise ValueError("bounded diagnostic registration required")
    if args.active_seconds is not None and not 0 < args.active_seconds < args.duration:
        raise ValueError("active boundary must be inside registered duration")
    if (
        not args.modes
        or len(set(args.modes)) != len(args.modes)
        or any(mode not in MODES for mode in args.modes)
    ):
        raise ValueError("explicit unique supported modes required")
    if "transport" in args.modes and (
        args.active_seconds is None or not 0 < args.active_seconds <= 120
    ):
        raise ValueError("transport control needs a bounded active window")
    if args.rpc_interval is not None:
        from node_schedule import RpcSlots

        if args.modes != ["cycle"] or args.active_seconds is None:
            raise ValueError("registered RPC slots require cycle-only comparison")
        RpcSlots(args.rpc_interval, args.active_seconds)
    if not args.variants or len(set(args.variants)) != len(args.variants):
        raise ValueError("explicit unique SDK variants required")
    for path in (
        args.node,
        args.worker,
        args.python_sdk,
        args.reference_sdk,
        args.candidate_sdk,
        args.output,
    ):
        if not path.is_absolute():
            raise ValueError("absolute input/output paths required")
    args.output.mkdir(parents=True, exist_ok=False)
    harness = args.output / "harness"
    harness.mkdir()
    for name in HARNESSES:
        shutil.copy2(Path(__file__).with_name(name), harness / name)
    worker = args.output / "cigar-context-worker"
    shutil.copy2(args.worker, worker)
    python_sdk = args.output / "python-sdk"
    python_sdk.mkdir()
    shutil.copytree(
        args.python_sdk / "cigar_sdk",
        python_sdk / "cigar_sdk",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    node_sdks = {}
    for variant, selected in (
        ("reference", args.reference_sdk),
        ("candidate", args.candidate_sdk),
    ):
        package = args.output / ("node-" + variant)
        package.mkdir()
        shutil.copytree(selected, package / "dist")
        # The selected compiled module closure and exact package identity are bound.
        # Native assets are excluded here because every call uses the same explicit worker.
        shutil.copy2(selected.parent / "package.json", package / "package.json")
        node_sdks[variant] = package / "dist"
    order = [(variant, mode) for variant in args.variants for mode in args.modes]
    random.Random(args.seed).shuffle(order)
    plan = {
        "schema": "cigar.node-memory-comparison.v1",
        "purpose": "development",
        "release_qualified": False,
        "duration_seconds": args.duration,
        "interval_seconds": args.interval,
        "natural_gc_observer": args.natural_gc,
        "active_seconds": args.active_seconds,
        "vm_summary": args.vm_summary,
        "vm_utilities": {
            str(p): digest(p) for p in (Path("/usr/bin/vmmap"), Path("/bin/ps"))
        }
        if args.vm_summary
        else {},
        "modes": args.modes,
        "variants": args.variants,
        "rpc_interval_seconds": args.rpc_interval,
        "seed": args.seed,
        "order": order,
        "node": {"path": str(args.node), "sha256": digest(args.node)},
        "python": {"path": sys.executable, "sha256": digest(Path(sys.executable))},
        "worker": {"path": str(worker), "sha256": digest(worker)},
        "host_sdk": source_closure(python_sdk / "cigar_sdk"),
        "node_sdks": {
            name: source_closure(path.parent) for name, path in node_sdks.items()
        },
        "harness": {name: digest(harness / name) for name in HARNESSES},
        "forced_gc": False,
        "profiler": False,
        "process_replacement_within_treatment": False,
        "scope": "same worker/Node/host SDK/fixture; six fresh diagnostic processes, not endurance",
        "cadence": "one resource RPC per cycle plus registered sleep; actual call counts differ with SDK latency",
        "reconnect": "reconfigure same grant then compile/forget; not grant churn; each RPC already reconnects",
        "archive_install_verified": False,
        "isolated_host": False,
        "inference": "natural resource/extrema/descriptive windows only; no independent-sample CI or root cause from RSS",
    }
    write(args.output / "plan.json", plan)
    observations = []
    for ordinal, (variant, mode) in enumerate(order):
        study = args.output / f"{ordinal}-{variant}-{mode}"
        command = [
            sys.executable,
            str(harness / "node_memory.py"),
            "--node",
            str(args.node),
            "--node-sdk",
            str(node_sdks[variant]),
            "--python-sdk",
            str(python_sdk),
            "--worker",
            str(worker),
            "--output",
            str(study),
            "--mode",
            mode,
            "--duration",
            str(args.duration),
            "--interval",
            str(args.interval),
        ]
        if args.active_seconds is not None:
            command.extend(["--active-seconds", str(args.active_seconds)])
        if args.rpc_interval is not None:
            command.extend(["--rpc-interval", str(args.rpc_interval)])
        if args.vm_summary:
            command.append("--vm-summary")
        if args.natural_gc:
            command.append("--natural-gc")
        with (
            (args.output / f"{ordinal}-stdout.log").open("xb") as stdout,
            (args.output / f"{ordinal}-stderr.log").open("xb") as stderr,
        ):
            try:
                process = subprocess.run(
                    command, stdout=stdout, stderr=stderr, timeout=args.duration + 120
                )
                status = "ok" if process.returncode == 0 else "error"
            except subprocess.TimeoutExpired:
                status = "unknown"
        observation: dict[str, Any] = {
            "ordinal": ordinal,
            "variant": variant,
            "mode": mode,
            "status": status,
            "command": command,
            "mutation_retry": False,
        }
        if status == "ok":
            observation["summary"] = summarize(
                study / "observations.jsonl",
                mode,
                args.active_seconds,
                args.rpc_interval,
            )
            observation["observations_sha256"] = digest(study / "observations.jsonl")
            diagnostic_result = json.loads((study / "result.json").read_text())
            observation["vm_summary_complete"] = diagnostic_result.get(
                "vm_summary_complete"
            )
            observation["vm_summary_journal_sha256"] = diagnostic_result.get(
                "vm_summary_journal_sha256"
            )
        observations.append(observation)
        write(args.output / f"{ordinal}-receipt.json", observation)
        print(f"finished {variant} {mode}: {status}", flush=True)
    stable = (
        digest(worker) == plan["worker"]["sha256"]
        and digest(args.node) == plan["node"]["sha256"]
    )
    stable = stable and all(
        digest(Path(path)) == value for path, value in plan["vm_utilities"].items()
    )
    stable = stable and source_closure(python_sdk / "cigar_sdk") == plan["host_sdk"]
    stable = stable and all(
        source_closure(path.parent) == plan["node_sdks"][name]
        for name, path in node_sdks.items()
    )
    stable = stable and all(
        digest(harness / name) == plan["harness"][name] for name in HARNESSES
    )
    write(
        args.output / "result.json",
        {
            "schema": "cigar.node-memory-comparison-result.v1",
            "observations": observations,
            "inputs_stable": stable,
            "all_primary_treatments_completed": all(
                row["status"] == "ok" for row in observations
            ),
            "all_vm_summaries_complete": all(
                row.get("vm_summary_complete") is True for row in observations
            )
            if args.vm_summary
            else None,
            "root_cause_confirmed": False,
            "release_qualified": False,
        },
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "node",
        "worker",
        "python-sdk",
        "reference-sdk",
        "candidate-sdk",
        "output",
    ):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--duration", type=float, default=120)
    parser.add_argument("--interval", type=float, default=0.01)
    parser.add_argument("--seed", type=int, default=1501)
    parser.add_argument("--vm-summary", action="store_true")
    parser.add_argument("--active-seconds", type=float)
    parser.add_argument("--rpc-interval", type=float)
    parser.add_argument(
        "--variants",
        nargs="+",
        choices=("reference", "candidate"),
        default=["reference", "candidate"],
    )
    parser.add_argument(
        "--modes", nargs="+", choices=MODES, default=list(DEFAULT_MODES)
    )
    parser.add_argument("--natural-gc", action="store_true")
    run(parser.parse_args())


if __name__ == "__main__":
    main()
