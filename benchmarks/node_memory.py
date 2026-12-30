"""Bounded Node retention diagnostic; never a substitute for endurance qualification.

Use an explicit installed SDK, worker and Node executable. Observations contain
only process/resource measurements and outcome classes, never grant material.
No GC, process replacement, heap profiler or response history is retained.
"""

from __future__ import annotations

import argparse
import json
import hashlib
from pathlib import Path
import platform
import sys
import time

from broker_load import Consumer, PROVENANCE, fixture
from broker_storage import file_hash
from node_schedule import RpcSlots, next_sample_delay


def source_closure(directory):
    """Bind explicit SDK/source bytes without including interpreter bytecode caches."""
    files = {
        str(path.relative_to(directory)): file_hash(path)
        for path in sorted(directory.rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
    }
    if not files:
        raise ValueError("empty source closure")
    return {
        "directory": str(directory),
        "files": files,
        "sha256": hashlib.sha256(
            json.dumps(files, sort_keys=True).encode()
        ).hexdigest(),
    }


def run(args):
    if not 1 <= args.duration <= 3600 or not 0.01 <= args.interval <= 10:
        raise ValueError("diagnostic duration/interval outside registered bounds")
    if args.active_seconds is not None and not 0 < args.active_seconds < args.duration:
        raise ValueError("active boundary must be inside the registered diagnostic")
    if args.rpc_interval is not None and (
        args.mode != "cycle" or args.active_seconds is None
    ):
        raise ValueError("registered RPC slots require a cycle-only active boundary")
    schedule = (
        RpcSlots(args.rpc_interval, args.active_seconds)
        if args.rpc_interval is not None
        else None
    )
    if args.mode == "transport" and (
        args.active_seconds is None or args.active_seconds > 120
    ):
        raise ValueError(
            "transport control requires a bounded 120-second active window"
        )
    if args.vm_summary and (
        sys.platform != "darwin" or args.active_seconds is None or not args.natural_gc
    ):
        raise ValueError(
            "VM summaries require macOS registered cooldown and natural GC"
        )
    if args.output.exists():
        raise ValueError("use a new study destination")
    configuration = json.loads(
        Path(__file__).with_name("broker_load.v1.json").read_text()
    )
    corpus = fixture(configuration, 1)
    if not (args.python_sdk / "cigar_sdk" / "__init__.py").is_file():
        raise ValueError("python-sdk must be an explicit package import root")
    sys.path.insert(0, str(args.python_sdk))
    import cigar_sdk

    if (
        Path(cigar_sdk.__file__).resolve()
        != (args.python_sdk / "cigar_sdk" / "__init__.py").resolve()
    ):
        raise ValueError("host SDK import is not the explicitly selected SDK")
    from cigar_sdk import LocalContextBroker

    args.output.mkdir(parents=True)
    plan = {
        "schema": "cigar.node-memory-diagnostic.v1",
        "qualification": False,
        "mode": args.mode,
        "duration_seconds": args.duration,
        "interval_seconds": args.interval,
        "rpc_interval_seconds": args.rpc_interval,
        "sample_sleep": "next future monotonic slot"
        if schedule
        else "fixed sleep after cycle",
        "active_seconds": args.active_seconds,
        "vm_summary": args.vm_summary,
        "vm_utilities": {
            str(p): file_hash(p) for p in (Path("/usr/bin/vmmap"), Path("/bin/ps"))
        }
        if args.vm_summary
        else {},
        "cooldown_stops_new_cycles_not_sampling": args.active_seconds is not None,
        "node": str(args.node),
        "node_sha256": file_hash(args.node),
        "sdk": str(args.node_sdk),
        "sdk_entry_sha256": file_hash(args.node_sdk / "context-api.js"),
        "worker": str(args.worker),
        "worker_sha256": file_hash(args.worker),
        "python": sys.version,
        "platform": platform.platform(),
        "python_executable": sys.executable,
        "python_executable_sha256": file_hash(Path(sys.executable)),
        "python_host_sdk": source_closure(args.python_sdk / "cigar_sdk"),
        "node_package": source_closure(args.node_sdk.parent),
        "harness": {
            name: file_hash(Path(__file__).with_name(name))
            for name in (
                "node_memory.py",
                "node_schedule.py",
                "node_resources.mjs",
                "node_vm_summary.py",
                "node_gc_resources.mjs",
                "broker_load_actor.mjs",
                "broker_load.py",
                "broker_storage.py",
            )
        },
        "forced_gc": False,
        "natural_gc_observer": args.natural_gc,
        "profiler": False,
        "process_replacement": False,
    }
    (args.output / "plan.json").write_text(json.dumps(plan, indent=2) + "\n")
    actor = None
    with (args.output / "observations.jsonl").open("x") as observations:
        with LocalContextBroker(
            "node-memory-diagnostic", worker_path=args.worker
        ) as broker:
            for source, documents in corpus["documents"].items():
                broker.replace_source(
                    source, broker.source_revision(source), documents, PROVENANCE
                )
            agent = corpus["agents"][0]
            initial = {
                **agent,
                "connection": broker.grant(agent["view"]).export(),
                "call_timeout_ms": 30000,
            }
            stderr_sink = (args.output / "actor-stderr.log").open("xb")
            try:
                actor = Consumer(
                    "node",
                    args.node,
                    args.node_sdk,
                    args.python_sdk,
                    initial,
                    stderr_sink=stderr_sink,
                )
                vm_sampler = None
                vm_records = []
                if args.vm_summary:
                    from node_vm_summary import OwnedVmSampler

                    vm_sampler = OwnedVmSampler(
                        actor.process, args.output / "vm-summaries"
                    )
                start = time.monotonic()
                sequence = 0
                completed_cycles = 0
                last_cycle = None
                control = None
                if args.mode == "transport":
                    control = actor.request({"op": "prepare_transport_control"})
                    with (args.output / "control.jsonl").open("x") as journal:
                        journal.write(
                            json.dumps({"phase": "prepare", **control}) + "\n"
                        )
                    if control.get("status") != "ok":
                        raise RuntimeError("transport control admission failed")
                released = False
                while True:
                    if (args.output / "actor-stderr.log").stat().st_size > 1024 * 1024:
                        raise RuntimeError("diagnostic actor stderr budget exceeded")
                    elapsed = time.monotonic() - start
                    if (
                        control is not None
                        and not released
                        and elapsed >= args.active_seconds
                    ):
                        release = actor.request({"op": "release_transport_control"})
                        with (args.output / "control.jsonl").open("a") as journal:
                            journal.write(
                                json.dumps({"phase": "release", **release}) + "\n"
                            )
                        if release.get("release", {}).get("status") != "ok":
                            raise RuntimeError(
                                "transport control release uncertain or refused"
                            )
                        released = True
                        elapsed = time.monotonic() - start
                    resource = actor.request(
                        {"op": "resources_gc" if args.natural_gc else "resources"}
                    )
                    observations.write(
                        json.dumps(
                            {
                                "sequence": sequence,
                                "elapsed_seconds": elapsed,
                                "phase": "idle"
                                if args.mode == "idle"
                                else (
                                    "cooldown"
                                    if args.active_seconds is not None
                                    and elapsed >= args.active_seconds
                                    else "active"
                                ),
                                "completed_cycles": completed_cycles,
                                "last_cycle": last_cycle,
                                "rpc_schedule": schedule.snapshot()
                                if schedule
                                else None,
                                "transport_control": {
                                    "prepared": control is not None,
                                    "released": released,
                                    "rendered_bytes": control["rendered_bytes"]
                                    if control
                                    else 0,
                                },
                                **resource,
                            }
                        )
                        + "\n"
                    )
                    observations.flush()
                    if vm_sampler is not None:
                        point = (
                            "initial"
                            if sequence == 0
                            else "cooldown"
                            if elapsed >= args.duration
                            else "hot"
                            if elapsed >= args.active_seconds
                            else None
                        )
                        if point is not None and point not in vm_sampler.points:
                            vm_record = vm_sampler.capture(
                                point, resource["resources"]["pid"], elapsed
                            )
                            vm_records.append(vm_record)
                            vm_record["resource_sequence"] = sequence
                            with (args.output / "vm-summaries.jsonl").open(
                                "a"
                            ) as vm_journal:
                                vm_journal.write(json.dumps(vm_record) + "\n")
                    if elapsed >= args.duration:
                        break
                    call_start = time.monotonic() - start
                    admit_cycle = (
                        args.active_seconds is None or call_start < args.active_seconds
                    )
                    if admit_cycle and schedule is not None:
                        admit_cycle = schedule.claim(call_start)
                    if admit_cycle and args.mode == "cycle":
                        result = actor.request({"op": "cycle"})
                        if (
                            result["compile"]["status"] != "ok"
                            or result["forget"]["status"] != "ok"
                        ):
                            raise RuntimeError(
                                "unexpected compile/release diagnostic outcome"
                            )
                    elif admit_cycle and args.mode == "transport":
                        result = actor.request({"op": "transport_control_cycle"})
                        if (
                            result.get("first", {}).get("status") != "ok"
                            or (result.get("second") or {}).get("status") != "ok"
                        ):
                            with (args.output / "control.jsonl").open("a") as journal:
                                journal.write(
                                    json.dumps({"phase": "cycle", **result}) + "\n"
                                )
                            raise RuntimeError(
                                "transport control RPC uncertain or refused"
                            )
                    elif admit_cycle and args.mode == "reconnect":
                        configured = actor.request(
                            {
                                "op": "configure",
                                **agent,
                                "connection": initial["connection"],
                            }
                        )
                        if configured.get("status") != "ok":
                            raise RuntimeError("client reconfiguration failed")
                        result = actor.request({"op": "cycle"})
                        if (
                            result["compile"]["status"] != "ok"
                            or result["forget"]["status"] != "ok"
                        ):
                            raise RuntimeError("unexpected reconfigured-client outcome")
                    if admit_cycle and args.mode != "idle":
                        completed_cycles += 1
                        last_cycle = {
                            "started_seconds": call_start,
                            "completed_seconds": time.monotonic() - start,
                        }
                    sequence += 1
                    time.sleep(
                        next_sample_delay(time.monotonic() - start, args.interval)
                        if schedule
                        else args.interval
                    )
            finally:
                try:
                    if actor is not None:
                        actor.close()
                finally:
                    stderr_sink.close()
    (args.output / "result.json").write_text(
        json.dumps(
            {
                "completed": True,
                "samples": sequence + 1,
                "completed_cycles": completed_cycles,
                "last_cycle": last_cycle,
                "rpc_schedule": schedule.snapshot() if schedule else None,
                "vm_summary_complete": (
                    len(vm_records) == 3
                    and all(
                        record["status"] == "ok" and record.get("utility_stable")
                        for record in vm_records
                    )
                )
                if args.vm_summary
                else None,
                "vm_summary_journal_sha256": file_hash(
                    args.output / "vm-summaries.jsonl"
                )
                if args.vm_summary
                else None,
                "qualification": False,
                "actor_stderr_sha256": file_hash(args.output / "actor-stderr.log"),
                "actor_stderr_bytes": (args.output / "actor-stderr.log").stat().st_size,
                "observations_sha256": file_hash(args.output / "observations.jsonl"),
            },
            indent=2,
        )
        + "\n"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", type=Path, required=True)
    parser.add_argument("--node-sdk", type=Path, required=True)
    parser.add_argument("--python-sdk", type=Path, required=True)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--mode", choices=("idle", "cycle", "reconnect", "transport"), required=True
    )
    parser.add_argument("--duration", type=float, default=60)
    parser.add_argument("--interval", type=float, default=1)
    parser.add_argument("--vm-summary", action="store_true")
    parser.add_argument("--active-seconds", type=float)
    parser.add_argument("--rpc-interval", type=float)
    parser.add_argument("--natural-gc", action="store_true")
    args = parser.parse_args()
    for value in (args.node, args.node_sdk, args.python_sdk, args.worker, args.output):
        if not value.is_absolute():
            parser.error("all paths must be absolute")
    run(args)


if __name__ == "__main__":
    main()
