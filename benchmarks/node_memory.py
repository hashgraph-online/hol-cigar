"""Bounded Node retention diagnostic; never a substitute for endurance qualification.

Use an explicit installed SDK, worker and Node executable. Observations contain
only process/resource measurements and outcome classes, never grant material.
No GC, process replacement, heap profiler or response history is retained.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import sys
import time

from broker_load import Consumer, PROVENANCE, fixture
from broker_storage import file_hash


def run(args):
    if not 1 <= args.duration <= 3600 or not 0.01 <= args.interval <= 10:
        raise ValueError("diagnostic duration/interval outside registered bounds")
    if args.output.exists():
        raise ValueError("use a new study destination")
    configuration = json.loads(Path(__file__).with_name("broker_load.v1.json").read_text())
    corpus = fixture(configuration, 1)
    from cigar_sdk import LocalContextBroker
    args.output.mkdir(parents=True)
    plan = {"schema": "cigar.node-memory-diagnostic.v1", "qualification": False,
            "mode": args.mode, "duration_seconds": args.duration, "interval_seconds": args.interval,
            "node": str(args.node), "node_sha256": file_hash(args.node),
            "sdk": str(args.node_sdk), "sdk_entry_sha256": file_hash(args.node_sdk / "context-api.js"),
            "worker": str(args.worker), "worker_sha256": file_hash(args.worker),
            "python": sys.version, "platform": platform.platform(),
            "forced_gc": False, "profiler": False, "process_replacement": False}
    (args.output / "plan.json").write_text(json.dumps(plan, indent=2) + "\n")
    actor = None
    with (args.output / "observations.jsonl").open("x") as observations:
        with LocalContextBroker("node-memory-diagnostic", worker_path=args.worker) as broker:
            for source, documents in corpus["documents"].items():
                broker.replace_source(source, broker.source_revision(source), documents, PROVENANCE)
            agent = corpus["agents"][0]
            initial = {**agent, "connection": broker.grant(agent["view"]).export(), "call_timeout_ms": 30000}
            try:
                actor = Consumer("node", args.node, args.node_sdk, args.python_sdk, initial)
                start = time.monotonic()
                sequence = 0
                while True:
                    elapsed = time.monotonic() - start
                    resource = actor.request({"op": "resources"})
                    observations.write(json.dumps({"sequence": sequence, "elapsed_seconds": elapsed, **resource}) + "\n")
                    observations.flush()
                    if elapsed >= args.duration:
                        break
                    if args.mode == "cycle":
                        result = actor.request({"op": "cycle"})
                        if result["compile"]["status"] != "ok" or result["forget"]["status"] != "ok":
                            raise RuntimeError("unexpected compile/release diagnostic outcome")
                    elif args.mode == "reconnect":
                        actor.request({"op": "configure", **agent,
                                       "connection": broker.grant(agent["view"]).export()})
                    sequence += 1
                    time.sleep(args.interval)
            finally:
                if actor is not None:
                    actor.close()
    (args.output / "result.json").write_text(json.dumps({"completed": True,
        "samples": sequence + 1, "qualification": False,
        "observations_sha256": file_hash(args.output / "observations.jsonl")}, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", type=Path, required=True)
    parser.add_argument("--node-sdk", type=Path, required=True)
    parser.add_argument("--python-sdk", type=Path, required=True)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mode", choices=("idle", "cycle", "reconnect"), required=True)
    parser.add_argument("--duration", type=float, default=60)
    parser.add_argument("--interval", type=float, default=1)
    args = parser.parse_args()
    for value in (args.node, args.node_sdk, args.python_sdk, args.worker, args.output):
        if not value.is_absolute():
            parser.error("all paths must be absolute")
    run(args)


if __name__ == "__main__":
    main()
