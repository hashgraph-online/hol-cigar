"""Bounded durable phase diagnostic. Debug/contended results are never release gates."""

from __future__ import annotations

import argparse
import importlib
import json
from pathlib import Path
import platform
import sys
import time

from broker_storage import file_hash
from node_memory import source_closure

PROVENANCE = {
    "authority": "phase-fixture",
    "upstream_revision": "one",
    "observed_at_ms": 1,
    "valid_until_ms": None,
    "origin": "host",
    "derived_from": [],
}


def run(args):
    if (
        not all(1 <= count <= 10000 for count in args.counts)
        or not 1 <= args.samples <= 16
    ):
        raise ValueError("phase diagnostic fixture outside bounds")
    if args.output.exists():
        raise ValueError("use a fresh study directory")
    sys.path.insert(0, str(args.python_sdk))
    sdk = importlib.import_module("cigar_sdk")
    if (
        Path(sdk.__file__).resolve()
        != (args.python_sdk / "cigar_sdk/__init__.py").resolve()
    ):
        raise ValueError("SDK import does not match explicit input")
    args.output.mkdir(parents=True)
    plan = {
        "schema": "cigar.storage-phase-diagnostic.v1",
        "release_qualification": False,
        "worker": str(args.worker),
        "worker_sha256": file_hash(args.worker),
        "native_source": source_closure(Path(__file__).resolve().parents[1] / "crates/cigar-context/src"),
        "harness_sha256": file_hash(Path(__file__)),
        "build_profile": args.build_profile,
        "storage_mode": args.storage_mode,
        "python_sdk": source_closure(args.python_sdk / "cigar_sdk"),
        "python": sys.version,
        "platform": platform.platform(),
        "counts": args.counts,
        "samples": args.samples,
        "warmup_updates": 2,
        "logical_payload_bytes_are_not_physical_writes": True,
    }
    (args.output / "plan.json").write_text(json.dumps(plan, indent=2) + "\n")
    with (args.output / "observations.jsonl").open("x") as transcript:
        for count in args.counts:
            with sdk.LocalContextBroker(
                "phase-fixture",
                worker_path=args.worker,
                graph={"max_documents": count + 1},
                storage={
                    "directory": str(args.output / f"store-{count}"),
                    "create_directory": True,
                },
                **({"storage_mode": args.storage_mode} if args.storage_mode != "sqlite-checkpoint.v1" else {}),
            ) as broker:
                if (
                    "storage_diagnostics.v1"
                    not in broker.capabilities()["capabilities"]
                ):
                    raise ValueError("worker lacks phase diagnostics")
                documents = [
                    {
                        "id": f"doc-{index:05d}",
                        "source": "corpus",
                        "text": f"Document {index:05d}. " + "Measured fixture. " * 8,
                    }
                    for index in range(count)
                ]
                broker.replace_source(
                    "corpus", broker.source_revision("corpus"), documents, PROVENANCE
                )
                del documents
                for index in range(args.samples + 2):
                    expected = broker.source_revision("small")
                    started = time.perf_counter()
                    broker.replace_source(
                        "small",
                        expected,
                        [
                            {
                                "id": "small-document",
                                "source": "small",
                                "text": f"Revision {index}. Small fixture update.",
                            }
                        ],
                        PROVENANCE,
                    )
                    elapsed = (time.perf_counter() - started) * 1000
                    diagnostics = broker.storage_diagnostics()
                    observation = {
                        "documents": count + 1,
                        "update": index,
                        "warmup": index < 2,
                        "durable_ack_ms": elapsed,
                        "diagnostics": diagnostics,
                    }
                    transcript.write(json.dumps(observation) + "\n")
                    transcript.flush()
    (args.output / "result.json").write_text(
        json.dumps(
            {
                "completed": True,
                "release_qualification": False,
                "observations_sha256": file_hash(args.output / "observations.jsonl"),
            },
            indent=2,
        )
        + "\n"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python-sdk", type=Path, required=True)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--build-profile", choices=("debug", "release"), required=True)
    parser.add_argument("--storage-mode", choices=("sqlite-checkpoint.v1", "sqlite-rows.v1"), default="sqlite-checkpoint.v1")
    parser.add_argument("--counts", nargs="+", type=int, default=[100, 1000])
    parser.add_argument("--samples", type=int, default=5)
    args = parser.parse_args()
    if not all(
        path.is_absolute() for path in (args.python_sdk, args.worker, args.output)
    ):
        parser.error("absolute input/output paths required")
    run(args)


if __name__ == "__main__":
    main()
