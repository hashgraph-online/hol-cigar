"""Bounded development producer for the matched durability reducer.

Separate fresh Python/Node host processes consume explicit SDKs and workers.
This producer deliberately cannot run an acceptance study: archive installs,
independent full-state/edge replay, storage-pressure and maintenance witnesses,
physical writes and historical logical instrumentation remain separate gates.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
from typing import Any

from durable_update_evidence import (
    DURABILITY,
    PHASES,
    RUNTIMES,
    decode,
    evaluate,
    first_variant,
    require,
    schedule,
    validate_plan,
    validate_row,
)
from durable_update_snapshot import expectation, retention
from durable_update_ownership import run_actor

MAX_PROOF = 64 * 1024 * 1024


def encoded(value: Any) -> bytes:
    return (
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
        + b"\n"
    )


def sha(value: Any) -> str:
    return hashlib.sha256(encoded(value)).hexdigest()


def file_hash(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def document_digest(node: str, source: str, text: str, start_line: int) -> str:
    # Native Document serde field order and cigar.document.v1 SHA-256 domain.
    payload = json.dumps(
        {"id": node, "source": source, "text": text, "start_line": start_line},
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()
    return hashlib.sha256(b"cigar.document.v1\x00" + payload).hexdigest()


def closure(directory: Path) -> dict[str, Any]:
    require(
        directory.is_absolute() and directory.is_dir(),
        "explicit SDK directory required",
    )
    files = {
        path.relative_to(directory).as_posix(): file_hash(path)
        for path in sorted(directory.rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
    }
    require(bool(files) and len(files) <= 10000, "SDK closure outside bound")
    return {"directory": str(directory), "files": files, "sha256": sha(files)}


def fixture(count: int) -> list[dict[str, Any]]:
    require(
        type(count) is int and 1 <= count <= 1000, "development corpus outside bound"
    )
    return [
        {
            "id": f"doc-{index:05d}",
            "source": "corpus",
            "text": f"Fixture {index:05d}. " + "Durable evidence. " * 8,
        }
        for index in range(count)
    ]


def intents(
    documents: list[dict[str, Any]], workload: str, updates: int
) -> list[dict[str, Any]]:
    require(
        workload in ("small-source", "one-percent") and 12 <= updates <= 16,
        "development schedule outside bound",
    )
    changed = max(1, len(documents) // 100)
    result: list[dict[str, Any]] = []
    for index in range(2 + 3 * updates):
        source = "small" if workload == "small-source" else "corpus"
        upserts = (
            [
                {
                    "id": "small",
                    "source": "small",
                    "text": f"Small fixture revision {index:05d}.",
                }
            ]
            if source == "small"
            else [
                {**document, "text": f"Revision {index:05d}. " + document["text"]}
                for document in documents[:changed]
            ]
        )
        result.append(
            {
                "index": index,
                "phase": "warmup" if index < 2 else PHASES[(index - 2) // updates],
                "source": source,
                "upserts": upserts,
                "removed": [],
                "provenance": {
                    "authority": "durable-fixture",
                    "upstream_revision": f"update-{index}",
                    "observed_at_ms": 1,
                    "valid_until_ms": None,
                    "origin": "host",
                    "derived_from": [],
                },
            }
        )
    return result


def canonical_evidence(value: Any) -> dict[str, Any]:
    """Normalize only explicitly transient epochs/versions of graph routing.

    Raw proofs remain intact. This projection is not an independent edge decoder
    or a truth oracle; unexpected citation/provenance shapes fail closed.
    """
    require(
        type(value) is dict and set(value) == {"documents", "sources"},
        "invalid observed evidence",
    )
    documents = value["documents"]
    sources = value["sources"]
    require(
        type(documents) is list and len(documents) <= 1001,
        "unbounded observed documents",
    )
    require(
        type(sources) is dict and set(sources) == {"corpus", "small"},
        "unexpected observed sources",
    )
    seen = set()
    normalized = []
    for document in documents:
        require(
            type(document) is dict and set(document) == {"text", "citation"},
            "invalid observed document",
        )
        citation = document["citation"]
        require(
            type(citation) is dict
            and set(citation)
            == {"node_id", "source", "document_digest", "start_line", "end_line"},
            "invalid citation shape",
        )
        node, source, text = citation["node_id"], citation["source"], document["text"]
        require(
            type(node) is str and re.fullmatch(r"[!-~]{1,128}", node) is not None,
            "invalid bounded citation ID",
        )
        require(node not in seen, "duplicate observed citation")
        require(source in ("corpus", "small"), "unexpected citation source")
        require(
            type(text) is str
            and bool(text.strip())
            and len(text.encode("utf8")) <= 1024 * 1024,
            "invalid bounded observed text",
        )
        require(
            type(citation["start_line"]) is int
            and 1 <= citation["start_line"] <= 2**53 - 1
            and type(citation["end_line"]) is int
            and citation["start_line"] <= citation["end_line"] <= 2**53 - 1,
            "invalid citation line bounds",
        )
        line_count = len(text.split("\n")) - int(text.endswith("\n"))
        require(
            citation["end_line"] == citation["start_line"] + line_count - 1,
            "full-text line framing differs",
        )
        require(
            citation["document_digest"]
            == document_digest(node, source, text, citation["start_line"]),
            "native document SHA-256 differs from full text/citation",
        )
        seen.add(citation["node_id"])
        normalized.append(document)
    normalized_sources = {}
    for source, record in sources.items():
        require(
            type(record) is dict and set(record) == {"revision", "provenance"},
            "invalid observed source",
        )
        revision = record["revision"]
        require(
            type(revision) is dict and set(revision) == {"epoch", "version"},
            "invalid revision shape",
        )
        require(
            type(revision["version"]) is str
            and re.fullmatch(r"0|[1-9][0-9]{0,19}", revision["version"]) is not None
            and int(revision["version"]) <= 2**64 - 1,
            "invalid exact decimal revision",
        )
        require(
            type(revision["epoch"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", revision["epoch"]) is not None,
            "invalid transient epoch",
        )
        provenance = record["provenance"]
        if provenance is not None:
            require(
                type(provenance) is dict
                and set(provenance)
                == {
                    "authority",
                    "upstream_revision",
                    "observed_at_ms",
                    "valid_until_ms",
                    "origin",
                    "derived_from",
                }
                and provenance["derived_from"] == [],
                "unexpected lineage in no-edge fixture",
            )
            require(
                all(
                    type(provenance[key]) is str
                    and 1 <= len(provenance[key].encode("utf8")) <= 2048
                    and not any(ord(c) < 32 or ord(c) == 127 for c in provenance[key])
                    for key in ("authority", "upstream_revision")
                ),
                "invalid provenance labels",
            )
            require(
                type(provenance["observed_at_ms"]) is int
                and 0 <= provenance["observed_at_ms"] <= 2**53 - 1,
                "invalid observed wall time",
            )
            expiry = provenance["valid_until_ms"]
            require(
                expiry is None
                or type(expiry) is int
                and provenance["observed_at_ms"] < expiry <= 2**53 - 1,
                "invalid provenance expiry",
            )
            require(provenance["origin"] == "host", "unexpected fixture origin")
        normalized_sources[source] = {
            "version": revision["version"],
            "provenance": provenance,
        }
    return {
        "documents": sorted(normalized, key=lambda d: d["citation"]["node_id"]),
        "sources": normalized_sources,
    }


def project(
    raw: dict[str, Any],
    cell: tuple[int, str, str, int],
    variant: str,
    plan: dict[str, Any],
    ordinal: int,
    proof_hash: str,
) -> dict[str, Any]:
    count, runtime, workload, cohort = cell
    registered = intents(fixture(count), workload, plan["updates_per_phase"])
    updates = []
    for index, record in enumerate(raw["updates"]):
        require(record["index"] == index, "raw update order changed")
        intent = registered[index]
        expected_intent = {
            "source": intent["source"],
            "expected_version": str(index if workload == "small-source" else index + 1),
            "upserts": intent["upserts"],
            "removed": intent["removed"],
            "provenance": intent["provenance"],
        }
        require(
            record["intent"] == expected_intent and record["phase"] == intent["phase"],
            "actor measured an unregistered intent/precondition",
        )
        observation = {
            key: record[key]
            for key in (
                "index",
                "phase",
                "status",
                "ack_ms",
                "started_ns",
                "finished_ns",
                "application_bytes",
                "physical_write_bytes",
                "logical_byte_method",
                "phase_us",
            )
        }
        observation["intent_sha256"] = sha(record["intent"])
        observation["evidence_sha256"] = (
            sha(canonical_evidence(record["evidence"]))
            if record["evidence"] is not None
            else None
        )
        updates.append(observation)
    restore = raw["restore"]
    if restore is not None:
        restore = {
            **restore,
            "evidence_sha256": sha(canonical_evidence(restore["evidence"])),
        }
        del restore["evidence"]
    artifact = plan["variants"][variant]
    row = {
        "schema": "cigar.durable-update-cohort.v1",
        "documents": count,
        "runtime": runtime,
        "workload": workload,
        "cohort": cohort,
        "variant": variant,
        "launch_ordinal": ordinal,
        "process_identity": raw["process_identity"],
        "worker_sha256": artifact["worker_sha256"],
        "sdk_sha256": artifact["sdk_sha256"][runtime],
        "store_mode": artifact["store_mode"],
        "durability": DURABILITY,
        "fixture_sha256": plan["fixtures"][str(count)],
        "environment_sha256": plan["environment_sha256"],
        # Unimplemented storage phase/independent state witnesses never become success.
        "status": "error",
        "error_code": raw.get("error_code") or "IndependentPhaseWitnessesPending",
        "updates": updates,
        "reads": raw["reads"],
        "restore": restore,
        "peak_rss_bytes": raw.get("peak_rss_bytes"),
        "proof_sha256": proof_hash,
    }
    return validate_row(row, plan)


def run(bindings_path: Path, output: Path, counts: list[int], seed: int) -> None:
    bindings_bytes = bindings_path.read_bytes()
    bindings = decode(bindings_bytes)
    require(
        set(bindings) == {"python", "node", "variants"}, "invalid producer bindings"
    )
    require(
        type(bindings["variants"]) is dict
        and set(bindings["variants"]) == {"reference", "candidate"},
        "unexpected variant bindings",
    )
    require(
        all(
            type(bindings[runtime]) is str
            and Path(bindings[runtime]).is_absolute()
            and Path(bindings[runtime]).is_file()
            for runtime in RUNTIMES
        ),
        "absolute runtime executables required",
    )
    require(
        not output.is_relative_to(Path(__file__).resolve().parents[1]),
        "evidence output must be outside source checkout",
    )
    inventories = {}
    variants = {}
    for name in ("reference", "candidate"):
        record = bindings["variants"][name]
        require(
            set(record) == {"worker", "python_sdk", "node_sdk"},
            "invalid variant binding",
        )
        worker = Path(record["worker"])
        require(worker.is_absolute() and worker.is_file(), "explicit worker required")
        inventories[name] = {
            "worker": {"path": str(worker), "sha256": file_hash(worker)},
            **{
                runtime: closure(Path(record[runtime + "_sdk"])) for runtime in RUNTIMES
            },
        }
        require(
            all(
                not output.is_relative_to(Path(record[runtime + "_sdk"]))
                for runtime in RUNTIMES
            ),
            "evidence output must be outside selected SDKs",
        )
        variants[name] = {
            "worker_sha256": file_hash(worker),
            "sdk_sha256": {
                runtime: inventories[name][runtime]["sha256"] for runtime in RUNTIMES
            },
            "store_mode": "sqlite-checkpoint.v1"
            if name == "reference"
            else "sqlite-rows.v1",
        }
    environment: dict[str, Any] = {
        "platform": platform.platform(),
        "python": str(bindings["python"]),
        "node": str(bindings["node"]),
        "executables": {
            runtime: file_hash(Path(bindings[runtime])) for runtime in RUNTIMES
        },
    }
    plan = validate_plan(
        {
            "schema": "cigar.durable-update-plan.v1",
            "id": output.name,
            "purpose": "development",
            "seed": seed,
            "cohorts": 1,
            "document_counts": counts,
            "runtimes": list(RUNTIMES),
            "workloads": ["small-source", "one-percent"],
            "updates_per_phase": 12,
            "warmup_updates": 2,
            "min_reads_per_phase": 32,
            "variants": variants,
            "fixtures": {str(count): sha(fixture(count)) for count in counts},
            "durability": DURABILITY,
            "environment_sha256": sha(environment),
        }
    )
    output.mkdir(parents=True, exist_ok=False)
    frozen = output / "harness"
    frozen.mkdir()
    sources = (
        "durable_update_producer.py",
        "durable_update_evidence.py",
        "durable_update_actor.py",
        "durable_update_actor.mjs",
        "durable_update_snapshot.py",
        "store_state_evidence.py",
        "durable_update_ownership.py",
    )
    for name in sources:
        (frozen / name).write_bytes(Path(__file__).with_name(name).read_bytes())
    (output / "plan.json").write_bytes(encoded(plan))
    (output / "bindings.json").write_bytes(bindings_bytes)
    harness_hashes = {name: file_hash(frozen / name) for name in sources}
    (output / "inventory.json").write_bytes(
        encoded(
            {
                "sdks": inventories,
                "environment": environment,
                "harness": harness_hashes,
                "archive_install_verified": False,
                "maintenance_pressure_verified": False,
                "independent_state_verified": False,
                "release_qualified": False,
            }
        )
    )
    rows = []
    snapshot_proofs: dict[str, dict[str, Any]] = {}
    cleanup_halt: dict[str, Any] | None = None
    with (output / "observations.jsonl").open("xb") as journal:
        for cell in schedule(plan):
            if cleanup_halt is not None:
                break
            first = first_variant(plan, cell)
            for ordinal, variant in enumerate(
                (first, "candidate" if first == "reference" else "reference")
            ):
                count, runtime, workload, cohort = cell
                study = output / f"{count}-{runtime}-{workload}-{cohort}-{variant}"
                study.mkdir()
                config = {
                    "worker": bindings["variants"][variant]["worker"],
                    "sdk": bindings["variants"][variant][runtime + "_sdk"],
                    "variant": variant,
                    "directory": str(study / "store"),
                    "documents": fixture(count),
                    "intents": intents(fixture(count), workload, 12),
                    "output": str(study),
                    "snapshot_python": bindings["python"],
                    "snapshot_helper": str(frozen / "durable_update_snapshot.py"),
                    "max_journal_records": 3,
                    "phase_expectations": {
                        label: expectation(
                            fixture(count), intents(fixture(count), workload, 12)[:end]
                        )
                        for label, end in (
                            ("steady", 14),
                            ("maintenance", 26),
                            ("storage-pressure", 38),
                            ("restored-closed", 38),
                        )
                    },
                }
                actor = frozen / (
                    "durable_update_actor.py"
                    if runtime == "python"
                    else "durable_update_actor.mjs"
                )
                (study / "actor-config.json").write_bytes(encoded(config))
                command = [bindings[runtime], str(actor)]
                ownership = run_actor(command, encoded(config), study, timeout=300)
                actor_pid = ownership["pid"]
                if not ownership["complete"]:
                    (study / "termination.json").write_bytes(
                        encoded(
                            {
                                "status": "unknown",
                                "mutation_retry": False,
                                "reason": ownership["primary_error"]
                                or "ActorOrFamilyCleanupUnverified",
                            }
                        )
                    )
                raw_path = study / "raw.json"
                require(raw_path.stat().st_size <= MAX_PROOF, "raw proof exceeds bound")
                raw: dict[str, Any]
                if not ownership["complete"] or not raw_path.stat().st_size:
                    raw = {
                        "process_identity": f"failed-{actor_pid}-{count}-{runtime}-{variant}-{cohort}-{workload}",
                        "error_code": "ActorFailed",
                        "updates": [],
                        "reads": [],
                        "restore": None,
                    }
                else:
                    try:
                        raw = json.loads(raw_path.read_bytes())
                    except (ValueError, UnicodeError):
                        raw = {
                            "process_identity": f"malformed-{actor_pid}-{count}-{runtime}-{variant}-{cohort}-{workload}",
                            "error_code": "MalformedActorProof",
                            "updates": [],
                            "reads": [],
                            "restore": None,
                        }
                try:
                    records = raw.get("snapshots", [])
                    try:
                        retention(records)
                        snapshot_proofs[study.name] = {
                            "retention_verified": True,
                            "snapshots": records,
                            "error": None,
                        }
                    except (ValueError, KeyError, TypeError, IndexError) as error:
                        snapshot_proofs[study.name] = {
                            "retention_verified": False,
                            "snapshots": records,
                            "error": str(error)
                            if isinstance(error, ValueError)
                            else type(error).__name__,
                        }
                    snapshot_proofs[study.name]["actor_failure_codes"] = {
                        key: raw[key]
                        for key in (
                            "error_code",
                            "cleanup_error",
                            "snapshot_error",
                            "final_snapshot_or_cleanup_error",
                        )
                        if key in raw
                    }
                    snapshot_proofs[study.name]["ownership"] = ownership
                    if raw["updates"]:
                        expected_entry = Path(config["sdk"]) / (
                            "cigar_sdk/__init__.py"
                            if runtime == "python"
                            else "context-api.js"
                        )
                        require(
                            raw["sdk_loaded_from"] == str(expected_entry.resolve()),
                            "actor imported a different SDK",
                        )
                    row = project(
                        raw, cell, variant, plan, ordinal, file_hash(raw_path)
                    )
                except (
                    ValueError,
                    KeyError,
                    TypeError,
                    IndexError,
                    OverflowError,
                    UnicodeError,
                ) as error:
                    (study / "projection-failure.json").write_bytes(
                        encoded(
                            {
                                "type": type(error).__name__,
                                "primary_attempt_preserved": True,
                                "mutation_retry": False,
                            }
                        )
                    )
                    failure: dict[str, Any] = {
                        "process_identity": f"unverified-{actor_pid}-{count}-{runtime}-{variant}-{cohort}-{workload}",
                        "error_code": "InvalidActorProof",
                        "updates": [],
                        "reads": [],
                        "restore": None,
                    }
                    row = project(
                        failure, cell, variant, plan, ordinal, file_hash(raw_path)
                    )
                journal.write(encoded(row))
                journal.flush()
                rows.append(row)
                print(
                    f"retained {study.name}: {len(row['updates'])} primary updates",
                    flush=True,
                )
                if ownership.get("cleanup_complete") is not True:
                    cleanup_halt = {"case": study.name, "ownership": ownership}
                    break
    stable = all(
        file_hash(Path(bindings["variants"][v]["worker"]))
        == inventories[v]["worker"]["sha256"]
        and all(
            closure(Path(bindings["variants"][v][r + "_sdk"])) == inventories[v][r]
            for r in RUNTIMES
        )
        for v in variants
    )
    result = evaluate(plan, rows)
    integrity = {}
    for count in counts:
        for runtime in RUNTIMES:
            for workload in ("small-source", "one-percent"):
                pair = {
                    row["variant"]: row
                    for row in rows
                    if (row["documents"], row["runtime"], row["workload"])
                    == (count, runtime, workload)
                }
                left, right = pair.get("reference", {}), pair.get("candidate", {})
                complete = set(pair) == {"reference", "candidate"} and all(
                    len(row["updates"]) == 38
                    and all(update["status"] == "ok" for update in row["updates"])
                    for row in pair.values()
                )
                integrity[f"{count}/{runtime}/{workload}"] = {
                    "primary_updates_complete": complete,
                    "paired_intents_and_observed_evidence_equal": complete
                    and all(
                        a["intent_sha256"] == b["intent_sha256"]
                        and a["evidence_sha256"] == b["evidence_sha256"]
                        for a, b in zip(left["updates"], right["updates"], strict=True)
                    ),
                    "restore_evidence_and_refusal_witnesses": complete
                    and all(
                        row["restore"] is not None
                        and row["restore"]["evidence_sha256"]
                        == row["updates"][-1]["evidence_sha256"]
                        and all(
                            row["restore"][key]
                            for key in (
                                "fresh_authority",
                                "old_grant_refused",
                                "old_ticket_refused",
                            )
                        )
                        for row in pair.values()
                    ),
                }
    result.update(
        inputs_stable=stable
        and bindings_path.read_bytes() == bindings_bytes
        and all(file_hash(frozen / name) == harness_hashes[name] for name in sources)
        and all(
            file_hash(Path(bindings[runtime])) == environment["executables"][runtime]
            for runtime in RUNTIMES
        ),
        diagnostic_only=True,
        archive_install_verified=False,
        development_integrity=integrity,
        independent_snapshot_proofs=snapshot_proofs,
        cohort_launches_stopped_for_unverified_cleanup=cleanup_halt,
    )
    (output / "result.json").write_bytes(encoded(result))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindings", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--profile",
        choices=("edge-free", "nonempty-graph", "durable-acceptance"),
        default="edge-free",
    )
    parser.add_argument("--counts", type=int, nargs="+", default=[100])
    parser.add_argument("--seed", type=int, default=1500)
    parser.add_argument("--prepare-only", action="store_true")
    args = parser.parse_args()
    require(
        args.bindings.is_absolute() and args.output.is_absolute(),
        "absolute paths required",
    )
    require(
        not args.prepare_only or args.profile == "durable-acceptance",
        "prepare-only requires durable-acceptance profile",
    )
    if args.profile == "durable-acceptance":
        require(
            args.counts == [100],
            "acceptance profile registers all four counts; --counts is not an override",
        )
        from durable_acceptance import execute, prepare

        (prepare if args.prepare_only else execute)(
            args.bindings, args.output, args.seed
        )
    elif args.profile == "nonempty-graph":
        require(
            args.counts == [100] and args.seed == 1500,
            "graph profile uses fixed schedule; counts/seed apply only to edge-free",
        )
        from durable_graph_phase import run as run_graph

        run_graph(args.bindings, args.output)
    else:
        run(args.bindings, args.output, args.counts, args.seed)


if __name__ == "__main__":
    main()
