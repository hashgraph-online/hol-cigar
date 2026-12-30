"""Synthetic bounded-store failure/recovery controls; no filesystem exhaustion."""

from __future__ import annotations

import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
from typing import Any

from store_graph_fixture import identities, run_actor, save, validate_readback
from store_state_evidence import (
    decode,
    encoded,
    evaluate,
    expected_projection,
    file_identity,
    hex64,
    obj,
    require,
    sha,
)

CASES = ("checkpoint-cap", "sqlite-page-cap")


def specification(case: str) -> dict[str, Any]:
    require(case in CASES, "CapacityCase")
    source = "capacity"
    if case == "sqlite-page-cap":
        source = "synthetic-capacity/" + "x" * (2048 - len("synthetic-capacity/"))
    operations = []
    for index in range(2 if case == "checkpoint-cap" else 64):
        text = f"Capacity intent {index}.\r\nKeep acknowledged evidence.\n"
        if case == "checkpoint-cap" and index == 1:
            text = "x" * 8192
        operations.append(
            {
                "op": "replace",
                "source": source,
                "before": {source: str(index)},
                "after": {source: str(index + 1)},
                "documents": [
                    {
                        "id": "capacity-doc",
                        "source": source,
                        "text": text,
                        "start_line": 7,
                    }
                ],
                "provenance": {
                    "authority": "synthetic-capacity-host",
                    "upstream_revision": f"intent-{index}",
                    "observed_at_ms": 1,
                    "valid_until_ms": None,
                    "origin": "host",
                    "derived_from": [],
                },
            }
        )
    storage = (
        {
            "max_checkpoint_bytes": 4096,
            "max_database_bytes": 131072,
            "max_journal_records": 3,
        }
        if case == "checkpoint-cap"
        else {
            "max_checkpoint_bytes": 16384,
            "max_database_bytes": 98304,
            "max_journal_records": 64,
        }
    )
    return {
        "case": case,
        "domain": "synthetic-capacity-fixture",
        "operations": operations,
        "storage_options": storage,
        # An operator makes space before recovery can persist its new epoch.
        "recovery_storage_options": {
            **storage,
            "max_database_bytes": storage["max_database_bytes"] * 2,
        }
        if case == "sqlite-page-cap"
        else dict(storage),
        "minimum_acknowledged": 1 if case == "checkpoint-cap" else 2,
        "minimum_database_utilization": 0 if case == "checkpoint-cap" else 0.75,
    }


def expectation(fixture: Any, acknowledged: int) -> dict[str, Any]:
    require(
        type(acknowledged) is int and 1 <= acknowledged < len(fixture["operations"]),
        "AcknowledgementPrefix",
    )
    last = fixture["operations"][acknowledged - 1]
    value = {
        "schema": "cigar.store-state-expectation.v1",
        "profile": "permanent-evidence.v1",
        "state": {
            "domain": fixture["domain"],
            "sources": [
                {
                    "source": last["source"],
                    "version": acknowledged,
                    "provenance": last["provenance"],
                }
            ],
            "documents": last["documents"],
            "edges": {},
            "edge_owners": {},
        },
    }
    expected_projection(value)
    return value


def failure_prefix(receipt: Any, fixture: Any) -> int:
    require(
        receipt["family_gone"]
        and receipt["watchdog_error"] is None
        and receipt["returncode"] == 1,
        "CapacityActorDisposition",
    )
    raw = receipt["raw"]
    require(
        raw["status"] == "error"
        and raw["owner_closed"] is True
        and raw["error_code"] == "Transport"
        and raw["sources"] == {},
        "CapacityUnknownOutcome",
    )
    operations = raw["operations"]
    require(
        len(operations) >= fixture["minimum_acknowledged"] + 1, "CapacityPrefixTooShort"
    )
    failure = operations[-1]
    obj(failure, ("index", "error_code", "error_class", "dispatched"), ordered=False)
    require(
        failure["index"] == len(operations) - 1
        and type(failure["index"]) is int
        and failure["error_code"] == "Transport"
        and failure["error_class"] == "LocalBrokerError"
        and failure["dispatched"] is None,
        "CapacityUnknownClassification",
    )
    acknowledged = len(operations) - 1
    require(acknowledged < len(fixture["operations"]), "NoBoundFailureObserved")
    epochs = set()
    for index, record in enumerate(operations[:-1]):
        obj(record, ("index", "revisions"), ordered=False)
        wanted = fixture["operations"][index]
        require(
            record["index"] == index
            and type(record["index"]) is int
            and set(record["revisions"]) == {wanted["source"]},
            "CapacityIntentOrder",
        )
        obj(record["revisions"][wanted["source"]], ("epoch", "version"), ordered=False)
        require(
            record["revisions"][wanted["source"]]["version"] == str(index + 1),
            "CapacityAcknowledgedVersion",
        )
        epoch = record["revisions"][wanted["source"]]["epoch"]
        hex64(epoch)
        epochs.add(epoch)
    require(len(epochs) == 1, "CapacityAcknowledgementEpochChanged")
    return acknowledged


def store_detail(database: Path) -> dict[str, Any]:
    with closing(
        sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=0)
    ) as connection:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        pages = connection.execute("PRAGMA page_count").fetchone()[0]
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version == 1:
            payload = connection.execute(
                "SELECT length(checkpoint) FROM broker_meta WHERE id=1"
            ).fetchone()[0]
        else:
            require(version == 3, "CapacityStoreSchema")
            payload = connection.execute(
                "SELECT length(relation)+(SELECT coalesce(sum(length(evidence)),0) FROM source_rows)+(SELECT coalesce(sum(length(evidence)),0) FROM document_rows) FROM row_meta WHERE id=1"
            ).fetchone()[0]
    require(page_size == 4096, "CapacityPageSize")
    return {
        "page_size": page_size,
        "pages": pages,
        "database_bytes": pages * page_size,
        "current_evidence_bytes": payload,
    }


def study(bindings: Any, output: Path) -> dict[str, Any]:
    require(os.name == "posix", "PosixCapacityProfileRequired")
    require(
        output.is_absolute() and output.parent.resolve(strict=True) == output.parent,
        "CapacityOutputParent",
    )
    harness = Path(__file__).resolve().parent
    before = identities(bindings, harness)
    before["capacity_harness"] = file_identity(
        harness / "store_capacity_fixture.py", 1024 * 1024
    )
    fixtures = {case: specification(case) for case in CASES}
    prefixes = {
        case: {
            str(count): sha(encoded(expectation(fixture, count)))
            for count in range(1, len(fixture["operations"]))
        }
        for case, fixture in fixtures.items()
    }
    output.mkdir(mode=0o700)
    save(
        output / "plan.json",
        {
            "schema": "cigar.native-capacity-plan.v1",
            "inputs": before,
            "fixtures": fixtures,
            "prefix_expectation_sha256": prefixes,
            "expected_caller_outcome": {"error_code": "Transport", "dispatched": None},
            "mutation_retries": 0,
            "host_filesystem_exhaustion": False,
            "release_qualified": False,
        },
    )
    conditions = []
    for runtime in ("python", "node"):
        for variant in ("reference", "candidate"):
            for case in CASES:
                fixture = fixtures[case]
                directory = output / f"{runtime}-{variant}-{case}"
                directory.mkdir(mode=0o700)
                source = fixture["operations"][0]["source"]
                selected = bindings["variants"][variant]
                config = {
                    "worker": selected["worker"],
                    "sdk": selected[f"{runtime}_sdk"],
                    "directory": str(directory / "store"),
                    "storage_mode": "sqlite-checkpoint.v1"
                    if variant == "reference"
                    else "sqlite-rows.v1",
                    "domain": fixture["domain"],
                    "sources": [source],
                    "operations": fixture["operations"],
                    "max_documents": 4,
                    "storage_options": fixture["storage_options"],
                    "capture_mutation_failure": True,
                }
                command = [
                    bindings[runtime],
                    str(
                        harness
                        / (
                            "store_graph_actor.py"
                            if runtime == "python"
                            else "store_graph_actor.mjs"
                        )
                    ),
                ]
                row: dict[str, Any] = {
                    "runtime": runtime,
                    "variant": variant,
                    "case": case,
                    "status": "error",
                    "error_code": None,
                }
                conditions.append(row)
                try:
                    failed = run_actor(
                        directory / "populate", command, {**config, "mode": "populate"}
                    )
                    acknowledged = failure_prefix(failed, fixture)
                    wanted = expectation(fixture, acknowledged)
                    require(
                        sha(encoded(wanted)) == prefixes[case][str(acknowledged)],
                        "UnregisteredCapacityExpectation",
                    )
                    save(directory / "expected.json", wanted)
                    database = directory / "store/broker.sqlite3"
                    closed = evaluate(database, directory / "expected.json")
                    save(directory / "before-recovery.json", closed)
                    require(
                        closed["status"] == "verified-development-evidence"
                        and closed["sequence"] == acknowledged + 1,
                        "CapacityLastAckNotConserved",
                    )
                    detail = store_detail(database)
                    bound = fixture["storage_options"]["max_database_bytes"]
                    require(
                        detail["database_bytes"] == database.stat().st_size
                        and detail["database_bytes"] <= bound
                        and detail["database_bytes"] / bound
                        >= fixture["minimum_database_utilization"]
                        and detail["current_evidence_bytes"]
                        <= fixture["storage_options"]["max_checkpoint_bytes"],
                        "CapacityBoundWitness",
                    )
                    save(directory / "capacity.json", detail)
                    recovered = run_actor(
                        directory / "recover",
                        command,
                        {
                            **config,
                            "mode": "recover",
                            "storage_options": fixture["recovery_storage_options"],
                        },
                    )
                    require(
                        recovered["returncode"] == 0
                        and recovered["family_gone"]
                        and recovered["watchdog_error"] is None,
                        "CapacityRecoveryFailure",
                    )
                    epoch = validate_readback(recovered["raw"], wanted)
                    require(
                        epoch
                        != failed["raw"]["operations"][0]["revisions"][source]["epoch"],
                        "CapacityRecoveryEpochReused",
                    )
                    after = evaluate(database, directory / "expected.json")
                    save(directory / "after-recovery.json", after)
                    require(
                        after["status"] == "verified-development-evidence"
                        and after["state_sha256"] == closed["state_sha256"]
                        and after["sequence"] == closed["sequence"] + 1,
                        "CapacityRecoveryEvidenceChanged",
                    )
                    row.update(
                        {
                            "status": "verified-development-evidence",
                            "acknowledged_prefix": acknowledged,
                            "failed_intent_index": acknowledged,
                            "caller_outcome_unknown": True,
                            "fresh_recovery_epoch": True,
                            "last_ack_evidence_conserved": True,
                            "capacity": detail,
                            "state_sha256": after["state_sha256"],
                        }
                    )
                except (
                    ValueError,
                    OSError,
                    sqlite3.Error,
                    KeyError,
                    TypeError,
                ) as error:
                    row["error_code"] = (
                        str(error)
                        if type(error).__name__ == "InvalidEvidence"
                        else type(error).__name__
                    )
                save(directory / "result.json", row)
    after_inputs = identities(bindings, harness)
    after_inputs["capacity_harness"] = file_identity(
        harness / "store_capacity_fixture.py", 1024 * 1024
    )
    result = {
        "schema": "cigar.native-capacity-result.v1",
        "all_passed": before == after_inputs
        and all(row["status"] == "verified-development-evidence" for row in conditions),
        "input_stable": before == after_inputs,
        "conditions": conditions,
        "release_qualified": False,
        "performance_qualified": False,
        "physical_disk_pressure_qualified": False,
        "power_loss_qualified": False,
    }
    save(output / "result.json", result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindings", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    file_identity(args.bindings, 1024 * 1024)
    result = study(decode(args.bindings.read_bytes(), 1024 * 1024), args.output)
    print(encoded(result).decode())
    return 0 if result["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
