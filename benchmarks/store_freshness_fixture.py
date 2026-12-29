"""Controlled closed-snapshot freshness replay against signed/candidate workers.

Synthetic fixture edits deliberately reseal unkeyed internal hashes. This is a
recovery correctness experiment, not authenticated tamper detection or fsync proof.
"""

from __future__ import annotations

import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import time
from typing import Any

from store_freshness_evidence import evaluate
from store_graph_fixture import identities, run_actor, save
from store_state_evidence import (
    MAX_BYTES,
    decode,
    encoded,
    file_identity,
    read_state,
    receipt_hash,
    require,
    root_hash,
    sha,
    sidecar_identities,
)

CASES = (
    "live",
    "zero-cap",
    "elapsed-cap",
    "future-source-capture",
    "future-relation-capture",
)
FILES = (
    "store_freshness_fixture.py",
    "store_freshness_evidence.py",
    "store_freshness_actor.py",
    "store_freshness_actor.mjs",
)
BASE_LIMIT = 8 * 1024 * 1024


def reseal(database: Path, case: str, registered_at_ms: int) -> None:
    """Only synthetic single-source fixture copies; never repair a user store."""
    require(case in (*CASES, "bounded-cap") and case != "live", "FixtureCase")
    sidecar_identities(database)
    with closing(sqlite3.connect(database, timeout=0)) as connection:
        state, detail = read_state(connection)
        require(
            len(state["sources"]) == 1 and state["sources"][0]["source"] == "finite",
            "SyntheticSourceRequired",
        )
        require(
            state["domain"] == "synthetic-freshness-fixture", "SyntheticDomainRequired"
        )
        version = detail["sqlite_schema"]
        if version == 1:
            meta_query = "SELECT * FROM broker_meta"
            event_query = "SELECT previous,event FROM broker_journal WHERE sequence=?"
            update_journal = "UPDATE broker_journal SET digest=?,checkpoint_digest=? WHERE sequence=?"
            update_meta = "UPDATE broker_meta SET head_digest=?,checkpoint_digest=?,checkpoint=? WHERE id=1"
        else:
            meta_query = "SELECT * FROM row_meta"
            event_query = "SELECT previous,event FROM row_journal WHERE sequence=?"
            update_journal = "UPDATE row_journal SET digest=?,root_digest=? WHERE sequence=?"
            update_meta = "UPDATE row_meta SET head_digest=?,root_digest=?,relation=? WHERE id=1"
        meta = connection.execute(meta_query).fetchone()
        body = meta[6]
        image = decode(body)
        source_capture = (
            image["state"]
            if version == 1
            else decode(
                connection.execute(
                    "SELECT evidence FROM source_rows WHERE source='finite'"
                ).fetchone()[0]
            )
        )
        source = (
            source_capture["sources"][0] if version == 1 else source_capture["source"]
        )
        if case == "zero-cap":
            source["remaining_ms"] = 0
        elif case == "bounded-cap":
            source["remaining_ms"] = 180_000
        elif case == "elapsed-cap":
            source["remaining_ms"] = 1
            source_capture["captured_at_ms"] = registered_at_ms - 1000
        elif case == "future-source-capture":
            source_capture["captured_at_ms"] = registered_at_ms + 3_600_000
        else:
            (image["state"] if version == 1 else image)["captured_at_ms"] = (
                registered_at_ms + 3_600_000
            )
        if version == 1:
            image["sha256"] = sha(
                b"cigar.broker-checkpoint.v1\0" + encoded(image["state"])
            )
            body = encoded(image)
            root = sha(body)
        else:
            evidence = encoded(source_capture)
            connection.execute(
                "UPDATE source_rows SET digest=?,evidence=? WHERE source='finite'",
                (sha(evidence), evidence),
            )
            body = encoded(image)
            sources = {
                name: [digest, len(blob)]
                for name, digest, blob in connection.execute(
                    "SELECT source,digest,evidence FROM source_rows ORDER BY source"
                )
            }
            documents = [
                [name, node, digest, len(blob)]
                for name, node, digest, blob in connection.execute(
                    "SELECT source,id,digest,evidence FROM document_rows ORDER BY source,id"
                )
            ]
            root = root_hash(body, sources, documents)
        previous, event = connection.execute(event_query, (meta[1],)).fetchone()
        head = receipt_hash(meta[1], previous, root, event)
        connection.execute(update_journal, (head, root, meta[1]))
        connection.execute(update_meta, (head, root, body))
        # Check all structural/hash invariants inside the transaction before commit.
        read_state(connection)
        connection.commit()


def validate_actor(receipt: Any, case: str, document: Any) -> str | None:
    require(
        receipt["family_gone"] and receipt["watchdog_error"] is None,
        "ActorFamilyOrWatchdog",
    )
    raw = receipt["raw"]
    require(raw["owner_closed"] is True, "OwnerNotClosed")
    if case.startswith("future-"):
        require(
            receipt["returncode"] == 1
            and raw["status"] == "error"
            and raw["error_code"] == "Stale"
            and raw["operations"] == []
            and raw["sources"] == {},
            "FutureCaptureRefusal",
        )
        return None
    require(
        receipt["returncode"] == 0
        and raw["status"] == "ok"
        and raw["error_code"] is None,
        "NativeRecoveryFailure",
    )
    operations = raw["operations"]
    if case == "populate":
        require(
            len(operations) == 2
            and operations[0] == {"stage": "expired_admission", "code": "Stale"},
            "AdmissionControl",
        )
    else:
        require(len(operations) == 1, "CompileCoverage")
    read = operations[-1]
    require(
        read["stage"] == "compile" and read["finished_at_ms"] >= read["started_at_ms"],
        "CompileClock",
    )
    if case in ("zero-cap", "elapsed-cap"):
        require(
            read["code"] == "Stale" and read["documents"] == [],
            "ExpiredEvidenceBecameUsable",
        )
    else:
        require(
            read["code"] is None and len(read["documents"]) == 1,
            "LiveEvidenceUnavailable",
        )
        observed = read["documents"][0]
        citation = observed["citation"]
        require(
            observed["text"] == document["text"]
            and citation["node_id"] == document["id"]
            and citation["source"] == document["source"]
            and citation["document_digest"]
            == sha(b"cigar.document.v1\0" + encoded(document))
            and citation["start_line"] == document["start_line"]
            and citation["end_line"] == document["start_line"] + 1,
            "LiveEvidenceMismatch",
        )
    require(
        set(raw["sources"]) == {"finite"}
        and raw["sources"]["finite"]["revision"]["version"] == "1",
        "SourceRevisionMismatch",
    )
    return str(raw["sources"]["finite"]["revision"]["epoch"])


def study(bindings: Any, output: Path) -> dict[str, Any]:
    require(os.name == "posix", "PosixCorrectnessProfileRequired")
    require(
        output.is_absolute() and output.parent.resolve(strict=True) == output.parent,
        "OutputParent",
    )
    harness = Path(__file__).resolve().parent
    output.mkdir(mode=0o700)
    initial = identities(bindings, harness)
    initial["freshness_harness"] = {
        name: file_identity(harness / name, 1024 * 1024)["sha256"] for name in FILES
    }
    registered = time.time_ns() // 1_000_000
    document = {
        "id": "finite-doc",
        "source": "finite",
        "text": "Freshness fixture.\r\nCafé control.\n",
        "start_line": 9,
    }
    provenance = {
        "authority": "synthetic-freshness-host",
        "upstream_revision": "finite-1",
        "observed_at_ms": registered,
        "valid_until_ms": registered + 180_000,
        "origin": "host",
        "derived_from": [],
    }
    save(
        output / "plan.json",
        {
            "schema": "cigar.native-freshness-plan.v1",
            "inputs": initial,
            "registered_at_ms": registered,
            "domain": "synthetic-freshness-fixture",
            "document": document,
            "provenance": provenance,
            "cases": list(CASES),
            "expected": {
                "live": "usable",
                "zero-cap": "compile-Stale",
                "elapsed-cap": "compile-Stale",
                "future-source-capture": "startup-Stale",
                "future-relation-capture": "startup-Stale",
            },
            "fixture_hashes_resealed": True,
            "publisher_authenticated": False,
            "clock_authenticated": False,
            "release_qualified": False,
        },
    )
    results = []
    for runtime in ("python", "node"):
        for variant in ("reference", "candidate"):
            directory = output / f"{runtime}-{variant}"
            directory.mkdir(mode=0o700)
            selected = bindings["variants"][variant]
            config = {
                "worker": selected["worker"],
                "sdk": selected[f"{runtime}_sdk"],
                "domain": "synthetic-freshness-fixture",
                "storage_mode": "sqlite-checkpoint.v1"
                if variant == "reference"
                else "sqlite-rows.v1",
                "directory": str(directory / "base"),
                "document": document,
                "provenance": provenance,
                "mode": "populate",
            }
            command = [
                bindings[runtime],
                str(
                    harness
                    / (
                        "store_freshness_actor.py"
                        if runtime == "python"
                        else "store_freshness_actor.mjs"
                    )
                ),
            ]
            item: dict[str, Any] = {
                "runtime": runtime,
                "variant": variant,
                "status": "error",
                "error_code": None,
                "cases": [],
            }
            results.append(item)
            try:
                populated = run_actor(directory / "populate", command, config)
                epoch = validate_actor(populated, "populate", document)
                base = directory / "base" / "broker.sqlite3"
                base_before = {
                    "database": file_identity(base, BASE_LIMIT),
                    "sidecars": sidecar_identities(base),
                }
                for case in CASES:
                    child = directory / case
                    child.mkdir(mode=0o700)
                    store = child / "store"
                    store.mkdir(mode=0o700)
                    database = store / "broker.sqlite3"
                    # Original owner family is confirmed gone. No nonempty
                    # journals, WAL files or lock files are copied into fixtures.
                    with database.open("xb") as handle:
                        with base.open("rb") as source:
                            copied = source.read(BASE_LIMIT + 1)
                        require(len(copied) <= BASE_LIMIT, "SyntheticBaseFileBound")
                        handle.write(copied)
                    database.chmod(0o600)
                    if case != "live":
                        reseal(database, case, registered)
                    before = evaluate(database, time.time_ns() // 1_000_000)
                    save(child / "before.json", before)
                    require(
                        before["status"] == "verified-development-evidence",
                        "FixtureDecode",
                    )
                    cap = before["projection"]
                    if case.startswith("future-"):
                        require(
                            not cap["recovery_clock_compatible"], "ExpectedClockRefusal"
                        )
                    else:
                        require(
                            cap["recovery_clock_compatible"]
                            and cap["sources"][0]["cap_expired"] == (case != "live"),
                            "ExpectedCapMismatch",
                        )
                    receipt = run_actor(
                        child / "recover",
                        command,
                        {**config, "mode": "recover", "directory": str(store)},
                    )
                    recovered = validate_actor(receipt, case, document)
                    if recovered is not None:
                        require(recovered != epoch, "RecoveryEpochReused")
                        require(
                            receipt["raw"]["sources"]["finite"]["provenance"]
                            == provenance,
                            "RecoveryProvenanceChanged",
                        )
                    after = evaluate(database, time.time_ns() // 1_000_000)
                    save(child / "after.json", after)
                    require(
                        after["status"] == "verified-development-evidence",
                        "PostRecoveryDecode",
                    )
                    if case.startswith("future-"):
                        require(
                            before["inputs"] == after["inputs"],
                            "RefusedRecoveryMutatedStore",
                        )
                    else:
                        require(
                            after["projection"]["sources"][0]["cap_expired"]
                            == (case != "live"),
                            "PostRecoveryCapRejuvenated",
                        )
                    item["cases"].append(
                        {
                            "case": case,
                            "status": "verified-development-evidence",
                            "receipt_sha256": file_identity(
                                child / "recover" / "receipt.json", MAX_BYTES
                            )["sha256"],
                            "before_sha256": file_identity(
                                child / "before.json", MAX_BYTES
                            )["sha256"],
                            "after_sha256": file_identity(
                                child / "after.json", MAX_BYTES
                            )["sha256"],
                        }
                    )
                require(
                    base_before
                    == {
                        "database": file_identity(base, BASE_LIMIT),
                        "sidecars": sidecar_identities(base),
                    },
                    "BaseStoreDrift",
                )
                item["base_input_stable"] = True
                item["status"] = "verified-development-evidence"
            except (ValueError, OSError, sqlite3.Error, KeyError, TypeError) as error:
                item["error_code"] = (
                    str(error)
                    if isinstance(error, ValueError)
                    else type(error).__name__
                )
            save(directory / "result.json", item)
    final = identities(bindings, harness)
    final["freshness_harness"] = {
        name: file_identity(harness / name, 1024 * 1024)["sha256"] for name in FILES
    }
    result = {
        "schema": "cigar.native-freshness-result.v1",
        "status": "verified-development-evidence"
        if all(item["status"] == "verified-development-evidence" for item in results)
        and initial == final
        else "error",
        "conditions": results,
        "input_stable": initial == final,
        "release_qualified": False,
        "durability_qualified": False,
        "clock_authenticated": False,
        "publisher_authenticated": False,
    }
    save(output / "result.json", result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindings", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    file_identity(args.bindings, 1024 * 1024)
    result = study(decode(args.bindings.read_bytes()), args.output)
    return 0 if result["status"] == "verified-development-evidence" else 1


if __name__ == "__main__":
    raise SystemExit(main())
