"""Independent finite-cap conservation across offline backup/restore/migration."""

from __future__ import annotations

import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import time
from typing import Any

from store_freshness_evidence import project
from store_freshness_fixture import FILES, reseal, validate_actor
from store_graph_fixture import identities, run_actor, save
from store_maintenance_fixture import (
    inventory,
    request,
    run_maintenance,
    validate_manifest,
    validate_reply,
)
from store_state_evidence import (
    decode,
    encoded,
    file_identity,
    read_state,
    require,
    sha,
    sidecar_identities,
    uint,
)

CASES = (
    "live",
    "bounded-cap",
    "zero-cap",
    "elapsed-cap",
    "future-source-capture",
    "future-relation-capture",
)


def semantic(state: Any, document: Any, provenance: Any) -> dict[str, Any]:
    require(state["domain"] == "synthetic-freshness-fixture", "FiniteDomain")
    require(len(state["sources"]) == 1, "FiniteSourceCoverage")
    source = state["sources"][0]
    require(
        source["source"] == "finite"
        and type(source["version"]) is int
        and source["version"] == 1
        and source["provenance"] == provenance
        and provenance["valid_until_ms"] is not None,
        "FiniteProvenanceOrVersion",
    )
    uint(source["remaining_ms"])
    require(
        state["documents"] == [document]
        and state["edges"] == {}
        and state["edge_owners"] == {},
        "FiniteCompleteEvidence",
    )
    # Absolute expiry and every provenance field remain in the semantic comparison.
    # Moving caps are evaluated separately with each source's original capture.
    return {
        "domain": state["domain"],
        "sources": [{"source": "finite", "version": 1, "provenance": provenance}],
        "documents": [document],
        "edges": {},
        "edge_owners": {},
    }


def witness(database: Path, document: Any, provenance: Any) -> dict[str, Any]:
    before = {
        "database": file_identity(database, 8 * 1024 * 1024),
        "sidecars": sidecar_identities(database),
    }
    with closing(
        sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=0)
    ) as connection:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("BEGIN")
        state, detail = read_state(connection)
        expected = semantic(state, document, provenance)
        now = time.time_ns() // 1_000_000
        projection = project(state, detail, now)
    after = {
        "database": file_identity(database, 8 * 1024 * 1024),
        "sidecars": sidecar_identities(database),
    }
    require(before == after, "FiniteWitnessInputDrift")
    return {
        "schema": "cigar.finite-maintenance-witness.v1",
        "status": "verified-development-evidence",
        "inputs": before,
        "inputs_after": after,
        "semantic_sha256": sha(encoded(expected)),
        "projection": projection,
        "detail": detail,
        "release_qualified": False,
        "publisher_authenticated": False,
        "clock_authenticated": False,
    }


def conserved(before: Any, after: Any) -> None:
    require(
        before["semantic_sha256"] == after["semantic_sha256"], "FiniteSemanticChanged"
    )
    prior, current = before["projection"], after["projection"]
    require(
        prior["recovery_clock_compatible"] is True
        and current["recovery_clock_compatible"] is True,
        "FiniteClockIncompatible",
    )
    require(
        len(prior["sources"]) == len(current["sources"]) == 1,
        "FiniteProjectionCoverage",
    )
    left, right = prior["sources"][0], current["sources"][0]
    now = current["audit_recovery_at_ms"]
    uint(now)
    require(
        now >= prior["audit_recovery_at_ms"] and now >= left["source_captured_at_ms"],
        "FiniteClockRegression",
    )
    require(
        left["finite"] is True
        and right["finite"] is True
        and left["source_sha256"] == right["source_sha256"]
        and left["declared_valid_until_ms"] == right["declared_valid_until_ms"],
        "FiniteIdentityChanged",
    )
    for value in (
        left["declared_valid_until_ms"],
        left["saved_remaining_ms"],
        left["source_captured_at_ms"],
        right["restored_remaining_upper_bound_ms"],
    ):
        uint(value)
    prior_at_common_clock = min(
        max(0, left["declared_valid_until_ms"] - now),
        max(0, left["saved_remaining_ms"] - (now - left["source_captured_at_ms"])),
    )
    require(
        right["restored_remaining_upper_bound_ms"] <= prior_at_common_clock,
        "FiniteCapRejuvenated",
    )


def study(bindings: Any, output: Path) -> dict[str, Any]:
    require(os.name == "posix", "PosixFiniteMaintenanceProfile")
    require(
        output.is_absolute() and output.parent.resolve(strict=True) == output.parent,
        "FiniteMaintenanceParent",
    )
    harness = Path(__file__).resolve().parent
    extra = (*FILES, "store_maintenance_fixture.py", "store_maintenance_freshness.py")
    inputs = identities(bindings, harness)
    inputs["finite_maintenance_harness"] = {
        name: file_identity(harness / name, 1048576)["sha256"] for name in extra
    }
    output.mkdir(mode=0o700)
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
        "valid_until_ms": registered + 3_600_000,
        "origin": "host",
        "derived_from": [],
    }
    expected = {
        "domain": "synthetic-freshness-fixture",
        "sources": [{"source": "finite", "version": 1, "provenance": provenance}],
        "documents": [document],
        "edges": {},
        "edge_owners": {},
    }
    save(
        output / "plan.json",
        {
            "schema": "cigar.finite-maintenance-plan.v1",
            "inputs": inputs,
            "registered_at_ms": registered,
            "document": document,
            "provenance": provenance,
            "semantic_sha256": sha(encoded(expected)),
            "cases": list(CASES),
            "bounded_saved_cap_ms": 180_000,
            "caller_compile_expected": {
                "live": None,
                "bounded-cap": None,
                "zero-cap": "Stale",
                "elapsed-cap": "Stale",
            },
            "future_clock_maintenance_refusal": "Stale",
            "maintenance_worker": "candidate",
            "activation_worker": "candidate",
            "fixture_hashes_resealed": True,
            "release_qualified": False,
            "clock_authenticated": False,
            "publisher_authenticated": False,
        },
    )
    rows = []
    worker = bindings["variants"]["candidate"]["worker"]
    for runtime in ("python", "node"):
        for variant in ("reference", "candidate"):
            directory = output / f"{runtime}-{variant}"
            directory.mkdir(mode=0o700)
            selected = bindings["variants"][variant]
            mode = (
                "sqlite-checkpoint.v1" if variant == "reference" else "sqlite-rows.v1"
            )
            actor = harness / (
                "store_freshness_actor.py"
                if runtime == "python"
                else "store_freshness_actor.mjs"
            )
            command = [bindings[runtime], str(actor)]
            config = {
                "worker": worker,
                "sdk": selected[runtime + "_sdk"],
                "domain": "synthetic-freshness-fixture",
                "storage_mode": mode,
                "directory": str(directory / "base"),
                "document": document,
                "provenance": provenance,
                "mode": "populate",
            }
            row: dict[str, Any] = {
                "runtime": runtime,
                "variant": variant,
                "status": "error",
                "error_code": None,
                "cases": [],
            }
            rows.append(row)
            try:
                populated = run_actor(directory / "populate", command, config)
                original_epoch = validate_actor(populated, "populate", document)
                base_before = inventory(directory / "base")
                for case in CASES:
                    case_dir = directory / case
                    case_dir.mkdir(mode=0o700)
                    source = case_dir / "source-store"
                    source.mkdir(mode=0o700)
                    database = source / "broker.sqlite3"
                    raw = (directory / "base/broker.sqlite3").read_bytes()
                    require(len(raw) <= 8 * 1024 * 1024, "FiniteFixtureCopyBound")
                    with database.open("xb") as handle:
                        handle.write(raw)
                    database.chmod(0o600)
                    if case != "live":
                        reseal(database, case, registered)
                    before = witness(database, document, provenance)
                    save(case_dir / "source-witness.json", before)
                    source_before = inventory(source)
                    if case.startswith("future-"):
                        require(
                            before["projection"]["recovery_clock_compatible"] is False,
                            "FutureFixtureClock",
                        )
                        for operation in ("verify", "backup"):
                            destination = (
                                case_dir / "refused-output"
                                if operation == "backup"
                                else None
                            )
                            response = run_maintenance(
                                case_dir / operation,
                                worker,
                                request(
                                    operation,
                                    config["domain"],
                                    mode,
                                    source,
                                    destination,
                                ),
                            )
                            validate_reply(response, "Stale", mode)
                            require(
                                destination is None or not os.path.lexists(destination),
                                "FutureMaintenanceCreatedOutput",
                            )
                        require(
                            inventory(source) == source_before,
                            "FutureMaintenanceMutatedSource",
                        )
                        row["cases"].append(
                            {
                                "case": case,
                                "status": "verified-development-evidence",
                                "maintenance_refusal": "Stale",
                                "source_unchanged": True,
                            }
                        )
                        continue
                    projected = before["projection"]["sources"][0]
                    require(
                        before["projection"]["recovery_clock_compatible"] is True
                        and projected["cap_expired"]
                        == (case in ("zero-cap", "elapsed-cap")),
                        "FiniteFixtureCap",
                    )
                    verified = validate_reply(
                        run_maintenance(
                            case_dir / "verify",
                            worker,
                            request("verify", config["domain"], mode, source),
                        ),
                        None,
                        mode,
                    )
                    backup = case_dir / "backup-store"
                    copied = validate_reply(
                        run_maintenance(
                            case_dir / "backup",
                            worker,
                            request("backup", config["domain"], mode, source, backup),
                        ),
                        None,
                        mode,
                    )
                    require(
                        copied["evidence_sha256"] == verified["evidence_sha256"],
                        "FiniteMaintenanceNativeIdentity",
                    )
                    validate_manifest(
                        backup, mode, config["domain"], verified["evidence_sha256"]
                    )
                    backup_before = inventory(backup)
                    backup_witness = witness(
                        backup / "broker.sqlite3", document, provenance
                    )
                    save(case_dir / "backup-witness.json", backup_witness)
                    conserved(before, backup_witness)
                    targets = [("restore", mode, variant)] + (
                        [("migrate_to_rows", "sqlite-rows.v1", "candidate")]
                        if variant == "reference"
                        else []
                    )
                    for operation, target_mode, sdk_variant in targets:
                        target = case_dir / (operation + "-store")
                        response = validate_reply(
                            run_maintenance(
                                case_dir / operation,
                                worker,
                                request(
                                    operation, config["domain"], mode, backup, target
                                ),
                            ),
                            None,
                            target_mode,
                        )
                        require(
                            response["evidence_sha256"] == verified["evidence_sha256"],
                            "FiniteMigrationNativeIdentity",
                        )
                        validate_manifest(
                            target,
                            target_mode,
                            config["domain"],
                            verified["evidence_sha256"],
                        )
                        target_before = witness(
                            target / "broker.sqlite3", document, provenance
                        )
                        save(case_dir / (operation + "-before.json"), target_before)
                        conserved(before, target_before)
                        receipt = run_actor(
                            case_dir / (operation + "-activate"),
                            command,
                            {
                                **config,
                                "mode": "recover",
                                "directory": str(target),
                                "sdk": bindings["variants"][sdk_variant][
                                    runtime + "_sdk"
                                ],
                                "storage_mode": target_mode,
                            },
                        )
                        epoch = validate_actor(
                            receipt, case if case != "bounded-cap" else "live", document
                        )
                        require(
                            epoch != original_epoch
                            and receipt["raw"]["sources"]["finite"]["provenance"]
                            == provenance,
                            "FiniteMaintenanceRecoveryMetadata",
                        )
                        after = witness(target / "broker.sqlite3", document, provenance)
                        save(case_dir / (operation + "-after.json"), after)
                        conserved(before, after)
                        conserved(target_before, after)
                        require(
                            after["detail"]["sequence"]
                            == target_before["detail"]["sequence"] + 1
                            and after["projection"]["sources"][0]["cap_expired"]
                            == (case in ("zero-cap", "elapsed-cap")),
                            "FiniteActivationReceiptOrCap",
                        )
                    require(
                        inventory(source) == source_before
                        and inventory(backup) == backup_before,
                        "FiniteFrozenStoreChanged",
                    )
                    row["cases"].append(
                        {
                            "case": case,
                            "status": "verified-development-evidence",
                            "source_unchanged": True,
                            "backup_unchanged": True,
                            "fresh_epoch": True,
                            "complete_provenance_preserved": True,
                            "cap_conserved_without_tolerance": True,
                            "restored": True,
                            "migrated": variant == "reference",
                            "compile_code": "Stale"
                            if case in ("zero-cap", "elapsed-cap")
                            else None,
                        }
                    )
                require(
                    inventory(directory / "base") == base_before, "FiniteBaseChanged"
                )
                row["status"] = "verified-development-evidence"
            except (ValueError, OSError, sqlite3.Error, KeyError, TypeError) as error:
                row["error_code"] = (
                    str(error)
                    if type(error).__name__ == "InvalidEvidence"
                    else type(error).__name__
                )
            save(directory / "result.json", row)
    final = identities(bindings, harness)
    final["finite_maintenance_harness"] = {
        name: file_identity(harness / name, 1048576)["sha256"] for name in extra
    }
    result = {
        "schema": "cigar.finite-maintenance-result.v1",
        "all_passed": inputs == final
        and all(row["status"] == "verified-development-evidence" for row in rows),
        "input_stable": inputs == final,
        "conditions": rows,
        "release_qualified": False,
        "performance_qualified": False,
        "durability_qualified": False,
        "clock_authenticated": False,
        "publisher_authenticated": False,
        "authority_revocation_qualified": False,
    }
    save(output / "result.json", result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindings", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    file_identity(args.bindings, 1048576)
    result = study(decode(args.bindings.read_bytes(), 1048576), args.output)
    print(encoded(result).decode())
    return 0 if result["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
