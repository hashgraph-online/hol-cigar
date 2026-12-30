"""Preregistered native graph/state correctness replay; never a performance study."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import time
from typing import Any

from store_state_evidence import (
    decode,
    encoded,
    evaluate,
    expected_projection,
    file_identity,
    hex64,
    obj,
    require,
    revision,
    sha,
    sidecar_identities,
    uint,
)


def specification() -> dict[str, Any]:
    def provenance(
        revision: str, dependencies: list[Any] | None = None
    ) -> dict[str, Any]:
        return {
            "authority": "synthetic-graph-host",
            "upstream_revision": revision,
            "observed_at_ms": 1,
            "valid_until_ms": None,
            "origin": "host",
            "derived_from": [] if dependencies is None else dependencies,
        }

    def doc(identity: str, source: str, text: str, line: int) -> dict[str, Any]:
        return {"id": identity, "source": source, "text": text, "start_line": line}

    primary = doc("root", "primary", "Initial rule.\r\nScope must be checked.\n", 12)
    counter = doc("counter", "counter", "Counter evidence — exception.", 3)
    support = doc("support", "support", "Original support.", 19)
    archived = doc("retired", "archive", "Retired dependency.", 1)
    derived = doc("derived", "derived", "Historically derived interpretation.", 7)
    updated_support = doc("support", "support", "Café support.\r\nSecond line.\n\n", 19)
    updated_primary = doc(
        "root",
        "primary",
        "Updated rule.\nStill requires missing historical evidence.",
        12,
    )
    dependency = [{"source": "primary", "version": 4}]

    def replace(
        source: str,
        before: str,
        after: str,
        documents: list[Any],
        revision: str,
        dependencies: list[Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "op": "replace",
            "source": source,
            "before": {source: before},
            "after": {source: after},
            "documents": documents,
            "provenance": provenance(revision, dependencies),
        }

    def edge(
        origin: str,
        target: str,
        kind: str,
        before: dict[str, str],
        after: dict[str, str],
    ) -> dict[str, Any]:
        return {
            "op": "edge",
            "from": origin,
            "to": target,
            "kind": kind,
            "present": True,
            "before": before,
            "after": after,
        }

    operations = [
        replace("primary", "0", "1", [primary], "primary-initial"),
        replace("counter", "0", "1", [counter], "counter-initial"),
        replace("support", "0", "1", [support], "support-initial"),
        replace("archive", "0", "1", [archived], "archive-initial"),
        edge("root", "retired", "requires", {"primary": "1"}, {"primary": "2"}),
        edge(
            "root",
            "counter",
            "contradicts",
            {"counter": "1", "primary": "2"},
            {"counter": "2", "primary": "3"},
        ),
        edge("root", "support", "supports", {"primary": "3"}, {"primary": "4"}),
        replace("derived", "0", "1", [derived], "derived-initial", dependency),
        edge("counter", "derived", "related", {"counter": "2"}, {"counter": "3"}),
        edge("counter", "derived", "related", {"counter": "3"}, {"counter": "3"}),
        replace("support", "1", "2", [updated_support], "support-updated"),
        replace("support", "2", "2", [updated_support], "support-updated"),
        replace("archive", "1", "2", [], "archive-withdrawn"),
        replace("primary", "4", "5", [updated_primary], "primary-updated"),
    ]
    expectation = {
        "schema": "cigar.store-state-expectation.v1",
        "profile": "permanent-evidence.v1",
        "state": {
            "domain": "synthetic-graph-fixture",
            "sources": [
                {
                    "source": "archive",
                    "version": 2,
                    "provenance": provenance("archive-withdrawn"),
                },
                {
                    "source": "counter",
                    "version": 3,
                    "provenance": provenance("counter-initial"),
                },
                {
                    "source": "derived",
                    "version": 1,
                    "provenance": provenance("derived-initial", dependency),
                },
                {
                    "source": "primary",
                    "version": 5,
                    "provenance": provenance("primary-updated"),
                },
                {
                    "source": "support",
                    "version": 2,
                    "provenance": provenance("support-updated"),
                },
            ],
            "documents": [counter, derived, updated_primary, updated_support],
            "edges": {
                "counter": [["contradicts", "root"], ["related", "derived"]],
                "root": [
                    ["requires", "retired"],
                    ["contradicts", "counter"],
                    ["supports", "support"],
                ],
            },
            "edge_owners": {
                "counter": "counter",
                "derived": "derived",
                "retired": "archive",
                "root": "primary",
                "support": "support",
            },
        },
    }
    # Independently declared final contents, never populated from an actor/store.
    expected_projection(expectation)
    return {
        "schema": "cigar.native-store-graph-fixture.v1",
        "purpose": "development-correctness",
        "operations": operations,
        "expectation": expectation,
        "max_documents": 32,
        "refused_max_documents": 3,
        "refusal_codes": {"reference": "Integrity", "candidate": "Quota"},
        "release_qualified": False,
    }


def save(path: Path, value: Any) -> None:
    with path.open("xb") as handle:
        handle.write(encoded(value) + b"\n")


def sdk_closure(directory: Path) -> dict[str, Any]:
    require(
        directory.is_absolute()
        and directory.resolve(strict=True) == directory
        and directory.is_dir(),
        "SdkDirectory",
    )
    hashes: dict[str, str] = {}
    for path in sorted(directory.rglob("*")):
        if "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        require(not path.is_symlink(), "SdkSymlink")
        if path.is_file():
            require(len(hashes) < 10_000, "SdkFileCount")
            hashes[path.relative_to(directory).as_posix()] = file_identity(
                path, 128 * 1024 * 1024, allow_empty=True
            )["sha256"]
    require(bool(hashes), "EmptySdkClosure")
    return {
        "directory": str(directory),
        "files": hashes,
        "sha256": sha(encoded(hashes)),
    }


def identities(bindings: Any, harness: Path) -> dict[str, Any]:
    obj(bindings, ("python", "node", "variants"), ordered=False)
    obj(bindings["variants"], ("reference", "candidate"), ordered=False)
    result: dict[str, Any] = {
        "python": file_identity(Path(bindings["python"]).resolve(), 128 * 1024 * 1024),
        "node": file_identity(Path(bindings["node"]).resolve(), 256 * 1024 * 1024),
        "harness": {
            name: file_identity(harness / name, 1024 * 1024)["sha256"]
            for name in (
                "store_graph_fixture.py",
                "store_graph_actor.py",
                "store_graph_actor.mjs",
                "store_state_evidence.py",
            )
        },
        "variants": {},
    }
    for variant, selected in bindings["variants"].items():
        obj(selected, ("worker", "python_sdk", "node_sdk"), ordered=False)
        result["variants"][variant] = {
            "worker": file_identity(Path(selected["worker"]), 128 * 1024 * 1024),
            "python_sdk": sdk_closure(Path(selected["python_sdk"]) / "cigar_sdk"),
            "node_sdk": sdk_closure(Path(selected["node_sdk"])),
        }
    return result


def family_gone(group: int) -> bool:
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return True
    return False


def terminate_family(process: subprocess.Popen[bytes]) -> None:
    if not family_gone(process.pid):
        os.killpg(process.pid, signal.SIGTERM)
    deadline = time.monotonic() + 2
    while not family_gone(process.pid) and time.monotonic() < deadline:
        process.poll()
        time.sleep(0.02)
    if not family_gone(process.pid):
        os.killpg(process.pid, signal.SIGKILL)
    process.wait(timeout=2)


def run_actor(directory: Path, command: list[str], config: Any) -> dict[str, Any]:
    directory.mkdir()
    save(directory / "configuration.json", config)
    stdout, stderr = directory / "stdout.json", directory / "stderr.log"
    with stdout.open("xb") as output, stderr.open("xb") as errors:
        environment = {
            key: os.environ[key]
            for key in ("PATH", "HOME", "TMPDIR", "LANG", "SYSTEMROOT")
            if key in os.environ
        }
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=output,
            stderr=errors,
            start_new_session=True,
            env=environment,
        )
        if process.stdin is None:
            terminate_family(process)
            raise ValueError("ActorStdin")
        process.stdin.write(encoded(config) + b"\n")
        process.stdin.close()
        deadline = time.monotonic() + 45
        failure = None
        while process.poll() is None:
            if (
                time.monotonic() > deadline
                or stdout.stat().st_size > 1024 * 1024
                or stderr.stat().st_size > 1024 * 1024
            ):
                failure = "ActorDeadlineOrOutputBound"
                terminate_family(process)
                break
            time.sleep(0.02)
        process.wait()
        gone = family_gone(process.pid)
        if not gone:
            failure = "ActorFamilyNotClosed"
            terminate_family(process)
    result: dict[str, Any] = {
        "returncode": process.returncode,
        "family_gone": gone,
        "watchdog_error": failure,
        "stdout_sha256": file_identity(stdout, 1024 * 1024)["sha256"],
        "stderr_sha256": file_identity(stderr, 1024 * 1024, allow_empty=True)["sha256"],
    }
    try:
        raw = decode(stdout.read_bytes(), 1024 * 1024)
        obj(
            raw,
            ("status", "error_code", "operations", "sources", "owner_closed"),
            ordered=False,
        )
        result["raw"] = raw
    except ValueError:
        result["watchdog_error"] = "MalformedActorProof"
    save(directory / "receipt.json", result)
    return result


def validate_readback(raw: Any, expected: Any) -> str:
    require(
        raw["status"] == "ok"
        and raw["owner_closed"] is True
        and raw["error_code"] is None,
        "ActorFailure",
    )
    wanted = expected["state"]["sources"]
    require(
        set(raw["sources"]) == {item["source"] for item in wanted},
        "ReadbackSourceCoverage",
    )
    epochs: set[str] = set()
    for item in wanted:
        actual = raw["sources"][item["source"]]
        obj(actual, ("revision", "provenance"), ordered=False)
        obj(actual["revision"], ("epoch", "version"), ordered=False)
        require(
            actual["revision"]["version"] == str(item["version"]), "ReadbackVersion"
        )
        epoch = actual["revision"]["epoch"]
        hex64(epoch)
        epochs.add(epoch)
        provenance = dict(actual["provenance"])
        dependencies = []
        for dependency in provenance["derived_from"]:
            require(dependency["revision"]["epoch"] == epoch, "ReadbackLineageEpoch")
            dependencies.append(
                {
                    "source": dependency["source"],
                    "version": revision(dependency["revision"], epoch),
                }
            )
        provenance["derived_from"] = dependencies
        require(provenance == item["provenance"], "ReadbackProvenance")
    require(len(epochs) == 1, "ReadbackEpochConsistency")
    return next(iter(epochs))


def journal_witness(before: Any, after: Any, bound: int) -> dict[str, Any]:
    """Closed-store evidence of rolling pruning and exactly one resume receipt."""
    uint(bound, 4096, 1)
    for detail in (before, after):
        for field in ("sequence", "anchor_sequence", "journal_records"):
            uint(detail[field])
        require(
            detail["journal_records"] == bound
            and detail["anchor_sequence"] > 0
            and detail["sequence"] - detail["anchor_sequence"] == bound,
            "JournalPruningNotObserved",
        )
    require(after["sequence"] == before["sequence"] + 1, "ResumeSequenceMismatch")
    return {
        "max_journal_records": bound,
        "before_sequence": before["sequence"],
        "before_anchor_sequence": before["anchor_sequence"],
        "after_sequence": after["sequence"],
        "after_anchor_sequence": after["anchor_sequence"],
        "journal_pruning_verified": True,
        "physical_space_reclamation_verified": False,
        "pressure_verified": False,
    }


def study(
    bindings: Any, output: Path, journal_limit: int | None = None
) -> dict[str, Any]:
    require(os.name == "posix", "PosixCorrectnessProfileRequired")
    require(
        output.is_absolute() and output.parent.resolve(strict=True) == output.parent,
        "OutputParent",
    )
    harness = Path(__file__).resolve().parent
    if journal_limit is not None:
        # Fourteen admitted operations must exceed the registered rolling bound.
        uint(journal_limit, 8, 1)
    before = identities(bindings, harness)
    fixture = specification()
    if journal_limit is not None:
        fixture["storage_options"] = {"max_journal_records": journal_limit}
    # The store checks every ancestor even when the caller has a group-writable umask.
    output.mkdir(mode=0o700)
    save(output / "fixture.json", fixture)
    save(output / "expected.json", fixture["expectation"])
    save(
        output / "plan.json",
        {
            "schema": "cigar.native-store-graph-plan.v1",
            "release_qualified": False,
            "fixture_sha256": sha(encoded(fixture)),
            "inputs": before,
            "order": [
                [runtime, variant]
                for runtime in ("python", "node")
                for variant in ("reference", "candidate")
            ],
        },
    )
    conditions = []
    for runtime in ("python", "node"):
        for variant in ("reference", "candidate"):
            name = f"{runtime}-{variant}"
            directory = output / name
            directory.mkdir(mode=0o700)
            selected = bindings["variants"][variant]
            config = {
                "worker": selected["worker"],
                "sdk": selected[f"{runtime}_sdk"],
                "directory": str(directory / "store"),
                "storage_mode": "sqlite-checkpoint.v1"
                if variant == "reference"
                else "sqlite-rows.v1",
                "domain": fixture["expectation"]["state"]["domain"],
                "sources": [
                    item["source"]
                    for item in fixture["expectation"]["state"]["sources"]
                ],
                "operations": fixture["operations"],
                "max_documents": fixture["max_documents"],
                "storage_options": fixture.get("storage_options", {}),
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
                "status": "error",
                "error_code": None,
                "release_qualified": False,
            }
            try:
                populate = run_actor(
                    directory / "populate", command, {**config, "mode": "populate"}
                )
                require(
                    populate["returncode"] == 0
                    and populate["family_gone"]
                    and populate["watchdog_error"] is None,
                    "PopulateFailure",
                )
                first_epoch = validate_readback(populate["raw"], fixture["expectation"])
                require(
                    len(populate["raw"]["operations"]) == len(fixture["operations"]),
                    "OperationCoverage",
                )
                database = directory / "store/broker.sqlite3"
                initial = evaluate(database, output / "expected.json")
                save(directory / "before-recovery.json", initial)
                require(
                    initial["status"] == "verified-development-evidence",
                    "InitialStoreReplayFailure",
                )
                recovered = run_actor(
                    directory / "recover", command, {**config, "mode": "recover"}
                )
                require(
                    recovered["returncode"] == 0
                    and recovered["family_gone"]
                    and recovered["watchdog_error"] is None,
                    "RecoveryFailure",
                )
                second_epoch = validate_readback(
                    recovered["raw"], fixture["expectation"]
                )
                require(first_epoch != second_epoch, "RecoveryEpochReused")
                final = evaluate(database, output / "expected.json")
                save(directory / "after-recovery.json", final)
                require(
                    final["status"] == "verified-development-evidence"
                    and final["state_sha256"] == initial["state_sha256"],
                    "RecoveredStoreReplayFailure",
                )
                pruning = (
                    None
                    if journal_limit is None
                    else journal_witness(initial, final, journal_limit)
                )
                identities_before_refusal = {
                    "database": file_identity(database, 1024 * 1024 * 1024),
                    "sidecars": sidecar_identities(database),
                }
                refusal = run_actor(
                    directory / "refuse-smaller-limits",
                    command,
                    {
                        **config,
                        "mode": "recover",
                        "max_documents": fixture["refused_max_documents"],
                    },
                )
                require(
                    refusal["returncode"] == 1
                    and refusal["family_gone"]
                    and refusal["watchdog_error"] is None
                    and refusal["raw"]["error_code"]
                    == fixture["refusal_codes"][variant],
                    "CurrentLimitRefusalFailure",
                )
                identities_after_refusal = {
                    "database": file_identity(database, 1024 * 1024 * 1024),
                    "sidecars": sidecar_identities(database),
                }
                require(
                    identities_before_refusal == identities_after_refusal,
                    "RefusedRecoveryModifiedStore",
                )
                row.update(
                    {
                        "status": "verified-development-evidence",
                        "state_sha256": final["state_sha256"],
                        "counts": final["counts"],
                        "fresh_epoch": True,
                        "current_limit_refused": True,
                        "refused_store_stable": True,
                        "maintenance_witness": pruning,
                        "captured_epoch_count_after_recovery": len(
                            {item["epoch_sha256"] for item in final["captures"]}
                        ),
                    }
                )
            except (
                ValueError,
                OSError,
                KeyError,
                TypeError,
                subprocess.SubprocessError,
            ) as error:
                row["error_code"] = (
                    str(error)
                    if type(error).__name__ == "InvalidEvidence"
                    else type(error).__name__
                )
            conditions.append(row)
            save(directory / "result.json", row)
    after = identities(bindings, harness)
    result = {
        "schema": "cigar.native-store-graph-result.v1",
        "conditions": conditions,
        "input_stable": before == after,
        "inputs_after": after,
        "all_passed": before == after
        and all(row["status"] == "verified-development-evidence" for row in conditions),
        "release_qualified": False,
        "performance_qualified": False,
        "power_loss_qualified": False,
        "finite_freshness_qualified": False,
        "archive_install_verified": False,
    }
    save(output / "result.json", result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindings", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--journal-records",
        type=int,
        help="Register rolling pruning correctness with a 1..8 record bound",
    )
    args = parser.parse_args()
    file_identity(args.bindings, 1024 * 1024)
    with args.bindings.open("rb") as handle:
        bindings = decode(handle.read(1024 * 1024 + 1), 1024 * 1024)
    result = study(bindings, args.output, args.journal_records)
    print(
        json.dumps(
            {
                "all_passed": result["all_passed"],
                "input_stable": result["input_stable"],
                "conditions": result["conditions"],
                "release_qualified": False,
            },
            indent=2,
        )
    )
    return 0 if result["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
