"""SDK-free freshness-cap projection for an exclusively closed, validated store.

The audit clock is supplied explicitly. Cap arithmetic does not authorize a
source, authenticate a clock, or establish physical durability.
"""

from __future__ import annotations

import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import time
from typing import Any

from store_state_evidence import (
    MAX_BYTES,
    MAX_FILE,
    InvalidEvidence,
    array,
    file_identity,
    hex64,
    obj,
    read_state,
    require,
    sha,
    sidecar_identities,
    uint,
)


def project(state: Any, detail: Any, recovery_at_ms: int) -> dict[str, Any]:
    """Project a read_state-validated image; row sources retain their own clock."""
    uint(recovery_at_ms)
    captures = detail["captures"]
    array(captures, 100_001)
    source_ids = {sha(item["source"].encode()) for item in state["sources"]}
    require(len(source_ids) == len(state["sources"]), "SourceIdentityCollision")
    clocks: dict[str, int] = {}
    global_clocks = []
    if detail["sqlite_schema"] == 1:
        require(len(captures) == 1, "CheckpointCaptureCoverage")
        capture = captures[0]
        obj(capture, ("kind", "epoch_sha256", "captured_at_ms"), ordered=False)
        require(capture["kind"] == "checkpoint", "CheckpointCaptureKind")
        hex64(capture["epoch_sha256"])
        uint(capture["captured_at_ms"])
        require(capture["captured_at_ms"] == state["captured_at_ms"], "CaptureMismatch")
        global_clocks.append(capture["captured_at_ms"])
        clocks = {identity: capture["captured_at_ms"] for identity in source_ids}
    else:
        require(detail["sqlite_schema"] == 3, "UnsupportedSchema")
        for capture in captures:
            if capture["kind"] == "source":
                obj(
                    capture,
                    ("kind", "source_sha256", "epoch_sha256", "captured_at_ms"),
                    ordered=False,
                )
                identity = capture["source_sha256"]
                hex64(identity)
                require(
                    identity in source_ids and identity not in clocks,
                    "SourceCaptureCoverage",
                )
                clocks[identity] = capture["captured_at_ms"]
            else:
                obj(capture, ("kind", "epoch_sha256", "captured_at_ms"), ordered=False)
                require(capture["kind"] == "relation", "RelationCaptureKind")
                require(
                    capture["captured_at_ms"] == state["captured_at_ms"],
                    "CaptureMismatch",
                )
                global_clocks.append(capture["captured_at_ms"])
            hex64(capture["epoch_sha256"])
            uint(capture["captured_at_ms"])
        require(
            set(clocks) == source_ids and len(global_clocks) == 1,
            "SourceCaptureCoverage",
        )
    compatible = all(
        value <= recovery_at_ms for value in [*clocks.values(), *global_clocks]
    )
    rows = []
    for item in sorted(state["sources"], key=lambda source: source["source"]):
        identity = sha(item["source"].encode())
        until, remaining = item["provenance"]["valid_until_ms"], item["remaining_ms"]
        require((until is None) == (remaining is None), "FreshnessPair")
        bound = None
        if until is not None:
            uint(until)
            uint(remaining)
            if compatible:
                # Exact Python integers avoid u64 addition overflow. Never add
                # remaining to a capture or replace a source capture by meta time.
                bound = min(
                    max(0, until - recovery_at_ms),
                    max(0, remaining - (recovery_at_ms - clocks[identity])),
                )
        rows.append(
            {
                "source_sha256": identity,
                "source_captured_at_ms": clocks[identity],
                "declared_valid_until_ms": until,
                "saved_remaining_ms": remaining,
                "finite": until is not None,
                "restored_remaining_upper_bound_ms": bound,
                "cap_expired": compatible and until is not None and bound == 0,
            }
        )
    return {
        "profile": "finite-freshness-caps.v1",
        "audit_recovery_at_ms": recovery_at_ms,
        "recovery_clock_compatible": compatible,
        "expected_recovery_refusal": None if compatible else "Stale",
        "sources": rows,
        "source_usability_evaluated": False,
        "clock_authenticated": False,
    }


def evaluate(database: Path, recovery_at_ms: int) -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema": "cigar.closed-store-freshness-evidence.v1",
        "status": "error",
        "error_code": None,
        "store_verified": False,
        "input_stable": False,
        "release_qualified": False,
        "durability_qualified": False,
        "publisher_authenticated": False,
        "clock_authenticated": False,
        "inputs": {},
    }
    before: dict[str, Any] = {}
    try:
        uint(recovery_at_ms)
        before = {
            "database": file_identity(database, MAX_FILE),
            "sidecars": sidecar_identities(database),
        }
        result["inputs"] = before
        deadline = time.monotonic() + 60
        with closing(
            sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=0)
        ) as connection:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_BYTES + 65536)
            connection.set_progress_handler(
                lambda: int(time.monotonic() > deadline), 10_000
            )
            connection.execute("BEGIN")
            state, detail = read_state(connection)
            result.update(detail)
            result["store_verified"] = True
            result["projection"] = project(state, detail, recovery_at_ms)
    except (
        InvalidEvidence,
        sqlite3.Error,
        OSError,
        UnicodeError,
        KeyError,
        TypeError,
        RecursionError,
    ) as error:
        result["error_code"] = (
            str(error) if isinstance(error, InvalidEvidence) else type(error).__name__
        )
    finally:
        if before:
            try:
                after = {
                    "database": file_identity(database, MAX_FILE),
                    "sidecars": sidecar_identities(database),
                }
                result["inputs_after"] = after
                result["input_stable"] = before == after
                if not result["input_stable"]:
                    result["error_code"] = "InputDrift"
            except (InvalidEvidence, OSError) as error:
                result["error_code"] = (
                    str(error)
                    if isinstance(error, InvalidEvidence)
                    else type(error).__name__
                )
        if (
            result["error_code"] is None
            and result["store_verified"]
            and result["input_stable"]
        ):
            result["status"] = "verified-development-evidence"
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--recovery-at-ms", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(
        args.output.is_absolute()
        and args.output.parent.resolve(strict=True) == args.output.parent,
        "OutputParent",
    )
    require(args.output != args.database, "OutputIsInput")
    with args.output.open("x", encoding="utf8") as handle:
        result = evaluate(args.database, args.recovery_at_ms)
        json.dump(result, handle, sort_keys=True, indent=2, allow_nan=False)
        handle.write("\n")
    return 0 if result["status"] == "verified-development-evidence" else 1


if __name__ == "__main__":
    raise SystemExit(main())
