"""Synthetic quiescent raw copies; SQLite is opened only on the owned copy.

The caller drains all requests and prevents new ones during this operation.
That controlled-harness assumption is not a public live-backup guarantee.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import time
from typing import Any

# Isolated (-I) execution explicitly loads the producer-frozen peer directory.
# Its complete helper/decoder bytes are preregistered by the coordinator.
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from store_state_evidence import (
    evaluate,
    expected_projection,
    file_identity,
    sidecar_identities,
)

MAX_FILE = 1024 * 1024 * 1024
MAX_CONFIG = 4 * 1024 * 1024
JOURNAL_LIMIT = 3


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def expectation(
    documents: list[dict[str, Any]], intents: list[dict[str, Any]]
) -> dict[str, Any]:
    """Derive complete permanent state from the frozen schedule, never SDK reads."""
    docs: dict[str, dict[str, Any]] = {
        document["id"]: {**document, "start_line": document.get("start_line", 1)}
        for document in documents
    }
    require(len(docs) == len(documents), "DuplicateFixtureDocument")
    sources: dict[str, dict[str, Any]] = {
        "corpus": {
            "source": "corpus",
            "version": 1,
            "provenance": {
                "authority": "durable-fixture",
                "upstream_revision": "initial",
                "observed_at_ms": 1,
                "valid_until_ms": None,
                "origin": "host",
                "derived_from": [],
            },
        }
    }
    for index, intent in enumerate(intents):
        require(
            type(intent["index"]) is int and intent["index"] == index, "IntentOrder"
        )
        source = intent["source"]
        require(source in ("corpus", "small"), "UnexpectedSource")
        for identity in intent["removed"]:
            require(
                identity in docs and docs[identity]["source"] == source,
                "RemovalOwnership",
            )
            del docs[identity]
        for document in intent["upserts"]:
            require(document["source"] == source, "UpsertOwnership")
            require(
                document["id"] not in docs or docs[document["id"]]["source"] == source,
                "UpsertHijack",
            )
            docs[document["id"]] = {
                **document,
                "start_line": document.get("start_line", 1),
            }
        sources[source] = {
            "source": source,
            "version": sources.get(source, {}).get("version", 0) + 1,
            "provenance": intent["provenance"],
        }
    value = {
        "schema": "cigar.store-state-expectation.v1",
        "profile": "permanent-evidence.v1",
        "state": {
            "domain": "durable-fixture",
            "sources": list(sources.values()),
            "documents": list(docs.values()),
            "edges": {},
            "edge_owners": {},
        },
    }
    expected_projection(value)
    return value


def quiescence(value: Any) -> None:
    require(
        type(value) is dict
        and set(value)
        == {
            "primary_status",
            "reads_drained",
            "proofs_drained",
            "next_mutation_blocked",
        },
        "QuiescenceSchema",
    )
    require(
        value["primary_status"] == "ok"
        and all(
            type(value[key]) is bool and value[key]
            for key in ("reads_drained", "proofs_drained", "next_mutation_blocked")
        ),
        "UnresolvedWork",
    )


def retention(records: Any) -> None:
    require(type(records) is list and len(records) == 4, "SnapshotCount")
    previous = None
    for index, record in enumerate(records):
        require(
            type(record) is dict
            and record.get("status") == "verified-development-evidence",
            "SnapshotNotVerified",
        )
        detail = record["decoder"]
        require(
            detail["status"] == "verified-development-evidence"
            and detail["expected_state_matches"] is True
            and detail["input_stable"] is True,
            "IndependentStateNotVerified",
        )
        sequence, anchor, count = (
            detail[key] for key in ("sequence", "anchor_sequence", "journal_records")
        )
        require(
            all(
                type(v) is int and 0 <= v <= 2**63 - 1
                for v in (sequence, anchor, count)
            ),
            "JournalCounterType",
        )
        require(
            sequence > anchor > 0
            and count == JOURNAL_LIMIT
            and sequence - anchor == count,
            "JournalRetentionNotObserved",
        )
        require(
            sequence == (16, 28, 40, 41)[index] and anchor == (13, 25, 37, 38)[index],
            "UnexpectedJournalMutationCount",
        )
        if previous is not None:
            require(
                sequence > previous[0] and anchor > previous[1], "JournalDidNotAdvance"
            )
        previous = (sequence, anchor)
        require(
            record["label"]
            == ("steady", "maintenance", "storage-pressure", "restored-closed")[index],
            "SnapshotOrder",
        )


def transport_record(value: Any) -> Any:
    """Encode only filesystem identity integers for exact JavaScript transport."""
    if type(value) is dict:
        result = {}
        for key, item in value.items():
            if key in ("device", "inode", "mtime_ns", "ctime_ns"):
                require(type(item) is int, "IdentityIntegerRequired")
                result[key] = str(item)
            else:
                result[key] = transport_record(item)
        return result
    if type(value) is list:
        return [transport_record(item) for item in value]
    return value


def snapshot(config: dict[str, Any]) -> dict[str, Any]:
    source, output = Path(config["database"]), Path(config["output"])
    private = "private_copy_profile" in config
    if private:
        require(config["private_copy_profile"] in ("compact-copy-maintenance-resume.v3", "compact-copy-maintenance-resume.v4"), "PrivateSnapshotProfile")
    require(source.is_absolute() and output.is_absolute(), "CanonicalSnapshotPath")
    require(
        output.parent.resolve(strict=True) == output.parent
        and not output.is_relative_to(source.parent),
        "SnapshotOutputOwnership",
    )
    output.mkdir(mode=0o700 if private else 0o777, exist_ok=False)
    result: dict[str, Any] = {
        "status": "error",
        "label": config["label"],
        "release_qualified": False,
        "snapshot_pid": os.getpid(),
        "native_owner_pid": None,
        "native_owner_identity": "not observed; distinct native child process by SDK architecture",
        "quiescence": config["quiescence"],
        "error": None,
    }
    started = time.monotonic_ns()
    try:
        quiescence(config["quiescence"])
        require(source.resolve(strict=True) == source, "CanonicalSnapshotPath")
        before = {
            "database": file_identity(source, MAX_FILE),
            "sidecars": sidecar_identities(source),
        }
        target = output / "broker.sqlite3"
        deadline = time.monotonic() + 30
        digest = hashlib.sha256()
        written = 0
        with (
            os.fdopen(
                os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb"
            ) as reader,
            (os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600), "wb")
             if private else target.open("xb")) as writer,
        ):
            while chunk := reader.read(1024 * 1024):
                written += len(chunk)
                require(
                    written <= MAX_FILE and time.monotonic() <= deadline, "CopyBound"
                )
                writer.write(chunk)
                digest.update(chunk)
        after = {
            "database": file_identity(source, MAX_FILE),
            "sidecars": sidecar_identities(source),
        }
        result.update(
            source_before=before,
            source_after=after,
            copy_sha256=digest.hexdigest(),
            copy_bytes=written,
        )
        require(
            before == after
            and digest.hexdigest() == before["database"]["sha256"]
            and written == before["database"]["size"],
            "SnapshotSourceDrift",
        )
        expected = output / "expected.json"
        expected_projection(config["expected"])
        expected_body = json.dumps(config["expected"], sort_keys=True, separators=(",", ":")) + "\n"
        if private:
            require(len(expected_body.encode("utf8")) <= 4 * 1024 * 1024, "PrivateSnapshotExpectationBound")
            with os.fdopen(os.open(expected, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600), "w") as handle:
                handle.write(expected_body)
        else:
            expected.write_text(expected_body)
        detail = evaluate(target, expected)
        result["decoder"] = detail
        require(
            detail["status"] == "verified-development-evidence",
            "IndependentStateMismatch",
        )
        result["status"] = "verified-development-evidence"
    except Exception as error:
        result["error"] = type(error).__name__ if private else type(error).__name__ + ":" + str(error)
    finally:
        result["elapsed_ns"] = time.monotonic_ns() - started
        result = transport_record(result)
        result["identity_integer_encoding"] = "decimal-string.v1"
        if private:
            result["private_copy_profile"] = config["private_copy_profile"]
            body = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
            if len(body.encode("utf8")) > 4 * 1024 * 1024:
                result = {"status": "error", "label": config["label"], "error": "PrivateSnapshotResultBound",
                          "original_status": result.get("status"), "primary_error_class": result.get("error"),
                          "oversized_result_sha256": hashlib.sha256(body.encode("utf8")).hexdigest(),
                          "oversized_result_bytes": len(body.encode("utf8")), "private_copy_profile": config["private_copy_profile"]}
                body = json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n"
            with os.fdopen(os.open(output / "result.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600), "w") as handle:
                handle.write(body)
        else:
            (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main() -> int:
    payload = sys.stdin.buffer.read(MAX_CONFIG + 1)
    require(len(payload) <= MAX_CONFIG, "SnapshotConfigurationBound")
    result = snapshot(json.loads(payload))
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["status"] == "verified-development-evidence" else 1


if __name__ == "__main__":
    raise SystemExit(main())
