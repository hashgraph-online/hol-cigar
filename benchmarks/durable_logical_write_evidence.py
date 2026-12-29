"""SDK-free committed application-BLOB ledger for registered copied stores.

The caller attests closed-copy ownership. This module cannot authenticate that
attestation or prove physical writes, unsuccessful transactions or maintenance.
"""

from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import hashlib
from pathlib import Path
import sqlite3
import time
from typing import Any, cast

import store_state_evidence as state_reader

PROFILE = "cigar.committed-application-blobs.v1"
SOURCE_PROFILE = {
    "signed_commit": "a616c860013effe0a1eda6aa7105d0f37bec9946",
    "signed_sqlite_sha256": "725383f1c9738cca0d10c7ed7dfc70e88bc9435be720cb271fa4912ebf0594b1",
    "candidate_rows_sha256": "9b3eaa43bfe7b1fcce19b568c7f887ee8987981b0b8aeaa2d313ab02cc04a048",
    "candidate_persistence_sha256": "7b126ab0484511e516c40adb0e391369b314ab3c93a1abc167f50bc874110b56",
    "decoder_sha256": "c580629fcdc0cc9e99178b2afb4728474bd8281e19ec11c8654e7f64e37d0477",
}


def require(condition: bool, code: str) -> None:
    if not condition:
        raise ValueError(code)


def integer(value: Any, minimum: int = 0) -> int:
    require(type(value) is int and minimum <= value < 2**63 - 1, "ExactIntegerRequired")
    return int(value)


def blob_record(kind: str, key: str, body: bytes) -> dict[str, Any]:
    require(type(body) is bytes, "ExactBlobRequired")
    return {
        "kind": kind,
        "key": key,
        "bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
    }


def copy_binding(identity: dict[str, Any]) -> dict[str, Any]:
    """Preserve wide OS identities through a later JavaScript JSON consumer."""
    return {
        key: str(value)
        if key in ("device", "inode", "mtime_ns", "ctime_ns") and type(value) is int
        else value
        for key, value in identity.items()
    }


@dataclass(frozen=True)
class Copy:
    path: str
    identity: dict[str, Any]
    schema: int
    sequence: int
    anchor: int
    head: str
    previous: str
    epoch: str
    projection: dict[str, Any]
    event: dict[str, Any]
    event_blob: bytes
    main_blob: bytes
    sources: dict[str, bytes]
    documents: dict[tuple[str, str], bytes]
    expectation_sha256: str = ""
    expectation_blob: bytes = b""


def load_copy(
    database: Path, expectation: dict[str, Any], *, closed_copy: bool
) -> Copy:
    """Read only an explicitly registered copy, never the owner's live database."""
    require(type(closed_copy) is bool and closed_copy, "ClosedCopyAttestationRequired")
    require(
        database.is_absolute() and not database.is_symlink(),
        "AbsoluteNonsymlinkCopyRequired",
    )
    require(
        hashlib.sha256(Path(state_reader.__file__).read_bytes()).hexdigest()
        == SOURCE_PROFILE["decoder_sha256"],
        "DecoderSourceProfileMismatch",
    )
    expected = state_reader.expected_projection(expectation)
    before = state_reader.file_identity(database, state_reader.MAX_FILE)
    sidecars = state_reader.sidecar_identities(database)
    deadline = time.monotonic() + 60
    with closing(
        sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=0)
    ) as connection:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, state_reader.MAX_BYTES + 65536)
        connection.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
        connection.execute("BEGIN")
        state, metadata = state_reader.read_state(connection)
        projection = state_reader.permanent_projection(state)
        require(projection == expected, "IndependentStateMismatch")
        schema = metadata["sqlite_schema"]
        if schema == 1:
            meta_query = "SELECT * FROM broker_meta"
            event_query = "SELECT previous,event FROM broker_journal WHERE sequence=?"
        else:
            meta_query = "SELECT * FROM row_meta"
            event_query = "SELECT previous,event FROM row_journal WHERE sequence=?"
        meta = connection.execute(meta_query).fetchone()
        assert meta is not None
        row = connection.execute(event_query, (metadata["sequence"],)).fetchone()
        require(row is not None, "NewestEventMissing")
        assert row is not None
        event_blob = state_reader.blob(row[1], 32768)
        state_reader.validate_event(event_blob)
        event = cast(dict[str, Any], state_reader.decode(event_blob, 32768))
        sources, documents = {}, {}
        if schema == 3:
            sources = {
                source: state_reader.blob(body)
                for source, body in connection.execute(
                    "SELECT source,evidence FROM source_rows"
                )
            }
            documents = {
                (source, node): state_reader.blob(body)
                for source, node, body in connection.execute(
                    "SELECT source,id,evidence FROM document_rows"
                )
            }
        result = Copy(
            str(database),
            before,
            schema,
            metadata["sequence"],
            metadata["anchor_sequence"],
            meta[4],
            row[0],
            event["epoch"],
            projection,
            event,
            event_blob,
            state_reader.blob(meta[6]),
            sources,
            documents,
            hashlib.sha256(state_reader.encoded(expectation)).hexdigest(),
            state_reader.encoded(expectation),
        )
    require(
        state_reader.file_identity(database, state_reader.MAX_FILE) == before,
        "CopyChangedDuringRead",
    )
    require(
        state_reader.sidecar_identities(database) == sidecars, "CopySidecarsChanged"
    )
    return result


def _conditional_payloads(
    before: Copy,
    after: Copy,
    *,
    outcome: str,
    native_application_bytes: int | None = None,
) -> dict[str, Any]:
    """Conditional calculator only; fabricated inputs are NOT verified evidence."""
    require(type(outcome) is str and outcome == "ok", "AcknowledgedCommitRequired")
    require(
        type(before.schema) is int
        and before.schema in (1, 3)
        and after.schema == before.schema
        and type(after.schema) is int,
        "UnsupportedOrMixedSchema",
    )
    require(
        integer(after.sequence, 1) == integer(before.sequence, 1) + 1,
        "ConsecutiveSequenceRequired",
    )
    require(
        integer(after.anchor) >= integer(before.anchor)
        and after.anchor < after.sequence,
        "AnchorRegression",
    )
    require(after.previous == before.head, "CommitParentMismatch")
    require(after.projection["domain"] == before.projection["domain"], "DomainChanged")
    state_reader.validate_event(after.event_blob)
    event = cast(dict[str, Any], state_reader.decode(after.event_blob, 32768))
    require(
        event == after.event and event["epoch"] == after.epoch, "EventRecordMismatch"
    )
    operation = event["operation"]
    supported = {"resume", "replace_source", "set_edge", "admit_proposal"}
    if after.schema == 3:
        supported.add("patch_source")
    require(operation in supported and "receipt" not in event, "UnsupportedWriteBranch")
    prior = {item["source"]: item for item in before.projection["sources"]}
    current = {item["source"]: item for item in after.projection["sources"]}
    if operation == "resume":
        require(
            before.epoch != after.epoch and before.projection == after.projection,
            "ResumeStateOrEpochMismatch",
        )
    else:
        require(before.epoch == after.epoch, "MutationEpochChanged")
        for source in set(prior) | set(current):
            if source not in event["expected"]:
                require(
                    prior.get(source) == current.get(source), "UnattributedSourceChange"
                )
                old_docs = [
                    item
                    for item in before.projection["documents"]
                    if item["source"] == source
                ]
                new_docs = [
                    item
                    for item in after.projection["documents"]
                    if item["source"] == source
                ]
                require(old_docs == new_docs, "UnattributedDocumentChange")
        for source, revision in event["expected"].items():
            require(
                int(revision["version"])
                == prior.get(source, {"version": 0})["version"],
                "ExpectedSourceRevisionMismatch",
            )
            require(
                source in current
                and int(event["resulting"][source]["version"])
                == current[source]["version"],
                "ResultingSourceRevisionMismatch",
            )
    selected = [blob_record("event", str(after.sequence), after.event_blob)]
    deleted = []
    if after.schema == 1:
        selected.append(
            blob_record("checkpoint", "broker_meta.checkpoint", after.main_blob)
        )
    else:
        selected.append(blob_record("relation", "row_meta.relation", after.main_blob))
        affected = set(event["expected"])
        for source in set(before.sources) | set(after.sources):
            if source not in affected:
                require(
                    before.sources.get(source) == after.sources.get(source),
                    "UnattributedSourceBlobChange",
                )
        for source in sorted(affected):
            require(source in after.sources, "AffectedSourceBlobMissing")
            selected.append(blob_record("source", source, after.sources[source]))
        for key in sorted(set(before.documents) | set(after.documents)):
            old, new = before.documents.get(key), after.documents.get(key)
            if old == new:
                continue
            require(key[0] in affected, "UnattributedDocumentChange")
            if new is None:
                deleted.append(
                    {"source": key[0], "id": key[1], "application_blob_bytes": 0}
                )
            else:
                # Native compares SHA256 plus length, not pointer or JSON values.
                if old is None or (len(old), hashlib.sha256(old).digest()) != (
                    len(new),
                    hashlib.sha256(new).digest(),
                ):
                    selected.append(blob_record("document", key[0] + "/" + key[1], new))
    total = sum(item["bytes"] for item in selected)
    if native_application_bytes is not None:
        require(
            after.schema == 3 and integer(native_application_bytes) == total,
            "NativePayloadCounterMismatch",
        )
    return {
        "schema": PROFILE,
        "conditional_calculation_only": True,
        "copied_stores_revalidated": False,
        "operation": operation,
        "before_sequence": before.sequence,
        "after_sequence": after.sequence,
        "application_blob_bytes": total,
        "payloads": selected,
        "deleted_documents": deleted,
        "copies": [copy_binding(before.identity), copy_binding(after.identity)],
        "identity_integer_encoding": "decimal-string.v1",
        "paths": [before.path, after.path],
        "expectation_sha256": [before.expectation_sha256, after.expectation_sha256],
        "source_provenance": after.projection["sources"],
        "source_profile": dict(SOURCE_PROFILE),
        "native_counter_crosschecked": native_application_bytes is not None,
        "primary_update_eligible": operation != "resume",
        "setup_included": False,
        "maintenance_included": False,
        "physical_write_bytes_qualified": False,
        "failed_transaction_bytes_qualified": False,
        "publisher_authenticated": False,
    }


def refresh_copy(copy: Copy) -> Copy:
    """Reopen a registered copy and reject every stale/fabricated cached field."""
    require(type(copy) is Copy, "RegisteredCopyDescriptorRequired")
    require(
        type(copy.expectation_blob) is bytes and bool(copy.expectation_blob),
        "RetainedExpectationBytesRequired",
    )
    require(
        hashlib.sha256(copy.expectation_blob).hexdigest() == copy.expectation_sha256,
        "RetainedExpectationHashMismatch",
    )
    value = cast(dict[str, Any], state_reader.decode(copy.expectation_blob))
    fresh = load_copy(Path(copy.path), value, closed_copy=True)
    require(fresh == copy, "CachedCopyDescriptorChanged")
    return fresh


def account_pair(
    before: Copy,
    after: Copy,
    *,
    outcome: str,
    native_application_bytes: int | None = None,
) -> dict[str, Any]:
    """Public evidence API: reload both closed copies before any accounting."""
    require(type(outcome) is str and outcome == "ok", "AcknowledgedCommitRequired")
    refreshed_before, refreshed_after = refresh_copy(before), refresh_copy(after)
    result = _conditional_payloads(
        refreshed_before,
        refreshed_after,
        outcome=outcome,
        native_application_bytes=native_application_bytes,
    )
    result["copied_stores_revalidated"] = True
    result["conditional_calculation_only"] = False
    return result


class Ledger:
    """An ordered ledger; reused or disjoint adjacencies are not a trace."""

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []
        self.last: Copy | None = None
        self.failure: dict[str, Any] | None = None

    def append(
        self,
        before: Copy,
        after: Copy,
        *,
        outcome: str,
        native_application_bytes: int | None = None,
    ) -> dict[str, Any]:
        require(self.failure is None, "LedgerAlreadyTerminal")
        try:
            require(type(before) is Copy and type(after) is Copy, "RegisteredCopyDescriptorRequired")
            if self.last is not None:
                require(before == self.last, "LedgerContinuityRequired")
            record = account_pair(
                before,
                after,
                outcome=outcome,
                native_application_bytes=native_application_bytes,
            )
        except Exception as error:
            self.failure = {
                "before_sequence": before.sequence if type(before) is Copy else None,
                "after_sequence": after.sequence if type(after) is Copy else None,
                "outcome": outcome
                if type(outcome) is str
                and outcome in ("ok", "unknown", "error", "stopped")
                else "invalid",
                "error_class": type(error).__name__,
                "primary_mutation_retry": False,
            }
            raise
        self.records.append(record)
        self.last = after
        return record
