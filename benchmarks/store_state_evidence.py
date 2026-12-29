"""SDK-free, read-only proof of closed checkpoint/document-row store contents.

This verifies internal consistency and a separately supplied permanent-evidence
expectation. It does not authenticate a publisher, writes, fsync or recovery.
"""

from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time
from typing import Any, cast
import unicodedata

MAX_BYTES = 512 * 1024 * 1024
MAX_FILE = 1024 * 1024 * 1024
MAX_DOCUMENTS = 100_000
MAX_SOURCES = 100_000
MAX_EDGES = 1_000_000
MAX_JOURNAL = 100_000
ZERO = "0" * 64
APPLICATION_ID = 0x43494742
KINDS = ("requires", "contradicts", "supports", "related")
SOURCE_FIELDS = ("source", "version", "provenance", "remaining_ms")
PROVENANCE_FIELDS = (
    "authority",
    "upstream_revision",
    "observed_at_ms",
    "valid_until_ms",
    "origin",
    "derived_from",
)
DOCUMENT_FIELDS = ("id", "source", "text", "start_line")
STATE_FIELDS = (
    "domain",
    "prior_epoch",
    "captured_at_ms",
    "graph_revision",
    "sources",
    "documents",
    "edges",
    "edge_owners",
)
RELATION_FIELDS = ("schema", *STATE_FIELDS[:4], "edges", "edge_owners")
ROW_FIELDS = (
    "schema",
    "domain",
    "prior_epoch",
    "captured_at_ms",
    "source",
    "documents",
)
SCHEMAS: dict[int, dict[str, str | None]] = {
    1: {
        "broker_meta": "CREATE TABLE broker_meta (id INTEGER PRIMARY KEY CHECK(id=1), sequence INTEGER NOT NULL, anchor_sequence INTEGER NOT NULL, anchor_digest TEXT NOT NULL, head_digest TEXT NOT NULL, checkpoint_digest TEXT NOT NULL, checkpoint BLOB NOT NULL) STRICT",
        "broker_journal": "CREATE TABLE broker_journal (sequence INTEGER PRIMARY KEY, previous TEXT NOT NULL, digest TEXT NOT NULL, checkpoint_digest TEXT NOT NULL, event BLOB NOT NULL) STRICT",
    },
    3: {
        "row_meta": "CREATE TABLE row_meta (id INTEGER PRIMARY KEY CHECK(id=1), sequence INTEGER NOT NULL, anchor_sequence INTEGER NOT NULL, anchor_digest TEXT NOT NULL, head_digest TEXT NOT NULL, root_digest TEXT NOT NULL, relation BLOB NOT NULL) STRICT",
        "source_rows": "CREATE TABLE source_rows (source TEXT PRIMARY KEY, digest TEXT NOT NULL, evidence BLOB NOT NULL) STRICT",
        "document_rows": "CREATE TABLE document_rows (source TEXT NOT NULL, id TEXT NOT NULL, digest TEXT NOT NULL, evidence BLOB NOT NULL, PRIMARY KEY(source,id)) STRICT",
        "row_journal": "CREATE TABLE row_journal (sequence INTEGER PRIMARY KEY, previous TEXT NOT NULL, digest TEXT NOT NULL, root_digest TEXT NOT NULL, event BLOB NOT NULL) STRICT",
        "sqlite_autoindex_document_rows_1": None,
        "sqlite_autoindex_source_rows_1": None,
    },
}


class InvalidEvidence(ValueError):
    """Fixed error code only; never interpolate private evidence into messages."""


def require(condition: bool, code: str) -> None:
    if not condition:
        raise InvalidEvidence(code)


def encoded(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf8")


def sha(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def pairs(values: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in values:
        require(key not in result, "DuplicateJsonKey")
        result[key] = value
    return result


def nonfinite(_: str) -> Any:
    raise InvalidEvidence("NonfiniteJson")


def decode(body: bytes, limit: int = MAX_BYTES) -> Any:
    require(type(body) is bytes and len(body) <= limit, "BlobBound")
    try:
        return json.loads(body, object_pairs_hook=pairs, parse_constant=nonfinite)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise InvalidEvidence("InvalidJson") from error


def obj(value: Any, fields: tuple[str, ...], *, ordered: bool = True) -> None:
    require(type(value) is dict, "ObjectShape")
    require(
        tuple(value) == fields if ordered else set(value) == set(fields),
        "ObjectFields",
    )


def uint(value: Any, maximum: int = 2**64 - 1, minimum: int = 0) -> None:
    require(type(value) is int and minimum <= value <= maximum, "IntegerBound")


def hex64(value: Any) -> None:
    require(
        type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
        "DigestShape",
    )


def label(value: Any) -> None:
    require(type(value) is str and bool(value), "LabelShape")
    try:
        size = len(value.encode("utf8"))
    except UnicodeError as error:
        raise InvalidEvidence("LabelEncoding") from error
    require(
        size <= 2048 and not any(unicodedata.category(ch) == "Cc" for ch in value),
        "LabelBound",
    )


def node_id(value: Any) -> None:
    require(
        type(value) is str and re.fullmatch(r"[!-~]{1,128}", value) is not None,
        "DocumentId",
    )


def mapping(value: Any, maximum: int) -> None:
    require(type(value) is dict and len(value) <= maximum, "MapBound")
    require(list(value) == sorted(value), "MapOrder")


def array(value: Any, maximum: int) -> None:
    require(type(value) is list and len(value) <= maximum, "ArrayBound")


def revision(value: Any, epoch: str | None = None) -> int:
    obj(value, ("epoch", "version"))
    hex64(value["epoch"])
    decimal = value["version"]
    require(
        type(decimal) is str
        and re.fullmatch(r"0|[1-9][0-9]{0,19}", decimal) is not None,
        "RevisionDecimal",
    )
    number = int(decimal)
    uint(number)
    if epoch is not None:
        require(value["epoch"] == epoch, "RevisionEpoch")
    return number


def source_image(value: Any, epoch: str) -> None:
    obj(value, SOURCE_FIELDS)
    label(value["source"])
    uint(value["version"], minimum=1)
    provenance = value["provenance"]
    obj(provenance, PROVENANCE_FIELDS)
    label(provenance["authority"])
    label(provenance["upstream_revision"])
    uint(provenance["observed_at_ms"])
    until, remaining = provenance["valid_until_ms"], value["remaining_ms"]
    require((until is None) == (remaining is None), "FreshnessPair")
    if until is not None:
        uint(until, minimum=provenance["observed_at_ms"] + 1)
        uint(remaining)
    require(provenance["origin"] in ("host", "reviewed_proposal"), "SourceOrigin")
    array(provenance["derived_from"], 32)
    dependencies: set[str] = set()
    for item in provenance["derived_from"]:
        obj(item, ("source", "revision"))
        label(item["source"])
        require(
            item["source"] != value["source"] and item["source"] not in dependencies,
            "LineageDuplicateOrSelf",
        )
        dependencies.add(item["source"])
        uint(revision(item["revision"], epoch), minimum=1)
    require(len(encoded([value["source"], provenance])) <= 32 * 1024, "ProvenanceBound")


def document(value: Any) -> None:
    obj(value, DOCUMENT_FIELDS)
    node_id(value["id"])
    label(value["source"])
    text = value["text"]
    require(type(text) is str and bool(text.strip()), "DocumentText")
    require(len(text.encode("utf8")) <= MAX_BYTES, "TextBound")
    uint(value["start_line"], minimum=1)
    # Rust str::lines splits LF/CRLF; other Unicode separators are ordinary text.
    lines = len(text.split("\n")) - int(text.endswith("\n"))
    uint(value["start_line"] + max(0, lines - 1), minimum=1)


def relations(
    edges: Any, owners: Any, sources: dict[str, Any], docs: dict[str, Any]
) -> None:
    mapping(edges, MAX_EDGES)
    mapping(owners, 2 * MAX_EDGES)
    endpoints: set[str] = set()
    directed: set[tuple[str, str, str]] = set()
    for origin, outgoing in edges.items():
        node_id(origin)
        array(outgoing, MAX_EDGES)
        require(bool(outgoing), "EmptyEdges")
        previous: tuple[int, str] | None = None
        for edge in outgoing:
            array(edge, 2)
            require(len(edge) == 2 and edge[0] in KINDS, "EdgeShape")
            kind, target = edge
            node_id(target)
            require(origin != target, "SelfEdge")
            key = (KINDS.index(kind), target)
            require(previous is None or previous < key, "EdgeOrderOrDuplicate")
            previous = key
            endpoints.update((origin, target))
            directed.add((origin, kind, target))
            require(len(directed) <= MAX_EDGES, "EdgeBound")
    for origin, kind, target in directed:
        if kind == "contradicts":
            require((target, kind, origin) in directed, "ContradictionAsymmetry")
    require(set(owners) == endpoints, "OwnerCoverage")
    for node, owner in owners.items():
        label(owner)
        require(owner in sources, "UnknownEdgeOwner")
        require(node not in docs or docs[node]["source"] == owner, "EdgeOwnerMismatch")


def validate_state(state: Any, source_epochs: dict[str, str] | None = None) -> None:
    obj(state, STATE_FIELDS)
    label(state["domain"])
    hex64(state["prior_epoch"])
    uint(state["captured_at_ms"])
    uint(state["graph_revision"])
    array(state["sources"], MAX_SOURCES)
    array(state["documents"], MAX_DOCUMENTS)
    sources: dict[str, Any] = {}
    for item in state["sources"]:
        require(type(item) is dict and type(item.get("source")) is str, "SourceShape")
        source = item["source"]
        epoch = state["prior_epoch"] if source_epochs is None else source_epochs[source]
        source_image(item, epoch)
        require(source not in sources, "DuplicateSource")
        sources[source] = item
    # Source dependency versions can be historical but cannot be future or cyclic.
    pending = {
        name: len(item["provenance"]["derived_from"]) for name, item in sources.items()
    }
    dependents: dict[str, list[str]] = {}
    for name, item in sources.items():
        for dependency in item["provenance"]["derived_from"]:
            parent = dependency["source"]
            require(parent in sources, "MissingLineageSource")
            require(
                sources[parent]["version"] >= int(dependency["revision"]["version"]),
                "FutureLineage",
            )
            dependents.setdefault(parent, []).append(name)
    ready = [name for name, count in pending.items() if count == 0]
    seen = 0
    while ready:
        name = ready.pop()
        seen += 1
        for dependent in dependents.get(name, []):
            pending[dependent] -= 1
            if pending[dependent] == 0:
                ready.append(dependent)
    require(seen == len(sources), "LineageCycle")
    docs: dict[str, Any] = {}
    total = 0
    for item in state["documents"]:
        document(item)
        require(item["id"] not in docs, "DuplicateDocument")
        require(item["source"] in sources, "UnknownDocumentSource")
        docs[item["id"]] = item
        total += len(item["text"].encode("utf8"))
        require(total <= MAX_BYTES, "TotalTextBound")
    relations(state["edges"], state["edge_owners"], sources, docs)
    require(
        state["graph_revision"] > 0 or not (docs or state["edges"]), "ZeroGraphRevision"
    )


def validate_event(body: bytes) -> None:
    event = decode(body, 32 * 1024)
    require(type(event) is dict, "EventShape")
    fields = ("operation", "epoch", "expected", "resulting")
    obj(event, (*fields, "receipt") if "receipt" in event else fields)
    operation = event["operation"]
    require(
        operation
        in (
            "initialize",
            "resume",
            "replace_source",
            "patch_source",
            "set_edge",
            "admit_proposal",
        ),
        "EventOperation",
    )
    hex64(event["epoch"])
    before, after = event["expected"], event["resulting"]
    mapping(before, 2)
    mapping(after, 2)
    require(set(before) == set(after), "EventSourceCoverage")
    if operation in ("initialize", "resume"):
        require(not before, "EventExpectedCount")
    elif operation == "set_edge":
        require(bool(before), "EventExpectedCount")
    else:
        require(len(before) == 1, "EventExpectedCount")
    for source, prior in before.items():
        label(source)
        prior_version = revision(prior, event["epoch"])
        after_version = revision(after[source], event["epoch"])
        require(0 <= after_version - prior_version <= 1, "EventVersionStep")
    if "receipt" in event:
        receipt = event["receipt"]
        obj(
            receipt,
            ("identity", "admitted_revision", "recorded_at_ms", "expires_at_ms"),
        )
        obj(receipt["identity"], ("request_key", "nonce", "payload_sha256"))
        for value in receipt["identity"].values():
            hex64(value)
        revision(receipt["admitted_revision"])
        uint(receipt["recorded_at_ms"])
        uint(receipt["expires_at_ms"])
        require(
            0 < receipt["expires_at_ms"] - receipt["recorded_at_ms"] <= 300_000,
            "ReceiptLifetime",
        )
        require(
            operation == "patch_source"
            and list(after.values()) == [receipt["admitted_revision"]],
            "ReceiptRevision",
        )
    require(encoded(event) == body, "EventCanonicalBytes")


def receipt_hash(sequence: int, previous: str, root: str, body: bytes) -> str:
    return sha(
        b"cigar.broker-journal.v1\0"
        + sequence.to_bytes(8, "big")
        + previous.encode("ascii")
        + root.encode("ascii")
        + len(body).to_bytes(8, "big")
        + body
    )


def root_hash(relation: bytes, sources: dict[str, Any], documents: list[Any]) -> str:
    return sha(
        b"cigar.sqlite-document-rows.v1\0"
        + encoded([sha(relation), sources, documents])
    )


def blob(body: Any, limit: int = MAX_BYTES) -> bytes:
    require(type(body) is bytes and len(body) <= limit, "BlobBound")
    return cast(bytes, body)


def canonical(body: bytes, fields: tuple[str, ...]) -> Any:
    value = decode(body)
    obj(value, fields)
    require(encoded(value) == body, "CanonicalBytes")
    return value


def verify_journal(
    connection: sqlite3.Connection, version: int, meta: tuple[Any, ...]
) -> int:
    identity, sequence, anchor_sequence, anchor, head, root, _ = meta
    require(identity == 1, "MetaIdentity")
    uint(sequence, 2**63 - 2, 1)
    uint(anchor_sequence, sequence - 1)
    require(sequence - anchor_sequence <= MAX_JOURNAL, "JournalBound")
    for value in (anchor, head, root):
        hex64(value)
    require(anchor_sequence > 0 or anchor == ZERO, "JournalAnchor")
    journal_query = (
        "SELECT sequence,previous,digest,checkpoint_digest,event FROM broker_journal ORDER BY sequence"
        if version == 1
        else "SELECT sequence,previous,digest,root_digest,event FROM row_journal ORDER BY sequence"
    )
    next_sequence, previous, last_root = anchor_sequence + 1, anchor, None
    for current, parent, digest, event_root, body in connection.execute(journal_query):
        uint(current, sequence, next_sequence)
        require(current == next_sequence, "JournalSequence")
        for value in (parent, digest, event_root):
            hex64(value)
        require(parent == previous, "JournalParent")
        body = blob(body, 32 * 1024)
        validate_event(body)
        require(
            receipt_hash(current, parent, event_root, body) == digest, "JournalDigest"
        )
        next_sequence += 1
        previous, last_root = digest, event_root
    require(
        next_sequence == sequence + 1 and previous == head and last_root == root,
        "JournalHead",
    )
    return cast(int, sequence - anchor_sequence)


def read_state(connection: sqlite3.Connection) -> tuple[Any, dict[str, Any]]:
    version = connection.execute("PRAGMA user_version").fetchone()[0]
    require(version in SCHEMAS, "UnsupportedSchema")
    require(
        connection.execute("PRAGMA application_id").fetchone()[0] == APPLICATION_ID,
        "ApplicationId",
    )
    objects = connection.execute(
        "SELECT name,sql FROM sqlite_schema ORDER BY name LIMIT 9"
    ).fetchall()
    require(objects == sorted(SCHEMAS[version].items()), "SqlSchema")
    require(
        connection.execute("PRAGMA quick_check(1)").fetchall() == [("ok",)],
        "SqliteQuickCheck",
    )
    meta_query = (
        "SELECT * FROM broker_meta LIMIT 2"
        if version == 1
        else "SELECT * FROM row_meta LIMIT 2"
    )
    rows = connection.execute(meta_query).fetchall()
    require(len(rows) == 1, "MetaCount")
    meta = rows[0]
    journal_count = verify_journal(connection, version, meta)
    body, root = blob(meta[6]), meta[5]
    captures: list[dict[str, Any]] = []
    if version == 1:
        require(sha(body) == root, "CheckpointBlobDigest")
        envelope = canonical(body, ("schema", "state", "sha256"))
        require(envelope["schema"] == "cigar.broker-checkpoint.v1", "CheckpointSchema")
        state = envelope["state"]
        require(
            sha(b"cigar.broker-checkpoint.v1\0" + encoded(state)) == envelope["sha256"],
            "CheckpointInnerDigest",
        )
        validate_state(state)
        captures.append(
            {
                "kind": "checkpoint",
                "epoch_sha256": sha(state["prior_epoch"].encode()),
                "captured_at_ms": state["captured_at_ms"],
            }
        )
    else:
        relation = canonical(body, RELATION_FIELDS)
        require(relation["schema"] == "cigar.broker-relation-row.v1", "RelationSchema")
        source_values: list[Any] = []
        document_values: list[Any] = []
        source_hashes: dict[str, Any] = {}
        document_hashes: list[Any] = []
        source_epochs: dict[str, str] = {}
        total = len(body)
        for source, digest, evidence in connection.execute(
            "SELECT source,digest,evidence FROM source_rows ORDER BY source"
        ):
            require(len(source_values) < MAX_SOURCES, "SourceBound")
            label(source)
            hex64(digest)
            evidence = blob(evidence)
            total += len(evidence)
            require(total <= MAX_BYTES, "TotalBlobBound")
            require(sha(evidence) == digest, "SourceBlobDigest")
            row = canonical(evidence, ROW_FIELDS)
            require(
                row["schema"] == "cigar.broker-source-row.v1"
                and row["domain"] == relation["domain"],
                "SourceRowSchemaOrDomain",
            )
            require(
                row["documents"] == [] and row["source"]["source"] == source,
                "SourceRowIdentity",
            )
            hex64(row["prior_epoch"])
            uint(row["captured_at_ms"])
            source_values.append(row["source"])
            source_epochs[source] = row["prior_epoch"]
            source_hashes[source] = [digest, len(evidence)]
            captures.append(
                {
                    "kind": "source",
                    "source_sha256": sha(source.encode()),
                    "epoch_sha256": sha(row["prior_epoch"].encode()),
                    "captured_at_ms": row["captured_at_ms"],
                }
            )
        for source, identity, digest, evidence in connection.execute(
            "SELECT source,id,digest,evidence FROM document_rows ORDER BY source,id"
        ):
            require(len(document_values) < MAX_DOCUMENTS, "DocumentBound")
            label(source)
            node_id(identity)
            hex64(digest)
            evidence = blob(evidence)
            total += len(evidence)
            require(total <= MAX_BYTES, "TotalBlobBound")
            require(sha(evidence) == digest, "DocumentBlobDigest")
            item = canonical(evidence, DOCUMENT_FIELDS)
            require(
                item["source"] == source and item["id"] == identity,
                "DocumentRowIdentity",
            )
            document_values.append(item)
            document_hashes.append([source, identity, digest, len(evidence)])
        require(
            root_hash(body, source_hashes, document_hashes) == root, "RowRootDigest"
        )
        state = {
            "domain": relation["domain"],
            "prior_epoch": relation["prior_epoch"],
            "captured_at_ms": relation["captured_at_ms"],
            "graph_revision": relation["graph_revision"],
            "sources": source_values,
            "documents": document_values,
            "edges": relation["edges"],
            "edge_owners": relation["edge_owners"],
        }
        validate_state(state, source_epochs)
        captures.append(
            {
                "kind": "relation",
                "epoch_sha256": sha(state["prior_epoch"].encode()),
                "captured_at_ms": state["captured_at_ms"],
            }
        )
    return state, {
        "sqlite_schema": version,
        "root_sha256": root,
        "sequence": meta[1],
        "anchor_sequence": meta[2],
        "journal_records": journal_count,
        "captures": captures,
    }


def permanent_projection(state: Any) -> dict[str, Any]:
    """Only epochs/capture/routing revision may vary; finite TTL is unsupported."""
    sources = []
    for item in sorted(state["sources"], key=lambda value: value["source"]):
        require(
            item["remaining_ms"] is None
            and item["provenance"]["valid_until_ms"] is None,
            "FiniteFreshnessComparisonUnsupported",
        )
        provenance = dict(item["provenance"])
        provenance["derived_from"] = [
            {"source": dep["source"], "version": int(dep["revision"]["version"])}
            for dep in provenance["derived_from"]
        ]
        sources.append(
            {
                "source": item["source"],
                "version": item["version"],
                "provenance": provenance,
            }
        )
    return {
        "domain": state["domain"],
        "sources": sources,
        "documents": sorted(state["documents"], key=lambda item: item["id"]),
        "edges": state["edges"],
        "edge_owners": state["edge_owners"],
    }


def expected_projection(value: Any) -> dict[str, Any]:
    obj(value, ("schema", "profile", "state"), ordered=False)
    require(
        value["schema"] == "cigar.store-state-expectation.v1"
        and value["profile"] == "permanent-evidence.v1",
        "ExpectedSchema",
    )
    projection = value["state"]
    obj(
        projection,
        ("domain", "sources", "documents", "edges", "edge_owners"),
        ordered=False,
    )
    array(projection["sources"], MAX_SOURCES)
    sources = []
    for item in projection["sources"]:
        obj(item, ("source", "version", "provenance"), ordered=False)
        provenance = item["provenance"]
        obj(provenance, PROVENANCE_FIELDS, ordered=False)
        array(provenance["derived_from"], 32)
        dependencies = []
        for dep in provenance["derived_from"]:
            obj(dep, ("source", "version"), ordered=False)
            uint(dep["version"], minimum=1)
            dependencies.append(
                {
                    "source": dep["source"],
                    "revision": {"epoch": ZERO, "version": str(dep["version"])},
                }
            )
        sources.append(
            {
                "source": item["source"],
                "version": item["version"],
                "provenance": {
                    field: dependencies
                    if field == "derived_from"
                    else provenance[field]
                    for field in PROVENANCE_FIELDS
                },
                "remaining_ms": None,
            }
        )
    array(projection["documents"], MAX_DOCUMENTS)
    documents = []
    for item in projection["documents"]:
        obj(item, DOCUMENT_FIELDS, ordered=False)
        documents.append({field: item[field] for field in DOCUMENT_FIELDS})
    state = {
        "domain": projection["domain"],
        "prior_epoch": ZERO,
        "captured_at_ms": 0,
        "graph_revision": 1,
        "sources": sources,
        "documents": documents,
        "edges": projection["edges"],
        "edge_owners": projection["edge_owners"],
    }
    validate_state(state)
    return permanent_projection(state)


def file_identity(
    path: Path, limit: int, *, allow_empty: bool = False
) -> dict[str, Any]:
    require(
        path.is_absolute() and path.resolve(strict=True) == path,
        "CanonicalAbsolutePath",
    )
    with os.fdopen(
        os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb"
    ) as handle:
        info = os.fstat(handle.fileno())
        require(
            stat.S_ISREG(info.st_mode)
            and (
                0 <= info.st_size <= limit if allow_empty else 0 < info.st_size <= limit
            ),
            "FileBoundOrType",
        )
        hasher = hashlib.sha256()
        size = 0
        while chunk := handle.read(1024 * 1024):
            size += len(chunk)
            require(size <= limit, "FileGrewOutsideBound")
            hasher.update(chunk)
        after = os.fstat(handle.fileno())
        stable_fields = (
            "st_mode",
            "st_size",
            "st_dev",
            "st_ino",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        require(
            all(
                getattr(after, field) == getattr(info, field) for field in stable_fields
            )
            and size == info.st_size,
            "InputDrift",
        )
        digest = hasher.hexdigest()
    return {
        "sha256": digest,
        "size": info.st_size,
        "device": info.st_dev,
        "inode": info.st_ino,
        "mode": info.st_mode,
        "mtime_ns": info.st_mtime_ns,
        "ctime_ns": info.st_ctime_ns,
    }


def sidecar_identities(path: Path) -> dict[str, Any]:
    for suffix in ("-wal", "-shm"):
        require(not os.path.lexists(str(path) + suffix), "StoreSidecarPresent")
    journal = Path(str(path) + "-journal")
    if not os.path.lexists(journal):
        return {}
    # Some exclusive DELETE-mode owners retain an empty journal after close.
    # Never interpret, delete, replay or copy a nonempty journal here.
    identity = file_identity(journal, 1, allow_empty=True)
    require(identity["size"] == 0, "NonemptyRollbackJournal")
    return {"empty_rollback_journal": identity}


def evaluate(database: Path, expected: Path) -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema": "cigar.closed-store-evidence.v1",
        "status": "error",
        "error_code": None,
        "store_verified": False,
        "expected_state_matches": False,
        "input_stable": False,
        "release_qualified": False,
        "logical_write_bytes_qualified": False,
        "physical_write_bytes_qualified": False,
        "durability_qualified": False,
        "publisher_authenticated": False,
        "independent_expectation_authenticated": False,
        "harness_sha256": file_identity(Path(__file__).resolve(), 1024 * 1024)[
            "sha256"
        ],
        "python": sys.version,
        "sqlite": sqlite3.sqlite_version,
        "inputs": {},
    }
    before: dict[str, Any] = {}
    try:
        sidecars = sidecar_identities(database)
        before = {
            "database": file_identity(database, MAX_FILE),
            "expected": file_identity(expected, MAX_BYTES),
            "sidecars": sidecars,
        }
        result["inputs"] = before
        with expected.open("rb") as handle:
            expectation = expected_projection(decode(handle.read(MAX_BYTES + 1)))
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
            projection = permanent_projection(state)
            result["state_sha256"] = sha(encoded(projection))
            result["expected_state_sha256"] = sha(encoded(expectation))
            result["counts"] = {
                "documents": len(state["documents"]),
                "sources": len(state["sources"]),
                "directed_edges": sum(len(value) for value in state["edges"].values()),
                "edge_owners": len(state["edge_owners"]),
            }
            require(projection == expectation, "ExpectedStateMismatch")
            result["expected_state_matches"] = True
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
                    "expected": file_identity(expected, MAX_BYTES),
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
            and result["expected_state_matches"]
            and result["input_stable"]
        ):
            result["status"] = "verified-development-evidence"
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--expected", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(
        args.output.is_absolute()
        and args.output.parent.resolve(strict=True) == args.output.parent,
        "CanonicalOutputParent",
    )
    require(
        args.output != args.database and args.output != args.expected, "OutputIsInput"
    )
    # Reserve first; never overwrite old evidence or input files.
    with args.output.open("x", encoding="utf8") as handle:
        result = evaluate(args.database, args.expected)
        json.dump(result, handle, sort_keys=True, indent=2, allow_nan=False)
        handle.write("\n")
    return 0 if result["status"] == "verified-development-evidence" else 1


if __name__ == "__main__":
    raise SystemExit(main())
