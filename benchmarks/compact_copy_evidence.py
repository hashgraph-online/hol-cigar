"""Independent bounded evidence for retained closed compact-copy artifacts.

No SDK, live-owner connection, activation, authentication, or physical-I/O claim.
"""
from __future__ import annotations

from contextlib import closing
from copy import deepcopy
import hashlib
import importlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import struct
import sys
import time
from typing import Any, cast

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

store = importlib.import_module("store_state_evidence")

MAX_REQUEST = 65536
IDENTITY_FIELDS = ("sha256", "size", "device", "inode", "mode", "mtime_ns", "ctime_ns")
WIDE_IDENTITIES = ("device", "inode", "mtime_ns", "ctime_ns")
BASENAMES = {"source": "broker.sqlite3", "output": "broker.sqlite3", "expected": "expected.json",
             "manifest": "manifest.json", "cli_report": "compact-cli.json", "native_report": "compact-native.json"}
COMMON = (
    "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name",
    "PRAGMA user_version",
    "PRAGMA application_id",
)
QUERIES = {
    "sqlite-checkpoint.v1": ("SELECT * FROM broker_meta ORDER BY id", "SELECT * FROM broker_journal ORDER BY sequence"),
    "sqlite-rows.v1": (
        "SELECT * FROM row_meta ORDER BY id", "SELECT * FROM source_rows ORDER BY source",
        "SELECT * FROM document_rows ORDER BY source,id", "SELECT * FROM row_journal ORDER BY sequence",
    ),
}
NUMBERS = ("cell_count", "cell_bytes", "page_size", "source_page_count", "source_freelist_count", "output_page_count", "output_freelist_count", "source_file_bytes", "output_file_bytes")
HASHES = ("source_database_sha256", "output_database_sha256", "full_cells_sha256", "evidence_sha256")


class Text(bytes):
    """SQLite TEXT bytes are distinct from BLOB bytes without UTF8 normalization."""


def require(value: bool, code: str) -> None:
    store.require(value, code)


def deadline(at: float) -> None:
    require(time.monotonic() < at, "VerifierDeadline")


def closed(value: Any, fields: tuple[str, ...]) -> dict[str, Any]:
    store.obj(value, fields, ordered=False)
    return cast(dict[str, Any], value)


def strict_identity(value: Any, maximum: int) -> dict[str, Any]:
    result = closed(value, IDENTITY_FIELDS)
    store.hex64(result["sha256"])
    for name in ("size", "mode"):
        store.uint(result[name], maximum if name == "size" else 2**32 - 1, minimum=1 if name == "size" else 0)
    for name in WIDE_IDENTITIES:
        item = result[name]
        require(type(item) is str and len(item) <= 20 and item.isascii() and item.isdecimal()
                and (item == "0" or not item.startswith("0")), "CanonicalIdentityDecimalString")
        require(int(item) < 2**64, "IdentityIntegerRange")
    require(result["size"] <= maximum, "RegisteredFileBound")
    return result


def visible_identity(path: Path, maximum: int) -> dict[str, Any]:
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum, "ClosedFileBound")
    require(info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600, "PrivateClosedFileRequired")
    if hasattr(os, "getuid"):
        require(info.st_uid == os.getuid(), "OwnedClosedFileRequired")
    return {"size": info.st_size, "device": str(info.st_dev), "inode": str(info.st_ino),
            "mode": info.st_mode, "mtime_ns": str(info.st_mtime_ns), "ctime_ns": str(info.st_ctime_ns)}


def no_sidecars(path: Path) -> None:
    require(not any(os.path.lexists(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")), "ClosedCopySidecar")


def read_bound(path: Path, maximum: int, at: float, *, body: bool = False) -> tuple[dict[str, Any], bytes]:
    deadline(at)
    require(path.is_absolute() and path.resolve(strict=True) == path, "CanonicalClosedPath")
    require(not any(part in {".aws", ".ssh", ".gnupg", ".codex", ".hol-support"} for part in path.parts), "ProtectedInputPath")
    digest = hashlib.sha256()
    chunks = []
    size = 0
    visible = path.lstat()
    require(stat.S_ISREG(visible.st_mode) and 0 < visible.st_size <= maximum, "ClosedFileBound")
    require(visible.st_nlink == 1 and stat.S_IMODE(visible.st_mode) == 0o600, "PrivateClosedFileRequired")
    if hasattr(os, "getuid"):
        require(visible.st_uid == os.getuid(), "OwnedClosedFileRequired")
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)), "rb") as handle:
        before = os.fstat(handle.fileno())
        require((before.st_dev, before.st_ino, before.st_mode, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                == (visible.st_dev, visible.st_ino, visible.st_mode, visible.st_size, visible.st_mtime_ns, visible.st_ctime_ns), "VisibleInputIdentityMismatch")
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= maximum, "ClosedFileBound")
        require(before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600, "PrivateClosedFileRequired")
        if hasattr(os, "getuid"):
            require(before.st_uid == os.getuid(), "OwnedClosedFileRequired")
        while chunk := handle.read(65536):
            deadline(at)
            size += len(chunk)
            require(size <= maximum, "InputGrew")
            digest.update(chunk)
            if body:
                chunks.append(chunk)
        after = os.fstat(handle.fileno())
        fields = ("st_mode", "st_size", "st_dev", "st_ino", "st_mtime_ns", "st_ctime_ns", "st_nlink", "st_uid")
        require(all(getattr(before, f) == getattr(after, f) for f in fields) and size == before.st_size, "InputDrift")
        final_visible = path.lstat()
        require(all(getattr(after, f) == getattr(final_visible, f) for f in fields), "VisibleInputDrift")
    deadline(at)
    result = {"sha256": digest.hexdigest(), "size": size, "device": str(before.st_dev), "inode": str(before.st_ino), "mode": before.st_mode, "mtime_ns": str(before.st_mtime_ns), "ctime_ns": str(before.st_ctime_ns)}
    return result, b"".join(chunks)


def semantic_digest(state: dict[str, Any]) -> str:
    """Pinned Rust host_checkpoint order and serde Value BTreeMap representation."""
    value = deepcopy(state)
    value["prior_epoch"] = store.ZERO
    value["captured_at_ms"] = 0
    value["sources"].sort(key=lambda item: item["source"])
    value["documents"].sort(key=lambda item: item["id"])
    for source in value["sources"]:
        source["remaining_ms"] = None
        for dependency in source["provenance"]["derived_from"]:
            dependency["revision"]["epoch"] = store.ZERO
    body = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf8")
    return cast(str, store.sha(body))


def cell_body(value: Any) -> tuple[int, bytes]:
    if value is None:
        return 0, b""
    if type(value) is int:
        return 1, struct.pack("<q", value)
    if type(value) is float:
        return 2, struct.pack("<d", value)
    if type(value) is Text:
        return 3, bytes(value)
    require(type(value) is bytes, "UnsupportedSqlCellType")
    return 4, cast(bytes, value)


def typed_cells(connection: sqlite3.Connection, mode: str, limits: dict[str, int], at: float) -> dict[str, Any]:
    require(mode in QUERIES, "UnsupportedMode")
    digest = hashlib.sha256(b"cigar.compact-typed-cells.v1\0")
    count = size = 0
    old = connection.text_factory
    connection.text_factory = Text
    try:
        for query in (*COMMON, *QUERIES[mode]):
            deadline(at)
            digest.update(query.encode("utf8") + b"\0")
            for row in connection.execute(query):
                deadline(at)
                digest.update(b"\xff")
                for value in row:
                    count += 1
                    tag, body = cell_body(value)
                    size += len(body)
                    require(count <= limits["max_cells"] and size <= limits["max_proof_bytes"], "TypedCellProofBound")
                    digest.update(bytes([tag]) + len(body).to_bytes(8, "little") + body)
            digest.update(b"\xfe")
    finally:
        connection.text_factory = old
    return {"sha256": digest.hexdigest(), "cells": count, "bytes": size}


def database(path: Path, mode: str, domain: str, expected: dict[str, Any], limits: dict[str, int], at: float) -> dict[str, Any]:
    # Only caller-bound closed copies: quiescence is not authenticated by these hashes.
    no_sidecars(path)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0)) as connection:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, store.MAX_BYTES + 65536)
        connection.set_progress_handler(lambda: int(time.monotonic() >= at), 1000)
        connection.execute("BEGIN")
        state, detail = store.read_state(connection)
        deadline(at)
        require(detail["sqlite_schema"] == (1 if mode == "sqlite-checkpoint.v1" else 3), "ModeSchemaMismatch")
        require(state["domain"] == domain, "DomainMismatch")
        projection = store.permanent_projection(state)
        require(projection == expected, "IndependentExpectedStateMismatch")
        semantic = semantic_digest(state)
        deadline(at)
        proof = typed_cells(connection, mode, limits, at)
        page = connection.execute("PRAGMA page_size").fetchone()[0]
        pages = connection.execute("PRAGMA page_count").fetchone()[0]
        free = connection.execute("PRAGMA freelist_count").fetchone()[0]
        for value in (page, pages, free):
            store.uint(value)
        require(page == 4096 and 0 < pages and free <= pages, "PageStatistics")
        deadline(at)
        return {"typed_cells": proof, "semantic_sha256": semantic, "permanent_state_sha256": store.sha(store.encoded(projection)), "metadata": detail, "page_size": page, "page_count": pages, "freelist_count": free}


def validate_reply(raw: bytes, mode: str, limits: dict[str, int]) -> dict[str, Any]:
    wrapper = closed(store.decode(raw, 65536), ("schema", "status", "operation", "result", "worker_stopped", "activated"))
    require(wrapper["schema"] == "cigar.store-compact-cli.v1" and wrapper["status"] == "verified" and wrapper["operation"] == "compact-copy" and wrapper["worker_stopped"] is True and wrapper["activated"] is False, "CompactCliReport")
    return validate_result(wrapper["result"], mode, limits)


def validate_native_reply(raw: bytes, mode: str, limits: dict[str, int]) -> dict[str, Any]:
    """Original native operator frame, never presented as an SDK CLI report."""
    frame = closed(store.decode(raw, 65536), ("ok", "result"))
    require(frame["ok"] is True, "NativeCompactReport")
    return validate_result(frame["result"], mode, limits)


def validate_result(value: Any, mode: str, limits: dict[str, int]) -> dict[str, Any]:
    result = closed(value, ("schema", "capability", "mode", "verified", "source_modified", *HASHES, *NUMBERS, "activation", "failed_output_policy"))
    require(result["schema"] == "cigar.storage-compact-result.v1" and result["capability"] == "storage.compact-copy.v1" and result["mode"] == mode and result["verified"] is True and result["source_modified"] is False and result["activation"] == "explicit" and result["failed_output_policy"] == "retain and reject until verified", "CompactResultProfile")
    for name in HASHES:
        store.hex64(result[name])
    for name in NUMBERS:
        store.uint(result[name], 2**53 - 1)
    require(result["page_size"] == 4096 and 0 < result["cell_count"] <= limits["max_cells"] and 0 < result["cell_bytes"] <= limits["max_proof_bytes"], "CompactResultBounds")
    require(result["output_freelist_count"] == 0 and result["output_page_count"] <= result["source_page_count"], "CompactPageReduction")
    for prefix in ("source", "output"):
        require(0 < result[prefix + "_file_bytes"] <= limits["max_database_bytes"] and result[prefix + "_file_bytes"] == 4096 * result[prefix + "_page_count"] and result[prefix + "_freelist_count"] <= result[prefix + "_page_count"], "CompactFileArithmetic")
    return result


def verify(request: Any) -> dict[str, Any]:
    request = closed(request, ("schema", "input_profile", "mode", "domain", "inputs", "limits"))
    native = request["schema"] == "cigar.compact-copy-native-evidence-request.v2" and request["input_profile"] == "owned-closed-native-copies.v2"
    require(native or (request["schema"] == "cigar.compact-copy-evidence-request.v1" and request["input_profile"] == "owned-closed-copies.v1"), "EvidenceRequestProfile")
    mode, domain = request["mode"], request["domain"]
    require(type(mode) is str and mode in QUERIES, "UnsupportedMode")
    store.label(domain)
    limits = closed(request["limits"], ("max_database_bytes", "max_cells", "max_proof_bytes", "timeout_seconds"))
    for name, maximum, minimum in [("max_database_bytes", store.MAX_FILE, 4096), ("max_cells", 4_000_000, 1), ("max_proof_bytes", 4 * 1024**3, 65536), ("timeout_seconds", 300, 1)]:
        store.uint(limits[name], maximum, minimum)
    at = time.monotonic() + limits["timeout_seconds"]
    report_role = "native_report" if native else "cli_report"
    descriptors = closed(request["inputs"], ("source", "output", "expected", "manifest", report_role))
    paths: dict[str, Path] = {}
    registered: dict[str, dict[str, Any]] = {}
    bodies: dict[str, bytes] = {}
    for name, descriptor in descriptors.items():
        item = closed(descriptor, ("path", "identity"))
        require(type(item["path"]) is str and len(item["path"].encode("utf8")) <= 4096, "InputPathShape")
        path = Path(item["path"])
        require(path.name == BASENAMES[name], "ClosedInputRoleBasename")
        require(path.is_absolute() and path.resolve(strict=True) == path, "CanonicalClosedPath")
        require(not any(part in {".aws", ".ssh", ".gnupg", ".codex", ".hol-support"} for part in path.parts), "ProtectedInputPath")
        maximum = limits["max_database_bytes"] if name in ("source", "output") else store.MAX_BYTES if name == "expected" else 65536
        admitted = strict_identity(item["identity"], maximum)
        require(visible_identity(path, maximum) == {key: admitted[key] for key in IDENTITY_FIELDS if key != "sha256"}, "VisibleRegisteredIdentityMismatch")
        paths[name], registered[name] = path, admitted
    require(len(set(paths.values())) == 5, "AliasedInputPaths")
    require(len({(value["device"], value["inode"]) for value in registered.values()}) == 5, "AliasedDatabaseIdentity")
    require(paths["manifest"] == paths["output"].parent / "manifest.json", "OutputManifestLocation")
    for name in ("source", "output"):
        no_sidecars(paths[name])
    for name, path in paths.items():
        maximum = limits["max_database_bytes"] if name in ("source", "output") else store.MAX_BYTES if name == "expected" else 65536
        observed, body = read_bound(path, maximum, at, body=name not in ("source", "output"))
        require(observed == registered[name], "RegisteredInputIdentityMismatch")
        bodies[name] = body
    expected = store.expected_projection(store.decode(bodies["expected"]))
    result = validate_native_reply(bodies[report_role], mode, limits) if native else validate_reply(bodies[report_role], mode, limits)
    manifest = closed(store.decode(bodies["manifest"], 65536), ("schema", "mode", "domain", "database_sha256", "evidence_sha256", "required_capabilities"))
    require(manifest["schema"] == "cigar.storage-backup.v1" and manifest["mode"] == mode and manifest["domain"] == domain and manifest["required_capabilities"] == ["storage." + mode], "BackupManifestProfile")
    require(manifest["database_sha256"] == registered["output"]["sha256"] == result["output_database_sha256"] and manifest["evidence_sha256"] == result["evidence_sha256"] and registered["source"]["sha256"] == result["source_database_sha256"], "ReportedInputHashes")
    source = database(paths["source"], mode, domain, expected, limits, at)
    output = database(paths["output"], mode, domain, expected, limits, at)
    require(source["typed_cells"] == output["typed_cells"], "UnnormalizedTypedCellMismatch")
    require(source["semantic_sha256"] == output["semantic_sha256"] == result["evidence_sha256"], "SemanticDigestMismatch")
    proof = source["typed_cells"]
    require(proof == {"sha256": result["full_cells_sha256"], "cells": result["cell_count"], "bytes": result["cell_bytes"]}, "ReportedTypedCellProof")
    for prefix, observed in [("source", source), ("output", output)]:
        require(observed["page_size"] == result["page_size"] and observed["page_count"] == result[prefix + "_page_count"] and observed["freelist_count"] == result[prefix + "_freelist_count"] and registered[prefix]["size"] == result[prefix + "_file_bytes"], "ReportedPageStatistics")
    for name, path in paths.items():
        maximum = limits["max_database_bytes"] if name in ("source", "output") else store.MAX_BYTES if name == "expected" else 65536
        observed, _ = read_bound(path, maximum, at)
        require(observed == registered[name], "FinalInputDrift")
    for name in ("source", "output"):
        no_sidecars(paths[name])
    deadline(at)
    return {"schema": "cigar.compact-copy-native-evidence.v2" if native else "cigar.compact-copy-evidence.v1", "status": "verified-closed-copy-evidence", "identity_integer_encoding": "decimal-string.v1", "inputs": registered, "source": source, "output": output, "native_semantic_digest_recomputed": True, "native_runtime_parity_qualified": False, "compaction_performed_verified": False, "historical_source_unchanged_verified": False, "worker_stopped_is_os_proof": False, "quiescence_authenticated": False, "publisher_authenticated": False, "physical_io_verified": False, "acceptance_qualified": False, "release_qualified": False}


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: compact_copy_evidence.py REQUEST.json NEW_RESULT.json", file=sys.stderr)
        return 2
    request, destination = (Path(value) for value in sys.argv[1:])
    try:
        require(request.name == "compact-request.json", "ClosedRequestBasename")
        require(request.is_absolute() and destination.is_absolute() and destination.parent.resolve(strict=True) == destination.parent and destination.suffix == ".json" and not destination.name.startswith("."), "CanonicalResultDestination")
        require(not any(part in {".aws", ".ssh", ".gnupg", ".codex", ".hol-support"} for part in destination.parts), "ProtectedResultPath")
        require(not os.path.lexists(destination), "FreshResultRequired")
        try:
            _, body = read_bound(request, MAX_REQUEST, time.monotonic() + 300, body=True)
            result = verify(store.decode(body, MAX_REQUEST))
            code = 0
        except (store.InvalidEvidence, OSError, sqlite3.Error, UnicodeError, ValueError, OverflowError) as error:
            result = {"schema": "cigar.compact-copy-evidence.v1", "status": "refused", "error_code": str(error) if type(error) is store.InvalidEvidence else type(error).__name__, "release_qualified": False}
            code = 1
        # Exclusive result publication follows closed-input admission/comparison.
        with os.fdopen(os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600), "wb") as handle:
            handle.write((json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode("utf8"))
            handle.flush()
            os.fsync(handle.fileno())
        return code
    except (store.InvalidEvidence, OSError) as error:
        print(json.dumps({"status": "refused", "error_class": type(error).__name__, "release_qualified": False}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
