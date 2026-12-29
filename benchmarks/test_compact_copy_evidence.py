"""Synthetic closed SQLite comparisons, never native compaction qualification."""
from contextlib import closing
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

import compact_copy_evidence as subject
import store_state_evidence as store
import test_store_state_evidence as fixture


def wire(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def private_write(path, body):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as handle:
        handle.write(body)


def identity(path):
    value = store.file_identity(path, store.MAX_FILE)
    for name in ("device", "inode", "mtime_ns", "ctime_ns"):
        value[name] = str(value[name])
    return value


def reference_cells(path, version):
    # Independent literal query list/tag encoder: no subject functions/constants.
    queries = ["SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name",
               "PRAGMA user_version", "PRAGMA application_id"]
    queries += (["SELECT * FROM broker_meta ORDER BY id", "SELECT * FROM broker_journal ORDER BY sequence"]
                if version == 1 else ["SELECT * FROM row_meta ORDER BY id", "SELECT * FROM source_rows ORDER BY source",
                                      "SELECT * FROM document_rows ORDER BY source,id", "SELECT * FROM row_journal ORDER BY sequence"])
    class RawText(bytes):
        pass
    digest = hashlib.sha256(b"cigar.compact-typed-cells.v1\0")
    cells = size = 0
    with closing(sqlite3.connect(path)) as connection:
        connection.text_factory = RawText
        for query in queries:
            digest.update(query.encode() + b"\0")
            for row in connection.execute(query):
                digest.update(b"\xff")
                for value in row:
                    if value is None:
                        tag, body = 0, b""
                    elif type(value) is int:
                        tag, body = 1, struct.pack("<q", value)
                    elif type(value) is float:
                        tag, body = 2, struct.pack("<d", value)
                    else:
                        tag, body = (3 if isinstance(value, RawText) else 4), bytes(value)
                    cells += 1
                    size += len(body)
                    digest.update(bytes([tag]) + struct.pack("<Q", len(body)) + body)
            digest.update(b"\xfe")
    return {"sha256": digest.hexdigest(), "cells": cells, "bytes": size}


def reference_semantic(state):
    value = deepcopy(state)
    value["prior_epoch"] = "0" * 64
    value["captured_at_ms"] = 0
    value["sources"] = sorted(value["sources"], key=lambda item: item["source"])
    value["documents"] = sorted(value["documents"], key=lambda item: item["id"])
    for source in value["sources"]:
        source["remaining_ms"] = None
        for dependency in source["provenance"]["derived_from"]:
            dependency["revision"]["epoch"] = "0" * 64
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def prepared(directory, version=1, event_transform=None):
    source_dir, output_dir = directory / "source", directory / "output"
    source_dir.mkdir()
    output_dir.mkdir()
    source, output = source_dir / "broker.sqlite3", output_dir / "broker.sqlite3"
    state = fixture.fixture()
    fixture.create(source, state, version, event_transform=event_transform)
    source.chmod(0o600)
    # A plain copy intentionally demonstrates that comparisons cannot prove VACUUM ran.
    shutil.copyfile(source, output)
    output.chmod(0o600)
    expected, report, manifest = directory / "expected.json", directory / "compact-cli.json", output_dir / "manifest.json"
    private_write(expected, wire(fixture.expectation()))
    source_identity, output_identity = identity(source), identity(output)
    proof, semantic = reference_cells(source, version), reference_semantic(state)
    with closing(sqlite3.connect(source)) as connection:
        pages = connection.execute("PRAGMA page_count").fetchone()[0]
        free = connection.execute("PRAGMA freelist_count").fetchone()[0]
    mode = "sqlite-checkpoint.v1" if version == 1 else "sqlite-rows.v1"
    result = {"schema": "cigar.storage-compact-result.v1", "capability": "storage.compact-copy.v1",
              "mode": mode, "verified": True, "source_modified": False,
              "source_database_sha256": source_identity["sha256"], "output_database_sha256": output_identity["sha256"],
              "full_cells_sha256": proof["sha256"], "evidence_sha256": semantic,
              "cell_count": proof["cells"], "cell_bytes": proof["bytes"], "page_size": 4096,
              "source_page_count": pages, "source_freelist_count": free, "output_page_count": pages,
              "output_freelist_count": free, "source_file_bytes": source_identity["size"],
              "output_file_bytes": output_identity["size"], "activation": "explicit",
              "failed_output_policy": "retain and reject until verified"}
    private_write(report, wire({"schema": "cigar.store-compact-cli.v1", "status": "verified", "operation": "compact-copy",
                               "result": result, "worker_stopped": True, "activated": False}))
    private_write(manifest, wire({"schema": "cigar.storage-backup.v1", "mode": mode, "domain": "fixture",
                                 "database_sha256": output_identity["sha256"], "evidence_sha256": semantic,
                                 "required_capabilities": ["storage." + mode]}))
    inputs = {name: {"path": str(path), "identity": identity(path)} for name, path in
              [("source", source), ("output", output), ("expected", expected), ("manifest", manifest), ("cli_report", report)]}
    return {"schema": "cigar.compact-copy-evidence-request.v1", "input_profile": "owned-closed-copies.v1",
            "mode": mode, "domain": "fixture", "inputs": inputs,
            "limits": {"max_database_bytes": 1024**2, "max_cells": 100000, "max_proof_bytes": 1024**2, "timeout_seconds": 30}}


def reseal_containers(request):
    # Synthetic assertions only: refresh container hashes, never internal SQL/proof bytes.
    output = request["inputs"]["output"]
    output["identity"] = identity(Path(output["path"]))
    for role in ("cli_report", "manifest"):
        path = Path(request["inputs"][role]["path"])
        value = json.loads(path.read_bytes())
        if role == "cli_report":
            value["result"]["output_database_sha256"] = output["identity"]["sha256"]
        else:
            value["database_sha256"] = output["identity"]["sha256"]
        path.write_bytes(wire(value))
        request["inputs"][role]["identity"] = identity(path)


class CompactEvidenceTests(unittest.TestCase):
    def test_both_layouts_full_closed_comparison_no_compaction_claim(self):
        for version in (1, 3):
            with tempfile.TemporaryDirectory() as directory:
                result = subject.verify(prepared(Path(directory).resolve(), version))
                self.assertEqual(result["source"]["typed_cells"], result["output"]["typed_cells"])
                for name in ("compaction_performed_verified", "historical_source_unchanged_verified", "release_qualified",
                             "physical_io_verified", "acceptance_qualified", "native_runtime_parity_qualified"):
                    self.assertIs(result[name], False)

    def test_literal_cell_vectors_preserve_text_blob_real_and_signed_integer(self):
        values = [(None, (0, b"")), (-2, (1, b"\xfe\xff\xff\xff\xff\xff\xff\xff")),
                  (-0.0, (2, b"\0\0\0\0\0\0\0\x80")),
                  (subject.Text(b"\xff\xc3\xa9"), (3, b"\xff\xc3\xa9")), (b"\xff\xc3\xa9", (4, b"\xff\xc3\xa9"))]
        for value, expected in values:
            self.assertEqual(subject.cell_body(value), expected)
        with self.assertRaises(store.InvalidEvidence):
            subject.cell_body(True)

    def test_semantic_global_document_order_and_source_order(self):
        value = fixture.fixture()
        value["sources"].reverse()
        value["documents"][0]["id"] = "z"
        value["documents"][1]["id"] = "a"
        self.assertEqual(subject.semantic_digest(value), reference_semantic(value))
        ordered = deepcopy(value)
        ordered["sources"].reverse()
        ordered["documents"].reverse()
        self.assertEqual(subject.semantic_digest(value), subject.semantic_digest(ordered))

    def test_decimal_identity_forms_and_plain_sizes(self):
        value = {"sha256": "a" * 64, "size": 10, "mode": 33152,
                 "device": "0", "inode": "9007199254740993", "mtime_ns": "1790000000000000001", "ctime_ns": "2"}
        self.assertEqual(subject.strict_identity(value, 10), value)
        for field, bad in [("inode", 9007199254740993), ("inode", "+1"), ("inode", "01"),
                           ("inode", True), ("mtime_ns", 1.0), ("size", True), ("size", 10.0)]:
            mutated = {**value, field: bad}
            with self.assertRaises(store.InvalidEvidence):
                subject.strict_identity(mutated, 10)

    def test_report_closed_plain_fields_hash_and_page_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            request = prepared(Path(directory).resolve())
            report = json.loads(Path(request["inputs"]["cli_report"]["path"]).read_bytes())
            for field, value in [("cell_count", True), ("page_size", 4096.0), ("output_freelist_count", 1),
                                 ("output_file_bytes", 0), ("extra", 1), ("full_cells_sha256", "x" * 64)]:
                changed = deepcopy(report)
                changed["result"][field] = value
                with self.assertRaises(store.InvalidEvidence):
                    subject.validate_reply(wire(changed), request["mode"], request["limits"])

    def test_registered_identity_drift_and_same_bytes_new_inode(self):
        with tempfile.TemporaryDirectory() as directory:
            request = prepared(Path(directory).resolve())
            path = Path(request["inputs"]["output"]["path"])
            replacement = path.parent / "replacement.sqlite3"
            private_write(replacement, path.read_bytes())
            replacement.replace(path)
            with self.assertRaisesRegex(store.InvalidEvidence, "VisibleRegisteredIdentityMismatch"):
                subject.verify(request)

    def test_same_path_and_hardlink_alias_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            request = prepared(Path(directory).resolve())
            request["inputs"]["output"] = deepcopy(request["inputs"]["source"])
            with self.assertRaisesRegex(store.InvalidEvidence, "AliasedInputPaths"):
                subject.verify(request)
        with tempfile.TemporaryDirectory() as directory:
            request = prepared(Path(directory).resolve())
            source, output = (Path(request["inputs"][name]["path"]) for name in ("source", "output"))
            output.unlink()
            os.link(source, output)
            with self.assertRaisesRegex(store.InvalidEvidence, "PrivateClosedFileRequired"):
                subject.verify(request)

    def test_sidecars_schema_and_typed_blob_changes_refused(self):
        for mutation in ("sidecar", "schema", "blob"):
            with tempfile.TemporaryDirectory() as directory:
                request = prepared(Path(directory).resolve())
                path = Path(request["inputs"]["output"]["path"])
                if mutation == "sidecar":
                    private_write(Path(str(path) + "-wal"), b"x")
                else:
                    with closing(sqlite3.connect(path)) as connection:
                        connection.execute("PRAGMA application_id=1" if mutation == "schema" else
                                           "UPDATE broker_journal SET event=x'00'")
                        connection.commit()
                    reseal_containers(request)
                with self.assertRaises(store.InvalidEvidence):
                    subject.verify(request)

    def test_bound_proof_and_deadline_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            request = prepared(Path(directory).resolve())
            request["limits"]["max_cells"] = 1
            with self.assertRaises(store.InvalidEvidence):
                subject.verify(request)
        with self.assertRaisesRegex(store.InvalidEvidence, "VerifierDeadline"):
            subject.deadline(time.monotonic() - 1)

    def test_fifo_and_permissions_refuse_before_open(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "broker.sqlite3"
            os.mkfifo(path, 0o600)
            with patch.object(subject.os, "open", side_effect=AssertionError("must not open")):
                with self.assertRaisesRegex(store.InvalidEvidence, "ClosedFileBound"):
                    subject.read_bound(path, 100, time.monotonic() + 10)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "broker.sqlite3"
            private_write(path, b"x")
            path.chmod(0o644)
            with patch.object(subject.os, "open", side_effect=AssertionError("must not open")):
                with self.assertRaisesRegex(store.InvalidEvidence, "PrivateClosedFileRequired"):
                    subject.read_bound(path, 100, time.monotonic() + 10)

    def test_late_malformed_descriptor_zero_file_opens(self):
        with tempfile.TemporaryDirectory() as directory:
            request = prepared(Path(directory).resolve())
            request["inputs"]["cli_report"]["identity"]["size"] = True
            with patch.object(subject.os, "open", side_effect=AssertionError("must not open")):
                with self.assertRaises(store.InvalidEvidence):
                    subject.verify(request)

    def test_final_identity_drift_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            request = prepared(Path(directory).resolve())
            original = subject.read_bound
            count = 0
            def changed(*args, **kwargs):
                nonlocal count
                count += 1
                value, body = original(*args, **kwargs)
                if count == 6:
                    value["ctime_ns"] = str(int(value["ctime_ns"]) + 1)
                return value, body
            with patch.object(subject, "read_bound", side_effect=changed):
                with self.assertRaisesRegex(store.InvalidEvidence, "FinalInputDrift"):
                    subject.verify(request)

    def test_checked_receipt_chain_and_noncanonical_body_refusal(self):
        def receipt(event):
            event = json.loads(event)
            event.update({"operation": "patch_source",
                          "expected": {"a": {"epoch": "a" * 64, "version": "0"}},
                          "resulting": {"a": {"epoch": "a" * 64, "version": "1"}}})
            event["receipt"] = {"identity": {"request_key": "b" * 64, "nonce": "c" * 64,
                                              "payload_sha256": "d" * 64},
                                "admitted_revision": {"epoch": "a" * 64, "version": "1"},
                                "recorded_at_ms": 100, "expires_at_ms": 200}
            return wire(event)
        with tempfile.TemporaryDirectory() as directory:
            request = prepared(Path(directory).resolve(), event_transform=receipt)
            self.assertEqual(subject.verify(request)["source"]["metadata"]["journal_records"], 1)
        def invalid_receipt(event):
            value = json.loads(receipt(event))
            value["receipt"]["admitted_revision"]["version"] = "2"
            return wire(value)
        with tempfile.TemporaryDirectory() as directory:
            request = prepared(Path(directory).resolve(), event_transform=invalid_receipt)
            with self.assertRaises(store.InvalidEvidence):
                subject.verify(request)

    def test_cli_retains_refusal_and_never_overwrites_existing_result(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            request = prepared(root)
            request["mode"] = "unsupported"
            path, output = root / "compact-request.json", root / "comparison.json"
            private_write(path, wire(request))
            with patch.object(subject.sys, "argv", ["compact_copy_evidence.py", str(path), str(output)]):
                self.assertEqual(subject.main(), 1)
                retained = output.read_bytes()
                self.assertEqual(json.loads(retained)["error_code"], "UnsupportedMode")
                self.assertEqual(subject.main(), 1)
                self.assertEqual(output.read_bytes(), retained)

    def test_raw_capture_clock_difference_cannot_hide_in_normalized_state(self):
        with tempfile.TemporaryDirectory() as directory:
            request = prepared(Path(directory).resolve())
            output = Path(request["inputs"]["output"]["path"])
            output.unlink()
            state = fixture.fixture()
            state["captured_at_ms"] += 1
            fixture.create(output, state)
            output.chmod(0o600)
            reseal_containers(request)
            with self.assertRaisesRegex(store.InvalidEvidence, "UnnormalizedTypedCellMismatch"):
                subject.verify(request)

    def test_valid_hex_false_proof_and_arithmetic_consistent_page_lie(self):
        for field in ("full_cells_sha256", "source_page_count"):
            with tempfile.TemporaryDirectory() as directory:
                request = prepared(Path(directory).resolve())
                path = Path(request["inputs"]["cli_report"]["path"])
                value = json.loads(path.read_bytes())
                if field == "full_cells_sha256":
                    value["result"][field] = "f" * 64
                    code = "ReportedTypedCellProof"
                else:
                    value["result"][field] += 1
                    value["result"]["source_file_bytes"] += 4096
                    code = "ReportedPageStatistics"
                path.write_bytes(wire(value))
                request["inputs"]["cli_report"]["identity"] = identity(path)
                with self.assertRaisesRegex(store.InvalidEvidence, code):
                    subject.verify(request)

    def test_independent_expected_state_and_manifest_profile_refusals(self):
        for role in ("expected", "manifest"):
            with tempfile.TemporaryDirectory() as directory:
                request = prepared(Path(directory).resolve())
                path = Path(request["inputs"][role]["path"])
                value = json.loads(path.read_bytes())
                if role == "expected":
                    value["state"]["documents"][0]["text"] = "Wrong independently expected text"
                    code = "IndependentExpectedStateMismatch"
                else:
                    value["domain"] = "wrong-domain"
                    code = "BackupManifestProfile"
                path.write_bytes(wire(value))
                request["inputs"][role]["identity"] = identity(path)
                with self.assertRaisesRegex(store.InvalidEvidence, code):
                    subject.verify(request)

    def test_sidecar_appearing_after_sql_close_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            request = prepared(Path(directory).resolve())
            original = subject.database
            def changed(*args, **kwargs):
                result = original(*args, **kwargs)
                if args[0] == Path(request["inputs"]["output"]["path"]):
                    private_write(Path(str(args[0]) + "-journal"), b"x")
                return result
            with patch.object(subject, "database", side_effect=changed):
                with self.assertRaisesRegex(store.InvalidEvidence, "ClosedCopySidecar"):
                    subject.verify(request)


if __name__ == "__main__":
    unittest.main()
