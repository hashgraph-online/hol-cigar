"""Corruption, ownership, lineage and closed-input proof checks; no timing claims."""

from __future__ import annotations

from contextlib import closing
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from typing import Any, Callable

import store_state_evidence as subject


def wire(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def fixture() -> dict[str, Any]:
    def source(name: str, version: int, dependencies: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "source": name,
            "version": version,
            "provenance": {
                "authority": "synthetic-host",
                "upstream_revision": f"v{version}",
                "observed_at_ms": 1,
                "valid_until_ms": None,
                "origin": "host",
                "derived_from": dependencies,
            },
            "remaining_ms": None,
        }

    return {
        "domain": "fixture",
        "prior_epoch": "a" * 64,
        "captured_at_ms": 100,
        "graph_revision": 4,
        "sources": [
            source(
                "a",
                1,
                [{"source": "b", "revision": {"epoch": "a" * 64, "version": "1"}}],
            ),
            source("b", 2, []),
        ],
        "documents": [
            {"id": "one", "source": "a", "text": "Café\r\nsecond\n", "start_line": 12},
            {"id": "two", "source": "b", "text": "Counter evidence.", "start_line": 1},
        ],
        "edges": {
            "one": [["requires", "retired"], ["contradicts", "two"]],
            "two": [["contradicts", "one"]],
        },
        "edge_owners": {"one": "a", "retired": "b", "two": "b"},
    }


def expectation() -> dict[str, Any]:
    # Explicit expected semantic payload, independent of decoder/projection code.
    return {
        "schema": "cigar.store-state-expectation.v1",
        "profile": "permanent-evidence.v1",
        "state": {
            "domain": "fixture",
            "sources": [
                {
                    "source": "a",
                    "version": 1,
                    "provenance": {
                        "authority": "synthetic-host",
                        "upstream_revision": "v1",
                        "observed_at_ms": 1,
                        "valid_until_ms": None,
                        "origin": "host",
                        "derived_from": [{"source": "b", "version": 1}],
                    },
                },
                {
                    "source": "b",
                    "version": 2,
                    "provenance": {
                        "authority": "synthetic-host",
                        "upstream_revision": "v2",
                        "observed_at_ms": 1,
                        "valid_until_ms": None,
                        "origin": "host",
                        "derived_from": [],
                    },
                },
            ],
            "documents": [
                {
                    "id": "one",
                    "source": "a",
                    "text": "Café\r\nsecond\n",
                    "start_line": 12,
                },
                {
                    "id": "two",
                    "source": "b",
                    "text": "Counter evidence.",
                    "start_line": 1,
                },
            ],
            "edges": {
                "one": [["requires", "retired"], ["contradicts", "two"]],
                "two": [["contradicts", "one"]],
            },
            "edge_owners": {"one": "a", "retired": "b", "two": "b"},
        },
    }


def create(
    path: Path, state: dict[str, Any], version: int = 1, *,
    envelope_transform: Callable[[bytes], bytes] | None = None,
    event_transform: Callable[[bytes], bytes] | None = None, anchor: int = 0
) -> None:
    with closing(sqlite3.connect(path)) as connection:
        for sql in subject.SCHEMAS[version].values():
            if sql is not None:
                connection.execute(sql)
        connection.execute({1: "PRAGMA user_version=1", 3: "PRAGMA user_version=3"}[version])
        connection.execute("PRAGMA application_id=0x43494742")
        if version == 1:
            envelope = {
                "schema": "cigar.broker-checkpoint.v1",
                "state": state,
                "sha256": digest(b"cigar.broker-checkpoint.v1\0" + wire(state)),
            }
            body = wire(envelope)
            if envelope_transform:
                body = envelope_transform(body)
            root = digest(body)
            insert_meta = "INSERT INTO broker_meta VALUES (1,?,?,?,?,?,?)"
            insert_event = "INSERT INTO broker_journal (sequence,previous,digest,checkpoint_digest,event) VALUES (?,?,?,?,?)"
        else:
            relation = {
                "schema": "cigar.broker-relation-row.v1",
                **{key: state[key] for key in subject.STATE_FIELDS[:4]},
                "edges": state["edges"],
                "edge_owners": state["edge_owners"],
            }
            body = wire(relation)
            source_hashes = {}
            for source in sorted(state["sources"], key=lambda item: item["source"]):
                row = {
                    "schema": "cigar.broker-source-row.v1",
                    "domain": state["domain"],
                    "prior_epoch": state["prior_epoch"],
                    "captured_at_ms": 80,
                    "source": source,
                    "documents": [],
                }
                evidence = wire(row)
                connection.execute(
                    "INSERT INTO source_rows VALUES (?,?,?)",
                    (source["source"], digest(evidence), evidence),
                )
                source_hashes[source["source"]] = [digest(evidence), len(evidence)]
            document_hashes = []
            for item in sorted(
                state["documents"], key=lambda item: (item["source"], item["id"])
            ):
                evidence = wire(item)
                connection.execute(
                    "INSERT INTO document_rows VALUES (?,?,?,?)",
                    (item["source"], item["id"], digest(evidence), evidence),
                )
                document_hashes.append(
                    [item["source"], item["id"], digest(evidence), len(evidence)]
                )
            root = digest(
                b"cigar.sqlite-document-rows.v1\0"
                + wire([digest(body), source_hashes, document_hashes])
            )
            insert_meta = "INSERT INTO row_meta VALUES (1,?,?,?,?,?,?)"
            insert_event = "INSERT INTO row_journal (sequence,previous,digest,root_digest,event) VALUES (?,?,?,?,?)"
        event = wire(
            {"operation": "resume", "epoch": "a" * 64, "expected": {}, "resulting": {}}
        )
        if event_transform:
            event = event_transform(event)
        sequence = anchor + 1
        previous = "b" * 64 if anchor else "0" * 64
        head = digest(
            b"cigar.broker-journal.v1\0"
            + sequence.to_bytes(8, "big")
            + previous.encode()
            + root.encode()
            + len(event).to_bytes(8, "big")
            + event
        )
        connection.execute(insert_meta, (sequence, anchor, previous, head, root, body))
        connection.execute(insert_event, (sequence, previous, head, root, event))
        connection.commit()


class StoreEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.database = self.root / "broker.sqlite3"
        self.expected = self.root / "expected.json"
        self.expected.write_bytes(wire(expectation()))

    def check(self, version: int = 1, *, state: dict[str, Any] | None = None,
              code: str | None = None, **options: Any) -> dict[str, Any]:
        create(self.database, fixture() if state is None else state, version, **options)
        result = subject.evaluate(self.database, self.expected)
        if code:
            self.assertEqual(result["status"], "error")
            self.assertEqual(result["error_code"], code)
        else:
            self.assertEqual(result["status"], "verified-development-evidence", result)
            self.assertTrue(result["input_stable"])
            self.assertEqual(
                result["counts"],
                {"documents": 2, "sources": 2, "directed_edges": 3, "edge_owners": 3},
            )
        self.assertFalse(result["release_qualified"])
        self.assertFalse(result["durability_qualified"])
        self.assertFalse(result["logical_write_bytes_qualified"])
        self.assertFalse(result["physical_write_bytes_qualified"])
        self.assertFalse(result["publisher_authenticated"])
        return result

    def mutate(self, sql: str, params: tuple[object, ...] = ()) -> None:
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(sql, params)
            connection.commit()

    def test_checkpoint_and_document_rows_full_state(self) -> None:
        left = self.check(1)
        self.database = self.root / "rows.sqlite3"
        right = self.check(3)
        self.assertEqual(left["state_sha256"], right["state_sha256"])
        self.assertNotEqual(left["root_sha256"], right["root_sha256"])
        self.assertEqual(len(right["captures"]), 3)

    def test_rolling_anchor_is_bound_but_not_authenticated(self) -> None:
        result = self.check(anchor=9)
        self.assertEqual(result["anchor_sequence"], 9)
        self.assertEqual(result["journal_records"], 1)
        self.assertFalse(result["publisher_authenticated"])

    def test_no_context_content_in_receipt(self) -> None:
        result = self.check()
        output = json.dumps(result)
        for private in (
            "Counter evidence.",
            "synthetic-host",
            "retired",
            "upstream_revision",
            "Café",
            "a" * 64,
        ):
            self.assertNotIn(private, output)

    def test_inner_hash_corruption_despite_outer_receipt(self) -> None:
        def change(body: bytes) -> bytes:
            value = json.loads(body)
            value["sha256"] = "f" * 64
            return wire(value)

        self.check(envelope_transform=change, code="CheckpointInnerDigest")

    def test_checkpoint_noncanonical_bytes(self) -> None:
        self.check(envelope_transform=lambda body: body + b"\n", code="CanonicalBytes")

    def test_unknown_checkpoint_fields(self) -> None:
        def change(body: bytes) -> bytes:
            value = json.loads(body)
            value["ticket"] = "private"
            return wire(value)

        self.check(envelope_transform=change, code="ObjectFields")

    def test_duplicate_json_keys(self) -> None:
        self.check(
            envelope_transform=lambda body: body.replace(
                b'"schema":', b'"schema":"duplicate","schema":', 1
            ),
            code="DuplicateJsonKey",
        )

    def test_duplicate_document_with_rehashed_envelope(self) -> None:
        state = fixture()
        state["documents"].append(copy.deepcopy(state["documents"][0]))
        self.check(state=state, code="DuplicateDocument")

    def test_unknown_document_fields(self) -> None:
        state = fixture()
        state["documents"][0]["extra"] = "private"
        self.check(state=state, code="ObjectFields")

    def test_u64_never_accepts_bool(self) -> None:
        state = fixture()
        state["sources"][0]["version"] = True
        self.check(state=state, code="IntegerBound")

    def test_exact_multiline_line_bound(self) -> None:
        state = fixture()
        state["documents"][0]["start_line"] = 2**64 - 1
        self.check(state=state, code="IntegerBound")

    def test_missing_lineage_input(self) -> None:
        state = fixture()
        state["sources"][0]["provenance"]["derived_from"][0]["source"] = "unknown"
        self.check(state=state, code="MissingLineageSource")

    def test_future_lineage_version(self) -> None:
        state = fixture()
        state["sources"][0]["provenance"]["derived_from"][0]["revision"]["version"] = (
            "3"
        )
        self.check(state=state, code="FutureLineage")

    def test_lineage_cycle_even_if_historical(self) -> None:
        state = fixture()
        state["sources"][1]["provenance"]["derived_from"] = [
            {"source": "a", "revision": {"epoch": "a" * 64, "version": "1"}}
        ]
        self.check(state=state, code="LineageCycle")

    def test_lineage_epoch_is_validated_before_normalization(self) -> None:
        state = fixture()
        state["sources"][0]["provenance"]["derived_from"][0]["revision"]["epoch"] = (
            "b" * 64
        )
        self.check(3, state=state, code="RevisionEpoch")

    def test_edge_owner_coverage(self) -> None:
        state = fixture()
        del state["edge_owners"]["retired"]
        self.check(state=state, code="OwnerCoverage")

    def test_live_edge_owner_matches_document(self) -> None:
        state = fixture()
        state["edge_owners"]["one"] = "b"
        self.check(state=state, code="EdgeOwnerMismatch")

    def test_contradiction_symmetry(self) -> None:
        state = fixture()
        del state["edges"]["two"]
        self.check(state=state, code="ContradictionAsymmetry")

    def test_enum_order_is_not_alphabetical(self) -> None:
        state = fixture()
        state["edges"]["one"].reverse()
        self.check(state=state, code="EdgeOrderOrDuplicate")

    def test_finite_freshness_cannot_be_silently_dropped(self) -> None:
        state = fixture()
        state["sources"][0]["provenance"]["valid_until_ms"] = 1000
        state["sources"][0]["remaining_ms"] = 100
        result = self.check(3, state=state, code="FiniteFreshnessComparisonUnsupported")
        self.assertTrue(result["store_verified"])

    def test_changed_expected_text_is_not_native_truth(self) -> None:
        expected = expectation()
        expected["state"]["documents"][0]["text"] += " Changed."
        self.expected.write_bytes(wire(expected))
        self.check(code="ExpectedStateMismatch")

    def test_expected_unknown_field_refused(self) -> None:
        expected = expectation()
        expected["state"]["documents"][0]["ticket"] = "private"
        self.expected.write_bytes(wire(expected))
        self.check(code="ObjectFields")

    def test_extra_sql_objects_are_refused(self) -> None:
        self.check()
        self.mutate("CREATE VIEW unexpected AS SELECT * FROM broker_meta")
        result = subject.evaluate(self.database, self.expected)
        self.assertEqual(result["error_code"], "SqlSchema")

    def test_unreleased_schema_and_wrong_application(self) -> None:
        self.check(3)
        self.mutate("PRAGMA user_version=2")
        self.assertEqual(
            subject.evaluate(self.database, self.expected)["error_code"],
            "UnsupportedSchema",
        )
        self.mutate("PRAGMA user_version=3")
        self.mutate("PRAGMA application_id=1")
        self.assertEqual(
            subject.evaluate(self.database, self.expected)["error_code"],
            "ApplicationId",
        )

    def test_row_root_detects_missing_document(self) -> None:
        self.check(3)
        self.mutate("DELETE FROM document_rows WHERE id='one'")
        self.assertEqual(
            subject.evaluate(self.database, self.expected)["error_code"],
            "RowRootDigest",
        )

    def test_row_body_corruption(self) -> None:
        self.check(3)
        self.mutate("UPDATE document_rows SET evidence=? WHERE id='one'", (b"{}",))
        self.assertEqual(
            subject.evaluate(self.database, self.expected)["error_code"],
            "DocumentBlobDigest",
        )

    def test_journal_refuses_gap_and_altered_parent(self) -> None:
        self.check()
        self.mutate("UPDATE broker_journal SET sequence=2")
        self.assertEqual(
            subject.evaluate(self.database, self.expected)["error_code"], "IntegerBound"
        )
        self.mutate("UPDATE broker_journal SET sequence=1,previous=?", ("c" * 64,))
        self.assertEqual(
            subject.evaluate(self.database, self.expected)["error_code"],
            "JournalParent",
        )

    def test_receipt_digest_corruption(self) -> None:
        self.check(3)
        self.mutate("UPDATE row_journal SET digest=?", ("f" * 64,))
        self.assertEqual(
            subject.evaluate(self.database, self.expected)["error_code"],
            "JournalDigest",
        )

    def test_noncanonical_event_is_not_reencoded_and_accepted(self) -> None:
        self.check(
            event_transform=lambda body: body + b"\n", code="EventCanonicalBytes"
        )

    def test_event_illegal_revision_step(self) -> None:
        event: dict[str, Any] = {
            "operation": "replace_source",
            "epoch": "a" * 64,
            "expected": {"a": {"epoch": "a" * 64, "version": "1"}},
            "resulting": {"a": {"epoch": "a" * 64, "version": "3"}},
        }
        self.check(event_transform=lambda _: wire(event), code="EventVersionStep")

    def test_receipt_with_admitted_revision_and_lifetime(self) -> None:
        admitted = {"epoch": "a" * 64, "version": "2"}
        event: dict[str, Any] = {
            "operation": "patch_source",
            "epoch": "a" * 64,
            "expected": {"a": {"epoch": "a" * 64, "version": "1"}},
            "resulting": {"a": admitted},
            "receipt": {
                "identity": {
                    "request_key": "b" * 64,
                    "nonce": "c" * 64,
                    "payload_sha256": "d" * 64,
                },
                "admitted_revision": admitted,
                "recorded_at_ms": 100,
                "expires_at_ms": 200,
            },
        }
        self.check(event_transform=lambda _: wire(event))
        self.database = self.root / "bad-receipt.sqlite3"
        event["receipt"]["expires_at_ms"] = 100
        self.check(event_transform=lambda _: wire(event), code="ReceiptLifetime")

    def test_active_exclusive_owner_is_refused_without_copy(self) -> None:
        self.check()
        before = self.database.read_bytes()
        with closing(sqlite3.connect(self.database)) as owner:
            owner.execute("PRAGMA locking_mode=EXCLUSIVE")
            owner.execute("BEGIN EXCLUSIVE")
            result = subject.evaluate(self.database, self.expected)
            self.assertEqual(result["error_code"], "OperationalError")
        self.assertEqual(self.database.read_bytes(), before)

    def test_sidecar_and_symlink_refusal(self) -> None:
        self.check()
        sidecar = Path(str(self.database) + "-wal")
        sidecar.write_bytes(b"not a checkpoint")
        self.assertEqual(
            subject.evaluate(self.database, self.expected)["error_code"],
            "StoreSidecarPresent",
        )
        link = self.root / "link.sqlite3"
        link.symlink_to(self.database)
        self.assertEqual(
            subject.evaluate(link, self.expected)["error_code"], "CanonicalAbsolutePath"
        )

    def test_empty_journal_is_hashed_but_nonempty_journal_refused(self) -> None:
        self.check()
        journal = Path(str(self.database) + "-journal")
        journal.write_bytes(b"")
        result = subject.evaluate(self.database, self.expected)
        self.assertEqual(result["status"], "verified-development-evidence")
        self.assertEqual(
            result["inputs"]["sidecars"]["empty_rollback_journal"]["sha256"],
            digest(b""),
        )
        journal.write_bytes(b"x")
        self.assertEqual(
            subject.evaluate(self.database, self.expected)["error_code"],
            "NonemptyRollbackJournal",
        )

    def test_empty_journal_symlink_is_not_accepted(self) -> None:
        self.check()
        target = self.root / "empty"
        target.write_bytes(b"")
        Path(str(self.database) + "-journal").symlink_to(target)
        self.assertEqual(
            subject.evaluate(self.database, self.expected)["error_code"],
            "CanonicalAbsolutePath",
        )

    def test_input_drift_revokes_success(self) -> None:
        self.check()
        actual = subject.file_identity
        invocations = 0

        def drifting(path: Path, limit: int) -> dict[str, Any]:
            nonlocal invocations
            identity = actual(path, limit)
            if path == self.expected:
                invocations += 1
                if invocations == 2:
                    identity["mtime_ns"] += 1
            return identity

        with patch.object(subject, "file_identity", side_effect=drifting):
            result = subject.evaluate(self.database, self.expected)
        self.assertEqual(result["error_code"], "InputDrift")
        self.assertFalse(result["input_stable"])
        self.assertEqual(result["status"], "error")

    def test_revision_decimal_is_lossless_and_canonical(self) -> None:
        for invalid in (1, True, "01", "-1", "１２", str(2**64)):
            with self.subTest(version=invalid):
                with self.assertRaises(subject.InvalidEvidence):
                    subject.revision({"epoch": "a" * 64, "version": invalid})
        self.assertEqual(
            subject.revision({"epoch": "a" * 64, "version": str(2**64 - 1)}), 2**64 - 1
        )

    def test_access_time_change_is_not_content_drift(self) -> None:
        self.check()
        mtime = self.database.stat().st_mtime_ns
        os.utime(self.database, ns=(1, mtime))
        result = subject.evaluate(self.database, self.expected)
        self.assertEqual(result["status"], "verified-development-evidence")
        self.assertTrue(result["input_stable"])


if __name__ == "__main__":
    unittest.main()
