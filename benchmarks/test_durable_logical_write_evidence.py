"""Focused payload accounting and copied-store admission regressions."""

from contextlib import closing
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sqlite3

import durable_logical_write_evidence as ledger
import store_state_evidence as decoder
import test_store_state_evidence as closed_fixture


def pair(schema=3, operation="replace_source", changed=True):
    """Unqualified hand-math inputs; never used as public accounting evidence."""
    projection = {
        "domain": "fixture",
        "sources": [
            {"source": "a", "version": 1, "provenance": {}},
            {"source": "b", "version": 1, "provenance": {}},
        ],
        "documents": [
            {"id": "one", "source": "a", "text": "old", "start_line": 1},
            {"id": "two", "source": "b", "text": "independent", "start_line": 1},
        ],
        "edges": {},
        "edge_owners": {},
    }
    event = {
        "operation": operation,
        "epoch": "a" * 64,
        "expected": {"a": {"epoch": "a" * 64, "version": "1"}},
        "resulting": {"a": {"epoch": "a" * 64, "version": "2"}},
    }
    before = ledger.Copy(
        "/copied/before",
        {"sha256": "1" * 64},
        schema,
        3,
        0,
        "b" * 64,
        "c" * 64,
        "a" * 64,
        projection,
        event,
        decoder.encoded(event),
        b"old-main",
        {"a": b"metadata", "b": b"independent"},
        {("a", "one"): b"old-doc", ("b", "two"): b"other-doc"},
    )
    after_projection = deepcopy(projection)
    after_projection["sources"][0]["version"] = 2
    if changed:
        after_projection["documents"][0]["text"] = "new"
    after = replace(
        before,
        path="/copied/after",
        identity={"sha256": "2" * 64},
        sequence=4,
        anchor=1,
        previous=before.head,
        head="d" * 64,
        projection=after_projection,
        main_blob=b"new-main",
        documents={
            **before.documents,
            ("a", "one"): b"new-doc" if changed else b"old-doc",
        },
    )
    return before, after


def copied_pair(directory, schema):
    before_path = directory / f"before-{schema}.sqlite"
    after_path = directory / f"after-{schema}.sqlite"
    before_state = closed_fixture.fixture()
    after_state = deepcopy(before_state)
    after_state["sources"][0]["version"] = 2
    after_state["documents"][0]["text"] = "Changed café\r\nsecond\n"
    event = {
        "operation": "replace_source",
        "epoch": "a" * 64,
        "expected": {"a": {"epoch": "a" * 64, "version": "1"}},
        "resulting": {"a": {"epoch": "a" * 64, "version": "2"}},
    }
    closed_fixture.create(before_path, before_state, schema)
    closed_fixture.create(
        after_path,
        after_state,
        schema,
        anchor=1,
        event_transform=lambda _: decoder.encoded(event),
    )
    before = ledger.load_copy(
        before_path, closed_fixture.expectation(), closed_copy=True
    )
    if schema == 1:
        read_root = "SELECT sequence,checkpoint_digest FROM broker_meta"
        read_event = "SELECT event FROM broker_journal"
        update_meta = "UPDATE broker_meta SET anchor_digest=?,head_digest=?"
        update_journal = "UPDATE broker_journal SET previous=?,digest=?"
    else:
        read_root = "SELECT sequence,root_digest FROM row_meta"
        read_event = "SELECT event FROM row_journal"
        update_meta = "UPDATE row_meta SET anchor_digest=?,head_digest=?"
        update_journal = "UPDATE row_journal SET previous=?,digest=?"
    with closing(sqlite3.connect(after_path)) as connection, connection:
        sequence, root = connection.execute(read_root).fetchone()
        body = connection.execute(read_event).fetchone()[0]
        head = decoder.receipt_hash(sequence, before.head, root, body)
        connection.execute(update_meta, (before.head, head))
        connection.execute(update_journal, (before.head, head))
    expected = closed_fixture.expectation()
    expected["state"]["sources"][0]["version"] = 2
    expected["state"]["documents"][0]["text"] = after_state["documents"][0]["text"]
    return before, ledger.load_copy(after_path, expected, closed_copy=True)


class LogicalPayloadTests(unittest.TestCase):
    def test_checkpoint_counts_actual_two_blobs(self):
        before, after = pair(1)
        result = ledger._conditional_payloads(before, after, outcome="ok")
        self.assertEqual(
            result["application_blob_bytes"],
            len(after.main_blob) + len(after.event_blob),
        )
        self.assertEqual(
            [item["kind"] for item in result["payloads"]], ["event", "checkpoint"]
        )
        self.assertFalse(result["physical_write_bytes_qualified"])

    def test_rows_count_unchanged_affected_metadata_and_skip_unchanged_doc(self):
        before, after = pair(changed=False)
        result = ledger._conditional_payloads(before, after, outcome="ok")
        self.assertEqual(
            [item["kind"] for item in result["payloads"]],
            ["event", "relation", "source"],
        )
        self.assertEqual(
            result["application_blob_bytes"],
            len(after.event_blob) + len(after.main_blob) + len(after.sources["a"]),
        )

    def test_insert_change_and_delete_document_accounting(self):
        before, after = pair()
        result = ledger._conditional_payloads(before, after, outcome="ok")
        self.assertEqual(result["payloads"][-1]["kind"], "document")
        after = replace(
            after,
            documents={
                key: body
                for key, body in after.documents.items()
                if key != ("a", "one")
            },
        )
        result = ledger._conditional_payloads(before, after, outcome="ok")
        self.assertEqual(
            result["deleted_documents"],
            [{"source": "a", "id": "one", "application_blob_bytes": 0}],
        )
        self.assertNotIn("document", [item["kind"] for item in result["payloads"]])
        before = replace(
            before,
            documents={
                key: body
                for key, body in before.documents.items()
                if key != ("a", "one")
            },
        )
        _, original_after = pair()
        self.assertEqual(
            ledger._conditional_payloads(before, original_after, outcome="ok")[
                "payloads"
            ][-1]["kind"],
            "document",
        )

    def test_native_counter_exact_and_bool_refused(self):
        before, after = pair()
        count = ledger._conditional_payloads(before, after, outcome="ok")[
            "application_blob_bytes"
        ]
        self.assertTrue(
            ledger._conditional_payloads(
                before, after, outcome="ok", native_application_bytes=count
            )["native_counter_crosschecked"]
        )
        for value in (True, count + 1, float(count), -1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ledger._conditional_payloads(
                    before, after, outcome="ok", native_application_bytes=value
                )

    def test_failed_unknown_stopped_outcomes_refused(self):
        before, after = pair()
        for outcome in ("unknown", "error", "stopped", True, None):
            with (
                self.subTest(outcome=outcome),
                self.assertRaisesRegex(ValueError, "AcknowledgedCommitRequired"),
            ):
                ledger._conditional_payloads(before, after, outcome=outcome)
        ordered = ledger.Ledger()
        with self.assertRaisesRegex(ValueError, "AcknowledgedCommitRequired"):
            ordered.append(before, after, outcome="unknown")
        self.assertEqual(ordered.failure["outcome"], "unknown")
        with self.assertRaisesRegex(ValueError, "LedgerAlreadyTerminal"):
            ordered.append(before, after, outcome="ok")
        self.assertEqual(ordered.records, [])

    def test_sequence_gap_reuse_bool_and_anchor_regression(self):
        before, after = pair()
        for altered in (
            replace(after, sequence=6),
            replace(after, sequence=3),
            replace(after, sequence=True),
            replace(after, anchor=-1),
            replace(after, previous="0" * 64),
        ):
            with self.subTest(altered=altered.sequence), self.assertRaises(ValueError):
                ledger._conditional_payloads(before, altered, outcome="ok")
        ordered = ledger.Ledger()
        with patch.object(ledger, "account_pair", ledger._conditional_payloads):
            ordered.append(before, after, outcome="ok")
            with self.assertRaisesRegex(ValueError, "LedgerContinuityRequired"):
                ordered.append(before, after, outcome="ok")

    def test_schema_domain_and_unsupported_branch_refused(self):
        before, after = pair()
        for altered in (
            replace(after, schema=1),
            replace(after, schema=True),
            replace(after, projection={**after.projection, "domain": "other"}),
        ):
            with self.assertRaises(ValueError):
                ledger._conditional_payloads(before, altered, outcome="ok")
        before, after = pair(1, "patch_source")
        with self.assertRaisesRegex(ValueError, "UnsupportedWriteBranch"):
            ledger._conditional_payloads(before, after, outcome="ok")

    def test_unaffected_source_document_and_blob_changes_refused(self):
        before, after = pair()
        projection = deepcopy(after.projection)
        projection["sources"][1]["version"] = 2
        with self.assertRaisesRegex(ValueError, "UnattributedSourceChange"):
            ledger._conditional_payloads(
                before, replace(after, projection=projection), outcome="ok"
            )
        projection = deepcopy(after.projection)
        projection["documents"][1]["text"] = "counterfeit"
        with self.assertRaisesRegex(ValueError, "UnattributedDocumentChange"):
            ledger._conditional_payloads(
                before, replace(after, projection=projection), outcome="ok"
            )
        with self.assertRaisesRegex(ValueError, "UnattributedSourceBlobChange"):
            ledger._conditional_payloads(
                before,
                replace(after, sources={**after.sources, "b": b"counterfeit"}),
                outcome="ok",
            )

    def test_resume_unchanged_permanent_state_and_fresh_epoch(self):
        before, after = pair()
        event = {
            "operation": "resume",
            "epoch": "e" * 64,
            "expected": {},
            "resulting": {},
        }
        after = replace(
            after,
            epoch=event["epoch"],
            event=event,
            event_blob=decoder.encoded(event),
            projection=before.projection,
            sources=before.sources,
            documents=before.documents,
        )
        result = ledger._conditional_payloads(before, after, outcome="ok")
        self.assertEqual(
            [item["kind"] for item in result["payloads"]], ["event", "relation"]
        )
        with self.assertRaisesRegex(ValueError, "ResumeStateOrEpochMismatch"):
            ledger._conditional_payloads(
                before, replace(after, projection=pair()[1].projection), outcome="ok"
            )

    def test_event_versions_absent_source_and_noop_versions(self):
        before, after = pair()
        event = deepcopy(after.event)
        event["expected"]["a"]["version"] = "0"
        event["resulting"]["a"]["version"] = "1"
        with self.assertRaisesRegex(ValueError, "ExpectedSourceRevisionMismatch"):
            ledger._conditional_payloads(
                before,
                replace(after, event=event, event_blob=decoder.encoded(event)),
                outcome="ok",
            )
        before = replace(
            before,
            projection={
                **before.projection,
                "sources": [before.projection["sources"][1]],
            },
        )
        projection = deepcopy(after.projection)
        projection["sources"][0]["version"] = 1
        ledger._conditional_payloads(
            before,
            replace(
                after,
                projection=projection,
                event=event,
                event_blob=decoder.encoded(event),
            ),
            outcome="ok",
        )
        before, after = pair(changed=False)
        event = deepcopy(after.event)
        event["resulting"]["a"]["version"] = "1"
        after = replace(
            after,
            projection=before.projection,
            event=event,
            event_blob=decoder.encoded(event),
        )
        self.assertEqual(
            len(ledger._conditional_payloads(before, after, outcome="ok")["payloads"]),
            3,
        )

    def test_real_closed_synthetic_layouts_and_independent_expectation(self):
        with tempfile.TemporaryDirectory() as directory:
            for schema in (1, 3):
                database = Path(directory).resolve() / f"store-{schema}.sqlite"
                closed_fixture.create(database, closed_fixture.fixture(), schema)
                copy = ledger.load_copy(
                    database, closed_fixture.expectation(), closed_copy=True
                )
                self.assertEqual(copy.schema, schema)
                tampered = closed_fixture.expectation()
                tampered["state"]["documents"][0]["text"] = "forged"
                with self.assertRaisesRegex(ValueError, "IndependentStateMismatch"):
                    ledger.load_copy(database, tampered, closed_copy=True)

    def test_copy_attestation_symlink_sidecar_and_corruption_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory).resolve() / "store.sqlite"
            closed_fixture.create(database, closed_fixture.fixture())
            with self.assertRaisesRegex(ValueError, "ClosedCopyAttestationRequired"):
                ledger.load_copy(database, closed_fixture.expectation(), closed_copy=1)
            link = database.with_name("link.sqlite")
            link.symlink_to(database)
            with self.assertRaisesRegex(ValueError, "AbsoluteNonsymlinkCopyRequired"):
                ledger.load_copy(link, closed_fixture.expectation(), closed_copy=True)
            database.with_name(database.name + "-wal").write_bytes(b"forged")
            with self.assertRaises(decoder.InvalidEvidence):
                ledger.load_copy(
                    database, closed_fixture.expectation(), closed_copy=True
                )
            corrupted = database.with_name("corrupted.sqlite")
            closed_fixture.create(corrupted, closed_fixture.fixture())
            with closing(sqlite3.connect(corrupted)) as connection, connection:
                connection.execute("UPDATE broker_meta SET checkpoint=x'00'")
            with self.assertRaises(decoder.InvalidEvidence):
                ledger.load_copy(
                    corrupted, closed_fixture.expectation(), closed_copy=True
                )

    def test_copy_drift_during_validated_read_is_retained_as_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory).resolve() / "store.sqlite"
            closed_fixture.create(database, closed_fixture.fixture())
            original = decoder.read_state

            def changing(connection):
                result = original(connection)
                with database.open("ab") as handle:
                    handle.write(b"changed after decoded copy")
                return result

            with (
                patch.object(decoder, "read_state", changing),
                self.assertRaisesRegex(ValueError, "CopyChangedDuringRead"),
            ):
                ledger.load_copy(
                    database, closed_fixture.expectation(), closed_copy=True
                )

    def test_public_accounting_reloads_real_consecutive_closed_stores(self):
        with tempfile.TemporaryDirectory() as directory:
            for schema in (1, 3):
                before, after = copied_pair(Path(directory).resolve(), schema)
                result = ledger.account_pair(before, after, outcome="ok")
                self.assertTrue(result["copied_stores_revalidated"])
                self.assertFalse(result["conditional_calculation_only"])
                conditional = ledger._conditional_payloads(before, after, outcome="ok")
                self.assertTrue(conditional["conditional_calculation_only"])
                self.assertEqual(
                    result["application_blob_bytes"],
                    conditional["application_blob_bytes"],
                )
                ordered = ledger.Ledger()
                ordered.append(before, after, outcome="ok")
                with self.assertRaisesRegex(ValueError, "LedgerContinuityRequired"):
                    ordered.append(before, after, outcome="ok")
                self.assertIsNotNone(ordered.failure)

    def test_public_api_rejects_fabricated_copy_blobs_and_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            before, after = copied_pair(Path(directory).resolve(), 3)
            for forged in (
                replace(after, main_blob=b"forged"),
                replace(after, sources={**after.sources, "a": b"forged"}),
                replace(after, documents={**after.documents, ("a", "one"): b"forged"}),
                replace(after, event_blob=b"forged"),
                replace(after, path=before.path),
            ):
                with self.subTest(field=forged), self.assertRaises(ValueError):
                    ledger.account_pair(before, forged, outcome="ok")

    def test_public_api_rejects_mutated_cached_projection(self):
        with tempfile.TemporaryDirectory() as directory:
            before, after = copied_pair(Path(directory).resolve(), 1)
            after.projection["documents"][0]["text"] = "counterfeit cached state"
            with self.assertRaisesRegex(ValueError, "CachedCopyDescriptorChanged"):
                ledger.account_pair(before, after, outcome="ok")

    def test_public_api_rejects_changed_expectation_and_retains_primary(self):
        with tempfile.TemporaryDirectory() as directory:
            before, after = copied_pair(Path(directory).resolve(), 3)
            forged = replace(after, expectation_blob=before.expectation_blob)
            ordered = ledger.Ledger()
            with self.assertRaisesRegex(ValueError, "RetainedExpectationHashMismatch"):
                ordered.append(before, forged, outcome="ok")
            primary = deepcopy(ordered.failure)
            with self.assertRaisesRegex(ValueError, "LedgerAlreadyTerminal"):
                ordered.append(before, after, outcome="ok")
            self.assertEqual(primary, ordered.failure)

    def test_public_api_rejects_stale_modified_file(self):
        with tempfile.TemporaryDirectory() as directory:
            before, after = copied_pair(Path(directory).resolve(), 1)
            with Path(after.path).open("ab") as handle:
                handle.write(b"changed since registration")
            with self.assertRaisesRegex(ValueError, "CachedCopyDescriptorChanged"):
                ledger.account_pair(before, after, outcome="ok")

    def test_public_api_rejects_same_bytes_replaced_inode(self):
        with tempfile.TemporaryDirectory() as directory:
            before, after = copied_pair(Path(directory).resolve(), 3)
            path = Path(after.path)
            replacement = path.with_suffix(".replacement")
            replacement.write_bytes(path.read_bytes())
            replacement.replace(path)
            with self.assertRaisesRegex(ValueError, "CachedCopyDescriptorChanged"):
                ledger.account_pair(before, after, outcome="ok")


if __name__ == "__main__":
    unittest.main()
