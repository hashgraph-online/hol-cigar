"""Closed synthetic state/copy refusals; no live SDK or performance study."""

from __future__ import annotations

import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from typing import Any, Callable
from store_state_evidence import file_identity

from durable_update_producer import fixture, intents
import durable_update_snapshot as subject
from test_store_state_evidence import create


class SnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.directory = self.root / "store"
        self.directory.mkdir()
        self.database = self.directory / "broker.sqlite3"
        self.expected = subject.expectation(
            fixture(2), intents(fixture(2), "small-source", 12)[:14]
        )
        projection = self.expected["state"]
        self.state: dict[str, Any] = {
            "domain": projection["domain"],
            "prior_epoch": "a" * 64,
            "captured_at_ms": 100,
            "graph_revision": 16,
            "sources": [
                {**source, "remaining_ms": None}
                for source in sorted(
                    projection["sources"], key=lambda value: value["source"]
                )
            ],
            "documents": sorted(projection["documents"], key=lambda value: value["id"]),
            "edges": {},
            "edge_owners": {},
        }

    def config(self, suffix: str = "one") -> dict[str, Any]:
        return {
            "database": str(self.database),
            "output": str(self.root / suffix),
            "label": "steady",
            "expected": self.expected,
            "quiescence": {
                "primary_status": "ok",
                "reads_drained": True,
                "proofs_drained": True,
                "next_mutation_blocked": True,
            },
        }

    def test_closed_copy_and_exact_expectation_both_codecs(self) -> None:
        for codec in (1, 3):
            database = self.directory / f"codec-{codec}.sqlite3"
            create(database, self.state, version=codec)
            config = self.config(str(codec))
            config["database"] = str(database)
            result = subject.snapshot(config)
            self.assertEqual(result["status"], "verified-development-evidence", result)
            self.assertTrue(result["decoder"]["expected_state_matches"])
            self.assertEqual(result["source_before"], result["source_after"])
            self.assertIsNone(result["native_owner_pid"])

    def test_independent_expected_text_revision_provenance_and_edges_tampering(self) -> None:
        create(self.database, self.state)
        mutations: tuple[Callable[[dict[str, Any]], None], ...] = (
            lambda value: value["state"]["documents"][0].update(text="forged"),
            lambda value: value["state"]["sources"][0].update(version=99),
            lambda value: value["state"]["sources"][0]["provenance"].update(
                upstream_revision="forged"
            ),
            lambda value: value["state"].update(
                edges={"doc-00000": [["supports", "small"]]},
                edge_owners={"doc-00000": "corpus", "small": "small"},
            ),
        )
        for index, mutate in enumerate(mutations):
            config = self.config(f"tamper-{index}")
            config["expected"] = copy.deepcopy(self.expected)
            mutate(config["expected"])
            result = subject.snapshot(config)
            self.assertEqual(result["status"], "error")
            self.assertEqual(result["decoder"]["error_code"], "ExpectedStateMismatch")
            self.assertTrue((Path(config["output"]) / "broker.sqlite3").is_file())

    def test_unknown_undrained_work_never_copies_and_keeps_refusal(self) -> None:
        create(self.database, self.state)
        for index, field in enumerate(
            (
                "primary_status",
                "reads_drained",
                "proofs_drained",
                "next_mutation_blocked",
            )
        ):
            config = self.config(f"quiescence-{index}")
            config["quiescence"][field] = (
                "unknown" if field == "primary_status" else False
            )
            result = subject.snapshot(config)
            self.assertEqual(result["status"], "error")
            self.assertFalse((Path(config["output"]) / "broker.sqlite3").exists())
            self.assertTrue((Path(config["output"]) / "result.json").is_file())
        with self.assertRaisesRegex(ValueError, "UnresolvedWork"):
            subject.quiescence(
                {
                    "primary_status": "ok",
                    "reads_drained": 1,
                    "proofs_drained": True,
                    "next_mutation_blocked": True,
                }
            )

    def test_symlink_sidecars_and_file_bound_refuse(self) -> None:
        create(self.database, self.state)
        for index, suffix in enumerate(("-wal", "-shm", "-journal")):
            sidecar = Path(str(self.database) + suffix)
            sidecar.write_bytes(b"nonempty")
            result = subject.snapshot(self.config(f"sidecar-{index}"))
            self.assertEqual(result["status"], "error")
            sidecar.unlink()
        symlink = self.directory / "alias"
        symlink.symlink_to(self.database)
        config = self.config("symlink")
        config["database"] = str(symlink)
        self.assertEqual(subject.snapshot(config)["status"], "error")
        with patch.object(subject, "MAX_FILE", 1):
            self.assertEqual(subject.snapshot(self.config("bound"))["status"], "error")

    def test_empty_journal_and_source_drift(self) -> None:
        create(self.database, self.state)
        Path(str(self.database) + "-journal").touch()
        self.assertEqual(
            subject.snapshot(self.config("empty"))["status"],
            "verified-development-evidence",
        )
        original = file_identity
        calls = 0

        def drifting(path: Path, limit: int) -> dict[str, Any]:
            nonlocal calls
            value = original(path, limit)
            calls += 1
            if calls == 2:
                value = {**value, "mtime_ns": value["mtime_ns"] + 1}
            return value

        with patch.object(subject, "file_identity", side_effect=drifting):
            result = subject.snapshot(self.config("drift"))
        self.assertEqual(result["status"], "error")
        self.assertIn("SnapshotSourceDrift", result["error"])
        self.assertTrue((self.root / "drift/broker.sqlite3").is_file())

    def test_schedule_derived_versions_not_observed_revisions(self) -> None:
        for workload in ("small-source", "one-percent"):
            documents = fixture(100)
            value = subject.expectation(documents, intents(documents, workload, 12))
            versions = {
                source["source"]: source["version"]
                for source in value["state"]["sources"]
            }
            self.assertEqual(
                versions,
                {"corpus": 1, "small": 38}
                if workload == "small-source"
                else {"corpus": 39},
            )
            self.assertEqual(value["state"]["edges"], {})
            self.assertTrue(
                all(
                    document["start_line"] == 1
                    for document in value["state"]["documents"]
                )
            )

    def test_retention_exact_schedule_and_nonadvancing_or_forged_counters(self) -> None:
        records: list[dict[str, Any]] = [
            {
                "status": "verified-development-evidence",
                "label": label,
                "decoder": {
                    "status": "verified-development-evidence",
                    "expected_state_matches": True,
                    "input_stable": True,
                    "sequence": sequence,
                    "anchor_sequence": sequence - 3,
                    "journal_records": 3,
                },
            }
            for label, sequence in zip(
                ("steady", "maintenance", "storage-pressure", "restored-closed"),
                (16, 28, 40, 41),
                strict=True,
            )
        ]
        subject.retention(records)
        for field, invalid in (
            ("sequence", True),
            ("anchor_sequence", True),
            ("journal_records", True),
            ("sequence", 16),
            ("sequence", 29),
            ("journal_records", 2),
        ):
            altered = copy.deepcopy(records)
            altered[1]["decoder"][field] = invalid
            with self.assertRaises(ValueError):
                subject.retention(altered)
        altered = copy.deepcopy(records)
        altered[0]["decoder"]["expected_state_matches"] = False
        with self.assertRaisesRegex(ValueError, "IndependentStateNotVerified"):
            subject.retention(altered)
        with self.assertRaisesRegex(ValueError, "SnapshotCount"):
            subject.retention(records[:3])


if __name__ == "__main__":
    unittest.main()
