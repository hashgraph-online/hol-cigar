"""Actual private-file paging boundaries, explicitly no signature authority."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Any
import unittest

import provider_actor_gate as gates
import provider_signed_bridge as bridge
import provider_study_ledger as pages


class StudyPagedLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cigar-study-pages-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.root.chmod(0o700)
        self.end = time.monotonic() + 120
        self.manifest: dict[str, Any] = {"schema": "cigar.acceptance-execution-registration.v3", "mode": "development",
            "schedule_profile": "checkpoint-maintenance-resume.v2", "actor_timeout_seconds": 300,
            "guardian_timeout_seconds": 310, "cases": []}
        for index in range(256):
            config = {"runtime": "python" if index % 2 == 0 else "node", "position": index}
            pin = pages.publish(self.root / f"case-{index:03d}.json", config, self.end)
            self.manifest["cases"].append({"prepared_config": pin})
        self.registration = self.publish_registration(self.root / "registration.json", self.manifest)
        self.runtime: dict[str, Any] = {"path": str(self.root / "metadata-only-runtime"), "bytes": 1, "sha256": "a" * 64}
        self.identity: dict[str, Any] = {"pid": 101, "birth": "b" * 64, "boot": "0" * 36,
                                      "executable": self.runtime, "argv": [self.runtime["path"]]}
        self.parent = dict(self.identity, pid=102)
        self.number = 0

    def publish_registration(self, path: Path, manifest: dict[str, Any]) -> dict[str, Any]:
        # Ordinary256 registration has its own original4MiB bound; private
        # ledger pages and signed proofs retain their separate64KiB bound.
        raw = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
        self.assertLessEqual(len(raw), pages.REGISTRATION_LIMIT)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
        return bridge.binding(path, self.end)

    def writer(self, label: str = "writer") -> pages.PagedStudyLedger:
        root = self.root / label
        root.mkdir(mode=0o700)
        return pages.PagedStudyLedger(registration=self.registration, manifest=self.manifest, root=root, end=self.end)

    def record(self, writer: pages.PagedStudyLedger, role: str, ordinal: int, *,
               nonce: str | None = None, released: bool = True) -> dict[str, Any]:
        self.number += 1
        case = writer.plan["cases"][writer.case_index]["case"]
        selected_nonce = nonce if nonce is not None else hashlib.sha256(str(self.number).encode()).hexdigest()
        request = {"schema": "cigar.child-authentication-request.v2", "registration": self.registration,
            "case": case, "role": role, "ordinal": ordinal, "child": self.identity, "parent": self.parent,
            "nonce": selected_nonce, "started_ns": "1", "expiry_ns": "2",
            "inventories": [dict(self.runtime, profile="cigar.provider-inventory-profile.v1")]}
        return {"schema": "cigar.controller-role-window.v2", "ordinal": writer.count + 1, "case": case,
                "role": role, "role_ordinal": ordinal, "nonce": selected_nonce,
                "previous_sha256": writer.previous_window, "released": released,
                "acceptance_enabled": False, "request": request}

    def append(self, writer: pages.PagedStudyLedger, role: str, ordinal: int, *,
               nonce: str | None = None, released: bool = True) -> dict[str, Any]:
        record = self.record(writer, role, ordinal, nonce=nonce, released=released)
        pin = pages.publish(writer.root / f"window-{writer.count + 1:05d}.json", record, self.end)
        writer.append(record, pin, self.end)
        return pin

    def begin(self, writer: pages.PagedStudyLedger, index: int = 0) -> None:
        writer.begin_case(index, writer.plan["cases"][index]["case"])

    def finish(self, writer: pages.PagedStudyLedger) -> dict[str, Any]:
        return writer.snapshot(writer.root / "final.json", attempted_count=writer.count, end=self.end)

    def reduce(self, pin: dict[str, Any]) -> dict[str, Any]:
        return pages.validate_archive(ledger_pin=pin, registration=self.registration, end=self.end)

    def spanning(self, label: str = "writer") -> tuple[pages.PagedStudyLedger, str]:
        writer = self.writer(label)
        self.begin(writer)
        actor = self.append(writer, "actor", 0)
        for ordinal in range(31):
            self.append(writer, "protocol", ordinal)
        actor_body = pages.read(actor, self.end)
        return writer, actor_body["nonce"]

    def test_exact_registered_runtime_allowances(self) -> None:
        first = pages.derive_plan(self.registration, self.manifest, self.end)
        self.assertEqual(first["maximum_windows"], 17792)
        self.assertEqual([row["protocol_count"] for row in first["cases"][:2]], [42, 83])
        manifest = copy.deepcopy(self.manifest)
        manifest.update(schema="cigar.acceptance-execution-registration.v5", schedule_profile="compact-copy-maintenance-resume.v4")
        pin = self.publish_registration(self.root / "compact-registration.json", manifest)
        compact = pages.derive_plan(pin, manifest, self.end)
        self.assertEqual(compact["maximum_windows"], 18688)
        self.assertEqual([row["protocol_count"] for row in compact["cases"][:2]], [45, 87])

    def test_all256_metadata_rows_exceed_legacy_limit_with_bounded_indexes(self) -> None:
        writer = self.writer()
        for index, case in enumerate(writer.plan["cases"]):
            self.begin(writer, index)
            self.append(writer, "actor", 0)
            for role in pages.ROLES:
                if role not in {"actor", "protocol"}:
                    self.append(writer, role, 0)
            for ordinal in range(case["protocol_count"]):
                self.append(writer, "protocol", ordinal)
            self.assertLess(len(writer.pending), pages.PAGE_ROWS)
            self.assertLess(len(writer.pages), pages.INDEX_ROWS)
        pin = self.finish(writer)
        self.assertEqual(writer.count, 17792)
        self.assertLessEqual(pin["bytes"], bridge.LIMIT)
        self.assertLessEqual(len(writer.indexes), 9)
        result = self.reduce(pin)
        self.assertEqual(result["windows_joined"], 17792)
        self.assertTrue(result["all_registered_role_rows_present"])
        self.assertFalse(result["signatures_independently_replayed"])
        self.assertFalse(result["acceptance_authenticated"])

    def test_duplicate_nonce_across_page_is_independently_refused(self) -> None:
        writer, nonce = self.spanning()
        self.append(writer, "protocol", 31, nonce=nonce)
        with self.assertRaisesRegex(ValueError, "StudyRecordedGlobalRoleOrNonceReplay"):
            self.reduce(self.finish(writer))

    def test_duplicate_tuple_across_page_is_independently_refused(self) -> None:
        writer, _ = self.spanning()
        self.append(writer, "protocol", 30)
        with self.assertRaisesRegex(ValueError, "StudyRecordedGlobalRoleOrNonceReplay"):
            self.reduce(self.finish(writer))

    def test_protocol_ordinal_gap_is_independently_refused(self) -> None:
        writer = self.writer()
        self.begin(writer)
        self.append(writer, "actor", 0)
        self.append(writer, "protocol", 1)
        with self.assertRaisesRegex(ValueError, "StudyRecordedGlobalRoleOrNonceReplay"):
            self.reduce(self.finish(writer))

    def test_original_file_tamper_is_refused(self) -> None:
        writer = self.writer()
        self.begin(writer)
        record = self.append(writer, "actor", 0)
        final = self.finish(writer)
        path = Path(record["path"])
        # Actual mutation, retaining the original independently pinned descriptor.
        path.write_bytes(path.read_bytes().replace(b'"released":true', b'"released":null'))
        with self.assertRaisesRegex(ValueError, "StudyPageOriginalFileMetadata|StudyPageInputChanged"):
            self.reduce(final)

    def test_pending_native_reservation_blocks_later_role_without_spawn(self) -> None:
        writer_root = self.root / "gate"
        writer_root.mkdir(mode=0o700)
        pins = {name: self.runtime for name in ("host", "volume", "isolation", "candidate-origin", "publisher-origin")}
        gate = gates.ActorGateLedger(registration=self.registration, node=self.runtime,
            issuer_program=self.runtime, prerequisites=pins, root=writer_root, shared_cleanup_budget=True)
        gate.bind_study(self.manifest, end=self.end)
        assert gate.paging is not None
        case = gate.paging.plan["cases"][0]["case"]
        gate.begin_study_case(0, case)
        # This storage fixture represents the exact reserved native tuple only;
        # it claims no issuer/process enrollment or admitted authority.
        gate.attempted.add((case, "native-initial", 0))
        with self.assertRaisesRegex(ValueError, "StudyPendingOriginalReservationRequired"):
            gate.check_study_attempt(case, "protocol", 0)
        self.assertEqual(gate.paging.count, 0)

    def test_snapshot_collision_remains_immutable_and_sealed(self) -> None:
        writer = self.writer()
        self.begin(writer)
        self.append(writer, "actor", 0)
        collision = writer.root / "final.json"
        collision.write_bytes(b"original-collision\n")
        with self.assertRaises(FileExistsError):
            self.finish(writer)
        self.assertEqual(collision.read_bytes(), b"original-collision\n")
        with self.assertRaisesRegex(ValueError, "StudyRegisteredRoleAttemptRequired"):
            writer.check_attempt(writer.plan["cases"][0]["case"], "protocol", 0, set())

    def test_expired_original_deadline_creates_no_plan(self) -> None:
        root = self.root / "expired"
        root.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "InventoryDeadline"):
            pages.PagedStudyLedger(registration=self.registration, manifest=self.manifest,
                                   root=root, end=time.monotonic() - 1)
        self.assertEqual(list(root.iterdir()), [])

    def test_page_publication_collision_stops_next_attempt(self) -> None:
        writer = self.writer()
        self.begin(writer)
        self.append(writer, "actor", 0)
        for ordinal in range(30):
            self.append(writer, "protocol", ordinal)
        collision = writer.root / "study-page-0001.json"
        collision.write_bytes(b"original-page-collision\n")
        with self.assertRaises(FileExistsError):
            self.append(writer, "protocol", 30)
        self.assertTrue(writer.failed)
        self.assertEqual(collision.read_bytes(), b"original-page-collision\n")
        with self.assertRaisesRegex(ValueError, "StudyRegisteredRoleAttemptRequired"):
            writer.check_attempt(writer.plan["cases"][0]["case"], "protocol", 31, set())

    def test_case_order_and_exact_protocol_limit_are_refused(self) -> None:
        writer = self.writer()
        with self.assertRaisesRegex(ValueError, "StudyPagedOriginalCaseOrder"):
            writer.begin_case(1, writer.plan["cases"][1]["case"])
        self.begin(writer)
        case = writer.plan["cases"][0]["case"]
        with self.assertRaisesRegex(ValueError, "StudyGlobalRoleOrdinalReplay"):
            writer.check_attempt(case, "protocol", 42, {(case, "actor", 0)})

    def test_missing_page_with_coherent_root_repin_is_refused(self) -> None:
        writer, _ = self.spanning()
        self.append(writer, "protocol", 31)
        final = self.finish(writer)
        root = pages.read(final, self.end)
        index = pages.read(root["indexes"][0], self.end)
        index["pages"] = index["pages"][1:]
        root["indexes"] = [pages.publish(writer.root / "changed-index.json", index, self.end)]
        changed = pages.publish(writer.root / "changed-root.json", root, self.end)
        with self.assertRaisesRegex(ValueError, "StudyRecordedPageChain"):
            self.reduce(changed)


if __name__ == "__main__":
    unittest.main()
