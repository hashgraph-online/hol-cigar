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
from unittest.mock import patch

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

    def test_actual_ordinary_roles_do_not_invent_compactor_launches(self) -> None:
        plan = pages.derive_actual_role_plan(self.registration, self.manifest, self.end)
        self.assertEqual(plan["required_live_windows"], 17280)
        self.assertEqual(plan["reserved_paging_windows"], 17792)
        for row in plan["cases"]:
            self.assertEqual(set(row["roles"]), set(pages.ROLES[:6]))
        request = {"registration": self.registration, "case": plan["cases"][0]["case"],
                   "role": "compactor-copy", "ordinal": 0}
        with self.assertRaisesRegex(ValueError, "OriginalRegisteredRoleOrdinalRequired"):
            pages.registered_role_case(plan, request)
        self.assertFalse(plan["authority_established"])

    def test_compact_roles_and_runtime_protocol_ordinals(self) -> None:
        manifest = copy.deepcopy(self.manifest)
        manifest.update(schema="cigar.acceptance-execution-registration.v7",
                        schedule_profile="compact-copy-maintenance-resume.v4",
                        store_max_database_bytes=2 * 1024 * 1024,
                        store_max_checkpoint_bytes=512 * 1024,
                        compactor={"max_checkpoint_bytes": 512 * 1024})
        registration = self.publish_registration(self.root / "combined.json", manifest)
        plan = pages.derive_actual_role_plan(registration, manifest, self.end)
        self.assertEqual(plan["required_live_windows"], 18688)
        for index, count in ((0, 45), (1, 87)):
            row = plan["cases"][index]
            self.assertEqual(set(row["roles"]), set(pages.ROLES))
            request = {"registration": registration, "case": row["case"],
                       "role": "protocol", "ordinal": count - 1}
            self.assertEqual(pages.registered_role_case(plan, request)["index"], index)
            for ordinal in (count, -1, True):
                with self.subTest(runtime=row["runtime"], ordinal=ordinal):
                    with self.assertRaisesRegex(ValueError, "OriginalRegisteredRoleOrdinalRequired"):
                        pages.registered_role_case(plan, dict(request, ordinal=ordinal))
            for role in ("compactor-preflight", "compactor-copy", "actor"):
                pages.registered_role_case(plan, dict(request, role=role, ordinal=0))
                with self.assertRaises(ValueError):
                    pages.registered_role_case(plan, dict(request, role=role, ordinal=1))

    def test_actual_coverage_rejects_partial_matrix_and_fresh_config_drift(self) -> None:
        partial = copy.deepcopy(self.manifest)
        partial["cases"].pop()
        registration = self.publish_registration(self.root / "partial.json", partial)
        with self.assertRaisesRegex(ValueError, "StudyComplete256RegistrationRequired"):
            pages.derive_actual_role_plan(registration, partial, self.end)
        config = Path(self.manifest["cases"][0]["prepared_config"]["path"])
        config.write_text('{"runtime":"node","position":0}\n')
        with self.assertRaises(ValueError):
            pages.derive_actual_role_plan(self.registration, self.manifest, self.end)

    def test_live_role_adapter_refuses_boolean_and_callback_authority(self) -> None:
        import durable_acceptance_controller as controller
        for admission in (True, False, lambda *_: True, object()):
            with self.subTest(admission=type(admission).__name__):
                with self.assertRaisesRegex(ValueError, "RootPinnedOriginalRoleAdmissionRequired"):
                    controller.admit_registered_execution_role(Path(self.registration["path"]),
                        admission=admission, envelope={}, request={}, deadline=self.end)

    def test_role_case_identity_is_descriptor_digest_not_config_body_digest(self) -> None:
        plan = pages.derive_actual_role_plan(self.registration, self.manifest, self.end)
        pin = self.manifest["cases"][0]["prepared_config"]
        self.assertNotEqual(plan["cases"][0]["case"], pin["sha256"])
        request = {"registration": self.registration, "case": pin["sha256"],
                   "role": "actor", "ordinal": 0}
        with self.assertRaisesRegex(ValueError, "OriginalRegisteredRoleCaseRequired"):
            pages.registered_role_case(plan, request)
        request["case"] = plan["cases"][0]["case"]
        self.assertEqual(pages.registered_role_case(plan, request)["index"], 0)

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


class RegisteredLiveAuthenticationTests(unittest.TestCase):
    """Owned synthetic children and original issuer; no SDK/physical qualification."""
    def test_owned_signed_native_role_public_replay_keeps_partial256_unqualified(self) -> None:
        import provider_issuer
        import provider_role_admission as roles
        import provider_study_protocol_replay as replay
        import test_provider_signed_bridge as fixtures
        metadata = StudyPagedLedgerTests("test_exact_registered_runtime_allowances")
        self.addCleanup(metadata.doCleanups)
        metadata.setUp()
        fixture = fixtures.SignedBridgeTests("test_actual_signed_positive_and_nonce_replay")
        fixture._testMethodName = self._testMethodName
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        manifest = copy.deepcopy(metadata.manifest)
        configurations = fixture.root / "registered-configurations"
        configurations.mkdir(mode=0o700)
        for index, row in enumerate(manifest["cases"]):
            body = pages.read(row["prepared_config"], metadata.end, ordinary=True)
            row["prepared_config"] = pages.publish(configurations / f"case-{index:03d}.json", body, metadata.end)
        # This parent owns and naturally reaps its synthetic child on stdin EOF.
        # No unrelated PID is signalled and this fixture claims no native workload.
        program = ("import subprocess,sys,json; "
                   "child=subprocess.Popen([sys.executable,'-I','-B','-c',"
                   "\"import sys;print('ready',flush=True);sys.stdin.buffer.read(1)\"],"
                   "stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE); "
                   "assert child.stdout.readline()==b'ready\\n'; "
                   "print(json.dumps({'child_pid':child.pid}),flush=True);sys.stdin.buffer.read(1); "
                   "child.stdin.close();child.wait(timeout=5); "
                   "assert child.returncode==0;child.stdout.close();child.stderr.close()")
        parent = fixture.spawn([fixture.child["executable"]["path"], "-I", "-B", "-c", program])
        child_pid = json.loads(fixture.frame(parent))["child_pid"]
        fixture.registration.write_bytes((json.dumps(manifest, sort_keys=True,
            separators=(",", ":")) + "\n").encode())
        registration = fixture.bind(fixture.registration)
        prerequisites = {}
        for category in roles.PREREQUISITES:
            prerequisites[category] = gates.publish(fixture.root / (category + "-local.json"),
                {"schema": "cigar.root-independent-admission.v1", "category": category,
                 "registration": registration, "boot": fixture.parent["boot"],
                 "expiry_ns": str(fixture.expiry), "evidence": fixture.bind(fixture.extra),
                 "authority_origin": "root-independently-admitted"})
        root = fixture.root / "live-ledger"
        root.mkdir(mode=0o700)
        ledger = gates.ActorGateLedger(registration=registration, node=fixture.policy["node"],
            issuer_program=fixture.bind(Path(provider_issuer.__file__).resolve().with_name("provider_issuer.mjs")),
            prerequisites=prerequisites, root=root, shared_cleanup_budget=True)
        end = time.monotonic() + 5
        ledger.bind_study(manifest, end=end)
        ledger.bind_registered_roles(manifest, end=end)
        assert ledger.actual_role_plan is not None
        case = ledger.actual_role_plan["cases"][0]["case"]
        ledger.begin_study_case(0, case)
        ledger.authorize_role(parent.pid, os.getpid(), case=case, role="actor", ordinal=0,
                              inventories=[fixture.inventory_pin], end=time.monotonic() + 5)
        with patch.object(provider_issuer, "OriginalIssuer") as issuer:
            with self.assertRaisesRegex(ValueError, "OriginalRegisteredRoleOrdinalRequired"):
                ledger.authorize_role(child_pid, parent.pid, case=case, role="compactor-copy", ordinal=0,
                                      inventories=[fixture.inventory_pin], end=time.monotonic() + 5)
            issuer.assert_not_called()
        ledger.authorize_role(child_pid, parent.pid, case=case, role="native-final", ordinal=0,
                              inventories=[fixture.inventory_pin], end=time.monotonic() + 5)
        with self.assertRaisesRegex(ValueError, "AuthoritativeCrossWindowRoleReplay"):
            ledger.authorize_role(child_pid, parent.pid, case=case, role="native-final", ordinal=0,
                                  inventories=[fixture.inventory_pin], end=time.monotonic() + 5)
        case_ledger = ledger.retain_study_case(fixture.root / "case-ledger.json", end=time.monotonic() + 5)
        root_ledger = ledger.snapshot(fixture.root / "root-ledger.json", original_deadline=time.monotonic() + 5)
        proof_pin = replay.replay_registered_case(ledger_pin=root_ledger, case_ledger_pin=case_ledger,
            registration=registration, node=fixture.policy["node"],
            program=fixture.bind(Path(replay.__file__).resolve().with_name("provider_recorded_verify.mjs")),
            archive=fixture.root / "public-replay", timeout_seconds=30)
        proof = pages.read(proof_pin, time.monotonic() + 5)
        self.assertEqual(len(proof["completed"]), 2)
        self.assertTrue(proof["signatures_independently_replayed"])
        self.assertFalse(proof["all_required_signatures_replayed"])
        self.assertFalse(proof["acceptance_authenticated"])
        fixture.keep("registered-live-public-replay", {"proof": proof_pin, "parent_pid": parent.pid,
            "child_pid": child_pid, "scope": "synthetic-transport-signatures-only"})


if __name__ == "__main__":
    unittest.main()
