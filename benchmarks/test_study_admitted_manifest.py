"""File-backed full256 handoff boundaries; no actor or signature authority."""
from __future__ import annotations

import copy
from typing import Any
import unittest

import provider_actor_gate as gates
import provider_role_admission as roles
import provider_study_resource as study
import test_provider_study_ledger as ledger_fixture


class StudyAdmittedManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = ledger_fixture.StudyPagedLedgerTests("test_exact_registered_runtime_allowances")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root

    def session(self, name: str) -> study.RootStudySession:
        ledger_root = self.root / (name + "-ledger")
        sockets = self.root / (name + "-sockets")
        ledger_root.mkdir(mode=0o700)
        sockets.mkdir(mode=0o700)
        ledger = gates.ActorGateLedger(
            registration=self.fixture.registration, node=self.fixture.registration,
            issuer_program=self.fixture.registration,
            prerequisites={key: self.fixture.registration for key in roles.PREREQUISITES},
            root=ledger_root, shared_cleanup_budget=True)
        return study.RootStudySession(ledger=ledger, socket_directory=sockets,
            inventories=[dict(self.fixture.registration, profile="metadata-only")], paged_ledger=True)

    def admitted(self) -> dict[str, Any]:
        return {**copy.deepcopy(self.fixture.manifest),
                "authentication_verified": False, "acceptance_eligible": False}

    def test_original_full256_raw_registration_remains_supported(self) -> None:
        session = self.session("raw")
        session.bind_execution(self.root / "registration.json", self.fixture.manifest)
        self.assertEqual(session.expected, self.fixture.manifest["cases"])
        self.assertIsNotNone(session.ledger.paging)
        assert session.ledger.paging is not None
        self.assertEqual(session.ledger.paging.plan["maximum_windows"], 17792)
        self.assertEqual(session.ledger.paging.plan["registration"], self.fixture.registration)

    def test_full256_admitted_annotations_preserve_exact_registered_body(self) -> None:
        session = self.session("admitted")
        before = (self.root / "registration.json").read_bytes()
        session.bind_execution(self.root / "registration.json", self.admitted())
        self.assertEqual(session.expected, self.fixture.manifest["cases"])
        self.assertEqual((self.root / "registration.json").read_bytes(), before)
        assert session.ledger.paging is not None
        self.assertEqual(session.ledger.paging.plan["registration"], self.fixture.registration)
        self.assertFalse(session.disposition()["acceptance_authenticated"])
        self.assertFalse(session.disposition()["full_role_study_complete"])

    def test_unexpected_annotation_refused_before_paged_publication(self) -> None:
        session = self.session("unknown")
        manifest = self.admitted()
        manifest["unregistered_annotation"] = False
        with self.assertRaisesRegex(ValueError, "RootStudyAdmittedManifestAnnotationsRequired"):
            session.bind_execution(self.root / "registration.json", manifest)
        self.assertIsNone(session.ledger.paging)
        self.assertIsNone(session.expected)
        self.assertEqual(list(session.ledger.root.iterdir()), [])

    def test_annotation_type_authority_and_registered_value_drift_refused(self) -> None:
        mutations: tuple[dict[str, Any], ...] = (
            {"authentication_verified": True}, {"acceptance_eligible": True},
            {"authentication_verified": 0}, {"acceptance_eligible": None},
            {"guardian_timeout_seconds": 311})
        for index, changes in enumerate(mutations):
            with self.subTest(changes=changes):
                session = self.session("refused" + str(index))
                manifest = self.admitted()
                manifest.update(changes)
                with self.assertRaisesRegex(ValueError, "RootStudyAdmittedManifestAnnotationsRequired"):
                    session.bind_execution(self.root / "registration.json", manifest)
                self.assertIsNone(session.ledger.paging)
                self.assertEqual(list(session.ledger.root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
