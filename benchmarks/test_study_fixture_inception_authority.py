"""Synthetic inception authority tests; real private prerequisites and signed replay."""
from __future__ import annotations
import copy
from pathlib import Path
import time
from typing import Any
import unittest
from unittest.mock import patch
import provider_role_admission as roles
import provider_actor_gate as gates
import study_resource_qualification as subject
import test_provider_signed_bridge as fixtures

def config(duration: Any=660) -> dict[str, Any]:
    return {'schema': 'cigar.study-resource-fixture-config.v2', 'attempts': {}, 'fixture_authority': {'schema': 'cigar.study-fixture-inception-authority.v1', 'duration_seconds': duration, 'diagnostic_only': True, 'renewal_allowed': False}}

class FixtureInceptionAuthorityTests(unittest.TestCase):

    def actual_fixture(self) -> fixtures.SignedBridgeTests:
        fixture = fixtures.SignedBridgeTests('test_actual_signed_positive_and_nonce_replay')
        fixture._testMethodName = self._testMethodName
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        return fixture

    def prerequisites(self, fixture: fixtures.SignedBridgeTests, inception: int) -> dict[str, dict[str, Any]]:
        return subject.publish_fixture_prerequisites(root=fixture.root, registration=fixture.bind(fixture.registration), boot=fixture.parent['boot'], evidence=fixture.bind(fixture.extra), inception_ns=inception, duration_seconds=subject.fixture_authority_duration(config()))

    def test_default_120_and_explicit_660_closed_contract(self) -> None:
        self.assertEqual(subject.fixture_authority_duration({'schema': 'cigar.study-resource-fixture-config.v1', 'attempts': {}}), 120)
        self.assertEqual(subject.fixture_authority_duration(config()), 660)
        legacy = {'schema': 'cigar.study-resource-fixture-config.v1', 'attempts': {}, 'fixture_authority': config()['fixture_authority']}
        with self.assertRaises(ValueError):
            subject.fixture_authority_duration(legacy)

    def test_invalid_duration_refuses_before_publication_or_clock(self) -> None:
        with patch.object(gates, 'publish') as publish, patch.object(time, 'monotonic_ns') as clock:
            for value in (True, False, 0, -1, 661, '660', 660.0, None):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    subject.fixture_authority_duration(config(value))
            for key, value in (('diagnostic_only', False), ('renewal_allowed', True)):
                changed = config()
                changed['fixture_authority'][key] = value
                with self.subTest(key=key), self.assertRaises(ValueError):
                    subject.fixture_authority_duration(changed)
            publish.assert_not_called()
            clock.assert_not_called()

    def test_actual_five_private_files_share_one_inception_and_cannot_reissue(self) -> None:
        fixture = self.actual_fixture()
        inception = time.monotonic_ns()
        pins = self.prerequisites(fixture, inception)
        self.assertEqual(set(pins), roles.PREREQUISITES)
        admission = roles.RootRoleAdmission(fixture.verifier(), registration=fixture.bind(fixture.registration), admitted_prerequisites=pins)
        bodies = admission.validate_prerequisites()
        self.assertEqual({row['body']['expiry_ns'] for row in bodies}, {str(inception + 660000000000)})
        self.assertTrue(all((Path(pin['path']).stat().st_mode & 511 == 384 for pin in pins.values())))
        with self.assertRaises(FileExistsError):
            self.prerequisites(fixture, inception)
        self.assertEqual(admission.validate_prerequisites(), bodies)

    def test_actual_expired_files_refuse_before_signature_verifier(self) -> None:
        fixture = self.actual_fixture()
        inception = time.monotonic_ns()
        pins = self.prerequisites(fixture, inception)
        verifier = fixture.verifier()
        with patch.object(time, 'monotonic_ns', return_value=inception + 661_000_000_000), patch.object(verifier, 'verify') as verify:
            with self.assertRaisesRegex(ValueError, 'IndependentAdmissionScopeLeaseOrOrigin'):
                roles.RootRoleAdmission(verifier, registration=fixture.bind(fixture.registration), admitted_prerequisites=pins)
            verify.assert_not_called()

    def test_actual_signed_role_replay_refuses_despite_long_prerequisite(self) -> None:
        fixture = self.actual_fixture()
        pins = self.prerequisites(fixture, time.monotonic_ns())
        admission = roles.RootRoleAdmission(fixture.verifier(), registration=fixture.bind(fixture.registration), admitted_prerequisites=pins)
        envelope = fixture.signed()
        request = copy.deepcopy(fixture.request)
        first = admission.admit_role(envelope, request)
        self.assertEqual(first['signed_proof']['receipt']['returncode'], 0)
        with self.assertRaisesRegex(ValueError, 'RootRoleAdmissionReplay'):
            admission.admit_role(envelope, request)
        self.assertEqual(len(admission.proofs), 1)
        self.assertEqual(len(admission.validate_prerequisites()), 5)
