"""Real original issuer tests. Synthetic prerequisites grant no release authority."""
from __future__ import annotations

import copy
from pathlib import Path
import time
import unittest
import subprocess
from typing import Any
from unittest.mock import patch

import provider_issuer
import provider_role_admission
import provider_signed_bridge as bridge
import test_provider_signed_bridge as fixtures


class OriginalIssuerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = fixtures.SignedBridgeTests("test_actual_signed_positive_and_nonce_replay")
        self.fixture._testMethodName = self._testMethodName
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        fixture = self.fixture
        self.issuer = provider_issuer.OriginalIssuer(node=fixture.policy["node"],
            program=fixture.bind(Path(provider_issuer.__file__).resolve().with_name("provider_issuer.mjs")))
        self.addCleanup(self.cleanup_issuer)
        fixture.policy["provider"] = self.issuer.program
        fixture.policy["provider_identity"] = self.issuer.original
        fixture.policy["sources"] = [pin for pin in fixture.policy["sources"]
                                    if pin["path"] != str(fixture.signer)] + [self.issuer.program]
        fixture.publish_policy()
        fixture.bootstrap.update(policy_sha256=fixture.policy_sha, provider_identity=self.issuer.original,
            key_sha256=self.issuer.ready["key_sha256"], public_spki=self.issuer.ready["public_spki"])
        self.issuer.enroll(policy_sha256=fixture.policy_sha, requests=[fixture.request], expiry_ns=str(fixture.expiry))

    def cleanup_issuer(self) -> None:
        if not self.issuer.closed and not self.issuer.failed:
            self.issuer.close()
        else:
            self.issuer.dispose()
        self.fixture.keep("original-issuer-terminal", {"receipt": self.issuer.receipt,
            "frames": self.issuer.records, "scope": "synthetic-non-acceptance"})
        self.assertTrue(self.issuer.receipt["cleanup_complete"])



    def test_actual_verifier_provider_boundary_single_hash_each_time(self) -> None:
        observed = provider_issuer.observer.executable_hash
        binding = bridge.binding
        with (patch.object(provider_issuer.observer, "executable_hash", wraps=observed) as hashes,
              patch.object(bridge, "binding", wraps=binding) as bindings):
            verifier = self.fixture.verifier()
            self.assertEqual(hashes.call_count, 1)
            verifier.revalidate_original_provider(time.monotonic() + 5, "RootProviderIdentityDrift")
            self.assertEqual(hashes.call_count, 2)
            self.assertEqual([str(call.args[0]) for call in hashes.call_args_list],
                             [self.issuer.node["path"]] * 2)
            self.assertNotIn(self.issuer.node["path"], [str(call.args[0]) for call in bindings.call_args_list])
        self.fixture.keep("fresh-verifier-provider-boundaries", {"original_pid": self.issuer.child.pid,
            "fresh_executable_hashes": hashes.call_count, "acceptance_authenticated": False})

    def test_actual_verifier_provider_source_drift_refused(self) -> None:
        verifier = self.fixture.verifier()
        self.fixture.extra.write_bytes(b"actual changed independently pinned source")
        with self.assertRaisesRegex(ValueError, "RootOriginDrift"):
            verifier.revalidate_original_provider(time.monotonic() + 5, "RootProviderIdentityDrift")

    def test_actual_input_boundary_one_fresh_executable_hash_each_time(self) -> None:
        observed = provider_issuer.observer.observe
        bound = bridge.binding
        with (patch.object(provider_issuer.observer, "observe", wraps=observed) as observations,
              patch.object(provider_issuer.observer, "executable_hash",
                           wraps=provider_issuer.observer.executable_hash) as hashes):
            with patch.object(bridge, "binding", wraps=bound) as bindings:
                self.issuer.revalidate_original_input(time.monotonic() + 5)
                self.assertEqual(observations.call_count, 1)
                self.assertEqual(hashes.call_count, 1)
                self.assertEqual([str(call.args[0]) for call in bindings.call_args_list],
                                 [pin["path"] for pin, _ in self.issuer.origins if pin != self.issuer.node])
                self.issuer.revalidate_original_input(time.monotonic() + 5)
                self.assertEqual(observations.call_count, 2)
                self.assertEqual(hashes.call_count, 2)
                self.assertEqual([str(call.args[0]) for call in hashes.call_args_list],
                                 [self.issuer.node["path"]] * 2)
        self.fixture.keep("fresh-input-boundary-count", {"original_pid": self.issuer.child.pid,
            "full_original_observations": observations.call_count, "origin_bindings": bindings.call_count,
            "fresh_executable_hashes": hashes.call_count,
            "acceptance_authenticated": False})

    def test_actual_input_boundary_source_mutation_refuses_before_frame(self) -> None:
        path = self.fixture.root / "input-source-drift"
        path.write_bytes(b"original synthetic source")
        path.chmod(0o600)
        pin = self.fixture.bind(path)
        identity = provider_issuer.inventory.identity(path.lstat())
        self.issuer.origins.append((pin, identity))
        path.write_bytes(b"different synthetic source")
        before = len(self.issuer.records)
        with self.assertRaisesRegex(ValueError, "RootIssuerSourceOrRuntimeDrift"):
            self.issuer.exchange({"operation": "close"})
        self.assertEqual(len(self.issuer.records), before)
        self.assertTrue(self.issuer.failed)
        self.assertTrue(self.issuer.receipt["cleanup_complete"])

    def test_actual_input_boundary_runtime_path_substitution_refused(self) -> None:
        path = self.fixture.root / "different-small-runtime"
        path.write_bytes(b"not the original executable")
        path.chmod(0o700)
        replacement = self.fixture.bind(path)
        self.issuer.node = replacement
        self.issuer.origins[0] = (replacement, provider_issuer.inventory.identity(path.lstat()))
        before = len(self.issuer.records)
        with self.assertRaisesRegex(ValueError, "IssuerOriginalIdentityDrift"):
            self.issuer.exchange({"operation": "close"})
        self.assertEqual(len(self.issuer.records), before)
        self.assertTrue(self.issuer.failed)
        self.assertTrue(self.issuer.receipt["cleanup_complete"])


    def test_actual_input_boundary_runtime_mode_drift_refused(self) -> None:
        path = self.fixture.root / "runtime-mode-drift"
        path.write_bytes(b"small alternate runtime for actual mode drift")
        path.chmod(0o700)
        replacement = self.fixture.bind(path)
        self.issuer.node = replacement
        self.issuer.origins[0] = (replacement, provider_issuer.inventory.identity(path.lstat()))
        path.chmod(0o777)
        before = len(self.issuer.records)
        with patch.object(provider_issuer.observer, "observe", wraps=provider_issuer.observer.observe) as observed:
            with self.assertRaisesRegex(ValueError, "RootIssuerSourceOrRuntimeDrift"):
                self.issuer.exchange({"operation": "close"})
            observed.assert_not_called()
        self.assertEqual(len(self.issuer.records), before)
        self.assertTrue(self.issuer.failed)
        self.assertTrue(self.issuer.receipt["cleanup_complete"])

    def test_actual_input_boundary_expired_deadline_withholds_frame(self) -> None:
        before = len(self.issuer.records)
        observed = provider_issuer.observer.observe
        with patch.object(provider_issuer.observer, "observe", wraps=observed) as observations:
            with self.assertRaises(ValueError):
                self.issuer.exchange({"operation": "close"}, deadline=time.monotonic() - 1)
            observations.assert_not_called()
        self.assertEqual(len(self.issuer.records), before)
        self.assertTrue(self.issuer.failed)
        self.assertTrue(self.issuer.receipt["cleanup_complete"])

    def test_actual_original_issuer_signed_positive_closing(self) -> None:
        envelope = self.issuer.issue(self.fixture.request)
        result = self.fixture.verifier().verify(envelope, self.fixture.request)
        self.fixture.keep("real-issuer-verifier-positive", {"envelope": envelope, "proof": result})
        self.assertEqual(result["receipt"]["returncode"], 0)
        self.assertEqual(envelope["verdict"]["policy_sha256"], self.fixture.policy_sha)
        receipt = self.issuer.close()
        self.assertEqual(receipt["returncode"], 0)
        self.assertTrue(receipt["cleanup_complete"])

    def test_actual_authoritative_nonce_replay_fails_sticky(self) -> None:
        self.issuer.issue(self.fixture.request)
        with self.assertRaises(ValueError):
            self.issuer.issue(self.fixture.request)
        self.assertTrue(self.issuer.failed)
        self.assertTrue(self.issuer.receipt["cleanup_complete"])
        with self.assertRaisesRegex(ValueError, "IssuerStickyClosed"):
            self.issuer.exchange({"operation": "issue", "request": self.fixture.request})

    def test_actual_unenrolled_case_substitution_refused(self) -> None:
        requested = copy.deepcopy(self.fixture.request)
        requested["case"] = "d" * 64
        with self.assertRaises(ValueError):
            self.issuer.issue(requested)
        self.assertTrue(self.issuer.failed)

    def test_actual_second_enrollment_and_eof_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "IssuerEnrollmentAlreadyCommitted"):
            self.issuer.enroll(policy_sha256=self.fixture.policy_sha,
                requests=[self.fixture.request], expiry_ns=str(self.fixture.expiry))
        self.assertTrue(self.issuer.closed)
        self.assertTrue(self.issuer.failed)
        self.assertTrue(self.issuer.receipt["cleanup_complete"])

    def test_controller_missing_independent_authority_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "IndependentHostVolumeIsolationArchiveAdmissionsRequired"):
            provider_role_admission.RootRoleAdmission(self.fixture.verifier(),
                registration=self.fixture.bind(self.fixture.registration), admitted_prerequisites={})

    def test_expired_request_never_issued(self) -> None:
        requested = copy.deepcopy(self.fixture.request)
        requested["expiry_ns"] = str(time.monotonic_ns() - 1)
        with self.assertRaises(ValueError):
            self.issuer.issue(requested)
        self.assertTrue(self.issuer.failed)

    def test_actual_role_proof_consumed_and_missing_seven_roles_refused(self) -> None:
        pins = {}
        fixture = self.fixture
        for category in provider_role_admission.PREREQUISITES:
            path = fixture.root / (category + "-synthetic-root-admission.json")
            value = {"schema": "cigar.root-independent-admission.v1", "category": category,
                "registration": fixture.bind(fixture.registration), "boot": self.issuer.original["boot"],
                "expiry_ns": str(fixture.expiry), "evidence": fixture.bind(fixture.extra),
                "authority_origin": "root-independently-admitted"}
            path.write_bytes(bridge.canonical(value))
            path.chmod(0o600)
            pins[category] = fixture.bind(path)
        # These are deliberately synthetic ROOT interface fixtures. The result is
        # role-proof correctness, never an assertion about actual host isolation.
        admission = provider_role_admission.RootRoleAdmission(fixture.verifier(),
            registration=fixture.bind(fixture.registration), admitted_prerequisites=pins)
        envelope = self.issuer.issue(fixture.request)
        proof = admission.admit_role(envelope, fixture.request)
        fixture.keep("actual-root-role-proof", proof)
        self.assertEqual(proof["signed_proof"]["receipt"]["returncode"], 0)
        self.assertFalse(proof["execution_enabled"])
        with self.assertRaisesRegex(ValueError, "AllEightOriginalRoleAdmissionsRequired"):
            admission.require_case_roles(fixture.request["case"])
        with self.assertRaisesRegex(ValueError, "RootRoleAdmissionReplay"):
            admission.admit_role(envelope, fixture.request)

    def test_actual_issue_prevalidation_deadline_sticky_cleanup(self) -> None:
        original = bridge.inventory.verify_inventory
        started = time.monotonic_ns()
        def delayed(pin: dict[str, Any], *, timeout_seconds: int,
                    original_deadline: float | None = None) -> dict[str, Any]:
            time.sleep(5.2)
            return original(pin, timeout_seconds=timeout_seconds, original_deadline=original_deadline)
        with patch.object(bridge.inventory, "verify_inventory", side_effect=delayed):
            with self.assertRaises(ValueError):
                self.issuer.issue(self.fixture.request)
        self.fixture.keep("prevalidation-original-deadline", {"started_ns": str(started),
            "finished_ns": str(time.monotonic_ns()), "receipt": self.issuer.receipt,
            "issued_frames": len(self.issuer.records) - 2})
        self.assertEqual(len(self.issuer.records), 2)
        self.assertTrue(self.issuer.failed)
        self.assertTrue(self.issuer.closed)
        self.assertTrue(self.issuer.receipt["cleanup_complete"])
        self.assertLess((time.monotonic_ns() - started) / 1000000000, 6.5)

    def test_actual_postspawn_setup_failure_reaps_original(self) -> None:
        captured: list[subprocess.Popen[bytes]] = []
        original = subprocess.Popen
        def spawn(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            child = original(*args, **kwargs)
            captured.append(child)
            return child
        with patch.object(provider_issuer.subprocess, "Popen", side_effect=spawn):
            with patch.object(provider_issuer.os, "set_blocking", side_effect=OSError("fixture-setup-failure")):
                with self.assertRaisesRegex(bridge.OwnedFailure, "fixture-setup-failure") as failure:
                    provider_issuer.OriginalIssuer(node=self.issuer.node, program=self.issuer.program)
        self.fixture.keep("setup-failure-original-receipt", {"receipt": failure.exception.receipt})
        self.assertIsInstance(failure.exception.__cause__, OSError)
        self.assertEqual(len(captured), 1)
        child = captured[0]
        self.fixture.keep("setup-failure-original-terminal", {"pid": child.pid,
            "returncode": child.returncode, "streams_joined": all(stream.closed for stream in
                (child.stdin, child.stdout, child.stderr))})
        self.assertEqual(child.returncode, -9)

    def test_actual_cleanup_wait_failure_truthful_then_explicit_dispose(self) -> None:
        with patch.object(self.issuer.child, "wait", side_effect=subprocess.TimeoutExpired("fixture-original", 5)):
            self.issuer.dispose()
        self.fixture.keep("first-cleanup-failure", {"receipt": dict(self.issuer.receipt)})
        self.assertFalse(self.issuer.receipt["cleanup_complete"])
        with self.assertRaisesRegex(ValueError, "IssuerStickyClosed"):
            self.issuer.exchange({"operation": "close"})
        self.issuer.dispose()
        self.fixture.keep("second-cleanup-disposition", {"receipt": dict(self.issuer.receipt)})
        self.assertTrue(self.issuer.receipt["cleanup_complete"])
        self.assertEqual(self.issuer.receipt["returncode"], -9)

    def test_actual_unexpected_eof_nonzero_original_terminal(self) -> None:
        assert self.issuer.child.stdin is not None
        self.issuer.child.stdin.close()
        self.issuer.child.wait(timeout=5)
        self.assertEqual(self.issuer.child.returncode, 1)
        with self.assertRaises(ValueError):
            self.issuer.exchange({"operation": "close"})
        self.assertTrue(self.issuer.closed)
        self.assertTrue(self.issuer.receipt["cleanup_complete"])
        self.assertEqual(self.issuer.receipt["returncode"], 1)


if __name__ == "__main__":
    unittest.main()
