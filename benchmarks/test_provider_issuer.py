"""Real original issuer tests. Synthetic prerequisites grant no release authority."""
from __future__ import annotations

import copy
import hashlib
import json
import select
import signal
import os
from types import SimpleNamespace
from pathlib import Path
import time
import unittest
import subprocess
from typing import Any, cast
from unittest.mock import patch

import provider_issuer
import provider_inventory as inventory
import provider_lineage as lineage
import provider_process as process
import test_joint_lineage_observation as joint_fixtures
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




class IssuerJointEntryTests(unittest.TestCase):
    """Actual fresh byte/FD guards with controlled kernel metadata, no authority."""
    def setUp(self) -> None:
        self.fixture = joint_fixtures.JointLineageObservationTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.paths.update({101: self.fixture.second, 102: self.fixture.first,
                                   103: self.fixture.first})
        self.fixture.births.update({101: "a" * 64, 102: "b" * 64, 103: "c" * 64})
        self.fixture.argv[103] = [str(self.fixture.first), "controlled-issuer"]
        parent = patch.object(lineage, "parent_pid", return_value=102)
        parent.start()
        self.addCleanup(parent.stop)
        values = process.observe_group((101, 102, 103))
        self.issuer = object.__new__(provider_issuer.OriginalIssuer)
        self.issuer.node = bridge.identity_fields(values[2])["executable"]
        self.issuer.original = bridge.identity_fields(values[2])
        self.issuer.child = cast(subprocess.Popen[bytes], SimpleNamespace(pid=103))
        program = self.fixture.root / "controlled-issuer-source"
        verifier = self.fixture.root / "controlled-verifier-source"
        registration = self.fixture.root / "registration.json"
        manifest = self.fixture.root / "inventory.ndjson"
        for path in (program, verifier, registration, manifest):
            path.write_bytes((path.name + " controlled bytes\n").encode())
            path.chmod(0o600)
        self.issuer.program = self.pin(program)
        self.issuer.origins = [(pin, inventory.identity(Path(pin["path"]).lstat()))
                              for pin in (self.issuer.node, self.issuer.program, self.pin(verifier))]
        self.issuer.end = time.monotonic() + 30
        self.issuer.enrolled = False
        self.issuer.failed = False
        self.issuer.closed = False
        self.issuer.receipt = {"primary": None, "cleanup_complete": False}
        now = time.monotonic_ns()
        self.request: dict[str, Any] = {"schema": "cigar.child-authentication-request.v2",
            "registration": self.pin(registration), "case": "d" * 64, "role": "protocol",
            "ordinal": 0, "child": bridge.identity_fields(values[0]),
            "parent": bridge.identity_fields(values[1]), "nonce": "e" * 64,
            "started_ns": str(now), "expiry_ns": str(now + 5_000_000_000),
            "inventories": [{**self.pin(manifest), "profile": "cigar.provider-inventory-profile.v1"}]}
        self.node_identity = inventory.identity(self.fixture.first.stat())[:2]
        self.node_reads = 0
        def counted(fd: int, maximum: int, end: float) -> tuple[int, str]:
            if inventory.identity(os.fstat(fd))[:2] == self.node_identity:
                self.node_reads += 1
            return self.fixture.original_hash(fd, maximum, end)
        self.counted_hash = counted

    def pin(self, path: Path) -> dict[str, Any]:
        body = path.read_bytes()
        return {"path": str(path), "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}

    def boundary(self, end: float | None = None) -> dict[str, Any]:
        return self.issuer.joint_requested_boundary(self.request,
            time.monotonic() + 5 if end is None else end)

    def disposed(self) -> None:
        self.issuer.closed = True
        self.issuer.receipt["cleanup_complete"] = True

    def test_singleton_enroll_and_issue_each_read_one_fresh_node_entry(self) -> None:
        end = time.monotonic() + 5
        with (patch.object(inventory, "file_hash", side_effect=self.counted_hash),
              patch.object(inventory, "verify_inventory", return_value={}) as inventories,
              patch.object(self.issuer, "exchange", return_value={}) as exchange):
            self.issuer.enroll(policy_sha256="f" * 64, requests=[self.request],
                               expiry_ns=self.request["expiry_ns"], deadline=end)
            self.assertEqual(self.node_reads, 1)
            self.issuer.issue(self.request, deadline=end)
            self.assertEqual(self.node_reads, 2)
            self.assertEqual(inventories.call_count, 2)
            self.assertEqual([row.kwargs["original_deadline"] for row in inventories.call_args_list], [end, end])
            self.assertEqual([row.kwargs["deadline"] for row in exchange.call_args_list], [end, end])
            self.assertEqual([row.args[0]["operation"] for row in exchange.call_args_list], ["enroll", "issue"])

    def test_each_entry_reads_fresh_bytes_and_later_mutation_refuses(self) -> None:
        with patch.object(inventory, "file_hash", side_effect=self.counted_hash):
            self.boundary()
            self.boundary()
            self.assertEqual(self.node_reads, 2)
            self.fixture.first.write_bytes(b"changed runtime at next entry\n")
            with self.assertRaisesRegex(ValueError, "^RootIssuerSourceOrRuntimeDrift$"):
                self.boundary()

    def test_joint_requires_actual_node_first_origin(self) -> None:
        self.issuer.origins.reverse()
        with patch.object(lineage, "observe_lineage_with_peer") as group:
            with self.assertRaisesRegex(ValueError, "^RootIssuerRuntimeOriginRequired$"):
                self.boundary()
            group.assert_not_called()

    def test_non_node_origin_content_binding_is_still_checked(self) -> None:
        self.issuer.origins[1] = ({**self.issuer.program, "sha256": "0" * 64}, self.issuer.origins[1][1])
        with patch.object(lineage, "observe_lineage_with_peer") as group:
            with self.assertRaisesRegex(ValueError, "^RootIssuerSourceOrRuntimeDrift$"):
                self.boundary()
            group.assert_not_called()

    def test_writable_origin_refuses_before_any_joint_observation(self) -> None:
        Path(self.issuer.program["path"]).chmod(0o622)
        with patch.object(lineage, "observe_lineage_with_peer") as group:
            with self.assertRaisesRegex(ValueError, "^RootIssuerSourceOrRuntimeDrift$"):
                self.boundary()
            group.assert_not_called()

    def test_issuer_birth_and_argv_drift_during_shared_read_refused(self) -> None:
        for kind in ("birth", "argv"):
            with self.subTest(kind=kind):
                self.fixture.births[103] = "c" * 64
                self.fixture.argv[103] = [str(self.fixture.first), "controlled-issuer"]
                def changed(fd: int, maximum: int, end: float) -> tuple[int, str]:
                    result = self.fixture.original_hash(fd, maximum, end)
                    if inventory.identity(os.fstat(fd))[:2] == self.node_identity:
                        if kind == "birth":
                            self.fixture.births[103] = "f" * 64
                        else:
                            self.fixture.argv[103] = ["changed-issuer"]
                    return result
                with patch.object(inventory, "file_hash", side_effect=changed):
                    with self.assertRaisesRegex(ValueError, "^ProcessObservationDrift$"):
                        self.boundary()

    def test_requested_child_drift_at_peer_clock_is_caught_by_final_all_checks(self) -> None:
        calls = 0
        def clock() -> dict[str, int]:
            nonlocal calls
            calls += 1
            if calls == 3:
                self.fixture.births[101] = "f" * 64
            now = time.monotonic_ns()
            return {"monotonic_ns": now, "monotonic_end_ns": now, "boot_time_ns": now}
        with patch.object(self.fixture.clock_type, "sample", side_effect=clock):
            with self.assertRaisesRegex(ValueError, "^ProcessObservationDrift$"):
                self.boundary()
        self.assertEqual(calls, 3)

    def test_shared_node_bytes_changed_after_read_refused(self) -> None:
        def changed(fd: int, maximum: int, end: float) -> tuple[int, str]:
            result = self.fixture.original_hash(fd, maximum, end)
            if inventory.identity(os.fstat(fd))[:2] == self.node_identity:
                self.fixture.first.write_bytes(b"changed after shared full read\n")
            return result
        with patch.object(inventory, "file_hash", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "^ObservedExecutableReadDrift$"):
                self.boundary()

    def test_distinct_issuer_hardlink_path_is_not_shared_or_trusted(self) -> None:
        alias = self.fixture.root / "issuer-hardlink"
        os.link(self.fixture.first, alias)
        self.fixture.paths[103] = alias
        self.issuer.origins = [(pin, inventory.identity(Path(pin["path"]).lstat()))
                              for pin, _ in self.issuer.origins]
        with patch.object(inventory, "file_hash", side_effect=self.counted_hash):
            with self.assertRaisesRegex(ValueError, "^IssuerOriginalIdentityDrift$"):
                self.boundary()
        self.assertEqual(self.node_reads, 2)

    def test_parent_relation_drift_after_joint_group_refused(self) -> None:
        with patch.object(lineage, "parent_pid", side_effect=[102, 104]):
            with self.assertRaisesRegex(ValueError, "^LineageIdentityDrift$"):
                self.boundary()

    def test_expiration_during_shared_read_keeps_original_deadline(self) -> None:
        end = time.monotonic() + 0.02
        def expired(fd: int, maximum: int, original: float) -> tuple[int, str]:
            result = self.fixture.original_hash(fd, maximum, original)
            if inventory.identity(os.fstat(fd))[:2] == self.node_identity:
                self.assertEqual(original, end)
                time.sleep(max(0.0, end - time.monotonic()) + 0.002)
            return result
        with patch.object(inventory, "file_hash", side_effect=expired):
            with self.assertRaises(ValueError):
                self.boundary(end)

    def test_origin_drift_during_peer_clock_refused_by_final_origin_guard(self) -> None:
        calls = 0
        def clock() -> dict[str, int]:
            nonlocal calls
            calls += 1
            if calls == 3:
                Path(self.issuer.program["path"]).write_bytes(b"source changed after precheck\n")
            now = time.monotonic_ns()
            return {"monotonic_ns": now, "monotonic_end_ns": now, "boot_time_ns": now}
        with patch.object(self.fixture.clock_type, "sample", side_effect=clock):
            with self.assertRaisesRegex(ValueError, "^RootIssuerSourceOrRuntimeDrift$"):
                self.boundary()

    def test_alias_issuer_pid_uses_original_fallback(self) -> None:
        self.issuer.child = cast(subprocess.Popen[bytes], SimpleNamespace(pid=102))
        with (patch.object(lineage, "observe_lineage_with_peer") as group,
              patch.object(inventory, "file_hash", side_effect=self.counted_hash)):
            self.boundary()
            group.assert_not_called()
        self.assertEqual(self.node_reads, 2)

    def test_non_node_parent_uses_original_fallback(self) -> None:
        self.fixture.paths[102] = self.fixture.second
        self.request["parent"]["executable"] = self.pin(self.fixture.second)
        with (patch.object(lineage, "observe_lineage_with_peer") as group,
              patch.object(inventory, "file_hash", side_effect=self.counted_hash)):
            self.boundary()
            group.assert_not_called()
        self.assertEqual(self.node_reads, 1)

    def test_multiple_enrollment_requests_keep_original_fresh_boundaries(self) -> None:
        second = copy.deepcopy(self.request)
        second["nonce"] = "f" * 64
        with (patch.object(lineage, "observe_lineage_with_peer") as group,
              patch.object(inventory, "file_hash", side_effect=self.counted_hash),
              patch.object(inventory, "verify_inventory", return_value={}) as inventories,
              patch.object(self.issuer, "exchange", return_value={})):
            self.issuer.enroll(policy_sha256="f" * 64, requests=[self.request, second],
                               expiry_ns=self.request["expiry_ns"], deadline=time.monotonic() + 5)
            group.assert_not_called()
            self.assertEqual(inventories.call_count, 2)
        self.assertEqual(self.node_reads, 3)

    def test_request_identity_mismatch_remains_sticky_and_withholds_exchange(self) -> None:
        self.request["child"]["birth"] = "f" * 64
        with (patch.object(self.issuer, "exchange") as exchange,
              patch.object(self.issuer, "dispose", side_effect=self.disposed)):
            with self.assertRaisesRegex(ValueError, "^IssuerEnrollmentOriginalLineage$"):
                self.issuer.enroll(policy_sha256="f" * 64, requests=[self.request],
                                   expiry_ns=self.request["expiry_ns"], deadline=time.monotonic() + 5)
            exchange.assert_not_called()
        self.assertTrue(self.issuer.failed)
        self.assertTrue(self.issuer.receipt["cleanup_complete"])

    def test_malformed_request_keeps_closed_schema_refusal(self) -> None:
        malformed = cast(dict[str, Any], None)
        with self.assertRaises(ValueError):
            self.issuer.joint_requested_boundary(malformed, time.monotonic() + 5)

    def test_unenrolled_issue_withholds_exchange_before_group(self) -> None:
        with (patch.object(self.issuer, "exchange") as exchange,
              patch.object(lineage, "observe_lineage_with_peer") as group,
              patch.object(self.issuer, "dispose", side_effect=self.disposed)):
            with self.assertRaisesRegex(ValueError, "^IssuerRootEnrollmentRequired$"):
                self.issuer.issue(self.request, deadline=time.monotonic() + 5)
            exchange.assert_not_called()
            group.assert_not_called()
        self.assertTrue(self.issuer.failed)
        self.assertTrue(self.issuer.receipt["cleanup_complete"])




class ActualIssuerNodeParentTests(unittest.TestCase):
    def test_owned_node_parent_python_child_and_issuer_joint_signed_positive(self) -> None:
        fixture = fixtures.SignedBridgeTests("test_actual_signed_positive_and_nonce_replay")
        fixture._testMethodName = self._testMethodName
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        python = str(process.executable(os.getpid()))
        program = (
            "import {spawn} from 'node:child_process';"
            "const child=spawn(process.argv[1],['-I','-B','-c',"
            "\"import sys;print('owned',flush=True);sys.stdin.buffer.read(1)\"],"
            "{env:{PATH:'/usr/bin:/bin',LANG:'C'},stdio:['pipe','pipe','pipe']});"
            "const terminal=new Promise(resolve=>child.once('close',(code,signal)=>resolve({code,signal})));"
            "child.stdout.once('data',body=>{if(body.toString()!=='owned\\n')throw Error('OwnedChildReady');"
            "console.log(JSON.stringify({child_pid:child.pid,parent_pid:process.pid}));});"
            "process.stdin.once('data',async()=>{child.stdin.end('x');const result=await terminal;"
            "console.log(JSON.stringify({child_pid:child.pid,parent_pid:process.pid,...result}));"
            "process.stdin.destroy();process.exitCode=result.code===0&&result.signal===null?0:1;});"
        )
        parent = fixture.spawn([fixture.node, "--input-type=module", "--eval", program, "--", python])
        ready = json.loads(fixture.frame(parent))
        self.assertEqual(set(ready), {"child_pid", "parent_pid"})
        self.assertEqual(ready["parent_pid"], parent.pid)
        self.assertIs(type(ready["child_pid"]), int)
        self.assertTrue(0 < ready["child_pid"] < 2**31)
        cleanup_end: float | None = None
        def original_cleanup_end() -> float:
            nonlocal cleanup_end
            if cleanup_end is None:
                cleanup_end = time.monotonic() + 5
            return cleanup_end
        def close_parent() -> None:
            end = original_cleanup_end()
            terminal: dict[str, Any] | None = None
            primary: str | None = None
            secondary: str | None = None
            try:
                assert parent.stdin is not None and parent.stdout is not None
                if parent.poll() is None:
                    parent.stdin.write(b"close\n")
                    parent.stdin.flush()
                    self.assertTrue(select.select([parent.stdout], [], [], max(0.0, end - time.monotonic()))[0])
                    body = parent.stdout.readline(bridge.LIMIT + 1)
                    self.assertTrue(body.endswith(b"\n") and len(body) <= bridge.LIMIT)
                    terminal = json.loads(body)
                    self.assertEqual(terminal, {**ready, "code": 0, "signal": None})
                parent.wait(timeout=max(0.001, end - time.monotonic()))
                self.assertEqual(parent.returncode, 0)
            except BaseException as error:
                primary = type(error).__name__
                try:
                    if parent.returncode is None:
                        try:
                            os.killpg(parent.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        parent.wait(timeout=max(0.001, end - time.monotonic()))
                except BaseException as cleanup_error:
                    secondary = type(cleanup_error).__name__
                raise
            finally:
                fixture.keep("actual-node-parent-python-child-terminal", {
                    "ready": ready, "terminal": terminal, "parent_pid": parent.pid,
                    "parent_returncode": parent.returncode, "parent_reaped": parent.returncode is not None,
                    "primary_error_class": primary, "secondary_cleanup_error_class": secondary, "original_cleanup_end_ns": str(int(end * 1e9)),
                    "finished_ns": str(time.monotonic_ns()), "scope": "synthetic-owned-component"})
        self.addCleanup(close_parent)
        observed = lineage.observe_lineage(ready["child_pid"], parent.pid, original_deadline=time.monotonic() + 5)
        fixture.request.update(role="protocol", child=bridge.identity_fields(observed["child"]),
                               parent=bridge.identity_fields(observed["parent"]))
        actual = provider_issuer.OriginalIssuer(node=fixture.policy["node"],
            program=fixture.bind(Path(provider_issuer.__file__).resolve().with_name("provider_issuer.mjs")))
        def close_issuer() -> None:
            if not actual.closed and not actual.failed:
                actual.close(deadline=original_cleanup_end())
            else:
                actual.dispose()
            fixture.keep("actual-joint-issuer-terminal", {"receipt": actual.receipt,
                "scope": "synthetic-owned-component"})
            self.assertTrue(actual.receipt["cleanup_complete"])
        self.addCleanup(close_issuer)
        fixture.policy.update(provider=actual.program, provider_identity=actual.original,
                              allowed=[bridge.request_binding(fixture.request)])
        fixture.policy["sources"] = [pin for pin in fixture.policy["sources"]
                                    if pin["path"] != str(fixture.signer)] + [actual.program]
        fixture.publish_policy()
        fixture.bootstrap.update(policy_sha256=fixture.policy_sha, provider_identity=actual.original,
            key_sha256=actual.ready["key_sha256"], public_spki=actual.ready["public_spki"])
        node_identity = inventory.identity(Path(actual.node["path"]).stat())[:2]
        reads = 0
        entries: list[dict[str, Any]] = []
        inputs: list[int] = []
        replies: list[int] = []
        original_hash = inventory.file_hash
        original_joint = actual.joint_requested_boundary
        original_input = actual.revalidate_original_input
        original_reply = actual.revalidate
        def counted(fd: int, maximum: int, end: float) -> tuple[int, str]:
            nonlocal reads
            if inventory.identity(os.fstat(fd))[:2] == node_identity:
                reads += 1
            return original_hash(fd, maximum, end)
        def joint(request: dict[str, Any], end: float, *, require_enrolled: bool = False) -> dict[str, Any]:
            before = reads
            result = original_joint(request, end, require_enrolled=require_enrolled)
            entries.append({"node_reads": reads - before, "original_end_ns": str(int(end * 1e9)),
                "child_pid": request["child"]["pid"], "parent_pid": request["parent"]["pid"],
                "issuer_pid": actual.child.pid})
            return result
        def original_frame_input(end: float) -> None:
            before = reads
            original_input(end)
            inputs.append(reads - before)
        def original_frame_reply(end: float) -> None:
            before = reads
            original_reply(end)
            replies.append(reads - before)
        end = time.monotonic() + 5
        with (patch.object(inventory, "file_hash", side_effect=counted),
              patch.object(actual, "joint_requested_boundary", side_effect=joint),
              patch.object(actual, "revalidate_original_input", side_effect=original_frame_input),
              patch.object(actual, "revalidate", side_effect=original_frame_reply)):
            actual.enroll(policy_sha256=fixture.policy_sha, requests=[fixture.request],
                          expiry_ns=str(fixture.expiry), deadline=end)
            envelope = actual.issue(fixture.request, deadline=end)
        self.assertEqual([row["node_reads"] for row in entries], [1, 1])
        self.assertEqual([row["original_end_ns"] for row in entries], [str(int(end * 1e9))] * 2)
        self.assertEqual(inputs, [1, 1])
        self.assertEqual(replies, [1, 1])
        self.assertEqual(reads, 6)
        verified = fixture.verifier().verify(envelope, fixture.request)
        self.assertEqual(verified["receipt"]["returncode"], 0)
        fixture.keep("actual-joint-enroll-issue-proof", {"entry_observations": entries,
            "input_node_reads": inputs, "reply_node_reads": replies, "node_reads": reads,
            "signed_verifier_returncode": verified["receipt"]["returncode"],
            "child": fixture.request["child"], "parent": fixture.request["parent"],
            "issuer": actual.original, "scope": "synthetic-owned-component",
            "full_workflow_qualified": False})


if __name__ == "__main__":
    unittest.main()
