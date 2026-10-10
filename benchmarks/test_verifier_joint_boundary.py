"""Fresh three-process snapshots and actual verifier boundary guards."""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path
import time
from typing import Any, cast
import unittest
from unittest import mock

import provider_inventory as inventory
import provider_lineage as lineage
import provider_process as observer
import provider_protocol_exchange as protocol
import provider_study_compactor as compactor
import provider_signed_bridge as bridge
import test_joint_lineage_observation as existing


class VerifierJointBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = existing.JointLineageObservationTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.paths[103] = self.fixture.first
        self.fixture.births.update({101: "a" * 64, 102: "b" * 64, 103: "c" * 64})
        self.fixture.argv[103] = ["owned-provider"]
        self.parent = mock.patch.object(lineage, "parent_pid", return_value=102)
        self.parent.start()
        self.addCleanup(self.parent.stop)

    def group(self, end: float | None = None) -> tuple[dict[str, Any], ...]:
        return observer.observe_group((101, 102, 103), original_deadline=end)

    def binding(self, path: Path) -> dict[str, Any]:
        raw = path.read_bytes()
        return {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

    def verifier(self) -> tuple[bridge.RootPinnedVerifier, dict[str, Any]]:
        original = self.group()
        self.verifier_value = object.__new__(bridge.RootPinnedVerifier)
        node = original[2]["executable"]
        program = self.fixture.root / "provider-source"
        program.write_bytes(b"controlled source bytes\n")
        registration = self.fixture.root / "registration.json"
        registration.write_bytes(b'{"schema":"controlled-public-registration"}\n')
        self.verifier_value.policy = {"node": node, "provider": self.binding(program),
            "verifier": self.binding(program), "sources": [],
            "provider_identity": bridge.identity_fields(original[2])}
        self.verifier_value.policy_path = self.fixture.root / "policy.json"
        self.verifier_value.policy_sha256 = "d" * 64
        patch = mock.patch.object(bridge, "read_policy", return_value=self.verifier_value.policy)
        patch.start()
        self.addCleanup(patch.stop)
        return self.verifier_value, {"child": bridge.identity_fields(original[0]),
            "parent": bridge.identity_fields(original[1]), "registration": self.binding(registration)}

    def test_three_matching_processes_read_once_and_each_call_is_fresh(self) -> None:
        with mock.patch.object(inventory, "file_hash", wraps=self.fixture.original_hash) as hashed:
            values = self.group()
            self.assertEqual(hashed.call_count, 1)
            self.assertEqual(len(values), 3)
            self.assertEqual(len({id(row["executable"]) for row in values}), 3)
            self.group()
            self.assertEqual(hashed.call_count, 2)

    def test_peer_distinct_path_and_hardlink_never_share(self) -> None:
        for hardlink in (False, True):
            with self.subTest(hardlink=hardlink):
                peer = self.fixture.root / ("hardlink" if hardlink else "different")
                if hardlink:
                    os.link(self.fixture.first, peer)
                else:
                    peer.write_bytes(b"different executable\n")
                self.fixture.paths[103] = peer
                with mock.patch.object(inventory, "file_hash", wraps=self.fixture.original_hash) as hashed:
                    values = self.group()
                    self.assertEqual(hashed.call_count, 2)
                    self.assertNotEqual(values[0]["executable"]["path"], values[2]["executable"]["path"])

    def test_peer_birth_and_argv_drift_during_read_refused(self) -> None:
        for kind in ("birth", "argv"):
            with self.subTest(kind=kind):
                self.fixture.births[103] = "c" * 64
                self.fixture.argv[103] = ["owned-provider"]
                def changed(fd: int, maximum: int, end: float) -> tuple[int, str]:
                    result = self.fixture.original_hash(fd, maximum, end)
                    if kind == "birth":
                        self.fixture.births[103] = "f" * 64
                    else:
                        self.fixture.argv[103] = ["changed-provider"]
                    return result
                with mock.patch.object(inventory, "file_hash", side_effect=changed):
                    with self.assertRaisesRegex(ValueError, "^ProcessObservationDrift$"):
                        self.group()

    def test_peer_executable_replacement_during_read_refused(self) -> None:
        self.fixture.paths[103] = self.fixture.second
        def changed(fd: int, maximum: int, end: float) -> tuple[int, str]:
            result = self.fixture.original_hash(fd, maximum, end)
            replacement = self.fixture.root / "replacement"
            replacement.write_bytes(b"replacement inode\n")
            os.replace(replacement, self.fixture.second)
            return result
        with mock.patch.object(inventory, "file_hash", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "^ObservedExecutable(?:Read|Path)Drift$"):
                self.group()

    def test_child_drift_at_peer_clock_is_caught_by_final_recheck(self) -> None:
        calls = 0
        def sample() -> dict[str, int]:
            nonlocal calls
            calls += 1
            if calls == 3:
                self.fixture.births[101] = "f" * 64
            now = time.monotonic_ns()
            return {"monotonic_ns": now, "monotonic_end_ns": now, "boot_time_ns": now}
        with mock.patch.object(self.fixture.clock_type, "sample", side_effect=sample):
            with self.assertRaisesRegex(ValueError, "^ProcessObservationDrift$"):
                self.group()
        self.assertEqual(calls, 3)

    def test_shared_content_drift_at_peer_clock_refused_by_final_all_fd_guards(self) -> None:
        calls = 0
        def sample() -> dict[str, int]:
            nonlocal calls
            calls += 1
            if calls == 3:
                self.fixture.first.write_bytes(b"changed after last process clock\n")
            now = time.monotonic_ns()
            return {"monotonic_ns": now, "monotonic_end_ns": now, "boot_time_ns": now}
        with mock.patch.object(self.fixture.clock_type, "sample", side_effect=sample):
            with self.assertRaisesRegex(ValueError, "^ObservedExecutableReadDrift$"):
                self.group()
        self.assertEqual(calls, 3)

    def test_peer_boot_mismatch_refused(self) -> None:
        boots = ["12345678-1234-1234-1234-123456789abc"] * 2 + ["12345678-1234-1234-1234-123456789def"]
        if sys.platform == "linux":
            patch = mock.patch.object(Path, "read_text", side_effect=boots)
        else:
            patch = mock.patch.object(observer, "sysctl_name", side_effect=[value.encode("ascii") for value in boots])
        with patch:
            with self.assertRaisesRegex(ValueError, "^JointBootObservationDrift$"):
                self.group()

    def test_deadline_expiry_during_shared_read_refused(self) -> None:
        end = time.monotonic() + 1
        def expired(fd: int, maximum: int, actual_end: float) -> tuple[int, str]:
            self.assertEqual(actual_end, end)
            result = self.fixture.original_hash(fd, maximum, actual_end)
            patch = mock.patch.object(time, "monotonic", return_value=end)
            patch.start()
            self.addCleanup(patch.stop)
            return result
        with mock.patch.object(inventory, "file_hash", side_effect=expired) as hashed:
            with self.assertRaisesRegex(ValueError, "^InventoryDeadline$"):
                self.group(end)
            self.assertEqual(hashed.call_count, 1)

    def test_deadline_expiry_at_peer_clock_refused_without_new_window(self) -> None:
        end = time.monotonic() + 1
        calls = 0
        def sample() -> dict[str, int]:
            nonlocal calls
            calls += 1
            if calls == 3:
                patch = mock.patch.object(time, "monotonic", return_value=end)
                patch.start()
                self.addCleanup(patch.stop)
            now = time.monotonic_ns()
            return {"monotonic_ns": now, "monotonic_end_ns": now, "boot_time_ns": now}
        with mock.patch.object(self.fixture.clock_type, "sample", side_effect=sample):
            with self.assertRaisesRegex(ValueError, "^InventoryDeadline$"):
                self.group(end)
        self.assertEqual(calls, 3)

    def test_original_failure_retained_and_three_descriptors_closed(self) -> None:
        failure = OSError("controlled original stream failure")
        with mock.patch.object(inventory, "file_hash", side_effect=failure):
            with mock.patch.object(os, "close", wraps=os.close) as closed:
                with self.assertRaises(OSError) as raised:
                    self.group()
                self.assertIs(raised.exception, failure)
                self.assertEqual(closed.call_count, 3)

    def test_peer_lineage_parent_change_refused(self) -> None:
        with mock.patch.object(lineage, "parent_pid", side_effect=[102, 104]):
            with self.assertRaisesRegex(ValueError, "^LineageIdentityDrift$"):
                lineage.observe_lineage_with_peer(101, 102, 103, original_deadline=time.monotonic() + 1)

    def test_invalid_or_repeated_group_pid_refused_before_hash(self) -> None:
        with mock.patch.object(inventory, "file_hash", wraps=self.fixture.original_hash) as hashed:
            for pids in ((101, 101, 103), (True, 102, 103), (101,), (101, 102, 103, 104)):
                with self.subTest(pids=pids), self.assertRaisesRegex(ValueError, "^OriginalJointPidsRequired$"):
                    observer.observe_group(pids)
            self.assertEqual(hashed.call_count, 0)

    def test_verifier_entry_completion_are_separately_fresh(self) -> None:
        verifier, request = self.verifier()
        node_identity = (self.fixture.first.stat().st_dev, self.fixture.first.stat().st_ino)
        node_reads: list[float] = []
        def counted(fd: int, maximum: int, end: float) -> tuple[int, str]:
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) == node_identity:
                node_reads.append(end)
            return self.fixture.original_hash(fd, maximum, end)
        entry_end = time.monotonic() + 1
        completion_end = time.monotonic() + 1
        with mock.patch.object(inventory, "file_hash", side_effect=counted):
            before = verifier.joint_requested_boundary(request, entry_end, provider_required=False)
            self.assertEqual(node_reads, [entry_end])
            after = verifier.joint_requested_boundary(request, completion_end, provider_required=True)
            self.assertEqual(node_reads, [entry_end, completion_end])
            self.assertEqual(before["parent"]["executable"], after["parent"]["executable"])

    def test_python_requested_lineage_still_independently_checks_node_provider(self) -> None:
        self.fixture.paths[101] = self.fixture.second
        self.fixture.paths[102] = self.fixture.second
        verifier, request = self.verifier()
        with mock.patch.object(observer, "observe_group", wraps=observer.observe_group) as grouped:
            result = verifier.joint_requested_boundary(request, time.monotonic() + 1, provider_required=False)
            self.assertEqual(grouped.call_count, 1)
            self.assertNotEqual(result["parent"]["executable"], verifier.policy["node"])

    def test_policy_node_digest_drift_refused(self) -> None:
        verifier, request = self.verifier()
        verifier.policy["node"] = {**verifier.policy["node"], "sha256": "f" * 64}
        with self.assertRaisesRegex(ValueError, "^RootProviderIdentityDrift$"):
            verifier.joint_requested_boundary(request, time.monotonic() + 1, provider_required=False)

    def test_provider_birth_drift_refused(self) -> None:
        verifier, request = self.verifier()
        self.fixture.births[103] = "f" * 64
        with self.assertRaisesRegex(ValueError, "^RootProviderIdentityDrift$"):
            verifier.joint_requested_boundary(request, time.monotonic() + 1, provider_required=True)

    def test_python_lineage_provider_digest_and_birth_drift_refused_at_both_boundaries(self) -> None:
        self.fixture.paths[101] = self.fixture.second
        self.fixture.paths[102] = self.fixture.second
        for completion in (False, True):
            for drift in ("digest", "birth"):
                with self.subTest(completion=completion, drift=drift):
                    self.fixture.births[103] = "c" * 64
                    verifier, request = self.verifier()
                    if drift == "digest":
                        verifier.policy["node"] = {**verifier.policy["node"], "sha256": "f" * 64}
                    else:
                        self.fixture.births[103] = "f" * 64
                    with self.assertRaisesRegex(ValueError, "^RootProviderIdentityDrift$"):
                        verifier.joint_requested_boundary(request, time.monotonic() + 1, provider_required=completion)

    def test_registration_drift_refused_before_group_observation(self) -> None:
        verifier, request = self.verifier()
        Path(request["registration"]["path"]).write_bytes(b"registration drift\n")
        with mock.patch.object(observer, "observe_group", wraps=observer.observe_group) as grouped:
            with self.assertRaisesRegex(ValueError, "^OriginalRegistrationDrift$"):
                verifier.joint_requested_boundary(request, time.monotonic() + 1, provider_required=False)
            self.assertEqual(grouped.call_count, 0)

    def test_source_drift_refused_before_group_observation(self) -> None:
        verifier, request = self.verifier()
        Path(verifier.policy["provider"]["path"]).write_bytes(b"source drift\n")
        with mock.patch.object(observer, "observe_group", wraps=observer.observe_group) as grouped:
            with self.assertRaisesRegex(ValueError, "^RootOriginDrift$"):
                verifier.joint_requested_boundary(request, time.monotonic() + 1, provider_required=True)
            self.assertEqual(grouped.call_count, 0)


    def verify_request(self) -> tuple[bridge.RootPinnedVerifier, dict[str, Any], dict[str, Any]]:
        verifier, request = self.verifier()
        now = time.monotonic_ns()
        request.update(nonce="e" * 64, started_ns=str(now), expiry_ns=str(now + 2_000_000_000),
                       inventories=[self.binding(self.fixture.second)])
        verifier.policy.update(max_requests=1, allowed=[{}], inventories=request["inventories"],
                               started_ns=str(now - 1), expiry_ns=str(now + 3_000_000_000))
        verifier.used = set()
        verifier.attempts = 0
        verifier.bootstrap = {"public_spki": "controlled-public-key"}
        verifier.key_sha256 = "f" * 64
        result = {"schema": "cigar.root-signed-observation-verified.v1", "scope": "signed-observation-only",
            "acceptance_enabled": False, "request_sha256": hashlib.sha256(bridge.canonical(request)).hexdigest(),
            "policy_sha256": verifier.policy_sha256, "key_sha256": verifier.key_sha256}
        return verifier, request, result

    def test_verify_keeps_inventory_between_fresh_entry_and_completion(self) -> None:
        verifier, request, result = self.verify_request()
        order: list[str] = []
        original_boundary = verifier.joint_requested_boundary
        def boundary(value: dict[str, Any], end: float, *, provider_required: bool) -> dict[str, Any]:
            order.append("completion" if provider_required else "entry")
            return original_boundary(value, end, provider_required=provider_required)
        def verified_inventory(*args: Any, **kwargs: Any) -> dict[str, Any]:
            order.append("inventory")
            return {"controlled": True}
        with mock.patch.object(bridge, "request", return_value=request), \
             mock.patch.object(bridge, "request_binding", return_value={}), \
             mock.patch.object(verifier, "check_clock", side_effect=lambda end: time.monotonic_ns()), \
             mock.patch.object(verifier, "joint_requested_boundary", side_effect=boundary), \
             mock.patch.object(inventory, "verify_inventory", side_effect=verified_inventory), \
             mock.patch.object(bridge, "load_capsule", return_value=b"controlled-capsule"), \
             mock.patch.object(bridge, "run_capsule", return_value=(bridge.canonical(result), {"controlled": True})):
            admitted = verifier.verify({}, request, deadline=time.monotonic() + 1)
        self.assertEqual(order, ["entry", "inventory", "completion"])
        self.assertEqual(admitted["inventories"], [{"controlled": True}])
        self.assertEqual(verifier.attempts, 1)
        self.assertEqual(verifier.used, {request["nonce"]})

    def test_inventory_refusal_preserves_original_error_before_capsule_and_completion(self) -> None:
        verifier, request, _ = self.verify_request()
        failure = ValueError("controlled original inventory refusal")
        with mock.patch.object(bridge, "request", return_value=request), \
             mock.patch.object(bridge, "request_binding", return_value={}), \
             mock.patch.object(verifier, "check_clock", side_effect=lambda end: time.monotonic_ns()), \
             mock.patch.object(verifier, "joint_requested_boundary", wraps=verifier.joint_requested_boundary) as boundary, \
             mock.patch.object(inventory, "verify_inventory", side_effect=failure), \
             mock.patch.object(bridge, "run_capsule") as capsule:
            with self.assertRaises(ValueError) as raised:
                verifier.verify({}, request, deadline=time.monotonic() + 1)
        self.assertIs(raised.exception, failure)
        self.assertEqual(boundary.call_count, 1)
        self.assertFalse(boundary.call_args.kwargs["provider_required"])
        capsule.assert_not_called()
        self.assertEqual(verifier.used, {request["nonce"]})

    def test_provider_pid_overlap_uses_unchanged_legacy_pre_and_post_checks(self) -> None:
        verifier, request, result = self.verify_request()
        verifier.policy["provider_identity"] = request["parent"]
        with mock.patch.object(bridge, "request", return_value=request), \
             mock.patch.object(bridge, "request_binding", return_value={}), \
             mock.patch.object(verifier, "check_clock", side_effect=lambda end: time.monotonic_ns()), \
             mock.patch.object(verifier, "joint_requested_boundary") as grouped, \
             mock.patch.object(verifier, "revalidate") as entry, \
             mock.patch.object(verifier, "revalidate_original_provider") as completion, \
             mock.patch.object(inventory, "verify_inventory", return_value={}), \
             mock.patch.object(bridge, "load_capsule", return_value=b"controlled-capsule"), \
             mock.patch.object(bridge, "run_capsule", return_value=(bridge.canonical(result), {})), \
             mock.patch.object(lineage, "observe_lineage", wraps=lineage.observe_lineage) as pairs:
            verifier.verify({}, request, deadline=time.monotonic() + 1)
        grouped.assert_not_called()
        entry.assert_called_once()
        completion.assert_called_once()
        self.assertEqual(pairs.call_count, 2)




class ClosedGroupEntryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = existing.JointLineageObservationTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.paths[103] = self.fixture.first
        self.fixture.births[103] = "guardian-original-birth"
        self.fixture.argv[103] = ["owned-guardian"]

    def group(self, callback: Any) -> tuple[dict[str, Any], ...]:
        return observer.observe_group((101, 102, 103), original_deadline=time.monotonic() + 5,
                                      closed_check=callback)

    def test_callback_path_replacement_refuses_and_closes_all_held_fds(self) -> None:
        def changed(rows: tuple[dict[str, Any], ...]) -> None:
            replacement = self.fixture.root / "replacement"
            replacement.write_bytes(b"replacement after request construction")
            os.replace(replacement, self.fixture.first)
        with mock.patch.object(os, "close", wraps=os.close) as closed:
            with self.assertRaisesRegex(ValueError, "ObservedExecutable(?:Read|Path)Drift"):
                self.group(changed)
            self.assertEqual(closed.call_count, 3)

    def test_callback_in_place_write_refuses(self) -> None:
        def changed(rows: tuple[dict[str, Any], ...]) -> None:
            self.fixture.first.write_bytes(b"changed held executable body")
        with self.assertRaisesRegex(ValueError, "ObservedExecutableReadDrift"):
            self.group(changed)

    def test_callback_mode_change_refuses(self) -> None:
        def changed(rows: tuple[dict[str, Any], ...]) -> None:
            self.fixture.first.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "ObservedExecutableReadDrift"):
            self.group(changed)

    def test_callback_birth_and_argv_drift_refuse(self) -> None:
        for kind in ("birth", "argv"):
            with self.subTest(kind=kind):
                def changed(rows: tuple[dict[str, Any], ...]) -> None:
                    if kind == "birth":
                        self.fixture.births[103] = "new-guardian-birth"
                    else:
                        self.fixture.argv[102] = ["changed-parent"]
                with self.assertRaisesRegex(ValueError, "ProcessObservationDrift"):
                    self.group(changed)
                self.fixture.births[103] = "guardian-original-birth"
                self.fixture.argv[102] = ["owned-parent"]

    def test_callback_exception_closes_without_outward_observation(self) -> None:
        def refused(rows: tuple[dict[str, Any], ...]) -> None:
            raise ValueError("RequestConstructionRefused")
        with mock.patch.object(os, "close", wraps=os.close) as closed:
            with self.assertRaisesRegex(ValueError, "RequestConstructionRefused"):
                self.group(refused)
            self.assertEqual(closed.call_count, 3)

    def test_callback_primary_survives_close_error_and_all_fds_are_attempted(self) -> None:
        original_close = os.close
        count = 0
        def close(fd: int) -> None:
            nonlocal count
            original_close(fd)
            count += 1
            if count == 1:
                raise OSError("SyntheticCloseFailureAfterClosing")
        def refused(rows: tuple[dict[str, Any], ...]) -> None:
            raise ValueError("OriginalRequestFailure")
        with mock.patch.object(os, "close", side_effect=close):
            with self.assertRaisesRegex(ValueError, "OriginalRequestFailure"):
                self.group(refused)
        self.assertEqual(count, 3)

    def test_callback_mutation_cannot_rewrite_outward_identity(self) -> None:
        def changed(rows: tuple[dict[str, Any], ...]) -> None:
            rows[0]["birth"] = "forged"
            rows[1]["executable"]["sha256"] = "0" * 64
        rows = self.group(changed)
        self.assertEqual(rows[0]["birth"], "child-original-birth")
        self.assertNotEqual(rows[1]["executable"]["sha256"], "0" * 64)

    def test_each_closed_callback_gets_full_fresh_bytes(self) -> None:
        with mock.patch.object(inventory, "file_hash", wraps=self.fixture.original_hash) as hashed:
            self.group(lambda rows: None)
            self.group(lambda rows: None)
            self.assertEqual(hashed.call_count, 2)

    def test_source_fstat_failure_closes_actual_open_fd_before_group(self) -> None:
        reservation = object.__new__(protocol.RootGuardianReservation)
        reservation.workflow_deadline = time.monotonic() + 5
        reservation.actor = {"pid": 102}
        reservation.guardian = cast(subprocess.Popen[bytes], mock.Mock(pid=103, returncode=None))
        pins = [bridge.binding(Path(compactor.__file__).resolve(), reservation.workflow_deadline),
                bridge.binding(Path(compactor.__file__).resolve().with_name("provider_recorded_verify.mjs"),
                               reservation.workflow_deadline)]
        value = {"schema": compactor.NODE_PROFILE, "role": "compactor-preflight", "ordinal": 0,
                 "case": "a" * 64, "nonce": "b" * 64, "sources": pins}
        original_open, original_fstat = os.open, os.fstat
        opened: list[int] = []
        def opening(path: Any, flags: int) -> int:
            fd = original_open(path, flags)
            opened.append(fd)
            return fd
        with mock.patch.object(os, "waitid", return_value=None), \
             mock.patch.object(lineage, "parent_pid", side_effect=lambda pid: 102 if pid == 101 else 103), \
             mock.patch.object(os, "open", side_effect=opening), \
             mock.patch.object(os, "fstat", side_effect=OSError("SyntheticFstatFailure")), \
             mock.patch.object(observer, "observe_group") as grouped:
            with self.assertRaisesRegex(OSError, "SyntheticFstatFailure"):
                compactor.joint_request_entry(reservation, value, 101, 102, case="a" * 64,
                    role="compactor-preflight", nonce="b" * 64, end=reservation.workflow_deadline,
                    make_request=lambda rows: {})
            grouped.assert_not_called()
        self.assertEqual(len(opened), 1)
        with self.assertRaises(OSError):
            original_fstat(opened[0])

    def test_huge_bootstrap_source_list_refuses_before_open_or_group(self) -> None:
        reservation = object.__new__(protocol.RootGuardianReservation)
        reservation.workflow_deadline = time.monotonic() + 5
        reservation.actor = {"pid": 102}
        value = {"schema": compactor.NODE_PROFILE, "role": "compactor-preflight", "ordinal": 0,
                 "case": "a" * 64, "nonce": "b" * 64, "sources": [{}] * 10000}
        with mock.patch.object(os, "open") as opened, mock.patch.object(observer, "observe_group") as grouped:
            with self.assertRaisesRegex(ValueError, "CompactorAdmissionSourceClosureRequired"):
                compactor.joint_request_entry(reservation, value, 101, 102, case="a" * 64,
                    role="compactor-preflight", nonce="b" * 64, end=reservation.workflow_deadline,
                    make_request=lambda rows: {})
            opened.assert_not_called()
            grouped.assert_not_called()


class OwnedClosedGroupEntryTests(unittest.TestCase):
    def test_actual_owned_child_exit_during_callback_refuses_without_input(self) -> None:
        children: list[subprocess.Popen[bytes]] = []
        end = time.monotonic() + 5
        try:
            for _ in range(2):
                children.append(subprocess.Popen([str(Path(sys.executable).resolve()), "-I", "-B", "-c",
                    "import sys; sys.stdout.buffer.write(b'R'); sys.stdout.buffer.flush(); sys.stdin.buffer.read(1)"], stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True))
            for child in children:
                assert child.stdout is not None
                self.assertEqual(child.stdout.read(1), b"R")
            def stopped(rows: tuple[dict[str, Any], ...]) -> None:
                children[0].kill()
                children[0].wait(timeout=max(0.001, end-time.monotonic()))
            with self.assertRaises((ValueError, ProcessLookupError)):
                observer.observe_group((children[0].pid, os.getpid(), children[1].pid),
                    original_deadline=end, closed_check=stopped)
            self.assertEqual(children[0].returncode, -9)
        finally:
            cleanup_end = time.monotonic() + 5
            for child in children:
                if child.returncode is None:
                    child.kill()
                child.wait(timeout=max(0.001, cleanup_end-time.monotonic()))
                for stream in (child.stdin, child.stdout, child.stderr):
                    assert stream is not None
                    stream.close()


if __name__ == "__main__":
    unittest.main()
