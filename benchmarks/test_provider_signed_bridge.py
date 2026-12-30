"""Actual signed observation bridge tests; neither fixture nor signature grants authority."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import select
import subprocess
import tempfile
import time
import sys
from typing import Any, cast
import unittest
from unittest.mock import patch

from benchmark_test_executables import node_executable
import durable_acceptance_trust
import provider_signed_bridge as bridge
import provider_inventory as inventory
import provider_lineage as lineage
import provider_process as observer
import process_observer
import endurance_clock_evidence


class SignedBridgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.children: list[subprocess.Popen[bytes]] = []
        self.terminals: list[dict[str, Any]] = []
        retained = os.environ.get("CIGAR_PROVIDER_BRIDGE_RECORDS")
        if retained:
            self.root = Path(retained) / self._testMethodName
            self.root.mkdir(mode=0o700)
        else:
            temporary = tempfile.TemporaryDirectory(prefix="cigar-signed-bridge-")
            self.addCleanup(temporary.cleanup)
            self.root = Path(temporary.name).resolve()
        self.addCleanup(self.dispose)
        self.records = 0
        self.node = node_executable()
        self.program = Path(bridge.__file__).resolve().with_name("provider_verify.mjs")
        self.signer = self.program.with_name("provider_bridge_sign_fixture.mjs")
        self.provider = self.spawn([self.node, str(self.signer)])
        key = bridge.decode(self.frame(self.provider))
        self.provider_identity = bridge.identity_fields(observer.observe(self.provider.pid))
        python = str(observer.executable(os.getpid()))
        self.actor = self.spawn([python, "-I", "-B", "-c", "import sys; print('owned', flush=True); sys.stdin.buffer.read(1)"])
        self.assertEqual(self.frame(self.actor), b"owned\n")
        self.child = bridge.identity_fields(observer.observe(self.actor.pid))
        self.parent = bridge.identity_fields(observer.observe(os.getpid()))
        self.registration = self.root / "registration.json"
        self.registration.write_bytes(b"synthetic registration, not acceptance\n")
        self.registration.chmod(0o600)
        self.extra = self.root / "owned-source.txt"
        self.extra.write_bytes(b"independently pinned extra source\n")
        self.extra.chmod(0o600)
        self.inventory_root = self.root / "inventory-root"
        self.inventory_root.mkdir(mode=0o700)
        body = self.inventory_root / "body"
        body.write_bytes(b"actual synthetic content\n")
        body.chmod(0o600)
        header = {"schema": "cigar.provider-inventory-profile.v1", "category": "runtime",
            "root": str(self.inventory_root), "members": 1, "content_bytes": body.stat().st_size,
            "origin": {"kind": "synthetic-fixture", "evidence_sha256": "a" * 64}}
        row = {"path": "body", "kind": "file", "mode": 0o600, "bytes": body.stat().st_size,
               "sha256": hashlib.sha256(body.read_bytes()).hexdigest()}
        manifest = self.root / "inventory.ndjson"
        manifest.write_bytes(inventory.canonical(header) + inventory.canonical(row))
        manifest.chmod(0o600)
        self.inventory_pin = {**self.bind(manifest), "profile": header["schema"]}
        self.started = time.monotonic_ns()
        self.expiry = self.started + 30000000000
        self.request = {"schema": "cigar.child-authentication-request.v2", "registration": self.bind(self.registration),
            "case": "b" * 64, "role": "actor", "ordinal": 0, "child": self.child, "parent": self.parent,
            "nonce": "c" * 64, "started_ns": str(self.started), "expiry_ns": str(self.expiry),
            "inventories": [self.inventory_pin]}
        sources: set[Path] = {self.program, self.signer, self.extra}
        for module in (bridge, inventory, lineage, observer, process_observer, endurance_clock_evidence):
            filename = module.__file__
            if filename is None:
                raise ValueError("ActualFixtureModuleSourceRequired")
            sources.add(Path(filename).resolve())
        self.policy = {"schema": "cigar.root-signed-observation-policy.v1", "scope": "signed-observation-only",
            "acceptance_enabled": False, "platform": sys.platform, "provider": self.bind(self.signer),
            "provider_identity": self.provider_identity, "node": self.provider_identity["executable"],
            "verifier": self.bind(self.program), "sources": [self.bind(path) for path in sorted(sources)],
            "inventories": [self.inventory_pin], "allowed": [bridge.request_binding(self.request)],
            "started_ns": str(self.started), "expiry_ns": str(self.expiry), "max_requests": 16}
        self.policy_path = self.root / "root-policy.json"
        self.publish_policy()
        self.bootstrap = {"schema": "cigar.root-public-observation-bootstrap.v1", "scope": self.policy["scope"],
            "acceptance_enabled": False, "policy_sha256": self.policy_sha, "key_sha256": key["key_sha256"],
            "public_spki": key["public_spki"], "provider_identity": self.provider_identity}

    def keep(self, label: str, value: dict[str, Any]) -> None:
        self.records += 1
        path = self.root / (f"{self.records:03d}-" + label + ".json")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(bridge.canonical(value))

    def checked(self, verifier: bridge.RootPinnedVerifier, envelope: dict[str, Any], value: dict[str, Any]) -> dict[str, Any]:
        try:
            result = verifier.verify(envelope, value)
        except bridge.OwnedFailure as error:
            streams = {}
            for name, body in (("stdout", error.stdout), ("stderr", error.stderr)):
                self.assertLessEqual(len(body), bridge.LIMIT)
                path = self.root / f"{self.records + 1:03d}-verifier-failure.{name}"
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(body)
                streams[name] = {"path": str(path), "bytes": len(body),
                                 "sha256": hashlib.sha256(body).hexdigest()}
            failed: dict[str, Any] = {"receipt": error.receipt, "streams": streams, "acceptance_enabled": False}
            if error.original_verifier_packet is not None:
                packet = error.original_verifier_packet
                path = self.root / f"{self.records + 1:03d}-verifier-packet.raw"
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(packet)
                failed["verifier_packet"] = {"path": str(path), "bytes": len(packet),
                    "sha256": hashlib.sha256(packet).hexdigest()}
            self.keep("verifier-failure", failed)
            raise
        self.keep("verified", result)
        return result

    def bind(self, path: Path) -> dict[str, Any]:
        return bridge.binding(path, time.monotonic() + 5)

    def spawn(self, argv: list[str]) -> subprocess.Popen[bytes]:
        child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 env={"PATH": "/usr/bin:/bin", "LANG": "C"}, start_new_session=True)
        self.children.append(child)
        return child

    def frame(self, child: subprocess.Popen[bytes]) -> bytes:
        assert child.stdout is not None
        self.assertTrue(select.select([child.stdout], [], [], 5)[0], "OriginalFixtureDeadline")
        body = child.stdout.readline(bridge.LIMIT + 1)
        self.assertTrue(body.endswith(b"\n") and len(body) <= bridge.LIMIT)
        return cast(bytes, body)

    def publish_policy(self) -> None:
        body = bridge.canonical(self.policy)
        self.policy_path.write_bytes(body)
        self.policy_path.chmod(0o600)
        self.policy_sha = hashlib.sha256(body).hexdigest()

    def verifier(self) -> bridge.RootPinnedVerifier:
        return bridge.RootPinnedVerifier(self.policy_path, policy_sha256=self.policy_sha,
                                         key_sha256=self.bootstrap["key_sha256"], bootstrap=self.bootstrap)

    def signed(self, request: dict[str, Any] | None = None, *, expiry: int | None = None) -> dict[str, Any]:
        value = self.request if request is None else request
        packet = {"request": value, "policy_sha256": self.policy_sha,
                  "issued_ns": str(time.monotonic_ns()), "expiry_ns": str(self.expiry if expiry is None else expiry)}
        assert self.provider.stdin is not None
        self.provider.stdin.write(bridge.canonical(packet))
        self.provider.stdin.flush()
        envelope = inventory.closed(bridge.decode(self.frame(self.provider)), {"schema", "public_spki", "signature", "verdict"})
        self.keep("signed", {"envelope": envelope, "request": value, "bootstrap": self.bootstrap})
        return envelope

    def dispose(self) -> None:
        errors = []
        for child in reversed(self.children):
            try:
                if child.stdin is not None and not child.stdin.closed:
                    if child is getattr(self, "actor", None) and child.poll() is None:
                        child.stdin.write(b"x")
                    child.stdin.close()
                child.wait(timeout=5)
            except BaseException as error:
                errors.append(type(error).__name__)
                try:
                    child.kill()
                    child.wait(timeout=5)
                except BaseException as cleanup:
                    errors.append(type(cleanup).__name__)
            finally:
                for stream in (child.stdin, child.stdout, child.stderr):
                    if stream is not None:
                        stream.close()
            self.terminals.append({"pid": child.pid, "returncode": child.returncode,
                "streams_joined": all(stream is None or stream.closed for stream in (child.stdin, child.stdout, child.stderr))})
            if child.returncode != 0:
                errors.append("OriginalFixtureNonzero")
        if os.environ.get("CIGAR_PROVIDER_BRIDGE_RECORDS"):
            proof = {"case": self._testMethodName, "terminals": self.terminals,
                     "provider_identity": getattr(self, "provider_identity", None), "acceptance_enabled": False}
            path = self.root / "original-terminals.json"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(bridge.canonical(proof))
        self.assertEqual(errors, [])

    def test_actual_signed_positive_and_nonce_replay(self) -> None:
        verifier = self.verifier()
        envelope = self.signed()
        result = self.checked(verifier, envelope, self.request)
        self.assertIs(result["acceptance_enabled"], False)
        self.assertEqual(result["receipt"]["returncode"], 0)
        self.assertTrue(result["receipt"]["cleanup_complete"])
        receipt = result["receipt"]
        self.assertEqual(receipt["original_observation"]["pid"], receipt["pid"])
        self.assertEqual(receipt["original_observation"]["executable"], self.policy["node"])
        self.assertEqual(receipt["original_observation"]["argv"], receipt["argv"])
        self.assertLessEqual(int(receipt["original_observation"]["monotonic_end_ns"]), int(receipt["input_started_ns"]))
        self.assertIs(receipt["mutable_program_path_executed"], False)
        self.assertEqual(receipt["capsule_sha256"], self.policy["verifier"]["sha256"])
        self.assertEqual(result["lineage"]["child"]["birth"], self.child["birth"])
        with self.assertRaisesRegex(ValueError, "OriginalNonceReplayOrCount"):
            self.checked(verifier, envelope, self.request)

    def test_real_signature_tamper_consumes_nonce(self) -> None:
        verifier = self.verifier()
        envelope = self.signed()
        envelope["signature"] = "A" * 86 + "=="
        with self.assertRaises(bridge.OwnedFailure) as failure:
            self.checked(verifier, envelope, self.request)
        self.assertTrue(failure.exception.receipt["cleanup_complete"])
        self.assertEqual(failure.exception.receipt["returncode"], 1)
        self.assertIn(b"Error: InvalidOriginalSignature\n", failure.exception.stderr)
        packet = failure.exception.original_verifier_packet
        self.assertIsNotNone(packet)
        assert packet is not None
        attempted = bridge.decode(packet)
        self.assertEqual(attempted["envelope"], envelope)
        self.assertEqual(attempted["request"], self.request)
        self.assertEqual(attempted["public_spki"], self.bootstrap["public_spki"])
        self.assertEqual(failure.exception.receipt["verifier_packet"]["sha256"], hashlib.sha256(packet).hexdigest())
        self.assertEqual(failure.exception.receipt["verifier_packet"]["delivery"], "attempted")
        with self.assertRaisesRegex(ValueError, "OriginalNonceReplayOrCount"):
            self.checked(verifier, self.signed(), self.request)

    def test_exact_request_substitution_refused(self) -> None:
        verifier = self.verifier()
        changed = {**self.request, "nonce": "d" * 64}
        with self.assertRaises(bridge.OwnedFailure) as failure:
            self.checked(verifier, self.signed(), changed)
        self.assertIn(b"Error: ExactPinnedRequestPolicy\n", failure.exception.stderr)

    def test_signed_expiry_refused(self) -> None:
        verifier = self.verifier()
        envelope = self.signed(expiry=time.monotonic_ns() - 1)
        with self.assertRaises(bridge.OwnedFailure) as failure:
            self.checked(verifier, envelope, self.request)
        self.assertIn(b"Error: OriginalSignedLeaseExpired\n", failure.exception.stderr)

    def test_separate_policy_and_key_pins_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "OutOfBandRootPolicyPin"):
            bridge.RootPinnedVerifier(self.policy_path, policy_sha256="e" * 64,
                                      key_sha256=self.bootstrap["key_sha256"], bootstrap=self.bootstrap)
        with self.assertRaisesRegex(ValueError, "OutOfBandBootstrapMismatch"):
            bridge.RootPinnedVerifier(self.policy_path, policy_sha256=self.policy_sha,
                                      key_sha256="e" * 64, bootstrap=self.bootstrap)

    def test_enrolled_role_and_process_substitution_refused(self) -> None:
        verifier = self.verifier()
        substitutions: tuple[dict[str, Any], ...] = ({"role": "protocol"}, {"child": self.parent}, {"ordinal": 1})
        for number, changed in enumerate(substitutions):
            request = {**self.request, **changed, "nonce": str(number + 1) * 64}
            with self.subTest(changed=changed):
                with self.assertRaises(ValueError):
                    self.checked(verifier, self.signed(), request)

    def test_fresh_source_and_inventory_drift_refused(self) -> None:
        verifier = self.verifier()
        envelope = self.signed()
        self.extra.write_bytes(b"actual source drift\n")
        with self.assertRaisesRegex(ValueError, "RootOriginDrift"):
            self.checked(verifier, envelope, self.request)
        self.extra.write_bytes(b"independently pinned extra source\n")
        (self.inventory_root / "body").write_bytes(b"actual inventory drift\n")
        changed = {**self.request, "nonce": "f" * 64}
        with self.assertRaisesRegex(ValueError, "InventoryContentDrift"):
            self.checked(verifier, self.signed(changed), changed)

    def test_pinned_policy_drift_and_acceptance_flag_refused(self) -> None:
        verifier = self.verifier()
        self.policy["acceptance_enabled"] = True
        self.publish_policy()
        with self.assertRaisesRegex(ValueError, "OutOfBandRootPolicyPin"):
            self.checked(verifier, self.signed(), self.request)
        self.bootstrap["policy_sha256"] = self.policy_sha
        with self.assertRaisesRegex(ValueError, "AcceptancePolicyStillUnavailable"):
            self.verifier()

    def test_malformed_bootstrap_and_windows_refuse(self) -> None:
        self.bootstrap["extra"] = True
        with self.assertRaisesRegex(ValueError, "ClosedInventorySchema"):
            self.verifier()
        with patch.object(sys, "platform", "win32"):
            with self.assertRaisesRegex(ValueError, "RootVerifierPlatformUnsupported"):
                self.verifier()
        with patch.object(inventory, "__file__", None):
            with self.assertRaisesRegex(ValueError, "RootActualHelperSourceRequired"):
                self.verifier()

    def test_actual_executable_and_verifier_source_substitution_refused(self) -> None:
        for name, expected in (("node", "RootOriginalProviderOrigin"), ("verifier", "RootActualVerifierSource")):
            with self.subTest(name=name):
                original = self.policy[name]
                self.policy[name] = self.bind(self.extra)
                self.publish_policy()
                self.bootstrap["policy_sha256"] = self.policy_sha
                with self.assertRaisesRegex(ValueError, expected):
                    self.verifier()
                self.policy[name] = original
                self.publish_policy()
                self.bootstrap["policy_sha256"] = self.policy_sha

    def test_signed_policy_digest_and_acceptance_substitution_refused(self) -> None:
        verifier = self.verifier()
        for number, changed in enumerate(({"policy_sha256": "f" * 64}, {"acceptance_enabled": True})):
            value = {**self.request, "nonce": str(number + 6) * 64}
            envelope = self.signed(value)
            envelope["verdict"].update(changed)
            with self.assertRaises(bridge.OwnedFailure):
                self.checked(verifier, envelope, value)

    def small_capsule(self, source: str) -> tuple[Path, dict[str, Any], bytes]:
        path = self.root / "owned-small-capsule.mjs"
        with path.open("xb") as stream:
            stream.write(source.encode("ascii"))
        path.chmod(0o600)
        pin = self.bind(path)
        return path, pin, bridge.load_capsule(pin, time.monotonic() + 5)

    def test_actual_capsule_survives_controlled_source_path_substitution(self) -> None:
        path, pin, capsule = self.small_capsule('process.stdout.write(JSON.stringify({module:"pinned"})+"\\n");')
        path.write_bytes(b'process.stdout.write("substituted path program");')
        output, receipt = bridge.run_capsule(self.policy["node"], pin, capsule, b"{}\n")
        self.keep("controlled-substitution", {"receipt": receipt, "source_pin": pin, "path_now": self.bind(path)})
        self.assertEqual(bridge.decode(output), {"module": "pinned"})
        self.assertNotEqual(self.bind(path)["sha256"], pin["sha256"])
        self.assertFalse(receipt["mutable_program_path_executed"])

    def test_actual_eval_loader_argv_and_pre_input_original_observation(self) -> None:
        _, pin, capsule = self.small_capsule('process.stdout.write(JSON.stringify({argv:process.argv})+"\\n");')
        output, receipt = bridge.run_capsule(self.policy["node"], pin, capsule, b"{}\n")
        self.keep("actual-eval-argv", {"receipt": receipt, "output": bridge.decode(output)})
        self.assertEqual(bridge.decode(output)["argv"], [self.node, pin["sha256"], str(pin["bytes"])])
        self.assertEqual(receipt["original_observation"]["argv"], receipt["argv"])
        self.assertEqual(receipt["original_observation"]["pid"], receipt["pid"])
        self.assertLessEqual(int(receipt["original_observation"]["monotonic_end_ns"]), int(receipt["input_started_ns"]))

    def test_actual_capsule_output_overflow_reaped(self) -> None:
        _, pin, capsule = self.small_capsule('process.stdout.write("x".repeat(70000));')
        with self.assertRaises(bridge.OwnedFailure) as failure:
            bridge.run_capsule(self.policy["node"], pin, capsule, b"{}\n")
        self.keep("actual-output-overflow", {"receipt": failure.exception.receipt})
        self.assertIn("OwnedOutputBound", str(failure.exception))
        self.assertTrue(failure.exception.receipt["cleanup_complete"])
        self.assertLessEqual(failure.exception.receipt["stdout_bytes"], bridge.LIMIT)
        self.assertIsNotNone(failure.exception.receipt["returncode"])

    def test_actual_capsule_original_deadline_reaped(self) -> None:
        _, pin, capsule = self.small_capsule('await new Promise(resolve=>setTimeout(resolve,10000));')
        with self.assertRaises(bridge.OwnedFailure) as failure:
            bridge.run_capsule(self.policy["node"], pin, capsule, b"{}\n", timeout=1)
        self.keep("actual-original-deadline", {"receipt": failure.exception.receipt})
        self.assertIn("OwnedDeadline", str(failure.exception))
        self.assertTrue(failure.exception.receipt["cleanup_complete"])
        self.assertEqual(failure.exception.receipt["returncode"], -9)

    def test_actual_prebinding_delay_preserves_original_deadline(self) -> None:
        _, pin, capsule = self.small_capsule("await new Promise(resolve=>setTimeout(resolve,10000));")
        for invalid in (True, False, float("nan"), float("inf"), "2"):
            with self.assertRaisesRegex(ValueError, "CapsuleOriginalDeadline"):
                bridge.run_capsule(self.policy["node"], pin, capsule, b"{}\n", timeout=cast(float, invalid))
        original_binding = bridge.binding
        delayed = False
        start = time.monotonic_ns()
        def delayed_binding(path: Path, end: float) -> dict[str, Any]:
            nonlocal delayed
            if str(path) == self.node and not delayed:
                delayed = True
                time.sleep(1.3)
            return original_binding(path, end)
        with patch.object(bridge, "binding", side_effect=delayed_binding):
            with self.assertRaises(bridge.OwnedFailure) as failure:
                bridge.run_capsule(self.policy["node"], pin, capsule, b"{}\n", timeout=2)
        finished = time.monotonic_ns()
        self.keep("actual-prebinding-original-deadline", {"receipt": failure.exception.receipt,
            "started_ns": str(start), "finished_ns": str(finished), "prebinding_delay_ns": "1300000000",
            "original_budget_ns": "2000000000", "bounded_scheduling_tolerance_ns": "900000000"})
        self.assertTrue(delayed)
        self.assertIn("OwnedDeadline", str(failure.exception))
        self.assertTrue(failure.exception.receipt["cleanup_complete"])
        self.assertEqual(failure.exception.receipt["returncode"], -9)
        self.assertLess((finished - start) / 1000000000, 2.9)
        self.assertLessEqual(int(failure.exception.receipt["deadline_ns"]), start + 2100000000)

    def test_default_acceptance_still_unavailable(self) -> None:
        binding = self.bind(self.registration)
        value = {"schema": "cigar.child-authentication-request.v1", "registration": binding,
            "host_evidence": binding, "artifact_evidence": binding, "platform": sys.platform,
            "boot_identity": self.parent["boot"], "child_role": "actor", "child_pid": self.actor.pid,
            "child_birth_id": self.child["birth"], "executable": self.child["executable"],
            "sdk_inventory_sha256": "a" * 64, "started_ns": self.started, "expiry_ns": self.expiry}
        with self.assertRaisesRegex(ValueError, "ReviewedCrossProcessTrustProviderUnavailable"):
            durable_acceptance_trust.authenticate_child(value)


if __name__ == "__main__":
    unittest.main()
