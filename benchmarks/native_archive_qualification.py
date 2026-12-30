"""Explicit archived-source-SDK qualification, not ordinary CI discovery."""
from __future__ import annotations

import base64
import copy
import hashlib
import os
from pathlib import Path
import time
from typing import Any, Callable, cast
import unittest

import provider_actor_replay as archived
import provider_native_archive as subject
import provider_signed_bridge as bridge


class NativeArchiveQualification(unittest.TestCase):
    def setUp(self) -> None:
        # Required ROOT-owned pinned plan. Missing settings refuse; never skip.
        path = Path(os.environ["CIGAR_NATIVE_ARCHIVE_CONFIG"])
        info = path.lstat()
        self.config = archived.read({"path": str(path), "bytes": info.st_size,
            "sha256": os.environ["CIGAR_NATIVE_ARCHIVE_CONFIG_SHA256"]}, time.monotonic() + 5)
        self.root = Path(self.config["records"]) / self._testMethodName
        self.root.mkdir(mode=0o700)

    def bind(self, path: Path) -> dict[str, Any]:
        return bridge.binding(path, time.monotonic() + 5)

    def publish(self, name: str, value: dict[str, Any]) -> dict[str, Any]:
        path = self.root / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(bridge.canonical(value))
        return self.bind(path)

    def case(self, *, node: bool = True, broker: bool = False) -> dict[str, Any]:
        name = ("test_actual_node_sdk_" + ("broker_before_request_tail" if broker else "graph_before_request_tail")) if node else (
            "test_actual_python_sdk_" + ("broker_before_io" if broker else "graph_before_io"))
        values = [item for item in self.config["cases"] if item["case"] == name]
        self.assertEqual(len(values), 1)
        return cast(dict[str, Any], copy.deepcopy(values[0]))

    def run_replay(self, case: dict[str, Any]) -> dict[str, Any]:
        archive = self.root / "archive"
        archive.mkdir(mode=0o700)
        return subject.replay(case["pins"], node_sdk=case["node_sdk"], node=self.config["node"],
            ordinary_verifier=self.config["ordinary_verifier"], native_verifier=self.config["native_verifier"],
            archive_directory=archive)

    def positive(self, *, node: bool, broker: bool) -> None:
        result = self.run_replay(self.case(node=node, broker=broker))
        self.assertFalse(result["acceptance_authenticated"])
        self.assertFalse(result["release_qualified"])
        for name in ("ordinary_native_verifier", "custom_native_verifier"):
            receipt = result[name]
            self.assertEqual(receipt["returncode"], 0)
            self.assertTrue(receipt["cleanup_complete"])
            self.assertEqual(receipt["original_observation"]["pid"], receipt["pid"])
        self.assertTrue((self.root / "archive/actor-verifier.json").exists())
        self.assertTrue((self.root / "archive/completion.json").exists())

    def test_actual_python_graph_archive(self) -> None:
        self.positive(node=False, broker=False)

    def test_actual_python_broker_archive(self) -> None:
        self.positive(node=False, broker=True)

    def test_actual_node_graph_archive(self) -> None:
        self.positive(node=True, broker=False)

    def test_actual_node_broker_archive(self) -> None:
        self.positive(node=True, broker=True)

    def repin_role(self, case: dict[str, Any], role: dict[str, Any]) -> None:
        pins = case["pins"]
        end = time.monotonic() + 5
        ledger = archived.read(pins["ledger"], end)
        admission = archived.read(pins["admission"], end)
        public = archived.read(admission["helpers"][0]["stdout"], end)
        for name in ("request", "envelope", "bootstrap", "policy", "policy_pin", "native_release"):
            public[name] = copy.deepcopy(role[name])
        role_pin = self.publish("tampered-role.json", role)
        ledger["windows"][1] = role_pin
        public["admission"]["proof"] = role_pin
        public_pin = self.publish("tampered-public.json", public)
        admission["helpers"][0]["stdout"] = public_pin
        admission["helpers"][0]["stdout_observed"] = public_pin["bytes"]
        pins["ledger"] = self.publish("tampered-ledger.json", ledger)
        pins["admission"] = self.publish("tampered-admission.json", admission)
        relay = archived.read(pins["relay"], end)
        exchange = relay["exchanges"][0]
        exchange["response"]["payload"] = bridge.canonical(role_pin).decode("ascii").rstrip("\n")
        response_hash = hashlib.sha256(bridge.canonical(exchange["response"])).hexdigest()
        exchange["response_sha256"] = response_hash
        exchange["completion"]["response_sha256"] = response_hash
        public["admission"]["response_sha256"] = response_hash
        public["admission"]["completion"] = copy.deepcopy(exchange["completion"])
        exchange["completion_sha256"] = hashlib.sha256(bridge.canonical(exchange["completion"])).hexdigest()
        # Fresh compact response/ACK joins, deliberately re-pinned by test ROOT.
        ack = dict(exchange["completion"], schema="cigar.root-peer-ack.v1")
        ack.pop("ack_sha256")
        ack_sha = hashlib.sha256(bridge.canonical(ack)).hexdigest()
        exchange["ack_sha256"] = ack_sha
        exchange["completion"]["ack_sha256"] = ack_sha
        exchange["completion_sha256"] = hashlib.sha256(bridge.canonical(exchange["completion"])).hexdigest()
        public["admission"]["ack_sha256"] = ack_sha
        public["admission"]["completion"] = copy.deepcopy(exchange["completion"])
        public_pin = self.publish("coherent-public.json", public)
        admission["helpers"][0]["stdout"] = public_pin
        admission["helpers"][0]["stdout_observed"] = public_pin["bytes"]
        pins["admission"] = self.publish("coherent-admission.json", admission)
        pins["relay"] = self.publish("coherent-relay.json", relay)

    def crypto_fault(self, *, ordinary: bool) -> None:
        case = self.case()
        pins = case["pins"]
        end = time.monotonic() + 5
        ledger = archived.read(pins["ledger"], end)
        role = archived.read(ledger["windows"][1], end)
        if ordinary:
            role["envelope"]["signature"] = "A" * 86 + "=="
            role["native_release"]["envelope"] = copy.deepcopy(role["envelope"])
            role["role_proof"]["envelope"] = copy.deepcopy(role["envelope"])
        else:
            role["native_release"]["native_signature"] = "0" * 128
        self.repin_role(case, role)
        with self.assertRaises(bridge.OwnedFailure) as caught:
            self.run_replay(case)
        error = caught.exception
        self.assertIn(b"InvalidOriginalSignature" if ordinary else b"InvalidOriginalNativeSignature", error.stderr)
        self.assertTrue(error.receipt["cleanup_complete"])
        failure = archived.read(getattr(error, "native_archive_failure"), time.monotonic() + 5)
        self.assertEqual(len(failure["completed_verifiers"]), 1 if ordinary else 2)
        self.assertEqual(archived.read_bytes(failure["failed_streams"]["stderr"], time.monotonic() + 5), error.stderr)
        self.assertFalse((self.root / "archive/completion.json").exists())

    def test_actual_ordinary_signature_fault_retains_actor(self) -> None:
        self.crypto_fault(ordinary=True)

    def test_actual_native_signature_fault_retains_both(self) -> None:
        self.crypto_fault(ordinary=False)

    def metadata_fault(self, name: str, mutate: Callable[[dict[str, Any]], Any], expected: str) -> None:
        case = self.case()
        value = archived.read(case["pins"][name], time.monotonic() + 5)
        mutate(value)
        case["pins"][name] = self.publish("changed-" + name + ".json", value)
        with self.assertRaisesRegex(ValueError, "^" + expected + "$"):
            self.run_replay(case)
        archive = self.root / "archive"
        self.assertFalse((archive / "actor-verifier.json").exists())
        self.assertFalse((archive / "completion.json").exists())
        failure = bridge.decode((archive / "failure.json").read_bytes())
        self.assertEqual(failure["completed_verifiers"], {})
        self.assertNotIn("failed_receipt", failure)

    def test_key_refusal_before_crypto(self) -> None:
        self.metadata_fault("window", lambda value: value.update(public_spki="A" * 60), "PinnedOriginalNativeKeyRequired")

    def test_nonce_refused(self) -> None:
        self.metadata_fault("window", lambda value: value.update(nonce="0" * 64), "RegisteredNativeCommandRequired")

    def test_window_expansion_refused(self) -> None:
        self.metadata_fault("window", lambda value: value.update(framework_deadline_ns=str(int(value["framework_started_ns"]) + 5_000_000_001)), "OriginalSeparateNativeWindowsRequired")

    def test_native_pid_refused(self) -> None:
        self.metadata_fault("terminal", lambda value: value.update(pid=1), "OriginalNativeTerminalJoin")

    def test_native_argv_refused(self) -> None:
        self.metadata_fault("window", lambda value: value["command"].__setitem__(7, "--invalid"), "RegisteredNativeCommandRequired")

    def test_enrollment_refused(self) -> None:
        # Changing ledger to another immutable valid record cannot counterfeit enrollment.
        case = self.case()
        ledger = archived.read(case["pins"]["ledger"], time.monotonic() + 5)
        role = archived.read(ledger["windows"][1], time.monotonic() + 5)
        role["enrollment"]["requests"] = []
        self.repin_role(case, role)
        with self.assertRaisesRegex(ValueError, "^OriginalNativeEnrollmentJoin$"):
            self.run_replay(case)
        self.assertFalse((self.root / "archive/actor-verifier.json").exists())

    def test_ack_binding_refused(self) -> None:
        self.metadata_fault("relay", lambda value: value["exchanges"][0]["completion"].update(nonce="0" * 64), "OriginalRootCompletionHash")

    def test_native_message_binding_refused(self) -> None:
        case = self.case()
        ledger = archived.read(case["pins"]["ledger"], time.monotonic() + 5)
        role = archived.read(ledger["windows"][1], time.monotonic() + 5)
        role["native_release"]["native_message_sha256"] = "0" * 64
        self.repin_role(case, role)
        with self.assertRaisesRegex(ValueError, "^NativeCustomMessageJoin$"):
            self.run_replay(case)
        self.assertFalse((self.root / "archive/actor-verifier.json").exists())

    def test_partial_init_refused(self) -> None:
        self.metadata_fault("first_init", lambda value: value.update(accepted_bytes=None), "OriginalInitCountRequired")

    def test_different_clock_profile_refused(self) -> None:
        self.metadata_fault("admission", lambda value: value.update(root_clock_profile="posix-clock-monotonic.v1"), "SeparateOriginalSdkClockProfiles")


    def capsule_packet_fault(self, *, high_bit: bool) -> None:
        case = self.case()
        data = subject.metadata(case["pins"], node_sdk=True)
        role = data["role"]
        body = bridge.canonical({"schema": "cigar.native-signature-replay.v1", "public_spki": role["bootstrap"]["public_spki"],
            "key_sha256": role["bootstrap"]["key_sha256"], "signature": role["native_release"]["native_signature"],
            "message_base64": base64.b64encode(data["message"].encode("ascii")).decode("ascii"), "message_sha256": role["native_release"]["native_message_sha256"]})
        if high_bit:
            index = body.index(b"cigar.native-signature-replay.v1")
            body = body[:index] + bytes([body[index] | 128]) + body[index + 1:]
            expected = b"NativeReplayAsciiRequired"
        else:
            body = b'{"schema":"cigar.native-signature-replay.v1",' + body[1:]
            expected = b"NativeReplayCanonicalRequired"
        end = time.monotonic() + 5
        program = self.config["native_verifier"]
        capsule = bridge.load_capsule(program, end)
        with self.assertRaises(bridge.OwnedFailure) as caught:
            bridge.run_capsule(self.config["node"], program, capsule, body, timeout=end - time.monotonic())
        error = caught.exception
        streams = {}
        for name, raw in (("stdout", error.stdout), ("stderr", error.stderr)):
            self.assertLessEqual(len(raw), bridge.LIMIT)
            path = self.root / ("original-failed-" + name + ".bin")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
            streams[name] = self.bind(path)
        self.publish("original-failed-capsule.json", {"receipt": error.receipt, "streams": streams})
        self.assertIn(expected, error.stderr)
        self.assertTrue(error.receipt["cleanup_complete"])
        self.assertEqual(error.receipt["original_observation"]["pid"], error.receipt["pid"])
        self.assertEqual(error.receipt["capsule_sha256"], program["sha256"])

    def test_actual_high_bit_capsule_packet_refused(self) -> None:
        self.capsule_packet_fault(high_bit=True)

    def test_actual_duplicate_capsule_packet_refused(self) -> None:
        self.capsule_packet_fault(high_bit=False)


    def ordinary_record(self, body: bytes) -> tuple[Path, dict[str, Any]]:
        directory = self.root / "ordinary-original"
        directory.mkdir(mode=0o700)
        path = directory / "actor-ownership.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
        return path, self.bind(path)

    def test_original_ordinary_content_hash_drift_refused(self) -> None:
        path, pin = self.ordinary_record(b'{"schema":"original"}\n')
        path.write_bytes(b'{"schema":"tampered"}\n')
        with self.assertRaisesRegex(ValueError, "^ProtocolArchivePinDrift$"):
            subject.read_ownership_record(pin, time.monotonic() + 5)
        self.publish("ordinary-refusal.json", {"pin": pin, "actual": self.bind(path), "code": "ProtocolArchivePinDrift"})

    def test_original_ordinary_writable_mode_refused(self) -> None:
        path, pin = self.ordinary_record(b'{"schema":"original"}\n')
        # Exercise foreign write access inside the owner-only fixture directory.
        path.chmod(0o620)
        with self.assertRaisesRegex(ValueError, "^ProtocolArchiveOriginalFileRequired$"):
            subject.read_ownership_record(pin, time.monotonic() + 5)
        self.publish("ordinary-refusal.json", {"pin": pin, "mode": path.stat().st_mode & 0o777, "code": "ProtocolArchiveOriginalFileRequired"})

    def test_original_ordinary_symlink_refused(self) -> None:
        target = self.root / "unchanged-target.json"
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        body = b'{"schema":"original"}\n'
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
        original = self.bind(target)
        directory = self.root / "ordinary-original"
        directory.mkdir(mode=0o700)
        path = directory / "actor-ownership.json"
        path.symlink_to(target)
        pin = {**original, "path": str(path)}
        with self.assertRaises((OSError, ValueError)):
            subject.read_ownership_record(pin, time.monotonic() + 5)
        self.assertEqual(self.bind(target), original)
        self.publish("ordinary-refusal.json", {"pin": pin, "unchanged_target": original, "symlink": True})

    def test_original_ordinary_duplicate_fields_refused(self) -> None:
        path, pin = self.ordinary_record(b'{"schema":"original","schema":"duplicate"}\n')
        with self.assertRaisesRegex(ValueError, "^DuplicateBindingField$"):
            subject.read_ownership_record(pin, time.monotonic() + 5)
        self.assertEqual(self.bind(path), pin)
        self.publish("ordinary-refusal.json", {"pin": pin, "code": "DuplicateBindingField"})


if __name__ == "__main__":
    unittest.main()
