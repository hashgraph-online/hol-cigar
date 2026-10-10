"""Explicit ROOT-local native crypto backend; legacy Node backend never falls back."""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import os
import shlex
from pathlib import Path
import stat
import subprocess
import sys
import threading
import time
from typing import Any, cast

import provider_inventory as inventory
import provider_lineage as lineage
import provider_process as observer
import provider_issuer as legacy_issuer
import provider_signed_bridge as bridge
import process_observer
import endurance_clock_evidence

# Explicit imports keep strict typing and the original shared wire predicates.
from provider_signed_bridge import (OwnedFailure, binding, caller_deadline, canonical, checksum,
    decode, descriptor, identity, identity_fields, ns, request, request_binding, require)

BACKEND_SCHEMA = "cigar.root-native-ed25519-backend.v1"
POLICY_SCHEMA = "cigar.root-signed-observation-policy.v2"

def recorded_origins(policy: dict[str, Any], receipt: dict[str, Any], end: float) -> tuple[dict[str, Any], list[str], list[str]]:
    """Public replay joins real executable origins; never grants live authority."""
    if policy["schema"] == "cigar.root-signed-observation-policy.v1":
        require("backend" not in policy and receipt.get("capsule_sha256") == policy["verifier"]["sha256"],
                "OriginalLegacyCryptoOrigin")
        runtime = descriptor(policy["node"])
        return runtime, [runtime["path"], "--input-type=module", "--eval", bridge.CAPSULE_DRIVER,
            "--", policy["verifier"]["sha256"], str(policy["verifier"]["bytes"])], [runtime["path"], policy["provider"]["path"]]
    require(policy["schema"] == POLICY_SCHEMA and receipt.get("backend") == BACKEND_SCHEMA,
            "OriginalNativeCryptoOrigin")
    backend = checked_backend(policy["backend"], end)
    runtime = backend["runtime"]
    return runtime, [runtime["path"], "--verify-v1"], [runtime["path"], "--issuer-v1"]

def checked_backend(value: dict[str, Any], end: float) -> dict[str, Any]:
    inventory.closed(value, {"schema", "runtime", "sources", "build"})
    require(value["schema"] == BACKEND_SCHEMA, "OriginalNativeBackendVersion")
    runtime = descriptor(value["runtime"])
    require(type(value["sources"]) is list and 4 <= len(value["sources"]) <= 8,
            "OriginalNativeBackendSourceClosure")
    required = {str(Path(__file__).resolve()),
        *(str(Path(__file__).resolve().parent / "root_local_crypto_helper" / name)
          for name in ("Cargo.toml", "Cargo.lock", "src/main.rs"))}
    require({descriptor(pin)["path"] for pin in value["sources"]} == required,
            "OriginalNativeBackendSourceClosure")
    for pin in [runtime, *value["sources"], descriptor(value["build"])]:
        path = Path(pin["path"])
        info = path.lstat()
        require(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink()
            and stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.getuid())
            and not stat.S_IMODE(info.st_mode) & 0o022 and binding(path, end) == pin,
            "OriginalNativeBackendOrigin")
    build = read_public_json(value["build"], end)
    inventory.closed(build, {"schema", "runtime", "source_pins", "registry_proof", "build_tool"})
    require(build["schema"] == "cigar.root-native-crypto-build.v1" and build["runtime"] == runtime
        and build["source_pins"] == [pin for pin in value["sources"] if pin["path"] != str(Path(__file__).resolve())],
        "OriginalNativeBackendBuildJoin")
    for pin in (build["registry_proof"], build["build_tool"]):
        descriptor(pin)
        require(binding(Path(pin["path"]), end) == pin, "OriginalNativeBackendBuildDrift")
    tool = read_public_json(build["build_tool"], end, ordinary=True)
    inventory.closed(tool, {"args", "initial", "updates"})
    require(type(tool["updates"]) is list, "OriginalNativeBuildTerminal")
    terminal = tool["updates"][-1] if tool["updates"] else tool["initial"]
    require(terminal.get("exit_code") == 0 and "session_id" not in terminal,
            "OriginalNativeBuildTerminal")
    argv = shlex.split(tool["args"]["cmd"])
    manifest = str(Path(__file__).resolve().parent / "root_local_crypto_helper" / "Cargo.toml")
    require(argv[-8:] == ["build", "--offline", "--locked", "--release", "--target-dir",
            str(Path(runtime["path"]).parent.parent), "--manifest-path", manifest],
            "OriginalNativeBuildCommand")
    inventory.deadline(end)
    return cast(dict[str, Any], decode(canonical(value)))

def read_public_json(pin: dict[str, Any], end: float, *, ordinary: bool = False) -> dict[str, Any]:
    path = Path(descriptor(pin)["path"])
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 65536,
                "OriginalNativePublicJsonBound")
        raw = os.read(fd, 65537)
        require(len(raw) == pin["bytes"] == before.st_size and hashlib.sha256(raw).hexdigest() == pin["sha256"]
            and inventory.identity(before) == inventory.identity(os.fstat(fd))
            and inventory.identity(before) == inventory.identity(path.lstat())
            and path.resolve(strict=True) == path and not path.is_symlink(), "OriginalNativePublicJsonDrift")
        inventory.deadline(end)
        if not ordinary:
            return cast(dict[str, Any], decode(raw))
        def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
            value: dict[str, Any] = {}
            for key, member in items:
                require(key not in value, "OriginalNativeDuplicatePublicField")
                value[key] = member
            return value
        def finite(text: str) -> float:
            value = float(text)
            require(math.isfinite(value), "OriginalNativePublicNonfinite")
            return value
        value = json.loads(raw, object_pairs_hook=pairs, parse_float=finite, parse_constant=finite)
        require(type(value) is dict, "OriginalNativePublicObject")
        return cast(dict[str, Any], value)
    finally:
        os.close(fd)

class NativeIssuer(legacy_issuer.OriginalIssuer):
    """Same owned sticky lifecycle, separately pinned native issuer executable."""
    def exchange(self, packet: dict[str, Any] | None, *, deadline: float | None = None) -> dict[str, Any]:
        try:
            return super().exchange(packet, deadline=deadline)
        except BaseException:
            self.receipt["stderr_bytes"] = len(self.stderr)
            self.receipt["stderr_sha256"] = hashlib.sha256(self.stderr).hexdigest()
            code = self.stderr.decode("ascii", errors="replace").strip()
            self.receipt["stderr_code"] = code if re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,127}", code) else "UnclassifiedOriginalNativeError"
            raise
    def __init__(self, *, node: dict[str, Any], program: dict[str, Any], deadline: float | None = None,
                 shared_cleanup_budget: bool = False, backend: dict[str, Any]) -> None:
        bridge.require(sys.platform in ("darwin", "linux"), "IssuerUnsupportedPlatform")
        bridge.require(type(shared_cleanup_budget) is bool, "OriginalIssuerCleanupProfileRequired")
        self.backend = checked_backend(backend, bridge.caller_deadline(deadline))
        self.actor_node = bridge.descriptor(node)
        node = self.backend["runtime"]
        self.shared_cleanup_budget = shared_cleanup_budget
        self._cleanup_end: float | None = None
        self._cleanup_lock = threading.Lock()
        self.node = bridge.descriptor(node)
        self.program = bridge.descriptor(program)
        bridge.require(program["path"] == str(Path(__file__).resolve().with_name("provider_issuer.mjs")),
                       "RootActualIssuerProgram")
        self.end = time.monotonic() + 30
        self.failed = False
        self.closed = False
        self.enrolled = False
        self.buffer = bytearray()
        self.stderr = bytearray()
        self.records: list[dict[str, Any]] = []
        self.receipt: dict[str, Any] = {"returncode": None, "cleanup_complete": False, "primary": None}
        startup_end = min(self.end, bridge.caller_deadline(deadline))
        verifier_path = Path(__file__).resolve().with_name("provider_verify.mjs")
        verifier_pin = bridge.binding(verifier_path, startup_end)
        self.origins = [(pin, inventory.identity(Path(pin["path"]).lstat()))
                        for pin in (node, program, verifier_pin, *self.backend["sources"], self.backend["build"])]
        self.revalidate(startup_end)
        self.child = subprocess.Popen([node["path"], "--issuer-v1"], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "TZ": "UTC"})
        self.receipt.update(pid=self.child.pid, argv=[node["path"], "--issuer-v1"])
        try:
            assert self.child.stdin is not None and self.child.stdout is not None and self.child.stderr is not None
            for stream in (self.child.stdin, self.child.stdout, self.child.stderr):
                os.set_blocking(stream.fileno(), False)
            self.original = bridge.identity_fields(observer.observe(self.child.pid, original_deadline=startup_end))
            bridge.require(self.original["executable"] == node and self.original["argv"] == self.receipt["argv"],
                           "RootOriginalIssuerOrigin")
            self.receipt["original_observation"] = self.original
            self.ready = self.exchange(None, deadline=startup_end)
            inventory.closed(self.ready, {"schema", "public_spki", "key_sha256"})
            bridge.require(self.ready["schema"] == "cigar.original-issuer-ready.v1", "IssuerReadyProfile")
        except BaseException as error:
            self.failed = True
            self.receipt["primary"] = type(error).__name__ + ":" + str(error)[:128]
            self.dispose()
            raise bridge.OwnedFailure(self.receipt["primary"], self.receipt) from error


def read_native_policy(path: Path, policy_sha256: str, end: float) -> dict[str, Any]:
    result = read_public_json({"path": str(path), "bytes": path.stat().st_size,
        "sha256": checksum(policy_sha256)}, end)
    require(path.stat().st_uid == os.getuid() and stat.S_IMODE(path.stat().st_mode) == 0o600,
            "RootPrivateClosedPolicy")
    inventory.closed(result, {"schema", "scope", "acceptance_enabled", "platform", "provider",
        "provider_identity", "node", "verifier", "sources", "inventories", "allowed", "started_ns",
        "expiry_ns", "max_requests", "backend"})
    require(result["schema"] == POLICY_SCHEMA, "OriginalNativePolicyVersion")
    return result

def run_native_verifier(backend: dict[str, Any], body: bytes, *, timeout: float) -> tuple[bytes, dict[str, Any]]:
    end = caller_deadline(time.monotonic() + timeout)
    checked_backend(backend, end)
    runtime = backend["runtime"]
    argv = [runtime["path"], "--verify-v1"]
    def original(child: subprocess.Popen[bytes]) -> dict[str, Any]:
        observed = observer.observe(child.pid, original_deadline=end)
        require(observed["pid"] == child.pid and observed["executable"] == runtime
            and observed["argv"] == argv, "OriginalNativeVerifierKernelOrigin")
        return observed
    output, receipt = bridge.run_owned(argv, body, timeout=min(5, end-time.monotonic()), observe_before_input=original)
    try:
        checked_backend(backend, end)
    except BaseException as error:
        raise OwnedFailure("OriginalNativeVerifierPostCheck:" + type(error).__name__, receipt, output) from error
    receipt["backend"] = BACKEND_SCHEMA
    return output, receipt

class NativePinnedVerifier(bridge.RootPinnedVerifier):
    """Observation-only bridge. Never connect this object as an acceptance bool."""
    def __init__(self, policy_path: Path, *, policy_sha256: str, key_sha256: str,
                 bootstrap: dict[str, Any], deadline: float | None = None) -> None:
        require(sys.platform in ("darwin", "linux"), "RootVerifierPlatformUnsupported")
        end = caller_deadline(deadline)
        self.policy_path = policy_path
        self.policy_sha256, self.key_sha256 = checksum(policy_sha256), checksum(key_sha256)
        self.policy = read_native_policy(policy_path, policy_sha256, end)
        policy = self.policy
        self.backend = checked_backend(policy["backend"], end)
        require(policy["schema"] == POLICY_SCHEMA
                and policy["scope"] == "signed-observation-only" and policy["acceptance_enabled"] is False
                and policy["platform"] == sys.platform, "AcceptancePolicyStillUnavailable")
        require(0 < ns(policy["expiry_ns"]) - ns(policy["started_ns"]) <= 30000000000, "RootPolicyLease")
        inventory.integer(policy["max_requests"], 1, 128)
        for name in ("provider", "node", "verifier"):
            descriptor(policy[name])
        original = identity(policy["provider_identity"])
        require(original["executable"] == self.backend["runtime"] and original["argv"] == [self.backend["runtime"]["path"], "--issuer-v1"],
                "RootOriginalProviderOrigin")
        require(policy["verifier"]["path"] == str(Path(__file__).resolve().with_name("provider_verify.mjs")),
                "RootActualVerifierSource")
        require(type(policy["sources"]) is list and 0 < len(policy["sources"]) <= 32, "RootSourceClosure")
        for row in policy["sources"]:
            descriptor(row)
        paths = [row["path"] for row in policy["sources"]]
        required = set()
        for module in (inventory, lineage, observer, process_observer, endurance_clock_evidence):
            source_path = module.__file__
            if type(source_path) is not str:
                raise ValueError("RootActualHelperSourceRequired")
            required.add(str(Path(source_path).resolve()))
        required |= {str(Path(__file__).resolve()), policy["provider"]["path"], policy["verifier"]["path"],
                     self.backend["runtime"]["path"], self.backend["build"]["path"],
                     *(pin["path"] for pin in self.backend["sources"])}
        require(len(set(paths)) == len(paths) and required.issubset(paths), "RootActualHelperClosure")
        require(type(policy["allowed"]) is list and 0 < len(policy["allowed"]) <= 32, "RootEnrollmentRequired")
        for enrolled in policy["allowed"]:
            candidate = {**enrolled, "schema": "cigar.child-authentication-request.v2", "nonce": "a" * 64,
                         "started_ns": policy["started_ns"], "expiry_ns": policy["expiry_ns"]}
            inventory.closed(enrolled, set(request_binding(request(candidate))))
            require(enrolled["inventories"] == policy["inventories"]
                    and enrolled["child"]["boot"] == original["boot"], "RootEnrollmentInventoryBoot")
        packet = inventory.closed(bootstrap, {"schema", "scope", "acceptance_enabled", "policy_sha256",
                                             "key_sha256", "public_spki", "provider_identity"})
        require(packet["schema"] == "cigar.root-public-observation-bootstrap.v1"
                and packet["scope"] == policy["scope"] and packet["acceptance_enabled"] is False
                and packet["policy_sha256"] == policy_sha256 and packet["key_sha256"] == key_sha256
                and packet["provider_identity"] == original, "OutOfBandBootstrapMismatch")
        require(type(packet["public_spki"]) is str and len(packet["public_spki"]) <= 1024, "RootPublicKeyBound")
        key = base64.b64decode(packet["public_spki"], validate=True)
        require(base64.b64encode(key).decode() == packet["public_spki"]
                and hashlib.sha256(key).hexdigest() == key_sha256, "OutOfBandPublicKeyPin")
        self.bootstrap = decode(canonical(packet))
        self.used: set[str] = set()
        self.attempts = 0
        self.revalidate_original_provider(end, "RootLiveOriginalProviderMismatch")
        self.check_clock(end)

    def check_clock(self, end: float) -> int:
        inventory.deadline(end)
        now = time.monotonic_ns()
        require(ns(self.policy["started_ns"]) <= now < ns(self.policy["expiry_ns"]), "RootOriginalPolicyExpired")
        return now

    def revalidate(self, end: float) -> None:
        require(read_native_policy(self.policy_path, self.policy_sha256, end) == self.policy, "RootPolicyDrift")
        for row in [self.backend["runtime"], self.policy["provider"], self.policy["verifier"], *self.policy["sources"]]:
            require(binding(Path(row["path"]), end) == row, "RootOriginDrift")


    def revalidate_original_provider(self, end: float, identity_error: str) -> None:
        """Fresh provider observation joins one full registered Node body read."""
        inventory.deadline(end)
        require(read_native_policy(self.policy_path, self.policy_sha256, end) == self.policy, "RootPolicyDrift")
        node = self.backend["runtime"]
        node_path = Path(node["path"])
        require(node_path.is_absolute() and node_path.resolve(strict=True) == node_path
                and not node_path.is_symlink(), "RootCanonicalSource")
        before = inventory.identity(node_path.lstat())
        for row in [self.policy["provider"], self.policy["verifier"], *self.policy["sources"]]:
            if row != node:
                require(binding(Path(row["path"]), end) == row, "RootOriginDrift")
        original = self.policy["provider_identity"]
        observed = identity_fields(observer.observe(original["pid"], original_deadline=end))
        require(observed == original and observed["executable"] == node, identity_error)
        require(inventory.identity(node_path.lstat()) == before, "RootSourcePathDrift")
        inventory.deadline(end)

    def joint_requested_boundary(self, requested: dict[str, Any], end: float, *,
                                 provider_required: bool) -> dict[str, Any]:
        """Fresh Node-only verification boundary; no cross-boundary byte reuse."""
        inventory.deadline(end)
        require(read_native_policy(self.policy_path, self.policy_sha256, end) == self.policy, "RootPolicyDrift")
        node = self.backend["runtime"]
        node_path = Path(node["path"])
        require(node_path.is_absolute() and node_path.resolve(strict=True) == node_path
                and not node_path.is_symlink(), "RootCanonicalSource")
        before = inventory.identity(node_path.lstat())
        for row in [self.policy["provider"], self.policy["verifier"], *self.policy["sources"]]:
            if row != node:
                require(binding(Path(row["path"]), end) == row, "RootOriginDrift")
        if not provider_required:
            require(binding(Path(requested["registration"]["path"]), end) == requested["registration"], "OriginalRegistrationDrift")
        original = self.policy["provider_identity"]
        observed, provider = lineage.observe_lineage_with_peer(
            requested["child"]["pid"], requested["parent"]["pid"], original["pid"],
            original_deadline=end)
        require(identity_fields(provider) == original and provider["executable"] == node,
                "RootProviderIdentityDrift")
        require(inventory.identity(node_path.lstat()) == before, "RootSourcePathDrift")
        inventory.deadline(end)
        return observed

    def verify(self, envelope: dict[str, Any], value: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
        end = caller_deadline(deadline)
        requested = request(value)
        require(requested["nonce"] not in self.used and self.attempts < self.policy["max_requests"], "OriginalNonceReplayOrCount")
        self.used.add(requested["nonce"])
        self.attempts += 1
        require(request_binding(requested) in self.policy["allowed"], "RootRoleEnrollmentMismatch")
        require(requested["inventories"] == self.policy["inventories"], "RootInventorySubstitution")
        now = self.check_clock(end)
        require(ns(self.policy["started_ns"]) <= ns(requested["started_ns"]) <= now
                and now < ns(requested["expiry_ns"]) <= ns(self.policy["expiry_ns"]), "OriginalRequestExpired")
        joint_node_boundary = len({requested["child"]["pid"], requested["parent"]["pid"],
                                   self.policy["provider_identity"]["pid"]}) == 3
        if joint_node_boundary:
            observed = self.joint_requested_boundary(requested, end, provider_required=False)
        else:
            self.revalidate(end)
            require(binding(Path(requested["registration"]["path"]), end) == requested["registration"], "OriginalRegistrationDrift")
            observed = lineage.observe_lineage(requested["child"]["pid"], requested["parent"]["pid"], original_deadline=end)
        for name in ("child", "parent"):
            require(identity_fields(observed[name]) == requested[name], "OriginalRequestIdentityMismatch")
        inventories = []
        for pin in requested["inventories"]:
            inventory.deadline(end)
            inventories.append(inventory.verify_inventory(pin, timeout_seconds=5, original_deadline=end))
        now = self.check_clock(end)
        body = canonical({"envelope": envelope, "request": requested, "public_spki": self.bootstrap["public_spki"],
                          "policy_sha256": self.policy_sha256, "key_sha256": self.key_sha256, "now_ns": str(now),
                          "expected_runtime": self.backend["runtime"]})
        try:
            output, receipt = run_native_verifier(self.backend, body,
                                          timeout=min(5, end - time.monotonic()))
        except OwnedFailure as error:
            # Exact public packet formed above, not a reconstruction of a lost signature.
            # Retention adds no work authority and makes no confirmed-delivery inference.
            error.original_verifier_packet = body
            error.receipt["verifier_packet"] = {"bytes": len(body),
                "sha256": hashlib.sha256(body).hexdigest(), "delivery": "attempted",
                "input_started": error.receipt.get("input_started") is True}
            raise
        result = inventory.closed(decode(output), {"schema", "scope", "acceptance_enabled", "request_sha256", "policy_sha256", "key_sha256"})
        require(result == {"schema": "cigar.root-signed-observation-verified.v1", "scope": "signed-observation-only",
            "acceptance_enabled": False, "request_sha256": hashlib.sha256(canonical(requested)).hexdigest(),
            "policy_sha256": self.policy_sha256, "key_sha256": self.key_sha256}, "OriginalVerifierReplyMismatch")
        if joint_node_boundary:
            final = self.joint_requested_boundary(requested, end, provider_required=True)
        else:
            self.revalidate_original_provider(end, "RootProviderIdentityDrift")
            final = lineage.observe_lineage(requested["child"]["pid"], requested["parent"]["pid"], original_deadline=end)
        for name in ("child", "parent"):
            require(identity_fields(final[name]) == requested[name], "OriginalRequestIdentityDrift")
        require(self.check_clock(end) < ns(requested["expiry_ns"]), "OriginalRequestExpired")
        return {**result, "receipt": receipt, "lineage": final, "inventories": inventories}
