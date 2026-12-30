"""ROOT-pinned signed observation bridge; acceptance remains unavailable.

ROOT policy/key pins are separate API arguments, never request-selected paths.
A valid signature authenticates the pinned issuer's observation envelope only;
it proves neither publisher provenance nor physical isolation.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
from typing import Any
from collections.abc import Callable

import endurance_clock_evidence
import process_observer
import provider_inventory as inventory
import provider_lineage as lineage
import provider_process as observer

LIMIT = 65536


def canonical(value: Any) -> bytes:
    def walk(item: Any, depth: int = 0) -> None:
        if depth > 12:
            raise ValueError("CanonicalDepth")
        if item is None or type(item) is bool:
            return
        if type(item) is int and abs(item) <= 2**53 - 1:
            return
        if type(item) is str and len(item) <= 8192 and all(32 <= ord(char) <= 126 for char in item):
            return
        if type(item) is list and len(item) <= 8192:
            for member in item:
                walk(member, depth + 1)
            return
        if type(item) is dict and len(item) <= 64:
            for key, member in item.items():
                if type(key) is not str or not re.fullmatch(r"[a-z][a-z0-9_]*", key):
                    raise ValueError("CanonicalKey")
                walk(member, depth + 1)
            return
        raise ValueError("CanonicalType")
    walk(value)
    body = (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode()
    if len(body) > LIMIT:
        raise ValueError("CanonicalBound")
    return body


def decode(body: bytes) -> Any:
    if len(body) > LIMIT:
        raise ValueError("FrameBound")
    value = json.loads(body)
    if canonical(value) != body:
        raise ValueError("CanonicalEncodingRequired")
    return value


class OwnedFailure(ValueError):
    def __init__(self, code: str, receipt: dict[str, Any], stdout: bytes = b"", stderr: bytes = b"") -> None:
        super().__init__(code)
        self.receipt = receipt
        self.stdout = stdout
        self.stderr = stderr
        # Public exact attempted verifier packet; absent for failures before formation.
        self.original_verifier_packet: bytes | None = None


def run_owned(argv: list[str], body: bytes, *, timeout: float = 1.0, maximum: int = LIMIT,
              observe_before_input: Callable[[subprocess.Popen[bytes]], dict[str, Any]] | None = None) -> tuple[bytes, dict[str, Any]]:
    """Nonblocking bounded pipes; retain original unreaped private-group ownership."""
    if not argv or not Path(argv[0]).is_absolute() or type(timeout) not in (int, float) or not 0 < timeout <= 5 or len(body) > LIMIT:
        raise ValueError("OwnedCommand")
    deadline = time.monotonic() + timeout
    child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True, env={"PATH": "/usr/bin:/bin", "LANG": "C", "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"})
    receipt: dict[str, Any] = {"argv": argv, "pid": child.pid, "returncode": None, "cleanup_complete": False,
                              "cleanup_errors": [], "primary": None, "deadline_ns": str(int(deadline * 1000000000))}
    assert child.stdin is not None and child.stdout is not None and child.stderr is not None
    stdout, stderr = bytearray(), bytearray()
    offset = 0
    try:
        receipt["input_started"] = False
        if observe_before_input is not None:
            receipt["original_observation"] = observe_before_input(child)
        with selectors.DefaultSelector() as observer:
            for stream in (child.stdin, child.stdout, child.stderr):
                os.set_blocking(stream.fileno(), False)
            observer.register(child.stdin, selectors.EVENT_WRITE, "input")
            observer.register(child.stdout, selectors.EVENT_READ, "output")
            observer.register(child.stderr, selectors.EVENT_READ, "error")
            while observer.get_map():
                if time.monotonic() >= deadline:
                    raise ValueError("OwnedDeadline")
                for key, _ in observer.select(min(0.05, max(0, deadline - time.monotonic()))):
                    if key.data == "input":
                        if offset < len(body):
                            if not receipt["input_started"]:
                                receipt["input_started_ns"] = str(time.monotonic_ns())
                            receipt["input_started"] = True
                            offset += os.write(key.fd, body[offset:offset + 4096])
                        if offset == len(body):
                            observer.unregister(key.fd)
                            child.stdin.close()
                        continue
                    chunk = os.read(key.fd, 4096)
                    if not chunk:
                        observer.unregister(key.fileobj)
                    else:
                        target = stdout if key.data == "output" else stderr
                        if len(target) + len(chunk) > maximum:
                            raise ValueError("OwnedOutputBound")
                        target.extend(chunk)
            receipt["returncode"] = child.wait(timeout=max(0.001, deadline - time.monotonic()))
            if child.returncode != 0:
                raise ValueError("OwnedCommandFailed")
    except BaseException as error:
        receipt["primary"] = type(error).__name__ + ":" + str(error)[:128]
    finally:
        if child.returncode is None:
            try:
                # Unreaped original child reserves this private process-group number.
                try:
                    if os.getpgid(child.pid) != child.pid:
                        raise ValueError("OriginalPrivateGroupRequired")
                except ProcessLookupError:
                    pass
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            except (OSError, ValueError) as error:
                receipt["cleanup_errors"].append(type(error).__name__)
            try:
                receipt["returncode"] = child.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired) as error:
                receipt["cleanup_errors"].append(type(error).__name__)
        for stream in (child.stdin, child.stdout, child.stderr):
            try:
                stream.close()
            except OSError as error:
                receipt["cleanup_errors"].append(type(error).__name__)
        receipt.update(stdout_bytes=len(stdout), stderr_bytes=len(stderr),
            stdout_sha256=hashlib.sha256(stdout).hexdigest(), stderr_sha256=hashlib.sha256(stderr).hexdigest())
        receipt["cleanup_complete"] = child.returncode is not None and not receipt["cleanup_errors"]
    if receipt["primary"] or not receipt["cleanup_complete"]:
        raise OwnedFailure(receipt["primary"] or "OwnedCleanupUncertain", receipt, bytes(stdout), bytes(stderr))
    return bytes(stdout), receipt


def require(condition: object, code: str) -> None:
    if not condition:
        raise ValueError(code)


def checksum(value: Any) -> str:
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None, "RootDigestRequired")
    return str(value)


def ns(value: Any) -> int:
    require(type(value) is str and re.fullmatch(r"[1-9][0-9]{0,18}", value) is not None,
            "OriginalClockRequired")
    result = int(value)
    require(result < 2**63, "OriginalClockRequired")
    return result


def descriptor(value: Any) -> dict[str, Any]:
    row = inventory.closed(value, {"path", "bytes", "sha256"})
    require(type(row["path"]) is str and 0 < len(row["path"]) <= 4096
            and Path(row["path"]).is_absolute(), "RootSourcePathRequired")
    inventory.integer(row["bytes"], 0, inventory.MAX_RUNTIME_FILE)
    checksum(row["sha256"])
    canonical(row)
    return row


def identity(value: Any) -> dict[str, Any]:
    row = inventory.closed(value, {"pid", "birth", "executable", "argv", "boot"})
    inventory.integer(row["pid"], 1, 2**31 - 1)
    checksum(row["birth"])
    descriptor(row["executable"])
    require(type(row["argv"]) is list and 0 < len(row["argv"]) <= 32
            and all(type(arg) is str and 0 < len(arg) <= 8192 for arg in row["argv"]),
            "OriginalArgvRequired")
    require(type(row["boot"]) is str and re.fullmatch(r"[a-fA-F0-9-]{36}", row["boot"]) is not None,
            "OriginalBootRequired")
    canonical(row)
    return row


def identity_fields(value: dict[str, Any]) -> dict[str, Any]:
    return identity({name: value[name] for name in ("pid", "birth", "executable", "argv", "boot")})


def request(value: Any) -> dict[str, Any]:
    row = inventory.closed(value, {"schema", "registration", "case", "role", "ordinal", "child", "parent",
                                   "nonce", "started_ns", "expiry_ns", "inventories"})
    require(row["schema"] == "cigar.child-authentication-request.v2", "VersionedObservationRequestRequired")
    descriptor(row["registration"])
    checksum(row["case"])
    checksum(row["nonce"])
    require(row["role"] in ("actor", "resource-monitor", "protocol", "native-initial", "native-maintenance",
                            "native-final", "compactor-preflight", "compactor-copy"), "OriginalRoleRequired")
    inventory.integer(row["ordinal"], 0, 100000)
    identity(row["child"])
    identity(row["parent"])
    require(row["child"]["pid"] != row["parent"]["pid"] and row["child"]["boot"] == row["parent"]["boot"],
            "OriginalLineageRequired")
    require(0 < ns(row["expiry_ns"]) - ns(row["started_ns"]) <= 30000000000, "OriginalLeaseBound")
    require(type(row["inventories"]) is list and 0 < len(row["inventories"]) <= 16, "RootInventoryClosure")
    for pin in row["inventories"]:
        inventory.closed(pin, {"path", "bytes", "sha256", "profile"})
        descriptor({name: pin[name] for name in ("path", "bytes", "sha256")})
        require(pin["profile"] == "cigar.provider-inventory-profile.v1" and 0 < pin["bytes"] <= inventory.MAX_MANIFEST,
                "RootInventoryProfile")
    require(len({pin["path"] for pin in row["inventories"]}) == len(row["inventories"]), "DuplicateRootInventory")
    return inventory.closed(decode(canonical(row)), set(row))


def request_binding(value: dict[str, Any]) -> dict[str, Any]:
    return {name: value[name] for name in ("registration", "case", "role", "ordinal", "child", "parent", "inventories")}


def binding(path: Path, end: float) -> dict[str, Any]:
    require(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(), "RootCanonicalSource")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        count, digest = inventory.file_hash(fd, inventory.MAX_RUNTIME_FILE, end)
        require(inventory.identity(before) == inventory.identity(path.lstat()), "RootSourcePathDrift")
        inventory.deadline(end)
        return {"path": str(path), "bytes": count, "sha256": digest}
    finally:
        os.close(fd)


def read_policy(path: Path, policy_sha256: str, end: float) -> dict[str, Any]:
    checksum(policy_sha256)
    require(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(), "RootCanonicalPolicy")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and stat.S_IMODE(before.st_mode) == 0o600 and 0 < before.st_size <= LIMIT,
                "RootPrivateClosedPolicy")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(LIMIT + 1)
        require(len(raw) == before.st_size and hashlib.sha256(raw).hexdigest() == policy_sha256,
                "OutOfBandRootPolicyPin")
        require(inventory.identity(before) == inventory.identity(os.fstat(fd))
                and inventory.identity(before) == inventory.identity(path.lstat()), "RootPolicyReadDrift")
        inventory.deadline(end)
        result = decode(raw)
        return inventory.closed(result, {"schema", "scope", "acceptance_enabled", "platform", "provider",
            "provider_identity", "node", "verifier", "sources", "inventories", "allowed", "started_ns",
            "expiry_ns", "max_requests"})
    finally:
        os.close(fd)


CAPSULE_DRIVER = 'import{createHash}from"node:crypto";const a=process.argv.slice(1);if(a.length!==2||!(/^[a-f0-9]{64}$/).test(a[0])||!(/^[1-9][0-9]{0,4}$/).test(a[1]))throw Error("ClosedCapsuleArgv");let c=[],z=0;for await(const v of process.stdin){z+=v.length;if(z>65536)throw Error("CapsuleFrameBound");c.push(v)}const b=Buffer.concat(c);if(b.length<4)throw Error("CapsuleFrame");const n=b.readUInt32BE();if(n<1||n>10240||n!==Number(a[1])||b.length<=4+n)throw Error("CapsuleLength");const p=b.subarray(4,4+n);if(createHash("sha256").update(p).digest("hex")!==a[0])throw Error("CapsulePin");globalThis.__cigar_root_packet=b.subarray(4+n);await import("data:text/javascript;base64,"+p.toString("base64"));'
MAX_CAPSULE = 10240


def load_capsule(pin: dict[str, Any], end: float) -> bytes:
    descriptor(pin)
    path = Path(pin["path"])
    require(path.resolve(strict=True) == path and not path.is_symlink(), "CanonicalCapsuleSource")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size == pin["bytes"]
                and 0 < before.st_size <= MAX_CAPSULE, "PinnedCapsuleBound")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            body = stream.read(MAX_CAPSULE + 1)
        require(len(body) == before.st_size and hashlib.sha256(body).hexdigest() == pin["sha256"]
                and inventory.identity(before) == inventory.identity(os.fstat(fd))
                and inventory.identity(before) == inventory.identity(path.lstat()), "PinnedCapsuleReadDrift")
        body.decode("ascii", errors="strict")
        inventory.deadline(end)
        return body
    finally:
        os.close(fd)


def run_capsule(node: dict[str, Any], program: dict[str, Any], capsule: bytes, body: bytes,
                *, timeout: float = 5) -> tuple[bytes, dict[str, Any]]:
    descriptor(node)
    descriptor(program)
    require(0 < len(capsule) <= MAX_CAPSULE and len(capsule) == program["bytes"]
            and hashlib.sha256(capsule).hexdigest() == program["sha256"], "PinnedInMemoryCapsule")
    require(type(timeout) in (int, float) and 0 < timeout <= 5, "CapsuleOriginalDeadline")
    argv = [node["path"], "--input-type=module", "--eval", CAPSULE_DRIVER, "--", program["sha256"], str(len(capsule))]
    require(len(argv) <= 32 and all(len(arg) <= 8192 for arg in argv)
            and sum(len(arg.encode("ascii")) + 1 for arg in argv) + len(node["path"]) + 16 < 16384,
            "ObservableCapsuleArgvBound")
    framed = len(capsule).to_bytes(4, "big") + capsule + body
    require(0 < len(body) and len(framed) <= LIMIT, "ClosedCapsuleFrameBound")
    end = time.monotonic() + timeout
    info = Path(node["path"]).lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.getuid())
            and not stat.S_IMODE(info.st_mode) & 0o022, "RootOwnedNodeRuntimeRequired")
    require(binding(Path(node["path"]), end) == node, "PinnedCapsuleNodeOrigin")
    def original(child: subprocess.Popen[bytes]) -> dict[str, Any]:
        observed = observer.observe(child.pid, original_deadline=end)
        require(observed["pid"] == child.pid and observed["executable"] == node and observed["argv"] == argv,
                "OriginalCapsuleKernelOrigin")
        inventory.deadline(end)
        return observed
    try:
        remaining = end - time.monotonic()
        require(remaining > 0, "CapsuleOriginalDeadline")
        output, receipt = run_owned(argv, framed, timeout=remaining, observe_before_input=original)
    except OwnedFailure as error:
        error.receipt.update(capsule_sha256=program["sha256"], capsule_bytes=len(capsule),
                             mutable_program_path_executed=False)
        raise
    receipt["capsule_sha256"] = program["sha256"]
    receipt["capsule_bytes"] = len(capsule)
    receipt["mutable_program_path_executed"] = False
    try:
        require(binding(Path(node["path"]), end) == node, "OriginalCapsuleNodeDrift")
        inventory.deadline(end)
    except Exception as error:
        raise OwnedFailure("OriginalCapsulePostCheck:" + str(error), receipt, output) from error
    return output, receipt


def caller_deadline(value: float | None) -> float:
    end = time.monotonic() + 5
    if value is not None:
        require(type(value) in (int, float) and 0 < value < float("inf"), "OriginalCallerDeadline")
        end = min(end, value)
    inventory.deadline(end)
    return end


class RootPinnedVerifier:
    """Observation-only bridge. Never connect this object as an acceptance bool."""
    def __init__(self, policy_path: Path, *, policy_sha256: str, key_sha256: str,
                 bootstrap: dict[str, Any], deadline: float | None = None) -> None:
        require(sys.platform in ("darwin", "linux"), "RootVerifierPlatformUnsupported")
        end = caller_deadline(deadline)
        self.policy_path = policy_path
        self.policy_sha256, self.key_sha256 = checksum(policy_sha256), checksum(key_sha256)
        self.policy = read_policy(policy_path, policy_sha256, end)
        policy = self.policy
        require(policy["schema"] == "cigar.root-signed-observation-policy.v1"
                and policy["scope"] == "signed-observation-only" and policy["acceptance_enabled"] is False
                and policy["platform"] == sys.platform, "AcceptancePolicyStillUnavailable")
        require(0 < ns(policy["expiry_ns"]) - ns(policy["started_ns"]) <= 30000000000, "RootPolicyLease")
        inventory.integer(policy["max_requests"], 1, 128)
        for name in ("provider", "node", "verifier"):
            descriptor(policy[name])
        original = identity(policy["provider_identity"])
        require(original["executable"] == policy["node"] and original["argv"] == [policy["node"]["path"], policy["provider"]["path"]],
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
        required |= {str(Path(__file__).resolve()), policy["provider"]["path"], policy["verifier"]["path"]}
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
        require(read_policy(self.policy_path, self.policy_sha256, end) == self.policy, "RootPolicyDrift")
        for row in [self.policy["node"], self.policy["provider"], self.policy["verifier"], *self.policy["sources"]]:
            require(binding(Path(row["path"]), end) == row, "RootOriginDrift")


    def revalidate_original_provider(self, end: float, identity_error: str) -> None:
        """Fresh provider observation joins one full registered Node body read."""
        inventory.deadline(end)
        require(read_policy(self.policy_path, self.policy_sha256, end) == self.policy, "RootPolicyDrift")
        node = self.policy["node"]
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
        require(read_policy(self.policy_path, self.policy_sha256, end) == self.policy, "RootPolicyDrift")
        node = self.policy["node"]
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
                          "expected_node": self.policy["node"], "expected_verifier": self.policy["verifier"]})
        capsule = load_capsule(self.policy["verifier"], end)
        try:
            output, receipt = run_capsule(self.policy["node"], self.policy["verifier"], capsule, body,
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
