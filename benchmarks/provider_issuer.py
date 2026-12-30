"""ROOT-owned original issuer; no request-selected executable or physical authority."""
from __future__ import annotations

import math
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
import threading
import time
from typing import Any, cast

import provider_inventory as inventory
import provider_lineage as lineage
import provider_process as observer
import provider_signed_bridge as bridge


class OriginalIssuer:
    """One original handle, one enrollment, sticky failure; never respawn or retry."""
    def __init__(self, *, node: dict[str, Any], program: dict[str, Any], deadline: float | None = None,
                 shared_cleanup_budget: bool = False) -> None:
        bridge.require(sys.platform in ("darwin", "linux"), "IssuerUnsupportedPlatform")
        bridge.require(type(shared_cleanup_budget) is bool, "OriginalIssuerCleanupProfileRequired")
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
                        for pin in (node, program, verifier_pin)]
        self.revalidate(startup_end)
        self.child = subprocess.Popen([node["path"], program["path"]], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "TZ": "UTC"})
        self.receipt.update(pid=self.child.pid, argv=[node["path"], program["path"]])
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

    def revalidate(self, end: float) -> None:
        for pin, identity in self.origins:
            path = Path(pin["path"])
            info = path.lstat()
            bridge.require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.getuid())
                and not stat.S_IMODE(info.st_mode) & 0o022
                and inventory.identity(info) == identity
                and bridge.binding(path, end) == pin
                and inventory.identity(path.lstat()) == identity, "RootIssuerSourceOrRuntimeDrift")
        inventory.deadline(end)


    def revalidate_original_input(self, end: float) -> None:
        """Obtain one fresh full issuer executable hash at this input boundary."""
        inventory.deadline(end)
        bridge.require(self.origins[0][0] == self.node, "RootIssuerRuntimeOriginRequired")
        for pin, identity in self.origins:
            path = Path(pin["path"])
            info = path.lstat()
            bridge.require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.getuid())
                and not stat.S_IMODE(info.st_mode) & 0o022
                and inventory.identity(info) == identity, "RootIssuerSourceOrRuntimeDrift")
            if pin != self.node:
                bridge.require(bridge.binding(path, end) == pin, "RootIssuerSourceOrRuntimeDrift")
        actual = bridge.identity_fields(observer.observe(self.child.pid, original_deadline=end))
        bridge.require(actual == self.original and actual["executable"] == self.node,
                       "IssuerOriginalIdentityDrift")
        for pin, identity in self.origins:
            bridge.require(inventory.identity(Path(pin["path"]).lstat()) == identity,
                           "RootIssuerSourceOrRuntimeDrift")
        inventory.deadline(end)

    def joint_requested_boundary(self, request: dict[str, Any], end: float, *,
                                 require_enrolled: bool = False) -> dict[str, Any]:
        """Fresh singleton request entry; no binding survives this boundary."""
        child, parent = ((request.get("child"), request.get("parent"))
                         if type(request) is dict else (None, None))
        joint = (type(child) is dict and type(parent) is dict
                 and type(child.get("pid")) is int and type(parent.get("pid")) is int
                 and 0 < child["pid"] < 2**31 and 0 < parent["pid"] < 2**31
                 and type(self.child.pid) is int and 0 < self.child.pid < 2**31
                 and len({child["pid"], parent["pid"], self.child.pid}) == 3
                 and parent.get("executable") == self.node)
        if not joint:
            self.revalidate(end)
            bridge.request(request)
            if require_enrolled:
                bridge.require(self.enrolled, "IssuerRootEnrollmentRequired")
            return lineage.observe_lineage(request["child"]["pid"], request["parent"]["pid"],
                                           original_deadline=end)
        inventory.deadline(end)
        bridge.require(bool(self.origins) and self.origins[0][0] == self.node, "RootIssuerRuntimeOriginRequired")
        for pin, identity in self.origins:
            path = Path(pin["path"])
            info = path.lstat()
            bridge.require(path.is_absolute() and path.resolve(strict=True) == path
                and not path.is_symlink() and stat.S_ISREG(info.st_mode)
                and info.st_uid in (0, os.getuid()) and not stat.S_IMODE(info.st_mode) & 0o022
                and inventory.identity(info) == identity, "RootIssuerSourceOrRuntimeDrift")
            if pin != self.node:
                bridge.require(bridge.binding(path, end) == pin, "RootIssuerSourceOrRuntimeDrift")
        bridge.request(request)
        if require_enrolled:
            bridge.require(self.enrolled, "IssuerRootEnrollmentRequired")
        observed, issuer = lineage.observe_lineage_with_peer(
            request["child"]["pid"], request["parent"]["pid"], self.child.pid,
            original_deadline=end)
        actual = bridge.identity_fields(issuer)
        bridge.require(actual == self.original and actual["executable"] == self.node,
                       "IssuerOriginalIdentityDrift")
        for pin, identity in self.origins:
            path = Path(pin["path"])
            info = path.lstat()
            bridge.require(path.resolve(strict=True) == path and not path.is_symlink()
                and stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.getuid())
                and not stat.S_IMODE(info.st_mode) & 0o022
                and inventory.identity(info) == identity, "RootIssuerSourceOrRuntimeDrift")
        inventory.deadline(end)
        return observed

    def exchange(self, packet: dict[str, Any] | None, *, deadline: float | None = None) -> dict[str, Any]:
        bridge.require(not self.failed and not self.closed, "IssuerStickyClosed")
        end = min(self.end, time.monotonic() + 5) if deadline is None else min(self.end, deadline)
        body = b"" if packet is None else bridge.canonical(packet)
        bridge.require(len(body) <= bridge.LIMIT, "IssuerFrameBound")
        offset = 0
        assert self.child.stdin is not None and self.child.stdout is not None and self.child.stderr is not None
        try:
            if packet is None:
                self.revalidate(end)
            else:
                self.revalidate_original_input(end)
            bridge.require(not self.buffer, "IssuerTrailingFrame")
            if packet is not None:
                try:
                    stale = os.read(self.child.stdout.fileno(), 1)
                except BlockingIOError:
                    stale = None
                bridge.require(stale is None, "IssuerObservableTrailingOutputOrEOF")
            with selectors.DefaultSelector() as selected:
                selected.register(self.child.stdout, selectors.EVENT_READ, "stdout")
                selected.register(self.child.stderr, selectors.EVENT_READ, "stderr")
                if body:
                    selected.register(self.child.stdin, selectors.EVENT_WRITE, "stdin")
                while True:
                    inventory.deadline(end)
                    for key, _ in selected.select(min(0.05, max(0, end - time.monotonic()))):
                        if key.data == "stdin":
                            offset += os.write(key.fd, body[offset:offset + 4096])
                            if offset == len(body):
                                selected.unregister(key.fileobj)
                            continue
                        chunk = os.read(key.fd, 4096)
                        bridge.require(bool(chunk), "IssuerOriginalEOF")
                        target = self.buffer if key.data == "stdout" else self.stderr
                        bridge.require(len(target) + len(chunk) <= bridge.LIMIT, "IssuerOutputBound")
                        target.extend(chunk)
                        if key.data == "stdout" and b"\n" in self.buffer:
                            bridge.require(offset == len(body) and self.buffer.count(10) == 1
                                and self.buffer.endswith(b"\n"), "IssuerResponseOrder")
                            reply = bridge.decode(bytes(self.buffer))
                            self.buffer.clear()
                            self.revalidate(end)
                            inventory.deadline(end)
                            self.records.append({"request": packet, "reply": reply,
                                "received_ns": str(time.monotonic_ns()), "original_pid": self.child.pid})
                            bridge.require(type(reply) is dict, "IssuerClosedReply")
                            return cast(dict[str, Any], reply)
        except BaseException as error:
            self.failed = True
            self.receipt["primary"] = type(error).__name__ + ":" + str(error)[:128]
            self.dispose()
            raise

    def enroll(self, *, policy_sha256: str, requests: list[dict[str, Any]], expiry_ns: str, deadline: float | None = None) -> dict[str, Any]:
        try:
            end = min(self.end, bridge.caller_deadline(deadline))
            bridge.require(not self.enrolled, "IssuerEnrollmentAlreadyCommitted")
            bridge.require(type(requests) is list and 0 < len(requests) <= 128, "IssuerEnrollmentBound")
            singleton = len(requests) == 1
            first = self.joint_requested_boundary(requests[0], end) if singleton else None
            if not singleton:
                self.revalidate(end)
            for request in requests:
                inventory.deadline(end)
                if singleton:
                    assert first is not None
                    observed = first
                else:
                    bridge.request(request)
                    observed = lineage.observe_lineage(request["child"]["pid"], request["parent"]["pid"], original_deadline=end)
                bridge.require(bridge.identity_fields(observed["child"]) == request["child"]
                    and bridge.identity_fields(observed["parent"]) == request["parent"], "IssuerEnrollmentOriginalLineage")
                inventory.deadline(end)
                for pin in request["inventories"]:
                    inventory.deadline(end)
                    inventory.verify_inventory(pin, timeout_seconds=5, original_deadline=end)
                    inventory.deadline(end)
            self.enrolled = True
            return self.exchange({"operation": "enroll", "policy_sha256": policy_sha256,
                                  "expiry_ns": expiry_ns, "requests": requests}, deadline=end)
        except BaseException as error:
            self.failed = True
            if self.receipt["primary"] is None:
                self.receipt["primary"] = type(error).__name__ + ":" + str(error)[:128]
            self.dispose()
            raise

    def issue(self, request: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
        try:
            return self._issue(request, min(self.end, bridge.caller_deadline(deadline)))
        except BaseException as error:
            self.failed = True
            if self.receipt["primary"] is None:
                self.receipt["primary"] = type(error).__name__ + ":" + str(error)[:128]
            self.dispose()
            raise

    def issue_native_initial(self, request: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
        """Closed diagnostic purpose; enrolled identity supplies every signed native field."""
        try:
            bridge.request(request)
            bridge.require(request["role"] == "native-initial" and request["ordinal"] == 0,
                           "IssuerNativeInitialRoleRequired")
            return self._issue(request, min(self.end, bridge.caller_deadline(deadline)),
                               operation="issue_native_initial")
        except BaseException as error:
            self.failed = True
            if self.receipt["primary"] is None:
                self.receipt["primary"] = type(error).__name__ + ":" + str(error)[:128]
            self.dispose()
            raise

    def _issue(self, request: dict[str, Any], end: float, *, operation: str = "issue") -> dict[str, Any]:
        bridge.require(operation in ("issue", "issue_native_initial"), "IssuerClosedOperation")
        observed = self.joint_requested_boundary(request, end, require_enrolled=True)
        bridge.require(bridge.identity_fields(observed["child"]) == request["child"]
                       and bridge.identity_fields(observed["parent"]) == request["parent"],
                       "IssuerRequestOriginalLineage")
        inventory.deadline(end)
        for pin in request["inventories"]:
            inventory.deadline(end)
            inventory.verify_inventory(pin, timeout_seconds=5, original_deadline=end)
            inventory.deadline(end)
        return self.exchange({"operation": operation, "request": request}, deadline=end)

    def close(self, *, deadline: float | None = None) -> dict[str, Any]:
        end = min(self.end, bridge.caller_deadline(deadline))
        reply = self.exchange({"operation": "close"}, deadline=end)
        bridge.require(reply["schema"] == "cigar.original-issuer-closed.v1", "IssuerClosingProfile")
        self.closed = True
        assert self.child.stdin is not None
        self.child.stdin.close()
        try:
            self.receipt["returncode"] = self.child.wait(timeout=max(0.001, end - time.monotonic()))
            bridge.require(self.child.returncode == 0, "IssuerOriginalClosingTerminal")
        finally:
            self.dispose()
        return self.receipt

    def begin_cleanup(self) -> float:
        """ROOT opt-in: every internal/external cleanup shares its first budget."""
        bridge.require(self.shared_cleanup_budget, "OriginalIssuerSharedCleanupRequired")
        with self._cleanup_lock:
            if self._cleanup_end is None:
                started = time.monotonic_ns()
                end_ns = started + 5_000_000_000
                self._cleanup_end = end_ns / 1_000_000_000
                self.receipt.update(original_cleanup_started_ns=str(started), original_cleanup_deadline_ns=str(end_ns))
            return self._cleanup_end

    def dispose(self, *, original_cleanup_deadline: float | None = None) -> None:
        if original_cleanup_deadline is not None:
            bridge.require(type(original_cleanup_deadline) in (int, float)
                           and math.isfinite(original_cleanup_deadline)
                           and 0 < original_cleanup_deadline <= time.monotonic() + 5,
                           "OriginalIssuerCleanupDeadlineRequired")
        if self.shared_cleanup_budget:
            sticky_end = self.begin_cleanup()
            original_cleanup_deadline = sticky_end if original_cleanup_deadline is None else min(sticky_end, original_cleanup_deadline)
        self.closed = True
        errors = []
        if self.child.returncode is None:
            # A successful original group kill is sticky across a failed wait.
            # Reaping retries do not resend a signal to an exited Darwin group.
            if not self.receipt.get("original_private_group_kill_sent", False):
                try:
                    os.killpg(self.child.pid, signal.SIGKILL)
                    self.receipt["original_private_group_kill_sent"] = True
                except ProcessLookupError:
                    self.receipt["original_private_group_already_gone"] = True
                except OSError as error:
                    errors.append(type(error).__name__)
            try:
                self.child.wait(timeout=5 if original_cleanup_deadline is None else max(0, original_cleanup_deadline - time.monotonic()))
            except (OSError, subprocess.TimeoutExpired) as error:
                errors.append(type(error).__name__)
        for stream in (self.child.stdin, self.child.stdout, self.child.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError as error:
                    errors.append(type(error).__name__)
        self.receipt.update(returncode=self.child.returncode, cleanup_errors=errors,
                            cleanup_complete=self.child.returncode is not None and not errors)
        if self.shared_cleanup_budget:
            attempts = self.receipt.setdefault("original_cleanup_attempts", [])
            if len(attempts) < 16:
                attempts.append({"finished_ns": str(time.monotonic_ns()), "returncode": self.child.returncode,
                                 "cleanup_errors": list(errors), "cleanup_complete": self.receipt["cleanup_complete"]})
            else:
                self.receipt["original_cleanup_attempts_truncated"] = True
