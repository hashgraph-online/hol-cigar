"""Opt-in SDK-free development observer. No acceptance authority is granted."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import selectors
import subprocess
import sys
import time
from typing import Any, Callable, cast

PROFILE = "cigar.development-independent-observer.v1"
MAX_FRAME = 4 * 1024**2
MAX_REQUESTS = 512
ROLE = "protocol-512"


def encoded(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n").encode("utf8")


def closed(value: Any, fields: set[str]) -> dict[str, Any]:
    if type(value) is not dict or set(value) != fields:
        raise ValueError("ObserverClosedEnvelope")
    return cast(dict[str, Any], value)


def decode(raw: bytes) -> dict[str, Any]:
    if not raw.endswith(b"\n") or len(raw) > MAX_FRAME:
        raise ValueError("ObserverFrameBound")
    value = json.loads(raw)
    if encoded(value) != raw or type(value) is not dict:
        raise ValueError("ObserverCanonicalEnvelope")
    return cast(dict[str, Any], value)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def wire_clock_ns() -> int:
    """Use the host clock backing the pinned Node runtime's process.hrtime."""
    if sys.platform == "darwin":
        return time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)
    return time.monotonic_ns()


def local_deadline(wire_ns: int) -> float:
    # Sample the local clock first so translation cannot extend the deadline.
    return time.monotonic() + (wire_ns - wire_clock_ns()) / 1e9


def remaining(at: float) -> float:
    value = at - time.monotonic()
    if value <= 0:
        raise TimeoutError("ObserverOriginalDeadline")
    return value


class Frames:
    """Finite nonblocking frames; no reader thread outlives the original owner."""
    def __init__(self, incoming: int, outgoing: int, errors: int | None = None, error_log: Path | None = None) -> None:
        self.incoming, self.outgoing, self.errors = incoming, outgoing, errors
        self.buffer = bytearray()
        self.error_bytes = 0
        self.error_stream = error_log.open("xb") if error_log is not None else None
        for descriptor in (incoming, outgoing, errors):
            if descriptor is not None:
                os.set_blocking(descriptor, False)

    def _drain_error(self, descriptor: int) -> bool:
        raw = os.read(descriptor, 8192)
        if not raw:
            self.errors = None
            return False
        allowed = min(len(raw), 128 * 1024 - self.error_bytes)
        if self.error_stream is not None:
            self.error_stream.write(raw[:allowed])
        self.error_bytes += allowed
        if allowed != len(raw):
            raise ValueError("ObserverStderrBound")
        return True

    def assert_idle(self) -> None:
        if self.buffer:
            raise ValueError("ObserverOriginalIdleOutput")
        with selectors.DefaultSelector() as selector:
            selector.register(self.incoming, selectors.EVENT_READ)
            if selector.select(0):
                raw = os.read(self.incoming, 1)
                if not raw:
                    raise EOFError("ObserverOriginalEOF")
                self.buffer.extend(raw)
                raise ValueError("ObserverOriginalIdleOutput")

    def read(self, at: float) -> bytes:
        while True:
            remaining(at)
            newline = self.buffer.find(b"\n")
            if newline >= 0:
                raw = bytes(self.buffer[:newline + 1])
                del self.buffer[:newline + 1]
                if len(raw) > MAX_FRAME:
                    raise ValueError("ObserverFrameBound")
                remaining(at)
                return raw
            if len(self.buffer) >= MAX_FRAME:
                raise ValueError("ObserverFrameBound")
            with selectors.DefaultSelector() as selector:
                selector.register(self.incoming, selectors.EVENT_READ)
                if self.errors is not None:
                    selector.register(self.errors, selectors.EVENT_READ)
                for key, _ in selector.select(remaining(at)):
                    if key.fd == self.errors:
                        self._drain_error(key.fd)
                    else:
                        raw = os.read(self.incoming, min(65536, MAX_FRAME - len(self.buffer)))
                        if not raw:
                            raise EOFError("ObserverOriginalEOF")
                        self.buffer.extend(raw)

    def write(self, raw: bytes, at: float) -> None:
        if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
            raise ValueError("ObserverFrameBound")
        offset = 0
        while offset < len(raw):
            with selectors.DefaultSelector() as selector:
                selector.register(self.outgoing, selectors.EVENT_WRITE)
                if self.errors is not None:
                    selector.register(self.errors, selectors.EVENT_READ)
                for key, _ in selector.select(remaining(at)):
                    if key.fd == self.errors:
                        self._drain_error(key.fd)
                    else:
                        offset += os.write(self.outgoing, raw[offset:offset + 65536])

    def close(self) -> None:
        if self.error_stream is not None:
            self.error_stream.close()


def serve(frames: Frames, identity: dict[str, Any], dispatch: Callable[[dict[str, Any]], Any],
          revalidate: Callable[[dict[str, Any]], None], finish: Callable[[], None],
          config_binding: dict[str, str]) -> None:
    """Original closing handshake once; no request is represented as a process exit."""
    closed(identity, {"pid", "birth_id", "parent_pid"})
    closed(config_binding, {"config", "config_sha256"})
    frames.write(encoded({"schema": PROFILE, "kind": "ready", **identity}), time.monotonic() + 5)
    serial = 0
    seen: set[str] = set()
    try:
        while serial <= MAX_REQUESTS:
            # No new per-request deadline is issued by the server. Parent actor/guardian
            # owns the idle lifetime; every received operation carries its original bound.
            raw = frames.read(time.monotonic() + 300)
            request = closed(decode(raw), {"schema", "kind", "serial", "nonce", "deadline_ns", "request"})
            if request["schema"] != PROFILE or request["kind"] not in ("request", "close"):
                raise ValueError("ObserverProfile")
            nonce = request["nonce"]
            if type(request["serial"]) is not int or request["serial"] != serial or type(nonce) is not str or len(nonce) != 64 or any(c not in "0123456789abcdef" for c in nonce) or nonce in seen:
                raise ValueError("ObserverRequestOrder")
            if type(request["deadline_ns"]) is not str or not request["deadline_ns"].isascii() or not request["deadline_ns"].isdigit() or len(request["deadline_ns"]) > 20:
                raise ValueError("ObserverDeadlineEncoding")
            wire_ns = int(request["deadline_ns"])
            at = local_deadline(wire_ns)
            # Never grant more than the existing60-second operation allowance.
            if remaining(at) > 60:
                raise ValueError("ObserverDeadlineBound")
            payload = closed(request["request"], {"config", "config_sha256", "operation", "arguments"})
            if any(payload[key] != value for key, value in config_binding.items()):
                raise ValueError("ObserverOriginalConfigSubstitution")
            seen.add(nonce)
            if os.getpid() != identity["pid"] or os.getppid() != identity["parent_pid"]:
                raise ValueError("ObserverOriginalLineage")
            if request["kind"] == "close":
                if payload["operation"] != "observer-close" or payload["arguments"] != {}:
                    raise ValueError("ObserverClosePayload")
                revalidate(payload)
                body: Any = {"status": "observer-closing"}
            else:
                if serial == MAX_REQUESTS or payload["operation"] == "observer-close":
                    raise ValueError("ObserverRequestCount")
                body = dispatch(payload)  # Existing control() freshly validates every input.
            at = local_deadline(wire_ns)
            remaining(at)
            reply = {"schema": PROFILE, "kind": "response", "serial": serial, "nonce": nonce,
                     "request_sha256": digest(raw), **identity, "body": body}
            frames.write(encoded(reply), at)
            serial += 1
            if request["kind"] == "close":
                return
    finally:
        finish()


class Client:
    """One original observed child, sticky failures, no retries or fallbacks."""
    def __init__(self, config: dict[str, Any], config_path: Path, config_sha256: str,
                 resources: Any, spawn: Any, output: Path) -> None:
        if os.name != "posix" or sys.platform not in ("darwin", "linux"):
            raise ValueError("DevelopmentObserverPlatformUnavailable")
        self.closing_deadline: float | None = None
        self.config, self.config_path, self.config_sha256 = config, config_path, config_sha256
        self.resources, self.output = resources, output
        self.serial = 0
        self.cleanup_serial = 0
        self.failure: str | None = None
        self.closed = False
        self.child: Any = None
        self.frames: Frames | None = None
        self.identity: dict[str, Any] = {}
        self.receipt: dict[str, Any] = {"profile": PROFILE, "role": ROLE, "requests": [], "cleanup_complete": False}
        from durable_acceptance_resources import publish
        gate = output / "observer.spawn-gate.json"
        try:
            self.child = spawn([config["snapshot_python"], "-I", "-B", config["control"], "--development-observer-gated", str(gate)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.receipt["pid"] = self.child.pid
            self.receipt["argv"] = [config["snapshot_python"], "-I", "-B", config["control"], "--development-observer-gated", str(gate)]
            self.identity = resources.register(ROLE, self.child, config["snapshot_runtime"])
            self.receipt["original_identity"] = self.identity
            publish(gate, {"pid": self.child.pid, "parent_pid": os.getpid(), "identity": self.identity,
                           "monitor_directory": str(resources.directory), "role": ROLE,
                           "completion_profile": "compact-copy-maintenance-resume.v4", "transport_profile": PROFILE,
                           "config": str(config_path), "config_sha256": config_sha256})
            self.frames = Frames(self.child.stdout.fileno(), self.child.stdin.fileno(), self.child.stderr.fileno(), output / "observer.stderr")
            ready_at = time.monotonic() + 5
            ready = decode(self.frames.read(ready_at))
            remaining(ready_at)
            expected = {"schema": PROFILE, "kind": "ready", "pid": self.child.pid,
                        "birth_id": self.identity["birth_id"], "parent_pid": os.getpid()}
            if ready != expected or self.frames.buffer:
                raise ValueError("ObserverOriginalReadyIdentity")
            self.receipt["ready"] = ready
        except BaseException:
            self.failure = "ObserverStartupFailure"
            self.abort()
            raise

    def request(self, operation: str, arguments: dict[str, Any], *, deadline: float | None = None, closing: bool = False) -> dict[str, Any]:
        if self.failure is not None or self.closed:
            raise ValueError("ObserverStickyTerminal")
        assert self.frames is not None
        at = time.monotonic() + 60 if deadline is None else deadline
        try:
            remaining(at)
            self.frames.assert_idle()
        except BaseException as error:
            self.failure = type(error).__name__
            self.abort(deadline=self.closing_deadline)
            raise
        nonce = secrets.token_hex(32)
        wire_ns = wire_clock_ns() + int((at - time.monotonic()) * 1e9)
        request = {"schema": PROFILE, "kind": "close" if closing else "request", "serial": self.serial,
                   "nonce": nonce, "deadline_ns": str(wire_ns),
                   "request": {"config": str(self.config_path), "config_sha256": self.config_sha256,
                               "operation": operation, "arguments": arguments}}
        raw = encoded(request)
        record: dict[str, Any] = {"serial": self.serial, "operation": operation, "nonce": nonce,
                                  "request_sha256": digest(raw), "pid": self.child.pid,
                                  "birth_id": self.identity["birth_id"], "status": "pending"}
        self.receipt["requests"].append(record)
        self.serial += 1
        try:
            self.frames.write(raw, at)
            reply = closed(decode(self.frames.read(at)), {"schema", "kind", "serial", "nonce", "request_sha256", "pid", "birth_id", "parent_pid", "body"})
            remaining(at)
            if any(type(reply[key]) is not int for key in ("serial", "pid", "parent_pid")):
                raise ValueError("ObserverResponseIntegerTypes")
            for key, expected in {"schema": PROFILE, "kind": "response", "serial": record["serial"], "nonce": nonce,
                                  "request_sha256": digest(raw), "pid": self.child.pid, "birth_id": self.identity["birth_id"], "parent_pid": os.getpid()}.items():
                if reply[key] != expected:
                    raise ValueError("ObserverOriginalResponseBinding")
            if type(reply["body"]) is not dict or self.frames.buffer:
                raise ValueError("ObserverResponseBody")
            remaining(at)
            record["status"] = "verified-response"
            if closing:
                self.closed = True
            return cast(dict[str, Any], reply["body"])
        except BaseException as error:
            self.failure = type(error).__name__
            record["status"] = "failed"
            self.abort(deadline=self.closing_deadline)
            raise

    def close(self) -> None:
        if self.failure is not None:
            raise ValueError("ObserverStickyTerminal")
        if self.closed:
            return
        self.closing_deadline = time.monotonic() + 5
        try:
            reply = self.request("observer-close", {}, deadline=self.closing_deadline, closing=True)
            if reply != {"status": "observer-closing"}:
                raise ValueError("ObserverClosingReply")
            self.child.stdin.close()
            self.child.wait(timeout=remaining(self.closing_deadline))
            if self.child.returncode != 0:
                raise ValueError("ObserverOriginalClosingTerminal")
            self.resources.terminal(ROLE, self.child, deadline=self.closing_deadline)
            self.receipt.update(returncode=self.child.returncode, terminal_joined=True)
        except BaseException as error:
            self.failure = type(error).__name__
            raise
        finally:
            self.abort(deadline=self.closing_deadline)
        if not self.receipt["cleanup_complete"]:
            self.failure = "ObserverCleanupIncomplete"
            raise ValueError(self.failure)

    def abort(self, *, deadline: float | None = None) -> None:
        at = time.monotonic() + 5 if deadline is None else deadline
        errors = []
        if self.child is not None:
            try:
                if self.child.returncode is None:
                    if ROLE in self.resources.identities and not (self.resources.directory / (ROLE + ".ending.json")).exists():
                        try:
                            self.resources.begin_terminal(ROLE, self.child, deadline=at)
                        except BaseException as error:
                            errors.append(type(error).__name__)
                    self.child.kill()
                self.child.wait(timeout=max(0, at - time.monotonic()))
                self.receipt["returncode"] = self.child.returncode
                if ROLE in self.resources.identities:
                    self.resources.terminal(ROLE, self.child, deadline=at)
            except BaseException as error:
                errors.append(type(error).__name__)
            finally:
                for stream in (self.child.stdin, self.child.stdout, self.child.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except BaseException as error:
                            errors.append(type(error).__name__)
        if self.frames is not None:
            self.frames.close()
        self.receipt.update(cleanup_errors=errors, cleanup_complete=self.child is not None and self.child.returncode is not None and not errors)
        self.cleanup_serial += 1
        if self.cleanup_serial <= MAX_REQUESTS + 2:
            body = encoded(self.receipt)
            if len(body) > MAX_FRAME:
                raise ValueError("ObserverReceiptBound")
            try:
                with (self.output / f"observer-cleanup-{self.cleanup_serial:04d}.json").open("xb") as stream:
                    stream.write(body)
            except BaseException as error:
                self.receipt.update(receipt_write_error=type(error).__name__, cleanup_complete=False)
