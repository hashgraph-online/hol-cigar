"""ROOT-owned POSIX peer/frame authentication, without role or release authority."""
from __future__ import annotations

import ctypes
import hashlib
import os
from pathlib import Path
import socket
import stat
import struct
import sys
import time
from typing import Any, Callable, cast

import provider_inventory as inventory
import provider_process as observer
import provider_signed_bridge as bridge

LIMIT = 65536


def socket_path_pin(path: Path) -> tuple[int, int, int, int, int, int]:
    bridge.require(path.is_absolute() and len(os.fsencode(path)) <= 100, "RootSocketPathRequired")
    metadata = path.lstat()
    bridge.require(stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid == os.getuid()
                   and stat.S_IMODE(metadata.st_mode) == 0o600, "RootSocketIdentityRequired")
    parent = path.parent.lstat()
    bridge.require(stat.S_ISDIR(parent.st_mode) and stat.S_IMODE(parent.st_mode) == 0o700
                   and parent.st_uid == os.getuid() and path.parent.resolve(strict=True) == path.parent,
                   "RootPrivateSocketDirectoryRequired")
    return metadata.st_dev, metadata.st_ino, metadata.st_uid, metadata.st_mode, parent.st_dev, parent.st_ino


def remaining(end: float) -> float:
    inventory.deadline(end)
    return end - time.monotonic()


def peer_identity(connection: socket.socket) -> tuple[int, int, int]:
    if sys.platform == "linux":
        raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        pid, uid, gid = struct.unpack("=iii", raw)
    elif sys.platform == "darwin":
        # SDK sys/un.h: SOL_LOCAL=0, LOCAL_PEERPID=2. getpeereid binds UID/GID.
        pid = struct.unpack("=i", connection.getsockopt(0, 2, 4))[0]
        uid_value, gid_value = ctypes.c_uint(), ctypes.c_uint()
        library = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        library.getpeereid.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint)]
        library.getpeereid.restype = ctypes.c_int
        bridge.require(library.getpeereid(connection.fileno(), ctypes.byref(uid_value), ctypes.byref(gid_value)) == 0,
                       "OriginalPeerCredentialsUnavailable")
        uid, gid = uid_value.value, gid_value.value
    else:
        raise ValueError("LaunchTransportPlatformUnsupported")
    bridge.require(type(pid) is int and 0 < pid < 2**31 and uid == os.getuid(), "OriginalPeerCredentialsRequired")
    return pid, uid, gid


class RootPeerTransport:
    """Expected actor identity comes only from ROOT's previously admitted original.

    Nonces are consumed after initial deadline/identity validation, before socket
    pinning/accept/frame I/O. An already-expired invocation consumes no nonce.
    No retry of a consumed nonce or actor-selected pins. The
    listener remains an owned artifact on close, never silently replaced/unlinked.
    """
    def __init__(self, path: Path) -> None:
        bridge.require(sys.platform in {"darwin", "linux"}, "LaunchTransportPlatformUnsupported")
        parent = path.parent
        metadata = parent.lstat()
        bridge.require(path.is_absolute() and parent.resolve(strict=True) == parent
                       and stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.getuid()
                       and stat.S_IMODE(metadata.st_mode) == 0o700 and len(os.fsencode(path)) <= 100,
                       "RootPrivateSocketDirectoryRequired")
        self.path = path
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.closed = False
        self.last_exchange: dict[str, Any] | None = None
        self.nonces: set[str] = set()
        try:
            self.listener.bind(str(path))
            os.chmod(path, 0o600)
            self.listener.listen(1)
            self.pin = self.socket_pin()
        except BaseException:
            self.listener.close()
            self.closed = True
            raise

    def socket_pin(self) -> tuple[int, int, int, int, int, int]:
        return socket_path_pin(self.path)

    def receive(self, expected: dict[str, Any], nonce: str, *, original_deadline: float) -> dict[str, Any]:
        return self._exchange(expected, nonce, original_deadline=original_deadline, handler=None)

    def exchange(self, expected: dict[str, Any], nonce: str, *, original_deadline: float,
                 handler: Callable[[dict[str, Any], float], str]) -> dict[str, Any]:
        return self._exchange(expected, nonce, original_deadline=original_deadline, handler=handler)

    def exchange_delegate(self, admitted_actor: dict[str, Any], nonce: str, *, original_deadline: float,
                          derive: Callable[[int, float], dict[str, Any]],
                          handler: Callable[[dict[str, Any], float], str]) -> dict[str, Any]:
        """ROOT derives delegate identity from actual kernel peer, never actor claims."""
        return self._exchange(admitted_actor, nonce, original_deadline=original_deadline,
                              handler=handler, derive=derive)

    def _exchange(self, expected: dict[str, Any], nonce: str, *, original_deadline: float,
                  handler: Callable[[dict[str, Any], float], str] | None,
                  derive: Callable[[int, float], dict[str, Any]] | None = None) -> dict[str, Any]:
        end = bridge.caller_deadline(original_deadline)
        bridge.require(type(expected) is dict, "RootAdmittedIdentityRequired")
        expected = bridge.identity_fields(expected)
        bridge.checksum(nonce)
        bridge.require(not self.closed and nonce not in self.nonces and len(self.nonces) < 2048,
                       "OriginalTransportNonceReplay")
        self.nonces.add(nonce)
        self.last_exchange = None
        bridge.require(self.socket_pin() == self.pin, "OriginalSocketReplaced")
        self.listener.settimeout(remaining(end))
        connection, _ = self.listener.accept()
        with connection:
            pid, uid, gid = peer_identity(connection)
            if derive is not None:
                expected = bridge.identity_fields(derive(pid, end))
            bridge.require(pid == expected["pid"], "OriginalAdmittedPeerRequired")
            before = bridge.identity_fields(observer.observe(pid, original_deadline=end))
            bridge.require(before == expected, "OriginalAdmittedPeerIdentityChanged")
            body = bytearray()
            while b"\n" not in body:
                connection.settimeout(remaining(end))
                chunk = connection.recv(min(4096, LIMIT + 1 - len(body)))
                bridge.require(bool(chunk), "OriginalTransportEOF")
                body.extend(chunk)
                bridge.require(len(body) <= LIMIT, "OriginalTransportFrameBound")
            bridge.require(body.endswith(b"\n") and body.count(b"\n") == 1, "OriginalTransportTrailingBytes")
            if handler is None:
                connection.settimeout(remaining(end))
                bridge.require(connection.recv(1) == b"", "OriginalTransportTrailingBytes")
            value = bridge.decode(bytes(body))
            bridge.require(type(value) is dict and set(value) == {"schema", "nonce", "payload"}
                           and value["schema"] == "cigar.root-peer-frame.v1" and value["nonce"] == nonce
                           and type(value["payload"]) is str and len(value["payload"]) <= 4096,
                           "OriginalClosedTransportFrameRequired")
            inventory.deadline(end)
            after = bridge.identity_fields(observer.observe(pid, original_deadline=end))
            bridge.require(after == expected and peer_identity(connection) == (pid, uid, gid)
                           and self.socket_pin() == self.pin, "OriginalPeerFrameIdentityChanged")
            if derive is not None:
                bridge.require(bridge.identity_fields(derive(pid, end)) == expected, "OriginalDelegateLineageChanged")
            inventory.deadline(end)
            if handler is not None:
                payload = handler(cast(dict[str, Any], value), end)
                bridge.require(type(payload) is str and len(payload) <= 4096, "OriginalClosedResponsePayloadRequired")
                reply = {"schema": "cigar.root-peer-reply.v1", "nonce": nonce,
                         "request_sha256": hashlib.sha256(body).hexdigest(),
                         "original_deadline_ns": str(int(end * 1000000000)), "payload": payload}
                encoded = bridge.canonical(reply)
                bridge.require(len(encoded) <= LIMIT, "OriginalTransportFrameBound")
                final = bridge.identity_fields(observer.observe(pid, original_deadline=end))
                bridge.require(final == expected and peer_identity(connection) == (pid, uid, gid)
                               and self.socket_pin() == self.pin, "OriginalPeerHandlerIdentityChanged")
                if derive is not None:
                    bridge.require(bridge.identity_fields(derive(pid, end)) == expected, "OriginalDelegateLineageChanged")
                connection.settimeout(remaining(end))
                first_write_ns = time.monotonic_ns()
                connection.sendall(encoded)
                inventory.deadline(end)
                reply_finished_ns = time.monotonic_ns()
                ack_body = bytearray()
                while b"\n" not in ack_body:
                    connection.settimeout(remaining(end))
                    chunk = connection.recv(min(4096, LIMIT + 1 - len(ack_body)))
                    bridge.require(bool(chunk), "OriginalTransportAckEOF")
                    ack_body.extend(chunk)
                    bridge.require(len(ack_body) <= LIMIT, "OriginalTransportFrameBound")
                bridge.require(ack_body.endswith(b"\n") and ack_body.count(b"\n") == 1,
                               "OriginalTransportAckTrailingBytes")
                ack = bridge.decode(bytes(ack_body))
                wanted_ack = {"schema": "cigar.root-peer-ack.v1", "nonce": nonce,
                    "request_sha256": reply["request_sha256"],
                    "response_sha256": hashlib.sha256(encoded).hexdigest(),
                    "original_deadline_ns": reply["original_deadline_ns"]}
                bridge.require(ack == wanted_ack, "OriginalTransportAckBindingRequired")
                connection.settimeout(remaining(end))
                bridge.require(connection.recv(1) == b"", "OriginalTransportAckTrailingBytes")
                authenticated = bridge.identity_fields(observer.observe(pid, original_deadline=end))
                bridge.require(authenticated == expected and peer_identity(connection) == (pid, uid, gid)
                               and self.socket_pin() == self.pin, "OriginalPeerAckIdentityChanged")
                if derive is not None:
                    bridge.require(bridge.identity_fields(derive(pid, end)) == expected, "OriginalDelegateLineageChanged")
                inventory.deadline(end)
                completion = dict(wanted_ack, schema="cigar.root-peer-complete.v1",
                                  ack_sha256=hashlib.sha256(ack_body).hexdigest())
                completion_body = bridge.canonical(completion)
                connection.settimeout(remaining(end))
                connection.sendall(completion_body)
                inventory.deadline(end)
                self.last_exchange = {"nonce": nonce, "peer": expected,
                    "request_sha256": hashlib.sha256(body).hexdigest(),
                    "response_sha256": hashlib.sha256(encoded).hexdigest(),
                    "response_first_write_ns": str(first_write_ns),
                    "response_write_complete_ns": str(reply_finished_ns),
                    "ack_sha256": hashlib.sha256(ack_body).hexdigest(),
                    "completion": completion, "completion_sha256": hashlib.sha256(completion_body).hexdigest(),
                    "completion_write_complete_ns": str(time.monotonic_ns()),
                    "original_deadline_ns": str(int(end * 1000000000)), "response": reply}
            return cast(dict[str, Any], value)

    def close(self) -> None:
        self.closed = True
        self.listener.close()
